"""Regression tests for the three trust-boundary defects fixed in this change."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from aiohttp.test_utils import AioHTTPTestCase
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mesh_core import generate_keypair, sign_json
from mesh_peer_registry.server import _request_peer_ip, create_app


def _key_material(pem: str) -> bytes:
    key = serialization.load_pem_public_key(pem.encode("utf-8"))
    assert isinstance(key, Ed25519PublicKey)
    return key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


class TestEquivalentKeyReRegistration(AioHTTPTestCase):
    async def get_application(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self._saved = {k: os.environ.get(k) for k in ("MESH_REGISTRY_ALLOW_INSECURE",)}
        os.environ["MESH_REGISTRY_ALLOW_INSECURE"] = "1"
        return create_app(str(Path(self.tmpdir.name) / "registry.sqlite"))

    def tearDown(self):
        super().tearDown()
        if hasattr(self, "tmpdir"):
            self.tmpdir.cleanup()
        for key, value in getattr(self, "_saved", {}).items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    async def _post_registration(self, private_key: str, payload: dict):
        signature = sign_json(private_key, payload)
        return await self.client.post(
            "/register",
            data=json.dumps(payload),
            headers={"X-Mesh-Signature": signature, "Content-Type": "application/json"},
        )

    async def test_same_key_material_with_crlf_pem_can_re_register(self):
        private_key, public_key = generate_keypair()
        first = {
            "name": "line-endings",
            "url": "http://peer.test:8001",
            "public_key": public_key,
            "role": "peer",
            "description": "",
        }
        response = await self._post_registration(private_key, first)
        assert response.status == 200, await response.text()

        re_registration = dict(first)
        re_registration["url"] = "http://peer.test:9002"
        re_registration["public_key"] = public_key.replace("\n", "\r\n")
        assert re_registration["public_key"] != public_key
        assert _key_material(re_registration["public_key"]) == _key_material(public_key)

        response = await self._post_registration(private_key, re_registration)
        assert response.status == 200, (
            "the same Ed25519 key material encoded with CRLF PEM line endings was "
            f"treated as a key change: HTTP {response.status}: {await response.text()}"
        )

        stored_response = await self.client.get("/peers/line-endings")
        assert stored_response.status == 200
        stored = await stored_response.json()
        assert stored["url"] == "http://peer.test:9002"
        assert _key_material(stored["public_key"]) == _key_material(public_key)

    async def test_different_key_signed_only_by_new_key_is_409(self):
        """Security invariant: canonicalising key identity must not weaken pinning."""
        private_key, public_key = generate_keypair()
        attacker_private, attacker_public = generate_keypair()
        first = {
            "name": "pinned-peer",
            "url": "http://peer.test:8001",
            "public_key": public_key,
            "role": "peer",
            "description": "",
        }
        response = await self._post_registration(private_key, first)
        assert response.status == 200, await response.text()

        takeover = dict(first)
        takeover["url"] = "http://attacker.test:8001"
        takeover["public_key"] = attacker_public
        response = await self._post_registration(attacker_private, takeover)
        assert response.status == 409, (
            f"a stranger's key change must remain a 409, got {response.status}: "
            f"{await response.text()}"
        )


class TestForwardedForFailClosed(AioHTTPTestCase):
    async def get_application(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self._saved = {
            key: os.environ.get(key)
            for key in (
                "MESH_REGISTRY_ALLOW_INSECURE",
                "MESH_REGISTRY_ALLOW_CIDRS",
                "MESH_REGISTRY_BEHIND_PROXY",
                "MESH_REGISTRY_TRUSTED_PROXY_CIDRS",
                "MESH_REGISTRY_ADMIN_TOKEN",
            )
        }
        os.environ["MESH_REGISTRY_ALLOW_INSECURE"] = "1"
        os.environ["MESH_REGISTRY_ALLOW_CIDRS"] = "192.168.1.0/24"
        os.environ["MESH_REGISTRY_BEHIND_PROXY"] = "1"
        os.environ.pop("MESH_REGISTRY_TRUSTED_PROXY_CIDRS", None)
        os.environ.pop("MESH_REGISTRY_ADMIN_TOKEN", None)
        return create_app(str(Path(self.tmpdir.name) / "registry.sqlite"))

    def tearDown(self):
        super().tearDown()
        if hasattr(self, "tmpdir"):
            self.tmpdir.cleanup()
        for key, value in getattr(self, "_saved", {}).items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    async def test_missing_xff_is_refused_behind_proxy(self):
        # /health has a narrow loopback-operator exception; the fail-closed
        # invariant for every ordinary endpoint is tested here instead.
        response = await self.client.get("/peers")
        assert response.status == 403, (
            "a missing X-Forwarded-For header fell back to the proxy's trusted "
            f"loopback address: HTTP {response.status}"
        )

    async def test_empty_xff_is_refused_behind_proxy(self):
        response = await self.client.get("/health", headers={"X-Forwarded-For": ""})
        assert response.status == 403, (
            "an empty X-Forwarded-For header fell back to the proxy address: "
            f"HTTP {response.status}"
        )

    async def test_malformed_xff_with_empty_entry_is_refused(self):
        response = await self.client.get(
            "/health", headers={"X-Forwarded-For": ", 192.168.1.48"}
        )
        assert response.status == 403, (
            "a malformed X-Forwarded-For list with an empty entry was accepted: "
            f"HTTP {response.status}"
        )

    async def test_client_supplied_leftmost_xff_cannot_bypass_allowlist(self):
        response = await self.client.get(
            "/health", headers={"X-Forwarded-For": "192.168.1.48, 8.8.8.8"}
        )
        assert response.status == 403, (
            "the client-controlled leftmost XFF entry overrode the trusted rightmost "
            f"hop: HTTP {response.status}"
        )

        legitimate = await self.client.get(
            "/health", headers={"X-Forwarded-For": "8.8.8.8, 192.168.1.48"}
        )
        assert legitimate.status == 200, (
            "the trusted rightmost hop was not honoured for a legitimate allowed "
            f"client: HTTP {legitimate.status}"
        )

    def test_allowed_direct_client_cannot_forge_xff_to_change_its_judgement(self):
        env = {
            "MESH_REGISTRY_BEHIND_PROXY": "1",
            "MESH_REGISTRY_ALLOW_CIDRS": "192.168.1.0/24",
        }
        with patch.dict(os.environ, env, clear=False):
            os.environ.pop("MESH_REGISTRY_TRUSTED_PROXY_CIDRS", None)
            request = SimpleNamespace(
                remote="192.168.1.20",
                headers={"X-Forwarded-For": "8.8.8.8"},
            )
            assert _request_peer_ip(request) is None, (
                "proxy mode fell back to an allowed direct peer even though that "
                "peer is not a trusted proxy; there is no trustworthy address to judge"
            )


class TestStrictCidrConfiguration(unittest.TestCase):
    def test_cidr_with_host_bits_is_rejected_at_startup(self):
        with tempfile.TemporaryDirectory() as tmpdir, patch.dict(
            os.environ,
            {"MESH_REGISTRY_ALLOW_CIDRS": "192.168.1.1/0"},
            clear=False,
        ), pytest.raises(ValueError, match="host bits"):
            create_app(str(Path(tmpdir) / "registry.sqlite"))
