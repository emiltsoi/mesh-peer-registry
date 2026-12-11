"""Regression tests for the adversarial review of the uncommitted security patch."""
from __future__ import annotations

import base64
import json
import os
import tempfile
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar

import pytest
from aiohttp import web
from aiohttp.test_utils import AioHTTPTestCase
from cryptography.hazmat.primitives import serialization
from multidict import CIMultiDict

from mesh_core import generate_keypair, sign_json
from mesh_peer_registry import server as registry_server
from mesh_peer_registry.server import (
    allowlist_middleware,
    create_app,
    rate_limit_middleware,
)

REGISTRY_ENV_VARS = (
    "MESH_REGISTRY_BEHIND_PROXY",
    "MESH_REGISTRY_ALLOW_CIDRS",
    "MESH_REGISTRY_TRUSTED_PROXY_CIDRS",
    "MESH_REGISTRY_ADMIN_TOKEN",
    "MESH_REGISTRY_ALLOW_INSECURE",
    "MESH_REGISTRY_RATE_LIMIT",
)


def _clear_registry_env() -> None:
    for key in REGISTRY_ENV_VARS:
        os.environ.pop(key, None)


@contextmanager
def isolated_registry_env(**overrides):
    """Run with every registry security variable explicitly cleared, then overridden."""
    saved = {key: os.environ.get(key) for key in REGISTRY_ENV_VARS}
    _clear_registry_env()
    for key, value in overrides.items():
        if value is not None:
            os.environ[key] = value
    try:
        yield
    finally:
        _clear_registry_env()
        for key, value in saved.items():
            if value is not None:
                os.environ[key] = value


class IsolatedRegistryHTTPTestCase(AioHTTPTestCase):
    """AioHTTP test case that cannot inherit proxy/allowlist state from the shell."""

    registry_env: ClassVar[dict[str, str]] = {}

    async def get_application(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self._saved_env = {key: os.environ.get(key) for key in REGISTRY_ENV_VARS}
        _clear_registry_env()
        os.environ["MESH_REGISTRY_ALLOW_INSECURE"] = "1"
        os.environ.update(self.registry_env)
        return create_app(str(Path(self.tmpdir.name) / "registry.sqlite"))

    def tearDown(self):
        super().tearDown()
        if hasattr(self, "tmpdir"):
            self.tmpdir.cleanup()
        if hasattr(self, "_saved_env"):
            _clear_registry_env()
            for key, value in self._saved_env.items():
                if value is not None:
                    os.environ[key] = value


async def _post_registration(client, private_key: str, payload: dict, headers=None):
    signature = sign_json(private_key, payload)
    request_headers = CIMultiDict(headers or {})
    request_headers["X-Mesh-Signature"] = signature
    request_headers["Content-Type"] = "application/json"
    return await client.post("/register", data=json.dumps(payload), headers=request_headers)


def _key_serializations(public_pem: str) -> tuple[str, str]:
    key = serialization.load_pem_public_key(public_pem.encode("utf-8"))
    raw32 = base64.b64encode(
        key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")
    spki_der = base64.b64encode(
        key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).decode("ascii")
    return raw32, spki_der


class TestMultipleForwardedHeaderLines(IsolatedRegistryHTTPTestCase):
    registry_env: ClassVar[dict[str, str]] = {
        "MESH_REGISTRY_BEHIND_PROXY": "1",
        "MESH_REGISTRY_ALLOW_CIDRS": "192.168.1.0/24",
    }

    async def get_application(self):
        app = await super().get_application()

        async def xff_echo(request):
            return web.json_response(
                {"xff": request.headers.getall("X-Forwarded-For", [])}
            )

        app.router.add_get("/xff-echo", xff_echo)
        return app

    @staticmethod
    def _two_xff_lines(first: str, second: str) -> CIMultiDict:
        # CIMultiDict is the real header container aiohttp uses; a dict cannot
        # represent the two separate header lines a reverse proxy emits here.
        headers = CIMultiDict()
        headers.add("X-Forwarded-For", first)
        headers.add("X-Forwarded-For", second)
        return headers

    async def test_second_xff_line_is_not_ignored_when_it_is_disallowed(self):
        headers = self._two_xff_lines("192.168.1.48", "8.8.8.8")
        response = await self.client.get("/health", headers=headers)
        assert response.status == 403, (
            "the first XFF line was judged and the proxy-appended disallowed line "
            f"was ignored: HTTP {response.status}"
        )

    async def test_second_xff_line_is_not_ignored_when_it_is_allowed(self):
        headers = self._two_xff_lines("8.8.8.8", "192.168.1.48")
        echo = await self.client.get("/xff-echo", headers=headers)
        assert echo.status == 200
        assert (await echo.json())["xff"] == ["8.8.8.8", "192.168.1.48"]

        response = await self.client.get("/health", headers=headers)
        assert response.status == 200, (
            "the last value of the last XFF line should be the trusted hop: "
            f"HTTP {response.status}"
        )


class TestNetworkListConfigurationValidation(unittest.TestCase):
    def test_comma_only_trusted_proxy_list_raises_at_startup(self):
        with tempfile.TemporaryDirectory() as tmpdir, isolated_registry_env(
            MESH_REGISTRY_TRUSTED_PROXY_CIDRS=","
        ), pytest.raises(ValueError, match="MESH_REGISTRY_TRUSTED_PROXY_CIDRS"):
            create_app(str(Path(tmpdir) / "registry.sqlite"))

    def test_comma_only_allowlist_raises_at_startup(self):
        with tempfile.TemporaryDirectory() as tmpdir, isolated_registry_env(
            MESH_REGISTRY_ALLOW_CIDRS=","
        ), pytest.raises(ValueError, match="MESH_REGISTRY_ALLOW_CIDRS"):
            create_app(str(Path(tmpdir) / "registry.sqlite"))

    def test_empty_trusted_proxy_value_raises_at_startup(self):
        with tempfile.TemporaryDirectory() as tmpdir, isolated_registry_env(
            MESH_REGISTRY_TRUSTED_PROXY_CIDRS=""
        ), pytest.raises(ValueError, match="MESH_REGISTRY_TRUSTED_PROXY_CIDRS"):
            create_app(str(Path(tmpdir) / "registry.sqlite"))


class TestUntrustedProxyIsRefused(unittest.IsolatedAsyncioTestCase):
    async def _verdict(self, *, remote: str, trusted_cidrs: str) -> int:
        async def handler(_request):
            return web.json_response({"ok": True})

        request = SimpleNamespace(
            remote=remote,
            path="/peers",
            method="GET",
            headers=CIMultiDict({"X-Forwarded-For": "192.168.1.48"}),
        )
        with isolated_registry_env(
            MESH_REGISTRY_BEHIND_PROXY="1",
            MESH_REGISTRY_ALLOW_CIDRS="192.168.1.0/24",
            MESH_REGISTRY_TRUSTED_PROXY_CIDRS=trusted_cidrs,
        ):
            response = await allowlist_middleware(request, handler)
        return response.status

    async def test_lan_peer_in_allowlist_but_not_configured_as_proxy_is_refused(self):
        status = await self._verdict(remote="192.168.1.10", trusted_cidrs="127.0.0.1/32")
        assert status == 403, (
            "proxy mode fell back to judging an untrusted direct peer's own "
            f"address: HTTP {status}"
        )

    async def test_ipv6_loopback_is_not_trusted_when_only_ipv4_loopback_is_configured(self):
        status = await self._verdict(remote="::1", trusted_cidrs="127.0.0.1/32")
        assert status == 403, (
            "::1 was silently trusted although TRUSTED_PROXY_CIDRS only named "
            f"127.0.0.1/32: HTTP {status}"
        )


class TestEquivalentPublicKeyForms(IsolatedRegistryHTTPTestCase):
    async def test_owner_can_re_register_with_raw32_and_spki_forms_of_same_key(self):
        private_key, public_pem = generate_keypair()
        raw32, spki_der = _key_serializations(public_pem)
        payload = {
            "name": "serialisation-peer",
            "url": "http://peer.test:8001",
            "public_key": public_pem,
            "role": "peer",
            "description": "",
        }
        response = await _post_registration(self.client, private_key, payload)
        assert response.status == 200, await response.text()

        for serialisation in (raw32, spki_der):
            re_registration = dict(payload)
            re_registration["public_key"] = serialisation
            response = await _post_registration(self.client, private_key, re_registration)
            assert response.status == 200, (
                "the same Ed25519 key material in a serialisation accepted by "
                f"mesh_core was misjudged as a key change: HTTP {response.status}: "
                f"{await response.text()}"
            )

    async def test_owner_can_re_register_with_pem_when_the_stored_key_is_spki_base64(self):
        private_key, public_pem = generate_keypair()
        _raw32, spki_der = _key_serializations(public_pem)
        payload = {
            "name": "stored-spki-peer",
            "url": "http://peer.test:8001",
            "public_key": spki_der,
            "role": "peer",
            "description": "",
        }
        response = await _post_registration(self.client, private_key, payload)
        assert response.status == 200, await response.text()

        re_registration = dict(payload)
        re_registration["public_key"] = public_pem
        re_registration["url"] = "http://peer.test:9002"
        response = await _post_registration(self.client, private_key, re_registration)
        assert response.status == 200, (
            "a PEM serialisation of the stored SPKI key was misjudged as a key "
            f"change: HTTP {response.status}: {await response.text()}"
        )


class TestPublicKeyValidation(IsolatedRegistryHTTPTestCase):
    registry_env: ClassVar[dict[str, str]] = {"MESH_REGISTRY_ADMIN_TOKEN": "test-admin-token"}

    @staticmethod
    def _corrupted_key() -> str:
        return "-----BEGIN PUBLIC KEY-----\ncorrupted\n-----END PUBLIC KEY-----\n"

    async def test_first_registration_with_unloadable_key_is_400(self):
        private_key, _public_key = generate_keypair()
        payload = {
            "name": "bad-key-peer",
            "url": "http://peer.test:8001",
            "public_key": self._corrupted_key(),
            "role": "peer",
            "description": "",
        }
        response = await _post_registration(self.client, private_key, payload)
        assert response.status == 400, (
            "an unloadable public key was not rejected at write time: "
            f"HTTP {response.status}"
        )

    async def test_re_registration_cannot_store_a_corrupted_key_and_brick_the_peer(self):
        private_key, public_key = generate_keypair()
        payload = {
            "name": "brickable-peer",
            "url": "http://peer.test:8001",
            "public_key": public_key,
            "role": "peer",
            "description": "",
        }
        response = await _post_registration(self.client, private_key, payload)
        assert response.status == 200, await response.text()

        corrupted = dict(payload)
        corrupted["public_key"] = self._corrupted_key()
        response = await _post_registration(self.client, private_key, corrupted)
        assert response.status == 400, (
            "a corrupted replacement key signed by the existing key was stored, "
            f"permanently bricking the peer: HTTP {response.status}"
        )

        stored_response = await self.client.get("/peers/brickable-peer")
        assert stored_response.status == 200
        stored = await stored_response.json()
        assert stored["public_key"] == public_key

    async def test_admin_rotation_with_unloadable_key_is_400(self):
        private_key, public_key = generate_keypair()
        payload = {
            "name": "rotate-validation-peer",
            "url": "http://peer.test:8001",
            "public_key": public_key,
            "role": "peer",
            "description": "",
        }
        response = await _post_registration(self.client, private_key, payload)
        assert response.status == 200, await response.text()

        response = await self.client.post(
            "/peers/rotate-validation-peer/rotate",
            data=json.dumps({"public_key": self._corrupted_key()}),
            headers={
                "Content-Type": "application/json",
                "X-Admin-Token": "test-admin-token",
            },
        )
        assert response.status == 400, (
            "admin rotation accepted an unloadable key and bricked the peer: "
            f"HTTP {response.status}"
        )

        stored_response = await self.client.get("/peers/rotate-validation-peer")
        assert stored_response.status == 200
        stored = await stored_response.json()
        assert stored["public_key"] == public_key


class TestRateLimitUsesAllowlistAddress(IsolatedRegistryHTTPTestCase):
    registry_env: ClassVar[dict[str, str]] = {
        "MESH_REGISTRY_BEHIND_PROXY": "1",
        "MESH_REGISTRY_ALLOW_CIDRS": "192.168.1.0/24",
        "MESH_REGISTRY_RATE_LIMIT": "1",
    }

    async def test_leftmost_xff_cannot_mint_distinct_rate_limit_identities(self):
        registry_server._rate_limit_state.clear()
        private_key, public_key = generate_keypair()
        try:
            for index, client_supplied in enumerate(("192.168.1.1", "192.168.1.2")):
                payload = {
                    "name": f"rate-peer-{index}",
                    "url": f"http://peer.test:{8001 + index}",
                    "public_key": public_key,
                    "role": "peer",
                    "description": "",
                }
                response = await _post_registration(
                    self.client,
                    private_key,
                    payload,
                    headers={"X-Forwarded-For": f"{client_supplied}, 192.168.1.48"},
                )
                expected = 200 if index == 0 else 429
                assert response.status == expected, (
                    "the rate limiter keyed on the client-controlled leftmost XFF "
                    f"entry instead of the trusted hop: attempt {index} got "
                    f"HTTP {response.status}, expected {expected}"
                )
        finally:
            registry_server._rate_limit_state.clear()


class TestRateLimitStateAndTrust(unittest.IsolatedAsyncioTestCase):
    def tearDown(self):
        registry_server._rate_limit_state.clear()
        super().tearDown()

    async def test_rate_limit_key_is_none_for_an_untrusted_proxy(self):
        request = SimpleNamespace(
            remote="192.168.1.10",
            path="/register",
            method="POST",
            headers=CIMultiDict({"X-Forwarded-For": "192.168.1.1, 192.168.1.48"}),
        )
        with isolated_registry_env(
            MESH_REGISTRY_BEHIND_PROXY="1",
            MESH_REGISTRY_ALLOW_CIDRS="192.168.1.0/24",
            MESH_REGISTRY_TRUSTED_PROXY_CIDRS="127.0.0.1/32",
        ):
            assert registry_server._rate_limit_key(request) is None

    async def test_rate_limit_state_is_bounded(self):
        async def handler(_request):
            return web.json_response({"ok": True})

        max_keys = getattr(registry_server, "_RATE_LIMIT_MAX_KEYS", 10_000)
        now = time.time()
        registry_server._rate_limit_state.clear()
        for index in range(max_keys):
            registry_server._rate_limit_state[f"198.51.{index // 256}.{index % 256}"] = (1, now)

        request = SimpleNamespace(
            remote="127.0.0.1",
            path="/register",
            method="POST",
            headers=CIMultiDict(),
        )
        with isolated_registry_env(MESH_REGISTRY_RATE_LIMIT="1"):
            await rate_limit_middleware(request, handler)
        assert len(registry_server._rate_limit_state) <= max_keys, (
            "the rate limiter retains an unbounded number of distinct source keys"
        )


class TestLegitimateForwardedChains(IsolatedRegistryHTTPTestCase):
    registry_env: ClassVar[dict[str, str]] = {
        "MESH_REGISTRY_BEHIND_PROXY": "1",
        "MESH_REGISTRY_ALLOW_CIDRS": "192.168.1.0/24",
    }

    async def test_nonstandard_upstream_hop_forms_do_not_poison_the_trusted_hop(self):
        for upstream in ("unknown", "10.0.0.8:4000", "[2001:db8::1]"):
            with self.subTest(upstream=upstream):
                response = await self.client.get(
                    "/health",
                    headers={"X-Forwarded-For": f"{upstream}, 192.168.1.48"},
                )
                assert response.status == 200, (
                    "an upstream hop that is not a bare IP was judged even though "
                    f"the trusted hop is allowed: {upstream!r}, HTTP {response.status}"
                )

    async def test_loopback_health_check_without_xff_succeeds_behind_proxy(self):
        response = await self.client.get("/health")
        assert response.status == 200, (
            "operators cannot monitor a proxy-mode registry because the loopback "
            f"health check is refused: HTTP {response.status}"
        )
