"""Tests for the admin-token rotation endpoint.

WHY THIS ROUTE EXISTS: key pinning means a name's key can only be changed by the
holder of the key on record. That closes the takeover, but it also means a peer
who LOSES its key can never rotate and cannot even deregister — the name is
bricked. Unpinned-with-no-recovery was the original bug; pinned-with-no-recovery
would be a new one. This route is the recovery path.

THE PROPERTY THAT MATTERS MOST: it must FAIL CLOSED. A rotation endpoint without
a configured token is the original takeover defect wearing a different name, so
"no token configured" must refuse, not permit.
"""
from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path

from aiohttp.test_utils import AioHTTPTestCase

from mesh_core import generate_keypair
from mesh_peer_registry.client import RegistryClient
from mesh_peer_registry.server import create_app

ADMIN = "test-admin-token-do-not-reuse"


class TestRotateBase(AioHTTPTestCase):
    admin_token: str | None = ADMIN

    async def get_application(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self._saved = {
            k: os.environ.get(k)
            for k in ("MESH_REGISTRY_ALLOW_INSECURE", "MESH_REGISTRY_ADMIN_TOKEN")
        }
        os.environ["MESH_REGISTRY_ALLOW_INSECURE"] = "1"
        if self.admin_token is None:
            os.environ.pop("MESH_REGISTRY_ADMIN_TOKEN", None)
        else:
            os.environ["MESH_REGISTRY_ADMIN_TOKEN"] = self.admin_token
        return create_app(str(Path(self.tmpdir.name) / "registry.json"))

    def tearDown(self):
        super().tearDown()
        if hasattr(self, "tmpdir"):
            self.tmpdir.cleanup()
        for k, v in getattr(self, "_saved", {}).items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _client(self, priv, pub):
        return RegistryClient(
            f"http://127.0.0.1:{self.server.port}", priv, pub, allow_insecure=True
        )

    async def _seed_peer(self, name="dave"):
        priv, pub = generate_keypair()
        await asyncio.to_thread(
            self._client(priv, pub).register, name=name, url="http://d.test:1", role="peer"
        )
        return priv, pub

    async def _rotate(self, name, new_key, token=None):
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["X-Admin-Token"] = token
        return await self.client.post(
            f"/peers/{name}/rotate", data=json.dumps({"public_key": new_key}), headers=headers
        )


class TestRotateHappyPath(TestRotateBase):
    async def test_admin_can_rotate_a_lost_key(self):
        """The whole point: the owner lost the private key and must recover."""
        _priv, _old_pub = await self._seed_peer()
        _new_priv, new_pub = generate_keypair()

        r = await self._rotate("dave", new_pub, token=ADMIN)
        assert r.status == 200, await r.text()

        stored = await asyncio.to_thread(
            self._client(*generate_keypair()).get_peer, "dave"
        )
        assert stored is not None
        assert stored.public_key == new_pub, "admin rotation did not take effect"

    async def test_rotation_preserves_the_rest_of_the_record(self):
        _p, _pub = await self._seed_peer("erin")

        r = await self._rotate("erin", generate_keypair()[1], token=ADMIN)
        assert r.status == 200, await r.text()

        stored = await asyncio.to_thread(
            self._client(*generate_keypair()).get_peer, "erin"
        )
        assert stored is not None
        assert str(stored.url) == "http://d.test:1", "rotation clobbered the url"
        assert stored.role == "peer", "rotation clobbered the role"

    async def test_rotating_to_the_same_key_is_a_no_op(self):
        _p, old_pub = await self._seed_peer("frank")
        r = await self._rotate("frank", old_pub, token=ADMIN)
        assert r.status == 200, await r.text()

    async def test_unknown_peer_is_404(self):
        r = await self._rotate("nobody", generate_keypair()[1], token=ADMIN)
        assert r.status == 404


class TestRotateRefusesWrongToken(TestRotateBase):
    async def test_no_token_header_is_refused(self):
        await self._seed_peer()
        r = await self._rotate("dave", generate_keypair()[1], token=None)
        assert r.status == 401, f"rotation without a token was allowed: {r.status}"

    async def test_wrong_token_is_refused(self):
        await self._seed_peer()
        r = await self._rotate("dave", generate_keypair()[1], token="not-the-token")
        assert r.status == 401

    async def test_refused_rotation_does_not_change_the_key(self):
        _p, old_pub = await self._seed_peer()
        await self._rotate("dave", generate_keypair()[1], token="wrong")
        stored = await asyncio.to_thread(
            self._client(*generate_keypair()).get_peer, "dave"
        )
        assert stored is not None and stored.public_key == old_pub, (
            "a REFUSED rotation still modified the stored key"
        )


class TestRotateFailsClosedWithNoTokenConfigured(TestRotateBase):
    """THE CRITICAL ARM. No token configured must mean NO rotation, never
    'rotation open to everyone' — otherwise this recovery path re-opens the exact
    takeover the pinning fix closed."""

    admin_token = None

    async def test_no_configured_token_refuses_rotation(self):
        await self._seed_peer()
        r = await self._rotate("dave", generate_keypair()[1], token="anything")
        assert r.status in (401, 503), (
            f"with NO admin token configured, rotation returned {r.status} — that is the "
            "original takeover defect reopened through a new door"
        )

    async def test_no_configured_token_and_no_header_refuses(self):
        await self._seed_peer()
        r = await self._rotate("dave", generate_keypair()[1], token=None)
        assert r.status in (401, 503)
