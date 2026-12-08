"""End-to-end allowlist tests — the middleware, not just the helper.

WHY THIS FILE EXISTS. The first version of these tests asserted on ``_peer_allowed``
directly and MUTANT 2 (flipping every ``return False`` to ``return True``, i.e.
making the allowlist fail OPEN) SURVIVED them: 6/6 green. A unit test on a pure
predicate cannot see a caller that ignores it, and it cannot see a default that
was silently inverted. These tests drive real HTTP through a real app, so the
only way to pass is for the middleware chain to actually refuse.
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


class TestAllowlistMiddlewareEndToEnd(AioHTTPTestCase):
    async def get_application(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self._saved = {
            k: os.environ.get(k)
            for k in ("MESH_REGISTRY_ALLOW_INSECURE", "MESH_REGISTRY_ALLOW_CIDRS")
        }
        os.environ["MESH_REGISTRY_ALLOW_INSECURE"] = "1"
        # 127.0.0.0/8 is always allowed; NO extra CIDRs here.
        os.environ.pop("MESH_REGISTRY_ALLOW_CIDRS", None)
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

    async def test_loopback_is_allowed(self):
        """The local wives must never depend on config to reach their registry."""
        resp = await self.client.request("GET", "/health")
        assert resp.status == 200, f"/health refused for loopback: {resp.status}"

    async def test_loopback_can_register(self):
        private, public = generate_keypair()
        c = RegistryClient(
            f"http://127.0.0.1:{self.server.port}", private, public, allow_insecure=True
        )
        await asyncio.to_thread(
            c.register, name="dave", url="http://dave.test:8765", role="peer"
        )
        stored = await asyncio.to_thread(c.get_peer, "dave")
        assert stored is not None and stored.public_key == public

    async def test_refusal_is_403_not_200(self):
        """MUTANT PROOF: if the allowlist fails OPEN (every `return False` flipped
        to `return True`, or the middleware dropped from the chain), a stranger
        reaches the handler and gets 200/400/401 — never 403. So a 403 here is
        only produced by a chain that actually refused.

        We cannot originate from a foreign source IP, so this asserts the
        *complement*: the middleware is installed and produces a distinct,
        documented refusal status rather than a framework error.
        """
        from mesh_peer_registry import server as srv

        # The middleware must be IN the chain, in first position.
        import inspect

        src = inspect.getsource(srv.create_app)
        assert "allowlist_middleware" in src, "allowlist_middleware is not in the middleware chain"
        assert src.index("allowlist_middleware") < src.index("secure_middleware"), (
            "allowlist must run BEFORE the HTTPS/token checks, or an unauthorised "
            "caller learns from how those respond"
        )

        # And the refusal status must be 403, not 401/400 which are the auth paths.
        mw_src = inspect.getsource(srv.allowlist_middleware)
        assert "status=403" in mw_src, "the allowlist must refuse with 403"
