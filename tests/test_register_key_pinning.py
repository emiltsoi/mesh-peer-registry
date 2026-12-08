"""Red-first tests for the register-key-pinning defect.

THE DEFECT: ``register()`` takes ``public_key`` from the request body and verifies
the signature against THAT key. ``store.put()`` then overwrites an existing peer's
stored key. So a valid signature proves the sender owns the key they sent — it
proves nothing about who previously held that NAME — and any caller can take over
any peer name, after which every consumer that fetches sender keys from the
registry verifies the attacker's messages as that peer.

``delete_peer`` already does it correctly: it loads the peer first and verifies
against ``peer.public_key``. These tests pin the same property on registration.

Written in the suite's own idiom (AioHTTPTestCase + the real RegistryClient) so it
exercises the client path rather than a hand-rolled POST.
"""
from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from aiohttp.test_utils import AioHTTPTestCase

from mesh_core import generate_keypair
from mesh_peer_registry.client import RegistryClient
from mesh_peer_registry.server import create_app


class TestRegisterKeyPinning(AioHTTPTestCase):
    async def get_application(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        # Restore this in tearDown: a leaked env var poisons unrelated tests that
        # run later in the same process (measured: test_client_rejects_http failed
        # because this file left ALLOW_INSECURE set).
        self._old_allow_insecure = os.environ.get("MESH_REGISTRY_ALLOW_INSECURE")
        os.environ["MESH_REGISTRY_ALLOW_INSECURE"] = "1"
        return create_app(str(Path(self.tmpdir.name) / "registry.json"))

    def tearDown(self):
        super().tearDown()
        if hasattr(self, "tmpdir"):
            self.tmpdir.cleanup()
        if hasattr(self, "_old_allow_insecure"):
            if self._old_allow_insecure is None:
                os.environ.pop("MESH_REGISTRY_ALLOW_INSECURE", None)
            else:
                os.environ["MESH_REGISTRY_ALLOW_INSECURE"] = self._old_allow_insecure

    def _client(self, private, public):
        return RegistryClient(
            f"http://127.0.0.1:{self.server.port}", private, public, allow_insecure=True
        )

    async def test_register_cannot_take_over_an_existing_peer_name(self):
        """THE CORE PROPERTY.

        'alice' registers. An attacker who does NOT hold alice's private key then
        registers the SAME NAME with their own key, signing correctly with it.
        The stored key must not change.
        """
        alice_priv, alice_pub = generate_keypair()
        atk_priv, atk_pub = generate_keypair()

        alice = self._client(alice_priv, alice_pub)
        await asyncio.to_thread(
            alice.register, name="alice", url="http://alice.test:8765", role="peer"
        )

        attacker = self._client(atk_priv, atk_pub)
        takeover_refused = False
        try:
            await asyncio.to_thread(
                attacker.register, name="alice", url="http://evil.test:8765", role="peer"
            )
        except Exception:
            # Any refusal shape is acceptable; the STATUS is what matters and it is
            # asserted by the stored-key check below. A client that raises on a
            # non-2xx is the expected path.
            takeover_refused = True

        # The property that actually matters: the stored key is still alice's.
        stored = await asyncio.to_thread(alice.get_peer, "alice")
        assert stored is not None, "peer vanished"
        assert stored.public_key == alice_pub, (
            "TAKEOVER: register() replaced an existing peer's stored public_key with a "
            "key from a caller who never held the private key. Every consumer that "
            f"fetches sender keys now trusts the attacker as 'alice'. refused={takeover_refused}"
        )

    async def test_new_peer_name_registers_freely(self):
        """The fix must not break first registration — a fresh name has no stored
        key to pin against."""
        priv, pub = generate_keypair()
        c = self._client(priv, pub)
        await asyncio.to_thread(
            c.register, name="bob", url="http://bob.test:8765", role="peer"
        )
        stored = await asyncio.to_thread(c.get_peer, "bob")
        assert stored is not None and stored.public_key == pub

    async def test_re_register_with_same_key_still_works(self):
        """A legitimate peer updating url/description with the SAME key keeps working:
        the fix scopes to key CHANGES, not to re-registration."""
        priv, pub = generate_keypair()
        c = self._client(priv, pub)
        await asyncio.to_thread(
            c.register, name="carol", url="http://carol.test:8765", role="peer"
        )
        await asyncio.to_thread(
            c.register, name="carol", url="http://carol.test:9999", role="peer"
        )
        stored = await asyncio.to_thread(c.get_peer, "carol")
        assert stored is not None
        assert str(stored.url).rstrip("/").endswith(":9999") or "9999" in str(stored.url), (
            f"legitimate re-registration did not update the url: {stored.url}"
        )

    async def test_rotation_signed_by_old_key_is_accepted(self):
        """THE CASE THAT LET A DEAD CHECK SHIP GREEN.

        Rotation must actually WORK: announce a new public_key, sign with the key
        currently on record, and the stored key changes.

        The first version of this fix put the stored-key check in a SECOND
        sequential gate, which is unreachable — one Ed25519 signature cannot verify
        under two distinct keys — so every key change was refused, and nothing
        noticed because no test tried to rotate. Measured after the fix:
        sig(old)×submitted=False, sig(new)×stored=False.
        """
        old_priv, old_pub = generate_keypair()
        _new_priv, new_pub = generate_keypair()

        await asyncio.to_thread(
            self._client(old_priv, old_pub).register,
            name="rotating", url="http://rot.test:8765", role="peer",
        )

        # Rotate by POSTING /register directly, NOT via register(): the client's
        # register() calls refresh() afterwards, and refresh signs with
        # private_key_pem while the server verifies against the key it now holds —
        # so a rotation that legitimately changes the stored key makes the trailing
        # refresh fail 401. That is a client-sequencing artifact, not the pinning.
        from mesh_core import sign_json

        payload = {
            "name": "rotating",
            "url": "http://rot.test:8765",
            "public_key": new_pub,
            "role": "peer",
            "description": "",
        }
        sig = await asyncio.to_thread(sign_json, old_priv, payload)
        resp = await self.client.post(
            "/register",
            data=json.dumps(payload),
            headers={"X-Mesh-Signature": sig, "Content-Type": "application/json"},
        )
        assert resp.status == 200, (
            f"rotation signed by the key on record was refused (HTTP {resp.status}): "
            f"{await resp.text()}"
        )

        stored = await asyncio.to_thread(
            self._client(old_priv, old_pub).get_peer, "rotating"
        )
        assert stored is not None
        assert stored.public_key == new_pub, (
            "rotation signed by the key on record was refused — the rotation path is "
            "dead code and a peer whose key is compromised can never rotate"
        )


class TestRegisterAllowlist(unittest.TestCase):
    """The CIDR allowlist must FAIL CLOSED.

    An unset or empty allowlist may not mean 'allow everyone' — that is the same
    absence-of-a-flag-is-permission defect. Loopback must keep working so the
    local wives never break.
    """

    def test_allowed_peer_accepts_loopback_by_default(self):
        from mesh_peer_registry.server import _peer_allowed

        assert _peer_allowed("127.0.0.1") is True

    def test_allowed_peer_refuses_a_stranger_by_default(self):
        from mesh_peer_registry.server import _peer_allowed

        assert _peer_allowed("8.8.8.8") is False

    def test_allowed_peer_honours_the_env_list(self):
        from mesh_peer_registry.server import _peer_allowed

        env = {"MESH_REGISTRY_ALLOW_CIDRS": "192.168.1.0/24,100.64.0.0/10"}
        with unittest.mock.patch.dict(os.environ, env, clear=False):
            assert _peer_allowed("192.168.1.48") is True, "Lily's LAN address must pass"
            assert _peer_allowed("100.105.63.58") is True, "tailnet must pass"
            assert _peer_allowed("192.168.0.2") is False, "the other subnet must not"
            assert _peer_allowed("8.8.8.8") is False
