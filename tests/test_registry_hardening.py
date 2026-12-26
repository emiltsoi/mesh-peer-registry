"""Regression tests for registry hardening (replay, admin throttling, validation, WAL, CLI)."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from aiohttp import web
from aiohttp.test_utils import AioHTTPTestCase
from cryptography.hazmat.primitives import serialization
from multidict import CIMultiDict

from mesh_core import generate_keypair, sign_json
from mesh_peer_registry.client import RegistryClient
from mesh_peer_registry.models import PeerInfo
from mesh_peer_registry.server import (
    MAX_LIST_LIMIT,
    _forwarded_proto,
    _validate_name,
    _validate_url,
    create_app,
    secure_middleware,
)
from mesh_peer_registry.store import SqliteStore

ADMIN_TOKEN = "hardening-admin-token-secret"


def _signed_headers(
    private_key: str,
    method: str,
    path: str,
    payload: dict,
    *,
    ts: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    ts_val = int(time.time()) if ts is None else ts
    nonce_val = secrets.token_hex(16) if nonce is None else nonce
    envelope = {
        "_domain": "mesh-registry/v1",
        "_method": method.upper(),
        "_path": path,
        "_ts": ts_val,
        "_nonce": nonce_val,
        "payload": payload,
    }
    return {
        "Content-Type": "application/json",
        "X-Mesh-Signature": sign_json(private_key, envelope),
        "X-Mesh-Timestamp": str(ts_val),
        "X-Mesh-Nonce": nonce_val,
    }


class TestDualModeReplayProtection(AioHTTPTestCase):
    async def get_application(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self._saved = {
            k: os.environ.get(k)
            for k in (
                "MESH_REGISTRY_ALLOW_INSECURE",
                "MESH_REGISTRY_REQUIRE_REPLAY_HEADERS",
            )
        }
        os.environ["MESH_REGISTRY_ALLOW_INSECURE"] = "1"
        os.environ.pop("MESH_REGISTRY_REQUIRE_REPLAY_HEADERS", None)
        return create_app(str(Path(self.tmpdir.name) / "registry.sqlite"))

    def tearDown(self):
        super().tearDown()
        if hasattr(self, "tmpdir"):
            self.tmpdir.cleanup()
        for k, v in getattr(self, "_saved", {}).items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _client(self, priv: str, pub: str) -> RegistryClient:
        return RegistryClient(
            f"http://127.0.0.1:{self.server.port}", priv, pub, allow_insecure=True
        )

    async def test_client_sends_replay_headers_even_in_strict_mode_with_colon_name(self):
        priv, pub = generate_keypair()
        client = self._client(priv, pub)
        with patch.dict(os.environ, {"MESH_REGISTRY_REQUIRE_REPLAY_HEADERS": "1"}):
            res = await asyncio.to_thread(
                client.register, name="agent:1", url="http://peer.test:9000"
            )
            assert res["ok"] is True
            ref = await asyncio.to_thread(client.refresh, "agent:1")
            assert ref["ok"] is True
            dereg = await asyncio.to_thread(client.deregister, "agent:1")
            assert dereg["ok"] is True

    async def test_partial_replay_headers_rejected_400(self):
        priv, pub = generate_keypair()
        payload = {"name": "partial", "url": "http://p.test:1", "public_key": pub}
        for extra in (
            {"X-Mesh-Timestamp": str(int(time.time()))},
            {"X-Mesh-Nonce": "abc123"},
        ):
            headers = {
                "Content-Type": "application/json",
                "X-Mesh-Signature": sign_json(priv, payload),
                **extra,
            }
            resp = await self.client.post(
                "/register", data=json.dumps(payload), headers=headers
            )
            assert resp.status == 400
            data = await resp.json()
            assert "together" in data["error"]

    async def test_invalid_timestamp_and_nonce_rejected(self):
        _priv, pub = generate_keypair()
        payload = {"name": "badhdr", "url": "http://p.test:1", "public_key": pub}
        for bad_ts in ("abc", "1_0", "", "12.34"):
            headers = {
                "Content-Type": "application/json",
                "X-Mesh-Signature": "sig",
                "X-Mesh-Timestamp": bad_ts,
                "X-Mesh-Nonce": "nonce1",
            }
            resp = await self.client.post(
                "/register", data=json.dumps(payload), headers=headers
            )
            assert resp.status == 400, bad_ts

        now = str(int(time.time()))
        for bad_nonce in ("", "a" * 129, "has space", "bad\tnonce", "nonascii-\u00e9"):
            headers = {
                "Content-Type": "application/json",
                "X-Mesh-Signature": "sig",
                "X-Mesh-Timestamp": now,
                "X-Mesh-Nonce": bad_nonce,
            }
            resp = await self.client.post(
                "/register", data=json.dumps(payload), headers=headers
            )
            assert resp.status == 400, repr(bad_nonce)

    async def test_timestamp_out_of_window_rejected_401(self):
        priv, pub = generate_keypair()
        payload = {"name": "stale", "url": "http://p.test:1", "public_key": pub}
        for offset in (-120, 120):
            headers = _signed_headers(
                priv, "POST", "/register", payload, ts=int(time.time()) + offset
            )
            resp = await self.client.post(
                "/register", data=json.dumps(payload), headers=headers
            )
            assert resp.status == 401

    async def test_replay_rejected_409_and_bad_sig_does_not_pollute_cache(self):
        priv, pub = generate_keypair()
        payload = {"name": "replay-peer", "url": "http://p.test:1", "public_key": pub}
        fixed_nonce = secrets.token_hex(16)
        now = int(time.time())

        # Forged signature with fixed_nonce must NOT poison the replay window.
        bad_headers = {
            "Content-Type": "application/json",
            "X-Mesh-Signature": "AAAA",
            "X-Mesh-Timestamp": str(now),
            "X-Mesh-Nonce": fixed_nonce,
        }
        bad_resp = await self.client.post(
            "/register", data=json.dumps(payload), headers=bad_headers
        )
        assert bad_resp.status == 401

        # Valid request reusing the same nonce succeeds once.
        good_headers = _signed_headers(
            priv, "POST", "/register", payload, ts=now, nonce=fixed_nonce
        )
        ok_resp = await self.client.post(
            "/register", data=json.dumps(payload), headers=good_headers
        )
        assert ok_resp.status == 200

        # Exact replay returns 409.
        replay_resp = await self.client.post(
            "/register", data=json.dumps(payload), headers=good_headers
        )
        assert replay_resp.status == 409
        assert "replayed" in (await replay_resp.json())["error"]

        # Replay on refresh (including percent-encoded path form).
        ref_payload = {"name": "replay-peer", "action": "refresh"}
        ref_headers = _signed_headers(
            priv, "POST", "/peers/replay-peer/refresh", ref_payload
        )
        r1 = await self.client.post("/peers/replay-peer/refresh", headers=ref_headers)
        assert r1.status == 200
        r2 = await self.client.post("/peers/replay-peer/refresh", headers=ref_headers)
        assert r2.status == 409
        r3 = await self.client.post(
            "/peers/%72eplay-peer/refresh", headers=ref_headers
        )
        assert r3.status == 409

        # Raw-payload signature presented with replay headers must fail 401 (domain separation).
        legacy_with_headers = {
            "X-Mesh-Signature": sign_json(priv, ref_payload),
            "X-Mesh-Timestamp": str(int(time.time())),
            "X-Mesh-Nonce": secrets.token_hex(16),
        }
        r_dom = await self.client.post(
            "/peers/replay-peer/refresh", headers=legacy_with_headers
        )
        assert r_dom.status == 401

        # Unauthorized key change (409) does not pollute nonce cache.
        atk_priv, atk_pub = generate_keypair()
        atk_payload = {
            "name": "replay-peer",
            "url": "http://evil.test:1",
            "public_key": atk_pub,
        }
        shared_nonce = secrets.token_hex(16)
        atk_headers = _signed_headers(
            atk_priv, "POST", "/register", atk_payload, ts=now, nonce=shared_nonce
        )
        atk_resp = await self.client.post(
            "/register", data=json.dumps(atk_payload), headers=atk_headers
        )
        assert atk_resp.status == 409

        owner_headers = _signed_headers(
            priv, "POST", "/register", payload, ts=now, nonce=shared_nonce
        )
        owner_resp = await self.client.post(
            "/register", data=json.dumps(payload), headers=owner_headers
        )
        assert owner_resp.status == 200

        # Deregister replay returns 409 (re-register first to test duplicate nonce on delete).
        del_payload = {"name": "replay-peer", "action": "deregister"}
        del_headers = _signed_headers(
            priv, "DELETE", "/peers/replay-peer", del_payload, ts=now
        )
        d1 = await self.client.delete("/peers/replay-peer", headers=del_headers)
        assert d1.status == 200
        # Re-register so delete reaches signature check rather than 404.
        re_reg = await self.client.post(
            "/register",
            data=json.dumps(payload),
            headers=_signed_headers(priv, "POST", "/register", payload),
        )
        assert re_reg.status == 200
        d2 = await self.client.delete("/peers/replay-peer", headers=del_headers)
        assert d2.status == 409

    async def test_legacy_mode_allowed_by_default_and_refused_in_strict_mode(self):
        priv, pub = generate_keypair()
        payload = {"name": "legacy-peer", "url": "http://l.test:1", "public_key": pub}
        reg_headers = {
            "Content-Type": "application/json",
            "X-Mesh-Signature": sign_json(priv, payload),
        }
        # Legacy allowed when MESH_REGISTRY_REQUIRE_REPLAY_HEADERS is unset.
        r1 = await self.client.post(
            "/register", data=json.dumps(payload), headers=reg_headers
        )
        assert r1.status == 200

        ref_headers = {
            "X-Mesh-Signature": sign_json(
                priv, {"name": "legacy-peer", "action": "refresh"}
            )
        }
        assert (
            await self.client.post("/peers/legacy-peer/refresh", headers=ref_headers)
        ).status == 200

        # Strict mode refuses all three endpoints without headers.
        del_headers = {
            "X-Mesh-Signature": sign_json(
                priv, {"name": "legacy-peer", "action": "deregister"}
            )
        }
        with patch.dict(os.environ, {"MESH_REGISTRY_REQUIRE_REPLAY_HEADERS": "1"}):
            assert (
                await self.client.post(
                    "/register", data=json.dumps(payload), headers=reg_headers
                )
            ).status == 400
            assert (
                await self.client.post(
                    "/peers/legacy-peer/refresh", headers=ref_headers
                )
            ).status == 400
            assert (
                await self.client.delete("/peers/legacy-peer", headers=del_headers)
            ).status == 400


class TestAdminTokenHardening(AioHTTPTestCase):
    async def get_application(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self._saved = {
            k: os.environ.get(k)
            for k in ("MESH_REGISTRY_ALLOW_INSECURE", "MESH_REGISTRY_ADMIN_TOKEN")
        }
        os.environ["MESH_REGISTRY_ALLOW_INSECURE"] = "1"
        os.environ["MESH_REGISTRY_ADMIN_TOKEN"] = ADMIN_TOKEN
        return create_app(str(Path(self.tmpdir.name) / "registry.sqlite"))

    def tearDown(self):
        super().tearDown()
        if hasattr(self, "tmpdir"):
            self.tmpdir.cleanup()
        for k, v in getattr(self, "_saved", {}).items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    async def test_failed_admin_attempts_rate_limited_across_endpoints(self):
        _, new_pub = generate_keypair()
        # 20 failed attempts split across /health, /metrics, /peers/x/rotate.
        for i in range(20):
            if i % 3 == 0:
                resp = await self.client.get(
                    "/health", headers={"X-Admin-Token": "wrong"}
                )
            elif i % 3 == 1:
                resp = await self.client.get(
                    "/metrics", headers={"X-Admin-Token": "wrong"}
                )
            else:
                resp = await self.client.post(
                    "/peers/nobody/rotate",
                    data=json.dumps({"public_key": new_pub}),
                    headers={
                        "Content-Type": "application/json",
                        "X-Admin-Token": "wrong",
                    },
                )
            assert resp.status == 401, f"attempt {i} got {resp.status}"

        # Attempt 21+ must return 429 on all three endpoints even with right token.
        for resp in (
            await self.client.get("/health", headers={"X-Admin-Token": ADMIN_TOKEN}),
            await self.client.get("/metrics", headers={"X-Admin-Token": ADMIN_TOKEN}),
            await self.client.post(
                "/peers/nobody/rotate",
                data=json.dumps({"public_key": new_pub}),
                headers={
                    "Content-Type": "application/json",
                    "X-Admin-Token": ADMIN_TOKEN,
                },
            ),
        ):
            assert resp.status == 429

    async def test_non_ascii_admin_token_returns_401_not_500(self):
        resp = await self.client.get("/health", headers={"X-Admin-Token": "tok-\u00e9"})
        assert resp.status == 401

    async def test_rotate_treats_equivalent_key_encoding_as_no_op(self):
        priv, pub = generate_keypair()
        payload = {"name": "eq-rot", "url": "http://e.test:1", "public_key": pub}
        reg = await self.client.post(
            "/register",
            data=json.dumps(payload),
            headers=_signed_headers(priv, "POST", "/register", payload),
        )
        assert reg.status == 200

        crlf_pub = pub.replace("\n", "\r\n")
        resp = await self.client.post(
            "/peers/eq-rot/rotate",
            data=json.dumps({"public_key": crlf_pub}),
            headers={
                "Content-Type": "application/json",
                "X-Admin-Token": ADMIN_TOKEN,
            },
        )
        assert resp.status == 200
        body = await resp.json()
        assert body.get("note") == "key unchanged"


class TestValidationAndLimits(AioHTTPTestCase):
    async def get_application(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self._saved = {
            k: os.environ.get(k)
            for k in ("MESH_REGISTRY_ALLOW_INSECURE", "MESH_REGISTRY_ADMIN_TOKEN")
        }
        os.environ["MESH_REGISTRY_ALLOW_INSECURE"] = "1"
        os.environ["MESH_REGISTRY_ADMIN_TOKEN"] = ADMIN_TOKEN
        return create_app(str(Path(self.tmpdir.name) / "registry.sqlite"))

    def tearDown(self):
        super().tearDown()
        if hasattr(self, "tmpdir"):
            self.tmpdir.cleanup()
        for k, v in getattr(self, "_saved", {}).items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_validate_url_strict(self):
        assert _validate_url("http://127.0.0.1:8080/mesh") is True
        assert _validate_url("https://example.com/hook?a=1") is True
        for bad in (
            None,
            123,
            "",
            "http://" + "a" * 2048,
            "http://example.com/has space",
            "http://example.com/\r\nX-Inject: 1",
            "http://example.com/\t",
            "http://example.com/\x00",
            "ftp://example.com",
            "javascript:alert(1)",
            "http:///no-host",
            "http://example.com:99999",
            "http://example.com:notaport",
            "http://user:pass@example.com",
            "http://@example.com",
            "http://example.com/#frag",
            "http://example.com/#",
        ):
            assert _validate_url(bad) is False, f"expected invalid: {bad!r}"

    def test_validate_name_strict(self):
        assert _validate_name("alice:1_a-b.c") is True
        for bad in (None, 123, "", "alice\n", "bad name", "a" * 129):
            assert _validate_name(bad) is False, f"expected invalid: {bad!r}"

    async def test_non_object_and_invalid_utf8_json_rejected(self):
        for body in (b'["a"]', b'"str"', b"123", b"null", b"\xff\xfe"):
            r1 = await self.client.post(
                "/register",
                data=body,
                headers={"Content-Type": "application/json"},
            )
            assert r1.status == 400
            r2 = await self.client.post(
                "/peers/any/rotate",
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "X-Admin-Token": ADMIN_TOKEN,
                },
            )
            assert r2.status == 400

    async def test_optional_field_bounds_and_types(self):
        priv, pub = generate_keypair()
        base = {"name": "bounds", "url": "http://b.test:1", "public_key": pub}
        bad_overrides = [
            {"role": 123},
            {"role": "r" * 65},
            {"description": 123},
            {"description": "d" * 1025},
            {"ttl": True},
            {"ttl": False},
            {"ttl": "60"},
            {"ttl": 1.5},
            {"ttl": -1},
            {"ttl": 31_536_001},
            {"public_key": 12345},
            {"name": 12345},
        ]
        for override in bad_overrides:
            payload = {**base, **override}
            resp = await self.client.post(
                "/register",
                data=json.dumps(payload),
                headers=_signed_headers(priv, "POST", "/register", payload),
            )
            assert resp.status == 400, f"override {override!r} got {resp.status}"

        # Boundary valid values succeed.
        ok_payload = {
            **base,
            "role": "r" * 64,
            "description": "d" * 1024,
            "ttl": 31_536_000,
        }
        ok = await self.client.post(
            "/register",
            data=json.dumps(ok_payload),
            headers=_signed_headers(priv, "POST", "/register", ok_payload),
        )
        assert ok.status == 200

    async def test_public_key_canonicalized_to_pem_spki_on_store(self):
        priv, pub = generate_keypair()
        key = serialization.load_pem_public_key(pub.encode("utf-8"))
        raw32 = base64.b64encode(
            key.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ).decode("ascii")
        payload = {"name": "canon", "url": "http://c.test:1", "public_key": raw32}
        resp = await self.client.post(
            "/register",
            data=json.dumps(payload),
            headers=_signed_headers(priv, "POST", "/register", payload),
        )
        assert resp.status == 200
        stored = await (await self.client.get("/peers/canon")).json()
        assert stored["public_key"] == pub

    async def test_list_peers_limit_cap_and_validation(self):
        for bad in ("?limit=-1", "?limit=abc", "?offset=-1", "?offset=xyz"):
            resp = await self.client.get(f"/peers{bad}")
            assert resp.status == 400, bad

        capped = await (await self.client.get("/peers?limit=99999")).json()
        assert capped["limit"] == MAX_LIST_LIMIT

        defaulted = await (await self.client.get("/peers")).json()
        assert defaulted["limit"] == MAX_LIST_LIMIT


class TestForwardedProtoTrust:
    def test_forwarded_proto_parsing(self):
        h = CIMultiDict()
        h.add("X-Forwarded-Proto", "https, http")
        assert _forwarded_proto(h) == "http"

        h2 = CIMultiDict()
        h2.add("X-Forwarded-Proto", "http")
        h2.add("X-Forwarded-Proto", "HTTPS")
        assert _forwarded_proto(h2) == "https"

        h3 = CIMultiDict()
        h3.add("X-Forwarded-Proto", "https, ")
        assert _forwarded_proto(h3) is None

        assert _forwarded_proto({}) is None

    def test_secure_middleware_trust_rules(self):
        async def handler(_request):
            return web.json_response({"ok": True})

        async def _call(remote, headers, env):
            req = SimpleNamespace(remote=remote, secure=False, headers=headers)
            with patch.dict(os.environ, env, clear=False):
                return await secure_middleware(req, handler)

        # Direct loopback client forging X-Forwarded-Proto with behind_proxy off -> 400.
        r1 = asyncio.run(
            _call(
                "127.0.0.1",
                CIMultiDict({"X-Forwarded-Proto": "https"}),
                {"MESH_REGISTRY_ALLOW_INSECURE": "", "MESH_REGISTRY_BEHIND_PROXY": ""},
            )
        )
        assert r1.status == 400

        # Untrusted proxy forging X-Forwarded-Proto with behind_proxy on -> 400.
        r2 = asyncio.run(
            _call(
                "10.0.0.99",
                CIMultiDict({"X-Forwarded-Proto": "https"}),
                {
                    "MESH_REGISTRY_ALLOW_INSECURE": "",
                    "MESH_REGISTRY_BEHIND_PROXY": "1",
                    "MESH_REGISTRY_TRUSTED_PROXY_CIDRS": "127.0.0.1/32",
                },
            )
        )
        assert r2.status == 400

        # Trusted proxy sending "https, http" (rightmost is http) -> 400.
        r3 = asyncio.run(
            _call(
                "127.0.0.1",
                CIMultiDict({"X-Forwarded-Proto": "https, http"}),
                {
                    "MESH_REGISTRY_ALLOW_INSECURE": "",
                    "MESH_REGISTRY_BEHIND_PROXY": "1",
                    "MESH_REGISTRY_TRUSTED_PROXY_CIDRS": "127.0.0.1/32",
                },
            )
        )
        assert r3.status == 400

        # Trusted proxy sending "http, https" (rightmost is https) -> 200 + HSTS.
        r4 = asyncio.run(
            _call(
                "127.0.0.1",
                CIMultiDict({"X-Forwarded-Proto": "http, https"}),
                {
                    "MESH_REGISTRY_ALLOW_INSECURE": "",
                    "MESH_REGISTRY_BEHIND_PROXY": "1",
                    "MESH_REGISTRY_TRUSTED_PROXY_CIDRS": "127.0.0.1/32",
                    "MESH_REGISTRY_HSTS": "1",
                },
            )
        )
        assert r4.status == 200
        assert "Strict-Transport-Security" in r4.headers


class TestStoreWalAndAtomicPinning:
    def test_sqlite_store_enables_wal_and_synchronous_normal(self, tmp_path):
        db = tmp_path / "registry.sqlite"
        store = SqliteStore(db)
        conn = sqlite3.connect(str(db))
        try:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        finally:
            conn.close()
        with store._conn() as store_conn:
            sync = store_conn.execute("PRAGMA synchronous").fetchone()[0]
        assert mode.lower() == "wal"
        assert sync == 1  # NORMAL

    def test_put_pinned_concurrent_race_allows_only_one_key(self, tmp_path):
        store = SqliteStore(tmp_path / "race.sqlite")
        _, pub_a = generate_keypair()
        _, pub_b = generate_keypair()
        barrier = threading.Barrier(2)
        results: list[tuple[bool, str]] = []

        def worker(pub: str):
            barrier.wait()
            ok, _ = store.put_pinned(
                PeerInfo(name="contested", url="http://x:1", public_key=pub),
                allow_key_change=False,
            )
            results.append((ok, pub))

        t1 = threading.Thread(target=worker, args=(pub_a,))
        t2 = threading.Thread(target=worker, args=(pub_b,))
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        winners = [pub for ok, pub in results if ok]
        losers = [pub for ok, pub in results if not ok]
        assert len(winners) == 1
        assert len(losers) == 1
        stored = store.get("contested")
        assert stored is not None
        assert stored.public_key == winners[0]

    def test_put_pinned_rotation_checks_expected_key(self, tmp_path):
        store = SqliteStore(tmp_path / "rot.sqlite")
        _, pub_old = generate_keypair()
        _, pub_wrong = generate_keypair()
        _, pub_new = generate_keypair()
        ok, _ = store.put_pinned(
            PeerInfo(name="p", url="http://x:1", public_key=pub_old)
        )
        assert ok is True

        ok_bad, existing = store.put_pinned(
            PeerInfo(name="p", url="http://x:1", public_key=pub_new),
            expected_public_key=pub_wrong,
            allow_key_change=True,
        )
        assert ok_bad is False
        assert existing is not None and existing.public_key == pub_old

        ok_good, _ = store.put_pinned(
            PeerInfo(name="p", url="http://x:1", public_key=pub_new),
            expected_public_key=pub_old,
            allow_key_change=True,
        )
        assert ok_good is True
        assert store.get("p").public_key == pub_new


class TestCliHygieneAndPackaging:
    def test_py_typed_marker_exists(self):
        marker = Path(__file__).resolve().parent.parent / "mesh_peer_registry" / "py.typed"
        assert marker.is_file()

    @pytest.mark.parametrize(
        "args",
        [
            ["--ssl-cert", "cert.pem"],
            ["--ssl-key", "key.pem"],
        ],
    )
    def test_cli_refuses_single_ssl_flag(self, args):
        proc = subprocess.run(
            [sys.executable, "-m", "mesh_peer_registry.cli", *args],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 2
        assert "both" in proc.stderr.lower()

    def test_cli_admin_token_file_and_mutual_exclusion(self, tmp_path):
        token_file = tmp_path / "token"
        token_file.write_text("file-secret\n", encoding="utf-8")

        # Mutually exclusive with --admin-token.
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "mesh_peer_registry.cli",
                "--admin-token",
                "arg-secret",
                "--admin-token-file",
                str(token_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 2

        # Empty file rejected.
        empty_file = tmp_path / "empty"
        empty_file.write_text("   \n", encoding="utf-8")
        proc2 = subprocess.run(
            [
                sys.executable,
                "-m",
                "mesh_peer_registry.cli",
                "--admin-token-file",
                str(empty_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc2.returncode == 2

        # Valid token file populates MESH_REGISTRY_ADMIN_TOKEN before create_app/run_app.
        from mesh_peer_registry import cli

        captured: dict[str, str] = {}

        def fake_create_app(_store_path):
            captured["token"] = os.environ.get("MESH_REGISTRY_ADMIN_TOKEN", "")
            return web.Application()

        with patch.object(cli, "create_app", side_effect=fake_create_app), patch.object(
            cli.web, "run_app"
        ), patch.object(
            sys, "argv", ["mesh-peer-registry", "--admin-token-file", str(token_file)]
        ), patch.dict(
            os.environ, {}, clear=False
        ):
            os.environ.pop("MESH_REGISTRY_ADMIN_TOKEN", None)
            cli.main()
        assert captured["token"] == "file-secret"
