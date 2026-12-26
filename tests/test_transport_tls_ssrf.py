"""Regression tests for SSRF enforcement, TLS verification/pinning, HTTP hardening, DSN, and crypto hygiene."""

from __future__ import annotations

import concurrent.futures
import datetime
import hashlib
import http.client
import http.server
import ipaddress
import json
import os
import ssl
import threading
import time
import urllib.error
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import mesh_core.delivery as delivery_mod
import mesh_core.dsn as dsn_mod
import mesh_core.registry as registry_mod
from mesh_core.crypto import (
    _load_public_key,
    canonicalize_json,
    generate_keypair,
    load_or_generate_keypair,
    private_key_path,
)
from mesh_core.delivery import (
    MAX_WEBHOOK_RESPONSE_BYTES,
    DeliveryClient,
    _is_ip_blocked,
    _pinned_request,
)
from mesh_core.envelope import MeshEnvelope
from mesh_core.network import is_local_target_host
from mesh_core.registry import (
    MAX_REGISTRY_RESPONSE_BYTES,
    RegistryClient,
    RegistryClientError,
    _PinningSSLContext,
)


def _make_envelope(msg_id: str = "msg-sec-1") -> MeshEnvelope:
    return MeshEnvelope(
        sender="alice",
        recipient="bob",
        msg_id=msg_id,
        action="do",
        reply="yes",
        body="hello",
    )


def _generate_self_signed_cert(
    tmp_path: Path, *, dns_name: str = "localhost", ip_str: str = "127.0.0.1"
) -> tuple[Path, Path, str]:
    """Generate a self-signed TLS cert/key pair and return (cert_path, key_path, spki_sha256)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_name)])
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName(dns_name),
            x509.IPAddress(ipaddress.ip_address(ip_str)),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(san, critical=False)
        .sign(key, algorithm=hashes.SHA256())
    )
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    spki_der = cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return cert_path, key_path, hashlib.sha256(spki_der).hexdigest()


class _ThreadedServer:
    """Context manager for a local HTTP/HTTPS server on an ephemeral port."""

    def __init__(
        self,
        handler_cls: type[http.server.BaseHTTPRequestHandler],
        *,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        if ssl_context is not None:
            self._server.socket = ssl_context.wrap_socket(
                self._server.socket, server_side=True
            )
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


def _server_ssl_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


# ---------------------------------------------------------------------------
# 1. Strict SSRF enforcement & IPv6 classification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "169.254.169.254",
        "169.254.0.1",
        "fe80::1",
        "[fe80::1]",
        "::ffff:169.254.169.254",
    ],
)
def test_is_local_target_host_never_treats_link_local_as_local(host: str) -> None:
    assert is_local_target_host(host) is False


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1", "[::1]", "192.168.1.1"])
def test_is_local_target_host_still_recognizes_local_hosts(host: str) -> None:
    assert is_local_target_host(host) is True


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8765/mesh/receive",
        "http://[::1]:8765/mesh/receive",
        "http://localhost:8765/mesh/receive",
        "http://192.168.1.48:8765/mesh/receive",
        "http://10.0.0.5:8765/mesh/receive",
        "http://172.16.0.5:8765/mesh/receive",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:127.0.0.1]:8765/mesh/receive",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
    ],
)
def test_delivery_client_strictly_blocks_non_public_when_allow_loopback_false(
    url: str,
) -> None:
    private, _ = generate_keypair()
    client = DeliveryClient(
        private_key_pem=private,
        allow_loopback=False,
        retries=1,
        dsn_enabled=False,
    )
    result = client.send(_make_envelope(), url)
    assert result.error == "loopback-blocked"


def test_is_ip_blocked_ipv6_loopback_and_mapped_addresses() -> None:
    # ::1 must be allowed when allow_loopback=True even on Python 3.10-3.11
    # where ip_address("::1").is_reserved is True.
    assert _is_ip_blocked(ipaddress.ip_address("::1"), allow_loopback=False) is True
    assert _is_ip_blocked(ipaddress.ip_address("::1"), allow_loopback=True) is False

    # IPv4-mapped loopback
    assert _is_ip_blocked(ipaddress.ip_address("::ffff:127.0.0.1"), allow_loopback=False) is True
    assert _is_ip_blocked(ipaddress.ip_address("::ffff:127.0.0.1"), allow_loopback=True) is False

    # IPv4-mapped CGNAT stays always blocked
    assert _is_ip_blocked(ipaddress.ip_address("::ffff:100.64.0.1"), allow_loopback=False) is True
    assert _is_ip_blocked(ipaddress.ip_address("::ffff:100.64.0.1"), allow_loopback=True) is True

    # IPv4-mapped link-local / IMDS blocked unless allow_loopback=True
    assert _is_ip_blocked(ipaddress.ip_address("::ffff:169.254.169.254"), allow_loopback=False) is True
    assert _is_ip_blocked(ipaddress.ip_address("::ffff:169.254.169.254"), allow_loopback=True) is False

    # IPv4-mapped public address allowed after unmapping
    assert _is_ip_blocked(ipaddress.ip_address("::ffff:93.184.216.34"), allow_loopback=False) is False

    # Always-blocked ranges
    for addr in ("100.64.0.1", "198.18.0.1", "224.0.0.1", "240.0.0.1", "0.0.0.0", "::"):
        assert _is_ip_blocked(ipaddress.ip_address(addr), allow_loopback=True) is True


def test_pinned_request_brackets_ipv6_host_header(monkeypatch: pytest.MonkeyPatch) -> None:
    captured_headers: list[dict] = []

    class FakeResp:
        status = 200
        reason = "OK"
        headers: ClassVar[dict] = {}

        def getheader(self, _name: str) -> str | None:
            return None

        def read(self, _amt: int = -1) -> bytes:
            return b'{"delivery_id":"ok"}'

    class FakeConn:
        def __init__(self, _host, _port, timeout=None):
            pass

        def request(self, _method, _path, body=None, headers=None):
            captured_headers.append(dict(headers or {}))

        def getresponse(self):
            return FakeResp()

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPConnection", FakeConn)
    _pinned_request(
        "http://[::1]:8080/mesh/receive",
        b"{}",
        {},
        5.0,
        True,
        [ipaddress.ip_address("::1")],
    )
    _pinned_request(
        "http://[::1]/mesh/receive",
        b"{}",
        {},
        5.0,
        True,
        [ipaddress.ip_address("::1")],
    )
    assert captured_headers[0]["Host"] == "[::1]:8080"
    assert captured_headers[1]["Host"] == "[::1]"


def test_delivery_client_per_call_allow_loopback_override(monkeypatch: pytest.MonkeyPatch) -> None:
    private, _ = generate_keypair()
    calls: list[bool] = []

    def fake_pinned(*args, **kwargs):
        calls.append(kwargs["allow_loopback"])
        return b'{"delivery_id":"d-1"}'

    monkeypatch.setattr(delivery_mod, "_pinned_request", fake_pinned)

    strict_client = DeliveryClient(
        private_key_pem=private, allow_loopback=False, retries=1, dsn_enabled=False
    )
    assert strict_client.send(_make_envelope(), "http://127.0.0.1:9/mesh/receive").error == "loopback-blocked"
    assert strict_client.send(
        _make_envelope(), "http://127.0.0.1:9/mesh/receive", allow_loopback=True
    ).delivery_id == "d-1"
    assert calls == [True]

    permissive_client = DeliveryClient(
        private_key_pem=private, allow_loopback=True, retries=1, dsn_enabled=False
    )
    assert permissive_client.send(
        _make_envelope(), "http://127.0.0.1:9/mesh/receive", allow_loopback=False
    ).error == "loopback-blocked"


# ---------------------------------------------------------------------------
# 2. Real TLS paths: _PinnedHTTPSConnection & _PinningSSLContext
# ---------------------------------------------------------------------------


def test_delivery_https_end_to_end_and_tls_not_downgraded_by_allow_loopback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cert_path, key_path, _spki = _generate_self_signed_cert(tmp_path)
    private, _ = generate_keypair()

    # Pin DNS resolution to 127.0.0.1 so the test deterministically exercises
    # _PinnedHTTPSConnection connecting to the resolved IP while verifying SNI
    # and the certificate against hostname "localhost" (without Windows ::1 delays).
    monkeypatch.setattr(
        delivery_mod,
        "_resolve_host",
        lambda _host: [ipaddress.ip_address("127.0.0.1")],
    )

    class OkHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            payload = json.dumps({"delivery_id": "tls-ok"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
            self.wfile.flush()

        def log_message(self, format, *args):
            pass

    with _ThreadedServer(OkHandler, ssl_context=_server_ssl_context(cert_path, key_path)) as srv:
        url = f"https://localhost:{srv.port}/mesh/receive"

        # 1) allow_loopback=True with default verify_tls=True MUST NOT downgrade to CERT_NONE.
        with pytest.raises(ssl.SSLError):
            _pinned_request(
                url,
                b"{}",
                {"Content-Type": "application/json"},
                5.0,
                True,
                [ipaddress.ip_address("127.0.0.1")],
            )

        # 2) Explicit verify_tls=False succeeds without TypeError.
        insecure_client = DeliveryClient(
            private_key_pem=private,
            allow_loopback=True,
            verify_tls=False,
            retries=1,
            dsn_enabled=False,
        )
        res_insecure = insecure_client.send(_make_envelope(), url)
        assert res_insecure.delivery_id == "tls-ok"
        assert res_insecure.error is None

        # 3) Custom trusted ssl_context with verify_tls=True succeeds end-to-end.
        client_ctx = ssl.create_default_context(cafile=str(cert_path))
        verified_client = DeliveryClient(
            private_key_pem=private,
            allow_loopback=True,
            verify_tls=True,
            ssl_context=client_ctx,
            retries=1,
            dsn_enabled=False,
        )
        res_verified = verified_client.send(_make_envelope(), url)
        assert res_verified.error is None
        assert res_verified.delivery_id == "tls-ok"


def test_pinning_ssl_context_validation_and_end_to_end(tmp_path: Path) -> None:
    # Invalid pins must fail fast with ValueError.
    for bad_pin in ("not-hex", "abc123", "g" * 64, "a" * 63, "a" * 65):
        with pytest.raises(ValueError):
            _PinningSSLContext(bad_pin)
        with pytest.raises(ValueError):
            RegistryClient(
                "http://127.0.0.1:8646",
                "pk",
                "pub",
                pin=bad_pin,
                allow_insecure=True,
            )

    cert_path, key_path, spki = _generate_self_signed_cert(tmp_path)
    private, public = generate_keypair()

    class PeersHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            payload = json.dumps({"peers": []}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
            self.wfile.flush()

        def finish(self):
            super().finish()
            # Give Windows loopback TLS 1.3 peer a chance to close cleanly before TCP close.
            try:
                self.connection.settimeout(0.5)
                self.connection.recv(1)
            except OSError:
                pass

        def log_message(self, format, *args):
            pass

    with _ThreadedServer(PeersHandler, ssl_context=_server_ssl_context(cert_path, key_path)) as srv:
        url = f"https://localhost:{srv.port}"

        # Matching pin works end-to-end.
        good_client = RegistryClient(url, private, public, pin=spki.upper())
        assert good_client._context is not None
        good_client._context.load_verify_locations(cafile=str(cert_path))
        assert good_client.list_peers() == []

        # Mismatched pin raises SSLError (wrapped in URLError by urllib).
        wrong_pin = "0" * 64
        bad_client = RegistryClient(url, private, public, pin=wrong_pin)
        assert bad_client._context is not None
        bad_client._context.load_verify_locations(cafile=str(cert_path))
        with pytest.raises(urllib.error.URLError) as exc_info:
            bad_client.list_peers()
        assert "pinning mismatch" in str(exc_info.value)


# ---------------------------------------------------------------------------
# 3. HTTP client security hardening
# ---------------------------------------------------------------------------


def test_delivery_rejects_redirects_without_retry() -> None:
    hits = 0

    class RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            nonlocal hits
            hits += 1
            _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()

        def log_message(self, format, *args):
            pass

    private, _ = generate_keypair()
    with _ThreadedServer(RedirectHandler) as srv:
        client = DeliveryClient(
            private_key_pem=private,
            allow_loopback=True,
            retries=3,
            backoff=0.0,
            dsn_enabled=False,
        )
        result = client.send(_make_envelope(), f"http://127.0.0.1:{srv.port}/mesh/receive")
        assert result.error == "redirect-refused"
        assert hits == 1


def test_delivery_caps_response_size() -> None:
    done = threading.Event()

    class BigBodyHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            body = b"x" * (MAX_WEBHOOK_RESPONSE_BYTES + 128)
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
            done.wait(timeout=5)

        def log_message(self, format, *args):
            pass

    try:
        with _ThreadedServer(BigBodyHandler) as srv, pytest.raises(
            ValueError, match="maximum size"
        ):
            _pinned_request(
                f"http://127.0.0.1:{srv.port}/mesh/receive",
                b"{}",
                {},
                5.0,
                True,
                [ipaddress.ip_address("127.0.0.1")],
            )
    finally:
        done.set()


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.com", "gopher://example.com"])
def test_registry_client_rejects_non_http_schemes(url: str) -> None:
    private, public = generate_keypair()
    with pytest.raises(ValueError, match="Unsupported registry URL scheme"):
        RegistryClient(url, private, public, allow_insecure=True)


def test_registry_client_blocks_redirects() -> None:
    target_hits = 0

    class RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            nonlocal target_hits
            if self.path == "/secret":
                target_hits += 1
                body = b'{"peers":[]}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(302)
            self.send_header("Location", "/secret")
            self.end_headers()

        def log_message(self, format, *args):
            pass

    private, public = generate_keypair()
    with _ThreadedServer(RedirectHandler) as srv:
        client = RegistryClient(
            f"http://127.0.0.1:{srv.port}", private, public, allow_insecure=True
        )
        with pytest.raises(RegistryClientError, match="redirects are not allowed"):
            client.list_peers()
        assert target_hits == 0


def test_registry_client_caps_response_size() -> None:
    done = threading.Event()

    class BigRegistryHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            body = b"{" + b" " * (MAX_REGISTRY_RESPONSE_BYTES + 16) + b"}"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
            done.wait(timeout=5)

        def log_message(self, format, *args):
            pass

    private, public = generate_keypair()
    try:
        with _ThreadedServer(BigRegistryHandler) as srv:
            client = RegistryClient(
                f"http://127.0.0.1:{srv.port}", private, public, allow_insecure=True
            )
            with pytest.raises(RegistryClientError, match="maximum size"):
                client.list_peers()
    finally:
        done.set()


def test_registry_client_url_encodes_and_register_skips_refresh(monkeypatch: pytest.MonkeyPatch) -> None:
    private, public = generate_keypair()
    client = RegistryClient("http://127.0.0.1:9", private, public, allow_insecure=True)
    calls: list[tuple[str, str]] = []

    def fake_request(method, path, payload=None, signature_payload=None):
        calls.append((method, path))
        if method == "GET" and path.startswith("/peers?"):
            return {"peers": []}
        if method == "GET":
            return {
                "name": "a/b",
                "url": "http://127.0.0.1:1",
                "public_key": public,
                "role": "agent",
            }
        return {"ok": True}

    monkeypatch.setattr(client, "_request", fake_request)

    client.register("alice", "http://127.0.0.1:1")
    assert calls == [("POST", "/register")]

    calls.clear()
    client.get_peer("a/b?c=1")
    client.refresh("a/b?c=1")
    client.deregister("a/b?c=1")
    client.list_peers(role="x&y=1", limit=5, offset=2)
    assert calls == [
        ("GET", "/peers/a%2Fb%3Fc%3D1"),
        ("POST", "/peers/a%2Fb%3Fc%3D1/refresh"),
        ("DELETE", "/peers/a%2Fb%3Fc%3D1"),
        ("GET", "/peers?role=x%26y%3D1&limit=5&offset=2"),
    ]


# ---------------------------------------------------------------------------
# 4. DSN fixes
# ---------------------------------------------------------------------------


def test_dsn_catches_envelope_error_and_threads_client_options(tmp_path: Path) -> None:
    private, _ = generate_keypair()

    # Invalid token raises EnvelopeError inside validate_envelope_token — must be caught cleanly.
    with patch.dict(os.environ, {"MESH_DSN_ENABLED": "1", "MESH_DSN_RATE_LIMIT": "100"}):
        dsn_mod._DSN_RATE_BUCKETS.clear()
        dsn_mod.send_delivery_error(
            dsn_from="bad/name",
            dsn_to="bob",
            original_id="orig-1",
            reason="unreachable",
            original_from="alice",
            original_to="bob",
            private_key_pem=private,
            agent_name="alice",
        )

    # Verify options are threaded from send_delivery_error -> DeliveryClient & IdentityVault.
    captured_client: dict = {}
    captured_vault: dict = {}

    class FakeVault:
        def __init__(self, root=None):
            captured_vault["root"] = root

        def get_webhook_url(self, _name: str) -> str:
            return "http://127.0.0.1:9/mesh/receive"

    class FakeClient:
        def __init__(self, **kwargs):
            captured_client.update(kwargs)

        def send(self, *args, **kwargs):
            return delivery_mod.DeliveryResult(delivery_id="dsn-1")

    with (
        patch.dict(os.environ, {"MESH_DSN_ENABLED": "1", "MESH_DSN_RATE_LIMIT": "100"}),
        patch("mesh_core.identity.IdentityVault", FakeVault),
        patch("mesh_core.delivery.DeliveryClient", FakeClient),
    ):
        dsn_mod._DSN_RATE_BUCKETS.clear()
        dsn_mod.send_delivery_error(
            dsn_from="alice",
            dsn_to="bob",
            original_id="orig-2",
            reason="unreachable",
            original_from="alice",
            original_to="bob",
            private_key_pem=private,
            agent_name="alice",
            vault_path=tmp_path,
            allow_loopback=True,
            timeout=7.5,
            retries=2,
            verify_tls=False,
        )

    assert captured_vault["root"] == tmp_path
    assert captured_client["allow_loopback"] is True
    assert captured_client["timeout"] == 7.5
    assert captured_client["retries"] == 2
    assert captured_client["verify_tls"] is False


def test_dsn_rate_buckets_isolated_by_auth_failure_and_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    dsn_mod._DSN_RATE_BUCKETS.clear()
    fake_now = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: fake_now[0])
    with patch.dict(
        os.environ,
        {"MESH_DSN_RATE_LIMIT": "1", "MESH_DSN_AUTH_FAILURE_RATE_LIMIT": "1"},
    ):
        # Normal and auth_failure buckets must NOT starve each other.
        assert dsn_mod._check_dsn_rate_limit("bob", auth_failure=False) is True
        assert dsn_mod._check_dsn_rate_limit("bob", auth_failure=False) is False
        assert dsn_mod._check_dsn_rate_limit("bob", auth_failure=True) is True
        assert dsn_mod._check_dsn_rate_limit("bob", auth_failure=True) is False

        # Bucket map must stay bounded at _DSN_MAX_RATE_BUCKETS.
        for i in range(dsn_mod._DSN_MAX_RATE_BUCKETS + 200):
            dsn_mod._check_dsn_rate_limit(f"agent-{i}", auth_failure=False)
        assert len(dsn_mod._DSN_RATE_BUCKETS) <= dsn_mod._DSN_MAX_RATE_BUCKETS

        # Advancing monotonic clock resets the window.
        fake_now[0] += 61.0
        assert dsn_mod._check_dsn_rate_limit("bob", auth_failure=False) is True
    dsn_mod._DSN_RATE_BUCKETS.clear()


def test_delivery_client_fail_forwards_options_to_dsn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    private, _ = generate_keypair()
    seen: dict = {}

    def fake_send_dsn(**kwargs):
        seen.update(kwargs)

    monkeypatch.setattr(delivery_mod, "send_delivery_error", fake_send_dsn)
    client = DeliveryClient(
        private_key_pem=private,
        allow_loopback=False,
        verify_tls=False,
        timeout=4.0,
        retries=2,
        vault_path=tmp_path,
        dsn_enabled=True,
        agent_name="alice",
    )
    res = client.send(
        _make_envelope(),
        "http://127.0.0.1:9/mesh/receive",
        dsn_from="alice",
        dsn_to="bob",
    )
    assert res.error == "loopback-blocked"
    assert seen["vault_path"] == tmp_path
    assert seen["allow_loopback"] is False
    assert seen["timeout"] == 4.0
    assert seen["retries"] == 2
    assert seen["verify_tls"] is False


# ---------------------------------------------------------------------------
# 5. Crypto hygiene
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_name", ["", "   ", ".", "..", "../evil", "a/b", "a\\b", "a\x00b"])
def test_private_key_path_rejects_traversal_and_invalid_names(bad_name: str) -> None:
    with pytest.raises(ValueError):
        private_key_path(bad_name)


def test_load_or_generate_keypair_atomic_under_concurrency(tmp_path: Path) -> None:
    key_path = tmp_path / "race-agent.pem"

    def worker(_: int) -> tuple[str, str]:
        return load_or_generate_keypair("race-agent", private_key_path_override=key_path)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(16)))

    assert len(set(results)) == 1


def test_load_public_key_rejects_junk_outside_pem_block() -> None:
    _priv, pub = generate_keypair()
    # Clean LF and CRLF PEM are accepted.
    assert _load_public_key(pub) is not None
    assert _load_public_key(pub.replace("\n", "\r\n")) is not None

    # Leading/trailing junk, extra text on marker lines, and duplicate blocks are rejected.
    bad_inputs = [
        f"junk\n{pub}",
        f"{pub}\njunk",
        f"junk{pub}",
        f"{pub}junk",
        pub.replace("-----BEGIN PUBLIC KEY-----", "-----BEGIN PUBLIC KEY----- extra"),
        f"{pub}\n{pub}",
        "-----END PUBLIC KEY-----\n",
    ]
    for bad in bad_inputs:
        with pytest.raises(ValueError):
            _load_public_key(bad)


@pytest.mark.parametrize("bad_value", [float("nan"), float("inf"), float("-inf")])
def test_canonicalize_json_rejects_non_finite_floats(bad_value: float) -> None:
    with pytest.raises(ValueError):
        canonicalize_json({"value": bad_value})


def test_registry_module_constant_matches_expected() -> None:
    assert registry_mod.MAX_REGISTRY_RESPONSE_BYTES == 4 * 1024 * 1024
