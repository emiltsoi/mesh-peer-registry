"""Ed25519-signed mesh webhook delivery with SSRF protection and retries."""

from __future__ import annotations

import http.client
import io
import ipaddress
import json
import logging
import socket
import ssl
import time
import urllib.error
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from mesh_core.crypto import sign_message
from mesh_core.dsn import send_delivery_error
from mesh_core.envelope import MeshEnvelope

logger = logging.getLogger(__name__)

_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_BENCHMARK = ipaddress.ip_network("198.18.0.0/15")
MAX_WEBHOOK_RESPONSE_BYTES = 64 * 1024


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects TCP to a resolved IP with SNI/cert verification for the original host."""

    def __init__(
        self,
        resolved_ip: str,
        port: int,
        *,
        sni_host: str,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(resolved_ip, port, timeout=timeout, context=context)
        self._resolved_ip = resolved_ip
        self._sni_host = sni_host

    def connect(self) -> None:
        sock = socket.create_connection(
            (self._resolved_ip, self.port),
            self.timeout,
            self.source_address,
        )
        if self._tunnel_host:
            self.sock = sock
            self._tunnel()
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_host)
        except BaseException:
            sock.close()
            raise


@dataclass
class DeliveryResult:
    """Result of a mesh_send delivery attempt."""

    delivery_id: str | None = None
    error: str | None = None
    # Parsed response body on an HTTP rejection (e.g. a thread-gate
    # refusal's typed fields: reason, retry_after, reroute). None when
    # the failure produced no parseable body.
    detail: dict | None = None


def _unmap_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Unmap IPv4-mapped IPv6 addresses to their IPv4 form."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _is_ip_blocked(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_loopback: bool
) -> bool:
    """Return True when `ip_obj` must be rejected for the given policy."""
    ip_obj = _unmap_ip(ip_obj)
    if ip_obj in _CGNAT or ip_obj in _BENCHMARK:
        return True
    # Check is_loopback before is_reserved so IPv6 ::1 is allowed when
    # allow_loopback=True on Python 3.10-3.11 where ::1 reports is_reserved=True.
    if ip_obj.is_loopback:
        return not allow_loopback
    if ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
        return True
    if ip_obj.is_private or ip_obj.is_link_local:
        return not allow_loopback
    return False


def _resolve_host(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Resolve a hostname and validate all returned addresses."""
    if not host:
        raise ValueError("Empty host")
    try:
        addrinfo = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve host {host}: {exc}") from exc
    if not addrinfo:
        raise ValueError(f"No addresses for host {host}")

    ip_objs: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    seen: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for _, _, _, _, sockaddr in addrinfo:
        try:
            ip_obj = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            continue
        if ip_obj in seen:
            continue
        seen.add(ip_obj)
        ip_objs.append(ip_obj)
    if not ip_objs:
        raise ValueError(f"No valid IP addresses for host {host}")
    return ip_objs


def _resolve_target_url(
    url: str, *, allow_loopback: bool = False
) -> tuple[str, list[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    """Resolve a target URL once for SSRF protection.

    Returns the cleaned URL and the list of allowed IP addresses.
    """
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")):
        raise ValueError(f"URL must use http/https: {url}")

    parsed = urlparse(url)
    host = parsed.hostname or ""
    ip_objs = _resolve_host(host)
    allowed: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for ip_obj in ip_objs:
        if _is_ip_blocked(ip_obj, allow_loopback=allow_loopback):
            if allow_loopback:
                continue
            scope = "Loopback" if _unmap_ip(ip_obj).is_loopback else "Private/reserved"
            raise ValueError(f"{scope} address blocked: {ip_obj}")
        allowed.append(ip_obj)
    if not allowed:
        raise ValueError(f"No valid IP addresses for host {host}")
    return url, allowed


def _pinned_request(
    url: str,
    body: bytes,
    headers: dict,
    timeout: float,
    allow_loopback: bool,
    resolved_ip_objs: list[ipaddress.IPv4Address | ipaddress.IPv6Address],
    *,
    verify_tls: bool = True,
    ssl_context: ssl.SSLContext | None = None,
) -> bytes:
    """Make a single POST to a resolved IP while preserving SNI/Host."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"URL must use http/https: {url}")
    host = parsed.hostname or ""
    if not host:
        raise ValueError("Empty host")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    host_for_hdr = f"[{host}]" if ":" in host and not host.startswith("[") else host
    host_header = host_for_hdr if parsed.port is None else f"{host_for_hdr}:{port}"
    req_headers = dict(headers)
    req_headers.setdefault("Host", host_header)

    last_exc: Exception | None = None
    for ip_obj in resolved_ip_objs:
        if _is_ip_blocked(ip_obj, allow_loopback=allow_loopback):
            if allow_loopback:
                continue
            scope = "Loopback" if _unmap_ip(ip_obj).is_loopback else "Private/reserved"
            raise ValueError(f"{scope} address blocked: {ip_obj}")

        resolved_ip = str(ip_obj)
        if parsed.scheme == "https":
            if ssl_context is not None:
                context = ssl_context
            elif verify_tls:
                context = ssl.create_default_context()
            else:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
                resolved_ip,
                port,
                sni_host=host,
                timeout=timeout,
                context=context,
            )
        else:
            conn = http.client.HTTPConnection(resolved_ip, port, timeout=timeout)

        try:
            conn.request("POST", path, body=body, headers=req_headers)
            resp = conn.getresponse()
            if 300 <= resp.status < 400:
                location = resp.getheader("Location") or ""
                reason = f"Redirect refused ({location})" if location else "Redirect refused"
                raise urllib.error.HTTPError(
                    url, resp.status, reason, resp.headers, io.BytesIO(b"")
                )
            data = resp.read(MAX_WEBHOOK_RESPONSE_BYTES + 1)
            if len(data) > MAX_WEBHOOK_RESPONSE_BYTES:
                raise ValueError(
                    f"Response body exceeded maximum size of {MAX_WEBHOOK_RESPONSE_BYTES} bytes"
                )
            if resp.status >= 400:
                err = urllib.error.HTTPError(
                    url, resp.status, resp.reason, resp.headers, resp
                )
                # resp.read() already drained the body; the HTTPError's fp
                # returns b"" from here on. Stash the bytes so callers
                # (typed refusals, replay detection) can still read them.
                err.mesh_body = data  # type: ignore[attr-defined]
                raise err
            return data
        except (TimeoutError, OSError, http.client.HTTPException) as exc:
            if isinstance(exc, urllib.error.HTTPError) and 300 <= exc.code < 400:
                raise
            last_exc = exc
            continue
        finally:
            conn.close()

    if last_exc is not None:
        raise last_exc
    raise ValueError(f"Could not connect to any resolved IP for {host}")


def _error_body_json(exc: Exception) -> dict | None:
    """Parsed JSON body of an HTTPError, or None.

    Reads the body stashed by ``_pinned_request`` (the fp is already
    drained by the time the exception escapes); falls back to ``read()``
    for HTTPErrors from other sources.
    """
    if not isinstance(exc, urllib.error.HTTPError):
        return None
    raw = getattr(exc, "mesh_body", None)
    if raw is None:
        try:
            raw = exc.read()
            # Reading an fp consumes it — stash so later readers (replay
            # detection, detail extraction) see the same bytes.
            exc.mesh_body = raw  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            return None
    try:
        payload = json.loads(raw.decode())
    except Exception:  # noqa: BLE001 — unparseable body is just "no detail"
        return None
    return payload if isinstance(payload, dict) else None


def _is_replay_rejection(exc: Exception) -> bool:
    """True when `exc` is an HTTP 400 whose body reports a replay hit."""
    if not isinstance(exc, urllib.error.HTTPError) or exc.code != 400:
        return False
    payload = _error_body_json(exc)
    reason = payload.get("reason") if isinstance(payload, dict) else None
    return isinstance(reason, str) and reason.startswith("Replay:")


def _exception_to_reason(exc: Exception) -> str:
    """Map a delivery exception to a short, stable reason code."""
    if isinstance(exc, urllib.error.HTTPError):
        code = exc.code
        if 300 <= code < 400:
            return "redirect-refused"
        if code in (401, 403):
            return "unauthorized"
        if code == 404:
            return "not-found"
        if code == 400:
            return "bad-request"
        if code == 429:
            return "rate-limited"
        if code == 503:
            return "busy"
        if code >= 500:
            return "internal-error"
    msg = str(exc).lower()
    if "blocked" in msg or "private" in msg or "loopback" in msg:
        return "loopback-blocked"
    if "timeout" in msg:
        return "unreachable"
    return "unreachable"


class DeliveryClient:
    """Send Ed25519-signed mesh webhook POSTs with SSRF protection."""

    def __init__(
        self,
        *,
        private_key_pem: str,
        sign_timestamp: bool = True,
        allow_loopback: bool = False,
        verify_tls: bool = True,
        ssl_context: ssl.SSLContext | None = None,
        retries: int = 3,
        backoff: float = 1.0,
        timeout: float = 10.0,
        dsn_enabled: bool = True,
        agent_name: str = "",
        vault_path: str | Path | None = None,
    ) -> None:
        self.private_key_pem = private_key_pem
        self.sign_timestamp = sign_timestamp
        self.allow_loopback = allow_loopback
        self.verify_tls = verify_tls
        self.ssl_context = ssl_context
        self.retries = max(1, retries)
        self.backoff = max(0.0, backoff)
        self.timeout = max(1.0, timeout)
        self.dsn_enabled = dsn_enabled
        self.agent_name = agent_name
        self.vault_path = vault_path

    def send(
        self,
        envelope: MeshEnvelope,
        target_url: str,
        *,
        dsn_from: str | None = None,
        dsn_to: str | None = None,
        is_dsn: bool = False,
        allow_loopback: bool | None = None,
    ) -> DeliveryResult:
        """Deliver a signed mesh message to `target_url`.

        Returns DeliveryResult with delivery_id or error reason.
        """
        if allow_loopback is None:
            allow_loopback = self.allow_loopback

        try:
            url, resolved_ip_objs = _resolve_target_url(target_url, allow_loopback=allow_loopback)
        except ValueError as exc:
            reason = "loopback-blocked" if "blocked" in str(exc).lower() else "unreachable"
            detail = None
            if reason == "loopback-blocked":
                # Name the admitting knobs in the refusal itself — a bare
                # reason sent a peer chasing a fault on the wrong side.
                detail = {
                    "hint": (
                        "target IP is loopback/private/link-local and was refused by "
                        "the sender-side SSRF policy; admit it via the peer identity's "
                        "allow_loopback flag or MESH_ALLOW_LOOPBACK=1"
                    )
                }
            return self._fail(
                envelope,
                reason,
                dsn_from=dsn_from,
                dsn_to=dsn_to,
                is_dsn=is_dsn,
                detail=detail,
            )

        timestamp = str(time.time())
        body_text = envelope.build()
        body = json.dumps({"from": envelope.sender, "text": body_text}, sort_keys=True)

        headers = {
            "Content-Type": "application/json",
            "X-Mesh-Timestamp": timestamp,
        }
        if is_dsn:
            headers["X-Mesh-DSN"] = "1"

        signed_body = f"{timestamp}\n{body}".encode() if self.sign_timestamp else body.encode()
        signature = sign_message(self.private_key_pem, signed_body)
        headers["X-Mesh-Signature"] = signature

        deadline = time.monotonic() + self.timeout
        last_exc: Exception | None = None

        for attempt in range(self.retries):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            attempt_timeout = max(1.0, remaining / (self.retries - attempt))
            try:
                data = _pinned_request(
                    url,
                    body.encode(),
                    headers,
                    attempt_timeout,
                    allow_loopback=allow_loopback,
                    resolved_ip_objs=resolved_ip_objs,
                    verify_tls=self.verify_tls,
                    ssl_context=self.ssl_context,
                )
                result = json.loads(data.decode())
                delivery_id = result.get("delivery_id", "unknown")
                return DeliveryResult(delivery_id=delivery_id)
            except Exception as exc:  # noqa: BLE001
                if isinstance(exc, urllib.error.HTTPError) and 300 <= exc.code < 400:
                    last_exc = exc
                    break
                refusal = _error_body_json(exc)
                if refusal and refusal.get("status") == "refused":
                    # A typed refusal is deterministic state — retrying in
                    # the delivery loop contradicts the refusal's own
                    # retry_after (seconds of backoff vs the lease's term).
                    # Stop now and let the sender follow the address.
                    last_exc = exc
                    break
                if _is_replay_rejection(exc):
                    # Receivers on older builds answer a replay hit with
                    # 400 {"status":"rejected","reason":"Replay: ..."}.
                    # Replay caches only mark ids after acceptance, so this
                    # means the envelope already arrived — report delivered
                    # instead of retrying into a false failure.
                    logger.info(
                        "Mesh delivery %s already accepted by receiver (replay hit)",
                        envelope.msg_id,
                    )
                    return DeliveryResult(delivery_id=envelope.msg_id)
                last_exc = exc
                if attempt < self.retries - 1:
                    sleep_time = min(self.backoff * (2 ** attempt), max(0.0, remaining - 1.0))
                    if sleep_time > 1e-3:
                        logger.warning(
                            "Mesh delivery attempt %d/%d failed: %s",
                            attempt + 1,
                            self.retries,
                            exc,
                        )
                        time.sleep(sleep_time)

        reason = _exception_to_reason(last_exc) if last_exc else "unreachable"
        return self._fail(
            envelope,
            reason,
            dsn_from=dsn_from,
            dsn_to=dsn_to,
            is_dsn=is_dsn,
            detail=_error_body_json(last_exc) if last_exc else None,
        )

    def _fail(
        self,
        envelope: MeshEnvelope,
        reason: str,
        *,
        dsn_from: str | None = None,
        dsn_to: str | None = None,
        is_dsn: bool = False,
        detail: dict | None = None,
    ) -> DeliveryResult:
        if self.dsn_enabled and not is_dsn and dsn_from and dsn_to:
            send_delivery_error(
                dsn_from=dsn_from,
                dsn_to=dsn_to,
                original_id=envelope.msg_id,
                reason=reason,
                original_from=envelope.sender,
                original_to=envelope.recipient,
                private_key_pem=self.private_key_pem,
                agent_name=self.agent_name,
                vault_path=self.vault_path,
                allow_loopback=self.allow_loopback,
                timeout=self.timeout,
                retries=self.retries,
                verify_tls=self.verify_tls,
            )
        return DeliveryResult(error=reason, detail=detail)
