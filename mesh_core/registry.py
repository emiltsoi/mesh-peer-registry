"""Synchronous HTTP client for the mesh peer registry."""

from __future__ import annotations

import hmac
import http.client
import json
import os
import re
import secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from .crypto import sign_json, spki_hash_from_cert
from .models import PeerInfo

__all__ = ["RegistryClient", "RegistryClientError"]

MAX_REGISTRY_RESPONSE_BYTES = 4 * 1024 * 1024
_PIN_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _normalize_pin(pin: str | None) -> str:
    norm = (pin or "").lower().strip()
    if norm and not _PIN_HEX_RE.fullmatch(norm):
        raise ValueError("SPKI pin must be a 64-character hexadecimal SHA-256 digest")
    return norm


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RegistryClientError(status=code, message="redirects are not allowed")


class _PinningSSLContext(ssl.SSLContext):
    """SSL context that optionally pins the server certificate's SPKI."""

    def __new__(cls, pin: str | None = None):
        return super().__new__(cls, ssl.PROTOCOL_TLS_CLIENT)

    def __init__(self, pin: str | None = None):
        super().__init__()
        self._pin = _normalize_pin(pin)
        if self._pin:
            self.load_default_certs()

    def wrap_socket(self, *args, **kwargs):
        sock = super().wrap_socket(*args, **kwargs)
        if self._pin:
            try:
                cert = sock.getpeercert(binary_form=True)
                if not cert:
                    raise ssl.SSLError("no peer certificate for pinning")
                got = spki_hash_from_cert(cert).lower()
                if not hmac.compare_digest(got, self._pin):
                    raise ssl.SSLError(
                        f"certificate pinning mismatch: expected {self._pin[:16]}..., got {got[:16]}..."
                    )
            except BaseException:
                sock.close()
                raise
        return sock


class RegistryClientError(Exception):
    """Registry client error with HTTP status and server message."""

    def __init__(self, status: int, message: object):
        self.status = status
        self.message = message
        super().__init__(f"Registry HTTP {status}: {message}")


class RegistryClient:
    """Synchronous client for a mesh-peer-registry server."""

    def __init__(
        self,
        registry_url: str,
        private_key_pem: str,
        public_key_pem: str,
        timeout: float = 10.0,
        pin: str | None = None,
        allow_insecure: bool = False,
    ) -> None:
        url = registry_url.strip()
        parsed = urllib.parse.urlparse(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError(
                f"Unsupported registry URL scheme {parsed.scheme!r}; must be http or https"
            )
        if scheme == "http":
            env_allow = os.getenv("MESH_REGISTRY_ALLOW_INSECURE", "").lower()
            if not allow_insecure and env_allow not in ("1", "true", "yes"):
                raise RegistryClientError(
                    0,
                    "insecure http registry URL; set MESH_REGISTRY_ALLOW_INSECURE=1 or allow_insecure=True",
                )
        self.registry_url = url.rstrip("/")
        self.private_key_pem = private_key_pem
        self.public_key_pem = public_key_pem
        self.timeout = timeout
        self._pin = _normalize_pin(pin or os.getenv("MESH_REGISTRY_PIN", ""))
        self._context: ssl.SSLContext | None = None
        if scheme == "https":
            self._context = (
                _PinningSSLContext(self._pin) if self._pin else ssl.create_default_context()
            )

    def _request(
        self,
        method: str,
        path: str,
        payload: dict | None = None,
        signature_payload: dict | None = None,
    ) -> dict:
        url = f"{self.registry_url}{path}"
        headers: dict[str, str] = {}
        data: bytes | None = None

        if payload is not None:
            data = json.dumps(payload, sort_keys=True).encode("utf-8")
            headers["Content-Type"] = "application/json"

        # Idempotent registry operations can safely retry once on a transient
        # pre-response connection reset (e.g., Windows loopback WinError 10054
        # when urllib sends Connection: close).
        can_retry = (
            method.upper() == "GET"
            or path.split("?", 1)[0] == "/register"
            or path.split("?", 1)[0].endswith("/refresh")
        )
        max_attempts = 2 if can_retry else 1
        handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
        if self._context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=self._context))
        opener = urllib.request.build_opener(*handlers)

        for attempt in range(max_attempts):
            req_headers = dict(headers)
            if signature_payload is not None:
                ts = int(time.time())
                nonce = secrets.token_hex(16)
                signed_path = urllib.parse.unquote(path.split("?", 1)[0])
                envelope = {
                    "_domain": "mesh-registry/v1",
                    "_method": method.upper(),
                    "_path": signed_path,
                    "_ts": ts,
                    "_nonce": nonce,
                    "payload": signature_payload,
                }
                sig = sign_json(self.private_key_pem, envelope)
                req_headers["X-Mesh-Signature"] = sig
                req_headers["X-Mesh-Timestamp"] = str(ts)
                req_headers["X-Mesh-Nonce"] = nonce

            req = urllib.request.Request(
                url, data=data, headers=req_headers, method=method
            )
            try:
                with opener.open(req, timeout=self.timeout) as resp:
                    raw = resp.read(MAX_REGISTRY_RESPONSE_BYTES + 1)
                    if len(raw) > MAX_REGISTRY_RESPONSE_BYTES:
                        raise RegistryClientError(
                            status=0,
                            message=(
                                f"registry response exceeded maximum size of "
                                f"{MAX_REGISTRY_RESPONSE_BYTES} bytes"
                            ),
                        )
                    return json.loads(raw.decode("utf-8"))
            except (ConnectionResetError, http.client.RemoteDisconnected):
                if attempt + 1 < max_attempts:
                    continue
                raise
            except urllib.error.HTTPError as exc:
                raw_err = exc.read(MAX_REGISTRY_RESPONSE_BYTES + 1)
                if len(raw_err) > MAX_REGISTRY_RESPONSE_BYTES:
                    raise RegistryClientError(
                        status=exc.code,
                        message=(
                            f"registry error response exceeded maximum size of "
                            f"{MAX_REGISTRY_RESPONSE_BYTES} bytes"
                        ),
                    ) from exc
                body = raw_err.decode("utf-8", errors="replace")
                try:
                    detail = json.loads(body)
                except json.JSONDecodeError:
                    detail = body
                raise RegistryClientError(status=exc.code, message=detail) from exc
        raise RegistryClientError(status=0, message="registry request failed")

    def register(
        self,
        name: str,
        url: str,
        role: str = "agent",
        description: str = "",
        ttl: int | None = None,
    ) -> dict:
        payload: dict[str, object] = {
            "name": name,
            "url": url,
            "public_key": self.public_key_pem,
            "role": role,
            "description": description,
        }
        if ttl is not None:
            payload["ttl"] = ttl
        return self._request("POST", "/register", payload, payload)

    def list_peers(
        self,
        role: str | None = None,
        limit: int = 0,
        offset: int = 0,
    ) -> list[PeerInfo]:
        params: dict[str, str | int] = {}
        if role:
            params["role"] = role
        if limit:
            params["limit"] = limit
        if offset:
            params["offset"] = offset
        path = "/peers"
        if params:
            path += "?" + urllib.parse.urlencode(params)
        data = self._request("GET", path)
        return [PeerInfo(**p) for p in data.get("peers", [])]

    def refresh(self, name: str) -> dict:
        sig_payload = {"name": name, "action": "refresh"}
        quoted = urllib.parse.quote(name, safe="")
        return self._request(
            "POST", f"/peers/{quoted}/refresh", signature_payload=sig_payload
        )

    def get_peer(self, name: str) -> PeerInfo | None:
        quoted = urllib.parse.quote(name, safe="")
        try:
            data = self._request("GET", f"/peers/{quoted}")
            return PeerInfo(**data)
        except RegistryClientError as exc:
            if exc.status == 404:
                return None
            raise

    def deregister(self, name: str) -> dict:
        sig_payload = {"name": name, "action": "deregister"}
        quoted = urllib.parse.quote(name, safe="")
        return self._request(
            "DELETE", f"/peers/{quoted}", signature_payload=sig_payload
        )
