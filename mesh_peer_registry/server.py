"""HTTP registry server for mesh peers."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlparse

from aiohttp import web

from .crypto import verify_json
from .models import PeerInfo
from .store import SqliteStore

__all__ = ["create_app"]

logger = logging.getLogger(__name__)

AppKeyStore = web.AppKey("store", SqliteStore)

REGISTRY_FIELDS = {"name", "url", "public_key", "role", "description", "ttl"}
REQUIRED_FIELDS = {"name", "url", "public_key"}

_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")

_rate_limit_state: dict[str, tuple[int, float]] = {}


def _admin_token() -> str:
    return os.getenv("MESH_REGISTRY_ADMIN_TOKEN", "")


# ── source-address allowlist (2026-12-08) ──────────────────────────────────────
# `--host` is a single bind address, so it cannot express "our LAN segment AND
# the tailnet" — the fleet has wives on 192.168.1.0/24, on the tailnet, and on
# loopback, and any one bind address silently drops the others. The boundary
# therefore belongs here, in the app, as a source filter.
#
# FAILS CLOSED: loopback is always allowed so local wives never depend on config;
# everything else needs an explicit MESH_REGISTRY_ALLOW_CIDRS entry. An unset or
# unparseable list must NOT mean "allow everyone" — the absence of a flag is not
# permission.
DEFAULT_ALLOWED_CIDRS = ("127.0.0.0/8", "::1/128")


def _allow_cidrs() -> tuple[str, ...]:
    raw = os.getenv("MESH_REGISTRY_ALLOW_CIDRS", "").strip()
    if not raw:
        return DEFAULT_ALLOWED_CIDRS
    extra = tuple(p.strip() for p in raw.split(",") if p.strip())
    return DEFAULT_ALLOWED_CIDRS + extra


def _peer_allowed(peer_ip: str | None) -> bool:
    """True when the request's source address is inside the allowlist.

    A None/unparseable address is REFUSED: failing closed is the whole point.
    """
    if not peer_ip:
        return False
    import ipaddress

    try:
        addr = ipaddress.ip_address(peer_ip.split("%", 1)[0])
    except ValueError:
        return False
    # v4-MAPPED v6 (::ffff:192.168.1.48) never matches a v4 CIDR, so on a
    # dual-stack bind every LAN peer arrives mapped and is refused — and the
    # "loopback always allowed" guarantee silently breaks for ::ffff:127.0.0.1.
    # Unmap before matching. (Found in review; fails closed, so availability not
    # security, but it breaks the guarantee this function advertises.)
    addr = getattr(addr, "ipv4_mapped", None) or addr
    for spec in _allow_cidrs():
        try:
            if addr in ipaddress.ip_network(spec, strict=False):
                return True
        except ValueError:
            logger.warning("ignoring unparseable MESH_REGISTRY_ALLOW_CIDRS entry: %r", spec)
    return False


def _request_peer_ip(request: web.Request) -> str | None:
    """The address to judge for the allowlist — proxy-aware, and it matters.

    Under MESH_REGISTRY_BEHIND_PROXY (a supported deployment, cli.py) every
    request's `remote` is the PROXY's address. Judging `remote` alone therefore
    makes a same-host proxy present every caller as 127.0.0.1 and the allowlist
    admits the whole internet — the boundary would look present and do nothing.
    This is the same pattern `_rate_limit_key` already uses.

    `X-Forwarded-For` is only trusted when the DIRECT peer is itself allowed:
    otherwise a caller reaching the app directly could set the header and name
    itself into the allowlist.
    """
    direct = request.remote
    behind_proxy = os.getenv("MESH_REGISTRY_BEHIND_PROXY", "").lower() in ("1", "true", "yes")
    if behind_proxy and _peer_allowed(direct):
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip() or direct
    return direct



def _validate_name(name: str) -> bool:
    return bool(name and _NAME_RE.match(name))


def _validate_url(url: str) -> bool:
    parsed = urlparse(url)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def _validate_public_key(public_key: str) -> bool:
    return isinstance(public_key, str) and "BEGIN PUBLIC KEY" in public_key and "END PUBLIC KEY" in public_key


async def _json_body(request: web.Request) -> dict:
    try:
        return await request.json()
    except json.JSONDecodeError:
        raise web.HTTPBadRequest(text='{"error": "invalid json"}')


async def register(request: web.Request) -> web.Response:
    body = await _json_body(request)
    missing = REQUIRED_FIELDS - set(body)
    if missing:
        return web.json_response(
            {"error": f"missing fields: {sorted(missing)}"}, status=400
        )

    if not _validate_name(body.get("name", "")):
        return web.json_response({"error": "invalid name"}, status=400)
    if not _validate_url(body.get("url", "")):
        return web.json_response({"error": "invalid url"}, status=400)
    if not _validate_public_key(body.get("public_key", "")):
        return web.json_response({"error": "invalid public_key"}, status=400)

    sig = request.headers.get("X-Mesh-Signature", "")
    if not sig:
        return web.json_response(
            {"error": "missing X-Mesh-Signature header"}, status=400
        )

    payload = {k: body[k] for k in REGISTRY_FIELDS if k in body}
    public_key = body["public_key"]

    store: SqliteStore = request.app[AppKeyStore]

    # ── key pinning (2026-12-08) ──────────────────────────────────────────────
    # Verifying against the SUBMITTED key proves only that the caller owns the key
    # they sent. It proves nothing about who previously held this NAME — so without
    # this block any caller could overwrite a peer's stored key and be trusted as
    # them by every consumer that fetches sender keys from here. `delete_peer`
    # below has always done it correctly; registration did not.
    #
    # A key CHANGE for an existing name must therefore carry a signature from the
    # key CURRENTLY ON RECORD — the same proof deregistration demands. First
    # registration is unaffected (nothing to pin against) and a peer re-registering
    # with its OWN key is unaffected.
    #
    # NOTE the structure, and it is not cosmetic: the stored key is an ALTERNATIVE
    # SIGNER inside the one signature check, never a second sequential gate. A
    # second gate is unreachable — one Ed25519 signature over one payload cannot
    # verify under two distinct keys, so `check(submitted)` followed by
    # `check(stored)` can never both pass, and the rotation path would be dead
    # code that ships green. (Caught in review; measured: sig(old)×submitted=False,
    # sig(new)×stored=False.)
    existing = store.get(payload["name"])
    key_changed = existing is not None and existing.public_key != public_key

    sig_ok = verify_json(public_key, payload, sig) or (
        key_changed and verify_json(existing.public_key, payload, sig)
    )
    if not sig_ok:
        return web.json_response({"error": "invalid signature"}, status=401)

    if key_changed and verify_json(public_key, payload, sig):
        # The key changed and the signature is from the NEW key only: that is a
        # submission, not a rotation. Rotation must be authorised by the old key.
        logger.warning(
            "refused unauthorised key change for name=%s (signature does not match the key on record)",
            payload["name"],
        )
        return web.json_response(
            {
                "error": "public_key change requires a signature from the key on record",
                "name": payload["name"],
            },
            status=409,
        )

    store.put(PeerInfo(**payload))
    logger.info("registered peer name=%s url=%s", payload["name"], payload["url"])
    return web.json_response({"ok": True, "peer": payload})


async def list_peers(request: web.Request) -> web.Response:
    store: SqliteStore = request.app[AppKeyStore]
    try:
        limit = max(0, int(request.query.get("limit", 0)))
        offset = max(0, int(request.query.get("offset", 0)))
    except ValueError:
        limit, offset = 0, 0
    role = request.query.get("role") or None
    peers = store.list(role=role, limit=limit, offset=offset)
    total = store.count(role=role)
    return web.json_response({
        "peers": [p.to_dict() for p in peers],
        "total": total,
        "limit": limit,
        "offset": offset,
    })


async def get_peer(request: web.Request) -> web.Response:
    name = request.match_info["name"]
    store: SqliteStore = request.app[AppKeyStore]
    peer = store.get(name)
    if not peer:
        return web.json_response({"error": "not found"}, status=404)
    return web.json_response(peer.to_dict())


async def delete_peer(request: web.Request) -> web.Response:
    name = request.match_info["name"]
    sig = request.headers.get("X-Mesh-Signature", "")
    if not sig:
        return web.json_response(
            {"error": "missing X-Mesh-Signature header"}, status=400
        )

    store: SqliteStore = request.app[AppKeyStore]
    peer = store.get(name)
    if not peer:
        return web.json_response({"error": "not found"}, status=404)

    sig_payload = {"name": name, "action": "deregister"}
    if not verify_json(peer.public_key, sig_payload, sig):
        return web.json_response({"error": "invalid signature"}, status=401)

    store.delete(name)
    logger.info("deregistered peer name=%s", name)
    return web.json_response({"ok": True})


async def rotate_peer(request: web.Request) -> web.Response:
    """Replace a peer's stored public key. ADMIN ONLY.

    WHY THIS EXISTS, and why it is not a convenience. Key pinning (in `register`)
    means a name's key can only be changed by the holder of the key on record.
    Sound — but it also means a peer who LOSES its key can never rotate, and
    cannot even deregister (`delete_peer` also verifies against the stored key),
    so the name is bricked and the only escape is editing sqlite by hand. Rotation
    without a recovery path turns "an attacker can steal a name" into "the owner
    can permanently lose one". This is that recovery path.

    AUTHORISATION: `X-Admin-Token` compared against MESH_REGISTRY_ADMIN_TOKEN.
    It FAILS CLOSED — if no token is configured the route refuses everything,
    because an unguarded rotation endpoint is the original takeover defect wearing
    a different name. Comparison uses `secrets.compare_digest` so the check does
    not leak the token through timing.
    """
    import secrets as _secrets

    expected = _admin_token()
    if not expected:
        logger.error("rotate refused for name=%s: no MESH_REGISTRY_ADMIN_TOKEN configured", request.match_info.get("name"))
        return web.json_response(
            {"error": "rotation is not configured on this registry (no admin token)"},
            status=503,
        )
    supplied = request.headers.get("X-Admin-Token", "")
    if not supplied or not _secrets.compare_digest(supplied, expected):
        logger.warning("rotate refused: bad admin token")
        return web.json_response({"error": "unauthorized"}, status=401)

    try:
        body = await request.json()
    except (ValueError, json.JSONDecodeError):  # malformed body, not a broad catch
        return web.json_response({"error": "invalid JSON body"}, status=400)

    name = request.match_info["name"]
    new_key = body.get("public_key")
    if not isinstance(new_key, str) or not new_key.strip():
        return web.json_response({"error": "body must carry public_key"}, status=400)

    store: SqliteStore = request.app[AppKeyStore]
    peer = store.get(name)
    if not peer:
        return web.json_response({"error": "not found"}, status=404)

    if peer.public_key == new_key:
        return web.json_response(
            {"ok": True, "name": name, "note": "key unchanged"}, status=200
        )

    updated = PeerInfo(
        name=peer.name,
        url=peer.url,
        public_key=new_key,
        role=peer.role,
        description=peer.description,
        ttl=peer.ttl,
    )
    store.put(updated)
    logger.warning(
        "ADMIN KEY ROTATION name=%s (old key fingerprint %s -> new %s)",
        name,
        _fingerprint(peer.public_key),
        _fingerprint(new_key),
    )
    return web.json_response({"ok": True, "name": name, "rotated": True})


def _fingerprint(pem: str) -> str:
    """Short, non-reversible fingerprint for the log — never log a full key."""
    import hashlib

    return hashlib.sha256(pem.encode()).hexdigest()[:12]


async def refresh_peer(request: web.Request) -> web.Response:
    """Refresh last_seen for a peer (prevents TTL expiry)."""
    name = request.match_info["name"]
    sig = request.headers.get("X-Mesh-Signature", "")
    if not sig:
        return web.json_response(
            {"error": "missing X-Mesh-Signature header"}, status=400
        )

    store: SqliteStore = request.app[AppKeyStore]
    peer = store.get(name)
    if not peer:
        return web.json_response({"error": "not found"}, status=404)

    sig_payload = {"name": name, "action": "refresh"}
    if not verify_json(peer.public_key, sig_payload, sig):
        return web.json_response({"error": "invalid signature"}, status=401)

    store.touch(name)
    logger.info("refreshed peer name=%s", name)
    return web.json_response({"ok": True})


async def health(request: web.Request) -> web.Response:
    return web.json_response({"status": "healthy"})


async def metrics(request: web.Request) -> web.Response:
    store: SqliteStore = request.app[AppKeyStore]
    return web.json_response({"registry": store.metrics()})


async def _reaper_task(app: web.Application) -> None:
    store: SqliteStore = app[AppKeyStore]
    interval = float(os.getenv("MESH_REGISTRY_REAPER_INTERVAL", "60"))
    while True:
        await asyncio.sleep(interval)
        try:
            store.reap_expired()
        except sqlite3.Error:
            logger.exception("reaper failed")


async def _reaper_context(app: web.Application):
    """Start the reaper on startup and cancel it on cleanup."""
    task = asyncio.create_task(_reaper_task(app))
    yield
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


@web.middleware
async def admin_token_middleware(request: web.Request, handler):
    if request.path in ("/health", "/metrics"):
        token = request.headers.get("X-Admin-Token", "")
        expected = _admin_token()
        if expected and token != expected:
            return web.json_response({"error": "unauthorized"}, status=401)
    return await handler(request)


@web.middleware
async def allowlist_middleware(request: web.Request, handler):
    """Refuse requests from outside MESH_REGISTRY_ALLOW_CIDRS.

    Placed FIRST in the chain: an unauthorised caller should not reach the
    HTTPS check, the admin-token path, or the rate limiter — or learn anything
    from how those respond.
    """
    peer_ip = _request_peer_ip(request)
    if not _peer_allowed(peer_ip):
        logger.warning("refused request from %s (not in MESH_REGISTRY_ALLOW_CIDRS)", peer_ip)
        return web.json_response({"error": "source address not allowed"}, status=403)
    return await handler(request)


@web.middleware
async def secure_middleware(request: web.Request, handler):
    allow_insecure = os.getenv("MESH_REGISTRY_ALLOW_INSECURE", "").lower() in ("1", "true", "yes")
    behind_proxy = os.getenv("MESH_REGISTRY_BEHIND_PROXY", "").lower() in ("1", "true", "yes")
    if not allow_insecure:
        is_secure = request.secure
        if behind_proxy:
            is_secure = is_secure or request.headers.get("X-Forwarded-Proto") == "https"
        if not is_secure:
            return web.json_response({"error": "https required"}, status=400)
    response = await handler(request)
    hsts_enabled = os.getenv("MESH_REGISTRY_HSTS", "").lower() in ("1", "true", "yes")
    if hsts_enabled and (request.secure or (behind_proxy and request.headers.get("X-Forwarded-Proto") == "https")):
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def _rate_limit_key(request: web.Request) -> str | None:
    behind_proxy = os.getenv("MESH_REGISTRY_BEHIND_PROXY", "").lower() in ("1", "true", "yes")
    if behind_proxy:
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.remote


@web.middleware
async def rate_limit_middleware(request: web.Request, handler):
    raw = os.getenv("MESH_REGISTRY_RATE_LIMIT", "0")
    limit = int(raw) if raw.isdigit() else 0
    if limit > 0 and request.path == "/register":
        key = _rate_limit_key(request)
        if key:
            now = time.time()
            count, window = _rate_limit_state.get(key, (0, 0))
            if now - window > 60:
                count, window = 0, now
            count += 1
            _rate_limit_state[key] = (count, window)
            if count > limit:
                return web.json_response({"error": "rate limited"}, status=429)
    return await handler(request)


def create_app(store_path: str | None = None) -> web.Application:
    store_path = store_path or os.path.expanduser("~/.mesh/registry.sqlite")
    app = web.Application(middlewares=[allowlist_middleware, secure_middleware, admin_token_middleware, rate_limit_middleware])
    app[AppKeyStore] = SqliteStore(Path(store_path))
    app.router.add_post("/register", register)
    app.router.add_get("/peers", list_peers)
    app.router.add_get("/peers/{name}", get_peer)
    app.router.add_post("/peers/{name}/refresh", refresh_peer)
    app.router.add_delete("/peers/{name}", delete_peer)
    app.router.add_post("/peers/{name}/rotate", rotate_peer)
    app.router.add_get("/health", health)
    app.router.add_get("/metrics", metrics)
    app.cleanup_ctx.append(_reaper_context)
    return app
