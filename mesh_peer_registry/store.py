"""Persistence layer for the mesh peer registry."""
from __future__ import annotations

import operator
import sqlite3
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .models import PeerInfo


class _ClosingConnection(sqlite3.Connection):
    """sqlite3.Connection whose ``with`` block also CLOSES the handle.

    The stdlib connection's ``__exit__`` commits or rolls back but leaves the descriptor open, so
    every ``with self._conn() as conn:`` in this module leaked one file descriptor per call.

    Measured on the live registry 2026-11-08: 39 new ``registry.sqlite`` handles across 40
    ``/peers`` requests, and 249 accumulated handles against a 256 soft limit after ~17 days —
    which is what killed the service. The failure is not a crash: ``accept()`` raises
    ``OSError [Errno 24] Too many open files`` in the aiohttp loop, so the port stays bound, the
    process stays alive, and every connection is reset. A health check sees "down"; ``lsof`` sees
    a live process holding the port. Nothing looks like a leak until you count the descriptors.
    """

    def __exit__(self, exc_type, exc, tb):  # type: ignore[override]
        try:
            return super().__exit__(exc_type, exc, tb)
        finally:
            self.close()


class SqliteStore:
    """SQLite-backed storage for peer records with TTL support."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _conn(self, *, isolation_level: str | None = "") -> sqlite3.Connection:
        # factory=: see _ClosingConnection — the default connection leaks one fd per `with` block.
        conn = sqlite3.connect(
            str(self.path),
            timeout=5,
            isolation_level=isolation_level,
            factory=_ClosingConnection,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_db(self) -> None:
        with self._conn() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS peers (
                    name TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    public_key TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'agent',
                    description TEXT NOT NULL DEFAULT '',
                    ttl INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL DEFAULT 0,
                    last_seen REAL NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_peers_role ON peers(role)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_peers_last_seen ON peers(last_seen)"
            )

    @staticmethod
    def _row_to_peer(row: sqlite3.Row) -> PeerInfo:
        return PeerInfo(
            name=row["name"],
            url=row["url"],
            public_key=row["public_key"],
            role=row["role"],
            description=row["description"],
            ttl=row["ttl"],
            created_at=row["created_at"],
            last_seen=row["last_seen"],
        )

    def get(self, name: str) -> PeerInfo | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM peers WHERE name = ?", (name,)
            ).fetchone()
        return self._row_to_peer(row) if row else None

    def list(
        self,
        role: str | None = None,
        limit: int = 0,
        offset: int = 0,
    ) -> list[PeerInfo]:
        query = "SELECT * FROM peers"
        params: list[Any] = []
        if role:
            query += " WHERE role = ?"
            params.append(role)
        query += " ORDER BY name"
        if limit > 0:
            query += " LIMIT ? OFFSET ?"
            params.extend([limit, offset])
        with self._conn() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_peer(r) for r in rows]

    def count(self, role: str | None = None) -> int:
        query = "SELECT COUNT(*) FROM peers"
        params: list[Any] = []
        if role:
            query += " WHERE role = ?"
            params.append(role)
        with self._conn() as conn:
            row = conn.execute(query, params).fetchone()
        return row[0] if row else 0

    def put(self, peer: PeerInfo) -> None:
        now = time.time()
        if not peer.created_at:
            peer.created_at = now
        if not peer.last_seen:
            peer.last_seen = now
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO peers (name, url, public_key, role, description, ttl, created_at, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    url=excluded.url,
                    public_key=excluded.public_key,
                    role=excluded.role,
                    description=excluded.description,
                    ttl=excluded.ttl,
                    last_seen=excluded.last_seen
                """,
                (
                    peer.name,
                    peer.url,
                    peer.public_key,
                    peer.role,
                    peer.description,
                    peer.ttl,
                    peer.created_at,
                    peer.last_seen,
                ),
            )

    def put_pinned(
        self,
        peer: PeerInfo,
        *,
        expected_public_key: str | None = None,
        allow_key_change: bool = False,
        key_eq: Callable[[str, str], bool] = operator.eq,
    ) -> tuple[bool, PeerInfo | None]:
        """Atomically insert or update a peer without TOCTOU key-pinning races.

        Runs inside a ``BEGIN IMMEDIATE`` write transaction so concurrent
        registrations across connections/processes are serialized by SQLite.
        Returns ``(True, peer)`` when written, or ``(False, existing)`` when
        refused because the stored public key does not permit the write.
        """
        now = time.time()
        if not peer.created_at:
            peer.created_at = now
        if not peer.last_seen:
            peer.last_seen = now
        conn = self._conn(isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM peers WHERE name = ?", (peer.name,)
            ).fetchone()
            existing = self._row_to_peer(row) if row else None
            if existing is not None:
                if allow_key_change:
                    if expected_public_key is not None and not key_eq(
                        existing.public_key, expected_public_key
                    ):
                        conn.execute("ROLLBACK")
                        return False, existing
                elif not key_eq(existing.public_key, peer.public_key):
                    conn.execute("ROLLBACK")
                    return False, existing
            conn.execute(
                """
                INSERT INTO peers (name, url, public_key, role, description, ttl, created_at, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    url=excluded.url,
                    public_key=excluded.public_key,
                    role=excluded.role,
                    description=excluded.description,
                    ttl=excluded.ttl,
                    last_seen=excluded.last_seen
                """,
                (
                    peer.name,
                    peer.url,
                    peer.public_key,
                    peer.role,
                    peer.description,
                    peer.ttl,
                    peer.created_at,
                    peer.last_seen,
                ),
            )
            conn.execute("COMMIT")
            return True, peer
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def touch(self, name: str) -> bool:
        now = time.time()
        with self._conn() as conn:
            cur = conn.execute(
                "UPDATE peers SET last_seen = ? WHERE name = ?",
                (now, name),
            )
            return cur.rowcount > 0

    def delete(self, name: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM peers WHERE name = ?", (name,))
            return cur.rowcount > 0

    def reap_expired(self) -> int:
        now = time.time()
        with self._conn() as conn:
            cur = conn.execute(
                "DELETE FROM peers WHERE ttl > 0 AND last_seen + ttl < ?",
                (now,),
            )
            return cur.rowcount

    def metrics(self) -> dict:
        now = time.time()
        with self._conn() as conn:
            total = conn.execute("SELECT COUNT(*) FROM peers").fetchone()[0]
            expired = conn.execute(
                "SELECT COUNT(*) FROM peers WHERE ttl > 0 AND last_seen + ttl < ?",
                (now,),
            ).fetchone()[0]
            roles = conn.execute(
                "SELECT role, COUNT(*) FROM peers GROUP BY role"
            ).fetchall()
        return {
            "total": total,
            "expired": expired,
            "roles": {r[0]: r[1] for r in roles},
        }


# Backwards compatibility for existing imports/tests.
FileStore = SqliteStore
