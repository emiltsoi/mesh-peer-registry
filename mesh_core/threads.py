"""Closed-thread anchor registry for mesh terminal replies."""

from __future__ import annotations

import json
import logging
import os
import shutil
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - POSIX-only feature
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover - Windows-only feature
    msvcrt = None  # type: ignore[assignment]

from mesh_core.envelope import validate_envelope_token
from mesh_core.exceptions import EnvelopeError

logger = logging.getLogger(__name__)

# In-memory locked-flag store keyed by resolved registry path.
# Fail-open: missing/corrupt registry disables enforcement without leaking across vaults.
_CACHE: dict[Path, tuple[set[str], int | float | None]] = {}
_WRITE_LOCK = threading.Lock()

_DEFAULT_REGISTRY_NAME = "closed-threads.json"


def _registry_path(vault_path: str | Path | None = None) -> Path:
    env = os.getenv("MESH_CLOSED_THREADS")
    if env:
        return Path(env)
    if vault_path:
        root = Path(vault_path).expanduser().resolve()
    else:
        env = os.getenv("MESH_VAULT_PATH")
        root = Path(env) if env else Path.home() / ".mesh"
    return root / "mesh" / _DEFAULT_REGISTRY_NAME


def _registry_lock_path(path: Path) -> Path:
    return Path(f"{path}.lock")


def _registry_mtime(path: Path) -> int | float | None:
    try:
        st = path.stat()
    except OSError:
        return None
    ns = getattr(st, "st_mtime_ns", None)
    return ns if ns is not None else st.st_mtime


@contextmanager
def _registry_lock(path: Path):
    lock_path = _registry_lock_path(path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o644)
    locked = False
    try:
        with _WRITE_LOCK:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
                locked = True
            elif msvcrt is not None:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                locked = True
            try:
                yield
            finally:
                if locked:
                    if fcntl is not None:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    elif msvcrt is not None:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    finally:
        os.close(fd)


def _hydrate(entries: list[dict], path: Path) -> None:
    locked: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        anchor = entry.get("anchor_task_id")
        if anchor:
            try:
                locked.add(validate_envelope_token(anchor, "anchor"))
            except (EnvelopeError, ValueError) as exc:
                logger.warning(
                    "[mesh] skipping invalid closed-threads anchor %r in %s: %s",
                    anchor,
                    path,
                    exc,
                )
    _CACHE[path.resolve()] = (locked, _registry_mtime(path))


def _read_entries_strict(path: Path) -> tuple[list[dict], bool]:
    """Read registry entries, reporting corrupt state.

    Returns ``(entries, failed)``. ``failed`` is True when the file exists but
    cannot be decoded as a valid UTF-8 JSON list. Transient ``OSError`` read
    errors propagate so callers never treat an I/O failure as corruption and
    overwrite prior anchors.
    """
    if not path.exists():
        return [], False
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return [], True
    if not text.strip():
        return [], False
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return [], True
    if not isinstance(data, list):
        return [], True
    return [entry for entry in data if isinstance(entry, dict)], False


def _read_entries(path: Path) -> list[dict]:
    """Read registry entries; tolerate a missing or corrupt file."""
    entries, _ = _read_entries_strict(path)
    return entries


def _write_entries(entries: list[dict], path: Path) -> None:
    """Atomically write registry entries (tmp file + os.replace + parent fsync)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(
        dir=str(path.parent), prefix="closed-threads-", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(entries, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        # Durability: fsync the parent directory so the rename itself is
        # persisted across power loss, not just the file contents.
        try:
            dir_fd = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:  # pragma: no cover - dir fsync unsupported on this FS
            pass
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _backup_corrupt(path: Path) -> Path | None:
    """Back up a corrupt registry file to ``<path>.corrupt-<ts>``.

    Best-effort: returns the backup path on success, None on failure.
    """
    if not path.exists():
        return None
    backup = Path(f"{path}.corrupt-{time.time()}")
    try:
        shutil.copy2(path, backup)
    except OSError:
        return None
    return backup


def _load(path: Path) -> None:
    if not path.exists():
        _hydrate([], path)
        return
    entries, failed = _read_entries_strict(path)
    if failed:
        logger.warning(
            "[mesh] closed-threads registry UNAVAILABLE — enforcement disabled: %s", path
        )
    _hydrate(entries, path)


def _maybe_reload(path: Path) -> None:
    key = path.resolve()
    entry = _CACHE.get(key)
    if entry is None:
        _load(path)
        return
    mtime = _registry_mtime(path)
    if mtime is None:
        if entry[0]:
            # Registry disappeared; keep in-memory set and log.
            logger.warning(
                "[mesh] closed-threads registry file disappeared; keeping in-memory set"
            )
        return
    _, cached_mtime = entry
    if cached_mtime is not None and mtime == cached_mtime:
        return
    _load(path)


def is_closed(anchor: str, *, vault_path: str | Path | None = None) -> bool:
    """Return True if `anchor` is a closed thread."""
    path = _registry_path(vault_path)
    try:
        with _registry_lock(path):
            _maybe_reload(path)
            entry = _CACHE.get(path.resolve())
            return entry is not None and anchor in entry[0]
    except (PermissionError, OSError) as exc:
        logger.warning(
            "[mesh] closed-threads registry UNAVAILABLE — enforcement disabled: %s (%s)",
            path,
            exc,
        )
        return False


def record(anchor: str, closed_by: str, *, vault_path: str | Path | None = None) -> None:
    """Record a terminal anchor as closed."""
    anchor = validate_envelope_token(anchor, "anchor")
    closed_by = validate_envelope_token(closed_by, "closed_by")
    path = _registry_path(vault_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with _registry_lock(path):
        entries, failed = _read_entries_strict(path)
        if failed:
            backup = _backup_corrupt(path)
            if backup:
                logger.warning(
                    "[mesh] corrupt closed-threads registry %s backed up to %s",
                    path,
                    backup,
                )
            else:
                logger.warning(
                    "[mesh] failed to back up corrupt closed-threads registry %s", path
                )

        if anchor not in {e.get("anchor_task_id") for e in entries if isinstance(e, dict)}:
            entries.append(
                {
                    "anchor_task_id": anchor,
                    "closed_at": time.time(),
                    "closed_by": closed_by,
                }
            )
            _write_entries(entries, path)

        _hydrate(entries, path)

    logger.info("[mesh] thread closed %s (closed_by=%s)", anchor, closed_by)


def load(*, vault_path: str | Path | None = None) -> list[dict]:
    """Load registry entries from disk."""
    path = _registry_path(vault_path)
    with _registry_lock(path):
        entries = _read_entries(path)
        _hydrate(entries, path)
        return entries


def list_closed(*, vault_path: str | Path | None = None) -> list[str]:
    path = _registry_path(vault_path)
    with _registry_lock(path):
        _maybe_reload(path)
        entry = _CACHE.get(path.resolve())
        return sorted(entry[0]) if entry is not None else []


def clear(*, vault_path: str | Path | None = None) -> None:
    path = _registry_path(vault_path)
    with _registry_lock(path):
        if path.exists():
            try:
                path.unlink()
            except OSError:
                pass
        _CACHE.pop(path.resolve(), None)
