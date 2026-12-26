"""Descriptor-leak guard for the registry store (zero, 2026-11-08).

The live registry died with `OSError [Errno 24] Too many open files` in aiohttp's accept loop
after ~17 days: 249 handles on registry.sqlite against a 256 soft limit. Cause: `with
sqlite3.connect(...) as conn:` commits on exit but does NOT close, and store.py wraps every query
that way. The failure is invisible from outside — the port stays bound, the process stays alive,
connections are just reset — so the guard counts DESCRIPTORS rather than checking behaviour.
Behaviour was always correct; the resource was leaking.
"""
from __future__ import annotations

import os
import sys

from mesh_peer_registry.store import SqliteStore


def _open_fds() -> int:
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.GetProcessHandleCount.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.GetProcessHandleCount.restype = wintypes.BOOL
        count = wintypes.DWORD(0)
        if not kernel32.GetProcessHandleCount(
            kernel32.GetCurrentProcess(), ctypes.byref(count)
        ):
            return -1
        return int(count.value)
    for d in ("/proc/self/fd", "/dev/fd"):
        if os.path.isdir(d):
            return len(os.listdir(d))
    return -1


def test_repeated_operations_do_not_leak_descriptors(tmp_path):
    store = SqliteStore(tmp_path / "registry.sqlite")

    store.count()                      # warm: first call builds the schema
    before = _open_fds()
    assert before > 0, "cannot count descriptors on this platform"

    for _ in range(50):
        store.count()

    leaked = _open_fds() - before
    assert leaked < 5, (
        f"leaked {leaked} descriptors over 50 store calls — the connection context manager is not "
        "closing them; this is the defect that killed the live registry"
    )
