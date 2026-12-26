"""Inbound mesh message replay window."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass


@dataclass
class ReplayWindow:
    """TTL + capped in-memory replay window for seen message IDs."""

    ttl: float = 300.0
    max_size: int = 10000

    def __post_init__(self) -> None:
        self._seen: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def _expire_locked(self, now: float) -> None:
        while self._seen:
            _, oldest_ts = next(iter(self._seen.items()))
            if now - oldest_ts > self.ttl:
                self._seen.popitem(last=False)
            else:
                break
        limit = max(0, self.max_size)
        while len(self._seen) > limit:
            self._seen.popitem(last=False)

    def _record_locked(self, msg_id: str, now: float) -> None:
        if self.max_size <= 0:
            self._seen.clear()
            return
        self._seen[msg_id] = now
        self._seen.move_to_end(msg_id)
        while len(self._seen) > self.max_size:
            self._seen.popitem(last=False)

    def has(self, msg_id: str) -> bool:
        """Return True if the message id has been seen within the replay window."""
        if not msg_id:
            return False
        with self._lock:
            self._expire_locked(time.monotonic())
            return msg_id in self._seen

    def add(self, msg_id: str) -> None:
        """Record a message id in the replay window."""
        if not msg_id:
            return
        with self._lock:
            now = time.monotonic()
            self._expire_locked(now)
            self._record_locked(msg_id, now)

    def check_and_add(self, msg_id: str) -> bool:
        """Atomically check for replay and record msg_id if new.

        Returns True if msg_id was already seen (replay), False if newly recorded.
        """
        if not msg_id:
            return False
        with self._lock:
            now = time.monotonic()
            self._expire_locked(now)
            if msg_id in self._seen:
                return True
            self._record_locked(msg_id, now)
            return False

    def discard(self, msg_id: str) -> None:
        """Un-record a message id — used when an accepted delivery could not
        actually be handed onward (e.g. wake enqueue failed), so the sender's
        retry is verified fresh instead of being swallowed as a duplicate."""
        with self._lock:
            self._seen.pop(msg_id, None)

    def clear(self) -> None:
        """Clear the replay window."""
        with self._lock:
            self._seen.clear()
