"""TTL response cache for external threat-intelligence lookups."""

from __future__ import annotations

import threading
import time
from typing import Any


class TTLCache:
    """Thread-safe in-memory TTL cache preventing repeated identical API calls."""

    def __init__(self, default_ttl_seconds: int = 3600, max_entries: int = 1000) -> None:
        self._ttl = max(0, default_ttl_seconds)
        self._max_entries = max(10, max_entries)
        self._lock = threading.Lock()
        self._store: dict[str, tuple[float, Any]] = {}

    def get(self, key: str) -> Any | None:
        if self._ttl == 0:
            return None
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            expires_at, value = entry
            if time.monotonic() > expires_at:
                del self._store[key]
                return None
            return value

    def set(self, key: str, value: Any, *, ttl_seconds: int | None = None) -> None:
        ttl = self._ttl if ttl_seconds is None else max(0, ttl_seconds)
        if ttl == 0:
            return
        with self._lock:
            if len(self._store) >= self._max_entries:
                # Evict oldest entry.
                oldest_key = next(iter(self._store))
                del self._store[oldest_key]
            self._store[key] = (time.monotonic() + ttl, value)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()
