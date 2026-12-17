"""Per-source sliding-window limiter for *recording* hits.

Over-limit requests still get a normal response (so the beacon behaves identically to
every client) but are not stored. This keeps one noisy client from dominating the
dataset. State is per process: with N workers the effective limit is N x the setting.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

WINDOW_SECONDS = 60.0


class SlidingWindowLimiter:
    def __init__(
        self,
        limit: int,
        *,
        max_keys: int = 50_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.limit = limit
        self.max_keys = max_keys
        self._clock = clock
        self._events: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()
        self.dropped = 0

    def allow(self, key: str) -> bool:
        now = self._clock()
        cutoff = now - WINDOW_SECONDS
        with self._lock:
            q = self._events.get(key)
            if q is None:
                q = deque[float]()
                self._events[key] = q
                if len(self._events) > self.max_keys:  # bound memory: evict least recent
                    self._events.popitem(last=False)
            else:
                self._events.move_to_end(key)
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.limit:
                self.dropped += 1
                return False
            q.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._events.clear()
            self.dropped = 0
