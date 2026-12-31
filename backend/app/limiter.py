"""Simple in-memory fixed-window rate limiter for local demonstration."""
from collections import defaultdict
from time import monotonic

class RateLimiter:
    def __init__(self, limit: int = 30, window_seconds: int = 60):
        self.limit = limit
        self.window_seconds = window_seconds
        self._buckets = defaultdict(list)

    def allow(self, key: str) -> tuple[bool, int]:
        now = monotonic()
        recent = [t for t in self._buckets[key] if now - t < self.window_seconds]
        if len(recent) >= self.limit:
            self._buckets[key] = recent
            return False, 0
        recent.append(now)
        self._buckets[key] = recent
        return True, max(0, self.limit - len(recent))
