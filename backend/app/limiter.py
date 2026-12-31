"""In-process fixed-window rate limiter; settings are loaded from SQLite."""
from collections import defaultdict, deque
from time import monotonic

class RateLimiter:
    def __init__(self, limit=30, window_seconds=60):
        self.limit=limit; self.window_seconds=window_seconds; self._buckets=defaultdict(deque)
    def configure(self, limit, window_seconds):
        if (limit,window_seconds)!=(self.limit,self.window_seconds):
            self.limit=limit; self.window_seconds=window_seconds; self._buckets.clear()
    def allow(self,key):
        now=monotonic(); bucket=self._buckets[key]
        while bucket and now-bucket[0]>=self.window_seconds: bucket.popleft()
        if len(bucket)>=self.limit: return False,0
        bucket.append(now); return True,max(0,self.limit-len(bucket))
