from collections import defaultdict, deque
import math
from threading import Lock
import time


class RateLimiter:
    def __init__(self, max_requests: int = 10, window_seconds: int = 60) -> None:
        if max_requests <= 0 or window_seconds <= 0:
            raise ValueError("max_requests and window_seconds must be positive")
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._requests: defaultdict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check(self, key: str) -> tuple[bool, int]:
        with self._lock:
            now = time.monotonic()
            cutoff = now - self.window_seconds
            timestamps = self._requests[key]

            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()

            if len(timestamps) < self.max_requests:
                timestamps.append(now)
                return True, 0

            oldest = timestamps[0]
            retry_after = max(1, math.ceil(self.window_seconds - (now - oldest)))
            return False, retry_after

    def reset(self) -> None:
        with self._lock:
            self._requests.clear()
