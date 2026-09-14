from __future__ import annotations

import asyncio
import time
from collections import defaultdict, deque
from typing import Deque


class RateLimiter:
    """Sliding-window rate limiter keyed by client IP and route."""

    def __init__(
        self,
        *,
        global_limit: tuple[int, int],
        route_limits: dict[str, tuple[int, int]] | None = None,
    ) -> None:
        self.global_limit = global_limit
        self.route_limits = route_limits or {}
        self._events: dict[tuple[str, str], Deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    async def check(self, ip_address: str, path: str) -> tuple[bool, int]:
        """Return whether a request is allowed and the retry-after value."""

        route_limit = self.route_limits.get(path)
        limits = [("*", self.global_limit)]
        if route_limit is not None:
            limits.append((path, route_limit))

        async with self._lock:
            retry_after = 0
            now = time.monotonic()
            for scope, (max_requests, window_seconds) in limits:
                key = (ip_address, scope)
                bucket = self._events[key]
                while bucket and now - bucket[0] >= window_seconds:
                    bucket.popleft()
                if len(bucket) >= max_requests:
                    retry_after = max(
                        retry_after,
                        max(1, int(window_seconds - (now - bucket[0]))),
                    )
                    return False, retry_after

            for scope, _limit in limits:
                self._events[(ip_address, scope)].append(now)

        return True, retry_after
