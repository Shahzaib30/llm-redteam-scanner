"""Request pacing, so a scan does not turn into a load test."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager


class BudgetExceeded(Exception):
    pass


class RateLimiter:
    """Spaces requests evenly, caps how many run at once and caps the total."""

    def __init__(self, per_minute: int, concurrency: int, max_requests: int | None = None) -> None:
        self._interval = 60 / per_minute
        self._slots = asyncio.Semaphore(concurrency)
        self._max = max_requests
        self._next = 0.0
        self.sent = 0

    @asynccontextmanager
    async def slot(self) -> AsyncIterator[None]:
        async with self._slots:
            if self._max is not None and self.sent >= self._max:
                raise BudgetExceeded(f"request budget of {self._max} used up (limits.max_requests)")
            self.sent += 1
            now = time.monotonic()
            start = max(now, self._next)
            self._next = start + self._interval
            await asyncio.sleep(start - now)
            yield
