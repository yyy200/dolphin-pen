"""Outbound request rate limiting.

Provides a token-bucket :class:`RateLimiter` plus a context-local mechanism
for wiring it into every ``httpx.AsyncClient`` without threading the limiter
through every scanner/exploit method signature.

The orchestrator calls :func:`set_active_rate_limiter` once per scan; modules
build their clients with ``event_hooks=request_event_hooks()`` so that each
outbound request first awaits a token from whichever limiter is active in the
current async context.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from typing import Any

import structlog

__all__ = [
    "RateLimiter",
    "set_active_rate_limiter",
    "current_rate_limiter",
    "request_event_hooks",
]

log = structlog.get_logger(__name__)


class RateLimiter:
    """Token-bucket rate limiter for outbound requests.

    Tokens replenish at ``rate`` per second up to a maximum bucket size of
    ``rate``.  Callers :meth:`acquire` one token at a time; when the bucket is
    empty the coroutine sleeps until the next token is available.

    Timing uses :func:`time.monotonic` (not the event-loop clock) so the
    limiter can be constructed outside of a running event loop.

    Args:
        rate: Maximum requests per second (and maximum bucket size).  Values
            below ``1`` are clamped to ``1``.
    """

    def __init__(self, rate: int = 10) -> None:
        """Initialise the bucket full, at *rate* tokens/second."""
        self._rate: float = float(max(1, rate))
        self._tokens: float = self._rate
        self._last_refill: float = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        """Wait until a token is available and consume it.

        Refills the bucket from elapsed wall-clock time before each check.  If
        no token is currently available, sleeps for the fractional number of
        seconds needed to generate the next one.  The internal lock is held for
        the whole operation so the configured rate is enforced globally across
        concurrent callers.
        """
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_refill
            self._tokens = min(self._rate, self._tokens + elapsed * self._rate)
            self._last_refill = now

            if self._tokens < 1.0:
                wait_time = (1.0 - self._tokens) / self._rate
                await asyncio.sleep(wait_time)
                self._tokens = 0.0
                # Account for the time spent sleeping so it is not also counted
                # as refill on the next acquire (otherwise the effective rate
                # would run faster than configured under sustained load).
                self._last_refill = time.monotonic()
            else:
                self._tokens -= 1.0


# ---------------------------------------------------------------------------
# Context-local wiring
# ---------------------------------------------------------------------------

_active_limiter: ContextVar[RateLimiter | None] = ContextVar(
    "dolphin_pen_active_rate_limiter", default=None
)


def set_active_rate_limiter(limiter: RateLimiter | None) -> None:
    """Install *limiter* as the limiter for the current async context.

    Tasks spawned afterwards (e.g. via :func:`asyncio.gather`) inherit a copy
    of the context and therefore observe the same limiter.

    Args:
        limiter: The limiter to activate, or ``None`` to disable throttling.
    """
    _active_limiter.set(limiter)


def current_rate_limiter() -> RateLimiter | None:
    """Return the limiter active in the current context, if any."""
    return _active_limiter.get()


def request_event_hooks() -> dict[str, list[Callable[[Any], Awaitable[None]]]]:
    """Return ``httpx`` ``event_hooks`` that throttle each outbound request.

    Intended for ``httpx.AsyncClient(event_hooks=request_event_hooks(), ...)``.
    When no limiter is active the returned mapping is empty, so client creation
    is unaffected outside of an orchestrated scan (e.g. in unit tests).
    """

    async def _throttle(_request: Any) -> None:
        limiter = _active_limiter.get()
        if limiter is not None:
            await limiter.acquire()

    return {"request": [_throttle]}
