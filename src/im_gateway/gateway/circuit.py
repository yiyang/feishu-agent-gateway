"""Circuit breaker and bulkhead isolation for downstream dependencies."""

from __future__ import annotations

import asyncio
import threading
import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Awaitable, Callable

from im_gateway.observability.logging import get_logger

logger = get_logger("gateway.circuit")


class CircuitState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitOpenError(RuntimeError):
    pass


@dataclass
class CircuitBreaker:
    name: str
    failure_threshold: int = 5
    success_threshold: int = 2
    reset_timeout_seconds: float = 30.0
    half_open_max_calls: int = 2
    clock: Callable[[], float] = time.monotonic
    state: CircuitState = CircuitState.CLOSED
    _failures: int = 0
    _successes: int = 0
    _opened_at: float = 0.0
    _half_open_inflight: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def allow(self) -> bool:
        with self._lock:
            if self.state is CircuitState.CLOSED:
                return True
            if self.state is CircuitState.OPEN:
                if self.clock() - self._opened_at >= self.reset_timeout_seconds:
                    self.state = CircuitState.HALF_OPEN
                    self._half_open_inflight = 0
                    self._successes = 0
                    logger.info("circuit_half_open", extra={"circuit": self.name})
                else:
                    return False
            # HALF_OPEN
            if self._half_open_inflight < self.half_open_max_calls:
                self._half_open_inflight += 1
                return True
            return False

    def on_success(self) -> None:
        with self._lock:
            if self.state is CircuitState.HALF_OPEN:
                self._half_open_inflight = max(0, self._half_open_inflight - 1)
                self._successes += 1
                if self._successes >= self.success_threshold:
                    self._reset_closed()
            elif self.state is CircuitState.CLOSED:
                self._failures = 0

    def on_failure(self) -> None:
        with self._lock:
            if self.state is CircuitState.HALF_OPEN:
                self._half_open_inflight = max(0, self._half_open_inflight - 1)
                self._trip_open()
            elif self.state is CircuitState.CLOSED:
                self._failures += 1
                if self._failures >= self.failure_threshold:
                    self._trip_open()

    def _trip_open(self) -> None:
        self.state = CircuitState.OPEN
        self._opened_at = self.clock()
        self._failures = 0
        logger.warning("circuit_open", extra={"circuit": self.name})

    def _reset_closed(self) -> None:
        self.state = CircuitState.CLOSED
        self._failures = 0
        self._successes = 0
        self._half_open_inflight = 0
        logger.info("circuit_closed", extra={"circuit": self.name})

    def reset(self) -> None:
        with self._lock:
            self._reset_closed()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "name": self.name,
                "state": self.state.value,
                "failures": self._failures,
                "successes": self._successes,
                "half_open_inflight": self._half_open_inflight,
            }

    async def call(self, fn: Callable[..., Awaitable[Any]], *args: Any, **kwargs: Any) -> Any:
        if not self.allow():
            raise CircuitOpenError(f"circuit '{self.name}' is OPEN")
        try:
            result = await fn(*args, **kwargs)
        except Exception:
            self.on_failure()
            raise
        self.on_success()
        return result


class Bulkhead:
    """Bounds concurrent in-flight calls to a downstream dependency."""

    def __init__(self, max_concurrent: int, *, acquire_timeout: float = 5.0) -> None:
        if max_concurrent < 1:
            raise ValueError("max_concurrent must be >= 1")
        self._sem = asyncio.Semaphore(max_concurrent)
        self.max_concurrent = max_concurrent
        self.acquire_timeout = acquire_timeout
        self._inflight = 0

    async def run(self, fn: Callable[..., Awaitable[Any]], *args: Any, **kwargs: Any) -> Any:
        try:
            await asyncio.wait_for(self._sem.acquire(), timeout=self.acquire_timeout)
        except TimeoutError as exc:
            raise TimeoutError(f"bulkhead full (limit={self.max_concurrent})") from exc
        self._inflight += 1
        try:
            return await fn(*args, **kwargs)
        finally:
            self._inflight -= 1
            self._sem.release()

    @property
    def inflight(self) -> int:
        return self._inflight
