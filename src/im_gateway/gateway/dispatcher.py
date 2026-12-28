"""Async event dispatcher with idempotency, priority, retry and dead-letter."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from im_gateway.domain.enums import EventPriority
from im_gateway.domain.events import EventEnvelope
from im_gateway.gateway.router import Router
from im_gateway.observability.logging import get_logger
from im_gateway.observability.metrics import metrics
from im_gateway.observability.tracing import TraceContext
from im_gateway.storage.base import Repository

logger = get_logger("gateway.dispatcher")

Handler = Callable[[EventEnvelope], Awaitable[None]]


@dataclass(order=True)
class _QueuedEvent:
    priority: int
    seq: int
    event: EventEnvelope = NotImplemented  # type: ignore[assignment]


class EventDispatcher:
    """Single-consumer priority dispatcher backed by the repository for dedup."""

    def __init__(
        self,
        *,
        repo: Repository,
        router: Router,
        handlers: dict[str, Handler],
        max_retries: int = 3,
        dedup_ttl_hours: int = 24,
    ) -> None:
        self._repo = repo
        self._router = router
        self._handlers = handlers
        self._max_retries = max_retries
        self._dedup_ttl = dedup_ttl_hours
        self._queue: asyncio.PriorityQueue[_QueuedEvent] = asyncio.PriorityQueue()
        self._seq = 0
        self._worker: asyncio.Task[None] | None = None
        self._dead_letters: list[EventEnvelope] = []

    def start(self) -> None:
        if self._worker is None:
            self._worker = asyncio.create_task(self._run(), name="event-dispatcher")

    async def stop(self) -> None:
        if self._worker is not None:
            self._worker.cancel()
            await asyncio.gather(self._worker, return_exceptions=True)
            self._worker = None

    async def submit(self, event: EventEnvelope) -> bool:
        """Idempotent submission. Return False on duplicate."""
        if not event.event_id:
            return False
        if not self._repo.claim_event(event.event_id, ttl_hours=self._dedup_ttl):
            metrics.counter("gateway.duplicate_events").inc(event.channel.value)
            logger.info("duplicate_event", extra={"event_id": event.event_id})
            return False
        self._seq += 1
        await self._queue.put(_QueuedEvent(-int(event.priority), self._seq, event))
        metrics.counter("gateway.accepted_events").inc(event.channel.value)
        return True

    async def _run(self) -> None:
        while True:
            item = await self._queue.get()
            try:
                await self._dispatch(item.event)
            finally:
                self._queue.task_done()

    async def _dispatch(self, event: EventEnvelope) -> None:
        route = self._router.resolve(event)
        if route is None:
            logger.info("no_route", extra={"event_id": event.event_id})
            return
        handler = self._handlers.get(route.handler)
        if handler is None:
            logger.error("unknown_handler", extra={"handler": route.handler})
            return
        with TraceContext(event.trace_id or None):
            for attempt in range(self._max_retries + 1):
                try:
                    with metrics.timed("gateway.handle"):
                        await handler(event)
                    metrics.counter("gateway.handled").inc(route.handler)
                    return
                except Exception as exc:
                    metrics.counter("gateway.retries").inc(route.handler)
                    logger.warning(
                        "handler_failed",
                        extra={"handler": route.handler, "attempt": attempt + 1, "error": str(exc)},
                    )
                    if attempt < self._max_retries:
                        await asyncio.sleep(0.3 * (2**attempt))
                    else:
                        self._dead_letters.append(event)
                        metrics.counter("gateway.dead_letters").inc(route.handler)
                        self._repo.append_audit(
                            "event.dead_letter",
                            actor=event.sender_id,
                            detail=f"event={event.event_id} handler={route.handler}",
                            trace_id=event.trace_id,
                        )
                        logger.error("event_dead_lettered", extra={"event_id": event.event_id})

    @property
    def dead_letters(self) -> list[EventEnvelope]:
        return list(self._dead_letters)
