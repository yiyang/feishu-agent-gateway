"""Persistent event worker pool with per-chat serialization and DLQ handoff.

Unlike an in-memory asyncio.Queue, jobs live in SQLite ``event_queue`` with a
lease. If the process crashes mid-handler, another worker (or the restarted
process) recovers expired leases and re-runs the event — no lost messages.
"""

from __future__ import annotations

import asyncio
import os
import socket
import time
from collections.abc import Awaitable, Callable
from typing import Any

from im_gateway.domain.events import EventEnvelope
from im_gateway.gateway.circuit import CircuitBreaker
from im_gateway.observability.logging import get_logger
from im_gateway.observability.metrics import metrics
from im_gateway.observability.tracing import TraceContext
from im_gateway.storage.repositories import ArchiveRepository, QueueRepository

logger = get_logger("gateway.worker")

Handler = Callable[[EventEnvelope], Awaitable[None]]


class PersistentWorkerPool:
    def __init__(
        self,
        *,
        queue_repo: QueueRepository,
        handlers: dict[str, Handler],
        archive_repo: ArchiveRepository | None = None,
        worker_count: int = 4,
        per_chat_serial: bool = True,
        lease_seconds: float = 120.0,
        poll_interval: float = 0.2,
        backoff_base_seconds: float = 1.0,
        max_queue_depth: int = 50_000,
        circuit_breaker: CircuitBreaker | None = None,
    ) -> None:
        self.queue_repo = queue_repo
        self.handlers = handlers
        self.archive_repo = archive_repo
        self.worker_count = max(1, worker_count)
        self.per_chat_serial = per_chat_serial
        self.lease_seconds = lease_seconds
        self.poll_interval = poll_interval
        self.backoff_base_seconds = backoff_base_seconds
        self.max_queue_depth = max_queue_depth
        self.circuit_breaker = circuit_breaker

        self.worker_id = f"{socket.gethostname()}:{os.getpid()}:{id(self) % 10000}"
        self._tasks: list[asyncio.Task[None]] = []
        self._inflight_tasks: set[asyncio.Task[None]] = set()
        self._stopping = asyncio.Event()
        self._paused = False
        self._semaphore = asyncio.Semaphore(self.worker_count)
        self._chat_locks: dict[str, asyncio.Lock] = {}
        self._chat_locks_guard = asyncio.Lock()
        self._active_chats: dict[str, int] = {}

    async def start(self) -> None:
        if self._tasks:
            return
        self._stopping.clear()
        recovered = self.queue_repo.recover_expired_leases()
        if recovered:
            logger.warning("recovered_expired_leases", extra={"count": recovered})
        for i in range(self.worker_count):
            self._tasks.append(asyncio.create_task(self._worker_loop(i), name=f"gw-worker-{i}"))
        self._tasks.append(asyncio.create_task(self._maintenance_loop(), name="gw-maintenance"))
        logger.info("worker_pool_started", extra={"workers": self.worker_count})

    async def stop(self, *, drain_timeout: float = 15.0) -> None:
        self._stopping.set()
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        if self._inflight_tasks and drain_timeout > 0:
            _, pending = await asyncio.wait(list(self._inflight_tasks), timeout=drain_timeout)
            for p in pending:
                p.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
        self._inflight_tasks.clear()
        logger.info("worker_pool_stopped")

    async def submit(
        self,
        event: EventEnvelope,
        *,
        handler: str = "agent",
        max_attempts: int | None = None,
        delay_seconds: float = 0.0,
        dedup: bool = True,
    ) -> bool:
        depth = self.queue_repo.stats()
        if depth.get("pending", 0) >= self.max_queue_depth:
            metrics.counter("gateway.backpressure_rejections").inc(event.channel.value)
            raise RuntimeError("event queue backpressure limit reached")
        ok = self.queue_repo.enqueue(
            event,
            handler=handler,
            max_attempts=max_attempts if max_attempts is not None else 4,
            delay_seconds=delay_seconds,
            record_dedup=dedup,
        )
        if ok:
            metrics.counter("gateway.enqueued").inc(event.channel.value)
        else:
            metrics.counter("gateway.duplicate_events").inc(event.channel.value)
        return ok

    @property
    def paused(self) -> bool:
        return self._paused

    def pause(self) -> None:
        self._paused = True

    def resume(self) -> None:
        self._paused = False

    async def _worker_loop(self, idx: int) -> None:
        while not self._stopping.is_set():
            try:
                if self._paused:
                    await asyncio.sleep(self.poll_interval)
                    continue
                claimed = await asyncio.to_thread(
                    self.queue_repo.claim,
                    worker_id=f"{self.worker_id}.{idx}",
                    batch_size=1,
                    lease_seconds=self.lease_seconds,
                    per_chat_serial=self.per_chat_serial,
                )
                if not claimed:
                    try:
                        await asyncio.wait_for(self._stopping.wait(), timeout=self.poll_interval)
                    except TimeoutError:
                        pass
                    continue
                item = claimed[0]
                task = asyncio.create_task(self._process_item(item))
                self._inflight_tasks.add(task)
                task.add_done_callback(self._inflight_tasks.discard)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.error("worker_loop_error", extra={"error": str(exc)})
                await asyncio.sleep(1.0)
        # Drain remaining tracked tasks is handled by asyncio cancellation cleanup

    async def _get_chat_lock(self, key: str) -> asyncio.Lock:
        async with self._chat_locks_guard:
            if key not in self._chat_locks:
                self._chat_locks[key] = asyncio.Lock()
            return self._chat_locks[key]

    async def _process_item(self, item: dict[str, Any]) -> None:
        queue_id = int(item["id"])
        event = EventEnvelope.model_validate_json(item["payload"])
        chat_key = f"{event.channel.value}:{event.chat_id}"

        async with self._semaphore:
            lock = await self._get_chat_lock(chat_key)
            async with lock:
                handler = self.handlers.get(item["handler"])
                start = time.perf_counter()
                with TraceContext(event.trace_id or None):
                    try:
                        if handler is None:
                            raise RuntimeError(f"unknown handler '{item['handler']}'")
                        if self.archive_repo:
                            self.archive_repo.record(
                                message_id=event.message_id or event.event_id,
                                channel=event.channel.value,
                                chat_id=event.chat_id,
                                sender_id=event.sender_id,
                                direction="inbound",
                                msg_type=event.message_type.value,
                                content=event.text,
                                trace_id=event.trace_id,
                            )
                        if self.circuit_breaker is not None:
                            await self.circuit_breaker.call(handler, event)
                        else:
                            await handler(event)
                    except Exception as exc:
                        if self.circuit_breaker is not None:
                            # CircuitBreaker.call already recorded failure via on_failure
                            pass
                        await self._handle_failure(item, event, str(exc))
                        return

                self.queue_repo.ack(queue_id)
                metrics.counter("gateway.handled").inc(item["handler"])
                metrics.histogram("gateway.handle_seconds").observe(time.perf_counter() - start)

    async def _handle_failure(self, item: dict[str, Any], event: EventEnvelope, error: str) -> None:
        max_attempts = int(item["max_attempts"])
        attempts = int(item["attempts"])
        if attempts >= max_attempts:
            await asyncio.to_thread(self.queue_repo.move_to_dlq, int(item["id"]), error)
            metrics.counter("gateway.dead_letters").inc(item["handler"])
            logger.error("event_dead_lettered", extra={"event_id": event.event_id, "error": error[:200]})
            return
        delay = min(60.0, self.backoff_base_seconds * (2 ** (attempts - 1)))
        await asyncio.to_thread(
            self.queue_repo.release_to_pending,
            int(item["id"]),
            retry_delay_seconds=delay,
            error=error,
        )
        metrics.counter("gateway.retries").inc(item["handler"])
        logger.warning("event_retry_scheduled", extra={"event_id": event.event_id, "attempt": attempts, "delay": delay})

    async def _maintenance_loop(self) -> None:
        while not self._stopping.is_set():
            try:
                await asyncio.sleep(10.0)
                await asyncio.to_thread(self.queue_repo.recover_expired_leases)
                await asyncio.to_thread(self.queue_repo.cleanup_done, _hours_ago(24))
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.error("maintenance_error", extra={"error": str(exc)})

    def stats(self) -> dict[str, Any]:
        base = self.queue_repo.stats()
        base.update({
            "workers": self.worker_count,
            "tracked_tasks": len(self._tasks),
            "paused": self._paused,
            "circuit": self.circuit_breaker.snapshot() if self.circuit_breaker else None,
        })
        return base


def _hours_ago(hours: int):
    from datetime import UTC, datetime, timedelta

    return datetime.now(UTC) - timedelta(hours=hours)
