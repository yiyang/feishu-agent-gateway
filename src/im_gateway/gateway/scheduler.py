"""Background scheduler: due reminders delivery, retention purges, hook ticks."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Awaitable, Callable

from im_gateway.domain.events import OutboundMessage
from im_gateway.im.registry import AdapterRegistry
from im_gateway.observability.logging import get_logger
from im_gateway.plugins.hooks import HookBus
from im_gateway.storage.repositories import (
    ArchiveRepository,
    ComplianceRepository,
    ReminderRepository,
    TraceRepository,
    UsageRepository,
)
from im_gateway.storage.repositories import QueueRepository

logger = get_logger("gateway.scheduler")

SendFn = Callable[[OutboundMessage], Awaitable[bool]]


class BackgroundScheduler:
    """Runs periodic tasks in the event loop with graceful shutdown."""

    def __init__(
        self,
        *,
        reminder_repo: ReminderRepository,
        adapter_registry: AdapterRegistry | None = None,
        send_override: SendFn | None = None,
        queue_repo: QueueRepository | None = None,
        archive_repo: ArchiveRepository | None = None,
        usage_repo: UsageRepository | None = None,
        trace_repo: TraceRepository | None = None,
        compliance_repo: ComplianceRepository | None = None,
        hook_bus: HookBus | None = None,
        tick_seconds: float = 5.0,
        retention_days_messages: int = 90,
        retention_days_traces: int = 7,
        cron_runner: object | None = None,
        approval_service: object | None = None,
    ) -> None:
        self.reminder_repo = reminder_repo
        self.adapters = adapter_registry
        self.send_override = send_override
        self.queue_repo = queue_repo
        self.archive_repo = archive_repo
        self.usage_repo = usage_repo
        self.trace_repo = trace_repo
        self.compliance_repo = compliance_repo
        self.hook_bus = hook_bus
        self.cron_runner = cron_runner
        self.approval_service = approval_service
        self.tick_seconds = tick_seconds
        self.retention_days_messages = retention_days_messages
        self.retention_days_traces = retention_days_traces
        self._task: asyncio.Task[None] | None = None
        self._stopping = asyncio.Event()
        self._last_maintenance = 0.0

    async def start(self) -> None:
        if self._task is None:
            self._stopping.clear()
            self._task = asyncio.create_task(self._loop(), name="background-scheduler")

    async def stop(self) -> None:
        self._stopping.set()
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

    async def tick_once(self) -> dict[str, int]:
        """Run one reminder + maintenance pass synchronously (useful for tests/admin)."""
        stats = {"reminders_fired": 0, "reminders_failed": 0, "cron_executed": 0, "approvals_expired": 0}
        due = await asyncio.to_thread(self.reminder_repo.due)
        for item in due:
            ok = await self._deliver_reminder(item)
            await asyncio.to_thread(self.reminder_repo.complete, item["id"], success=ok)
            if ok:
                stats["reminders_fired"] += 1
            else:
                stats["reminders_failed"] += 1

        now_ts = datetime.now(UTC).timestamp()
        if now_ts - self._last_maintenance >= 60.0:
            self._last_maintenance = now_ts
            await self._run_retention()
        if self.cron_runner is not None:
            try:
                cr = await self.cron_runner.tick()  # type: ignore[attr-defined]
                stats["cron_executed"] = int(cr.get("executed", 0))
            except Exception as exc:
                logger.warning("cron_tick_failed", extra={"error": str(exc)})
        if self.approval_service is not None:
            try:
                expired = self.approval_service.expire_due()  # type: ignore[attr-defined]
                stats["approvals_expired"] = len(expired)
            except Exception as exc:
                logger.warning("approval_expire_failed", extra={"error": str(exc)})
        if self.hook_bus is not None:
            await self.hook_bus.run("on_schedule", {"ts": now_ts})
        return stats

    async def _deliver_reminder(self, item: dict) -> bool:
        msg = OutboundMessage(
            message_id=f"rem-{item['id']}-{int(datetime.now(UTC).timestamp())}",
            channel=item["channel"],  # type: ignore[arg-type]
            chat_id=item["chat_id"],
            target_id=item["target_id"],
            content=f"⏰ **提醒**：{item['text']}",
            format="markdown",
        )
        try:
            if self.send_override is not None:
                return await self.send_override(msg)
            if self.adapters is not None:
                adapter = self.adapters.get(item["channel"])
                if adapter is not None:
                    return await adapter.send(msg)
            return False
        except Exception as exc:
            logger.error("reminder_delivery_failed", extra={"id": item["id"], "error": str(exc)})
            return False

    async def _run_retention(self) -> None:
        now = datetime.now(UTC)
        if self.archive_repo is not None and self.retention_days_messages > 0:
            await asyncio.to_thread(
                self.archive_repo.delete_before,
                now - timedelta(days=self.retention_days_messages),
            )
        if self.trace_repo is not None and self.retention_days_traces > 0:
            cutoff_ms = int((now - timedelta(days=self.retention_days_traces)).timestamp() * 1000)
            await asyncio.to_thread(self.trace_repo.purge_before, cutoff_ms)
        if self.queue_repo is not None:
            await asyncio.to_thread(self.queue_repo.cleanup_done, now - timedelta(hours=24))

    async def _loop(self) -> None:
        while not self._stopping.is_set():
            try:
                await self.tick_once()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.error("scheduler_tick_error", extra={"error": str(exc)})
            try:
                await asyncio.wait_for(self._stopping.wait(), timeout=self.tick_seconds)
            except TimeoutError:
                pass
