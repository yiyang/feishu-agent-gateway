"""Dead-letter replay and historical archive replay engine."""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Awaitable, Callable

from im_gateway.domain.enums import ChannelType
from im_gateway.domain.events import EventEnvelope
from im_gateway.observability.logging import get_logger
from im_gateway.storage.repositories import ArchiveRepository, DeadLetterRepository, QueueRepository
from im_gateway.storage.sqlite import SQLiteRepository

logger = get_logger("gateway.replay")


class ReplayService:
    """Replays dead-lettered or archived events with dry-run and rate pacing."""

    def __init__(
        self,
        *,
        repo: SQLiteRepository,
        dlq_repo: DeadLetterRepository,
        queue_repo: QueueRepository,
        archive_repo: ArchiveRepository,
    ) -> None:
        self.repo = repo
        self.dlq_repo = dlq_repo
        self.queue_repo = queue_repo
        self.archive_repo = archive_repo

    def replay_dlq(
        self,
        *,
        ids: list[int] | None = None,
        channel: str | None = None,
        limit: int = 100,
        dry_run: bool = False,
        actor: str = "system",
        new_event_suffix: str = "",
    ) -> dict[str, Any]:
        """Requeue dead letters into the persistent queue (bypassing 24h dedup)."""
        rows = self.dlq_repo.list(
            limit=limit, channel=channel, unreplayed_only=False
        )
        if ids is not None:
            id_set = set(ids)
            rows = [r for r in rows if r["id"] in id_set]

        job_id = uuid.uuid4().hex
        requeued_ids: list[int] = []
        details: list[dict[str, Any]] = []

        for r in rows:
            envelope = EventEnvelope.model_validate_json(r["payload"])
            if new_event_suffix:
                envelope.event_id = f"{envelope.event_id}-replay-{new_event_suffix}"
            if dry_run:
                details.append({"dlq_id": r["id"], "event_id": envelope.event_id, "would_enqueue": True})
                continue
            ok = self.queue_repo.enqueue(
                envelope, handler=r["handler"], max_attempts=3, record_dedup=False
            )
            if ok:
                requeued_ids.append(r["id"])
            details.append({"dlq_id": r["id"], "event_id": envelope.event_id, "enqueued": ok})

        if not dry_run and requeued_ids:
            self.dlq_repo.mark_replayed(requeued_ids)
        self._record_job(
            job_id, {"ids": ids, "channel": channel, "limit": limit},
            total=len(rows), succeeded=len(requeued_ids) if not dry_run else len(rows),
            failed=len(rows) - len(requeued_ids) if not dry_run else 0,
            dry_run=dry_run, actor=actor,
        )
        logger.info("dlq_replay", extra={"job_id": job_id, "count": len(rows), "dry_run": dry_run})
        return {
            "job_id": job_id,
            "dry_run": dry_run,
            "matched": len(rows),
            "requeued": len(requeued_ids) if not dry_run else 0,
            "details": details,
        }

    def replay_archive(
        self,
        *,
        chat_id: str | None = None,
        channel: str | None = None,
        since_minutes: int = 60,
        limit: int = 100,
        handler: str = "agent",
        dry_run: bool = True,
        rate_per_second: float = 20.0,
        actor: str = "system",
    ) -> dict[str, Any]:
        since = datetime.now(UTC) - timedelta(minutes=since_minutes)
        rows = self.archive_repo.query(
            chat_id=chat_id, channel=channel, direction="inbound", since=since, limit=limit
        )
        rows = list(reversed(rows))  # chronological order

        if dry_run:
            return {
                "dry_run": True,
                "matched": len(rows),
                "preview": [{"message_id": r["message_id"], "text": r["content"][:80]} for r in rows],
            }

        job_id = uuid.uuid4().hex
        ok_count, fail_count = self._enqueue_sync(rows, job_id, handler)
        self._record_job(
            job_id, {"chat_id": chat_id, "channel": channel, "since_minutes": since_minutes},
            total=len(rows), succeeded=ok_count, failed=fail_count, dry_run=False, actor=actor,
        )
        return {"job_id": job_id, "dry_run": False, "matched": len(rows), "enqueued": ok_count, "failed": fail_count}

    async def replay_archive_async(
        self,
        *,
        chat_id: str | None = None,
        channel: str | None = None,
        since_minutes: int = 60,
        limit: int = 100,
        handler: str = "agent",
        dry_run: bool = True,
        rate_per_second: float = 20.0,
        actor: str = "system",
    ) -> dict[str, Any]:
        since = datetime.now(UTC) - timedelta(minutes=since_minutes)
        rows = list(reversed(self.archive_repo.query(
            chat_id=chat_id, channel=channel, direction="inbound", since=since, limit=limit
        )))
        if dry_run:
            return {
                "dry_run": True,
                "matched": len(rows),
                "preview": [{"message_id": r["message_id"], "text": r["content"][:80]} for r in rows],
            }

        job_id = uuid.uuid4().hex
        ok_count, fail_count = 0, 0
        interval = 1.0 / max(0.1, rate_per_second)
        for r in rows:
            env = self._archive_row_to_event(r, job_id)
            ok = self.queue_repo.enqueue(env, handler=handler, max_attempts=3, record_dedup=False)
            if ok:
                ok_count += 1
            else:
                fail_count += 1
            await asyncio.sleep(interval)

        self._record_job(
            job_id, {"chat_id": chat_id, "channel": channel, "since_minutes": since_minutes},
            total=len(rows), succeeded=ok_count, failed=fail_count, dry_run=False, actor=actor,
        )
        return {"job_id": job_id, "dry_run": False, "matched": len(rows), "enqueued": ok_count, "failed": fail_count}

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self.repo.connection() as conn:
            row = conn.execute("SELECT * FROM replay_jobs WHERE job_id=?", (job_id,)).fetchone()
        return dict(row) if row else None

    def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.repo.connection() as conn:
            rows = conn.execute("SELECT * FROM replay_jobs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ---- internals -------------------------------------------------------
    def _enqueue_sync(self, rows: list[dict[str, Any]], job_id: str, handler: str) -> tuple[int, int]:
        ok_c, fail_c = 0, 0
        for r in rows:
            env = self._archive_row_to_event(r, job_id)
            if self.queue_repo.enqueue(env, handler=handler, max_attempts=3, record_dedup=False):
                ok_c += 1
            else:
                fail_c += 1
        return ok_c, fail_c

    @staticmethod
    def _archive_row_to_event(row: dict[str, Any], job_id: str) -> EventEnvelope:
        return EventEnvelope(
            event_id=f"replay-{job_id[:8]}-{row['message_id']}",
            channel=ChannelType(row["channel"]),
            event_type="replay",
            chat_id=row["chat_id"],
            sender_id=row["sender_id"],
            message_id=row["message_id"],
            text=row["content"],
            trace_id=row.get("trace_id", ""),
            metadata={"replayed_from_archive": "1", "original_ts": str(row.get("ts", ""))},
        )

    def _record_job(
        self, job_id: str, filter_obj: dict[str, Any], *,
        total: int, succeeded: int, failed: int, dry_run: bool, actor: str,
    ) -> None:
        now_s = datetime.now(UTC).isoformat()
        with self.repo.connection() as conn:
            conn.execute(
                """
                INSERT INTO replay_jobs(
                    job_id, filter_json, status, total, succeeded, failed, dry_run,
                    actor, created_at, finished_at)
                VALUES (?, ?, 'done', ?, ?, ?, ?, ?, ?, ?)
                """,
                (job_id, json.dumps(filter_obj, ensure_ascii=False), total, succeeded, failed,
                 int(dry_run), actor, now_s, now_s),
            )
