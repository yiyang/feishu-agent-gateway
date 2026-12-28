"""Typed repositories over :class:`SQLiteRepository` for platform tables.

All classes share the parent repository's connection pool via
``SQLiteRepository.connection()``, and use explicit ``BEGIN IMMEDIATE``
transactions for read-modify-write operations (queue leasing, audit hash chain)
so concurrent workers never fork invariants.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Iterable

from im_gateway.domain.events import EventEnvelope
from im_gateway.observability.logging import get_logger
from im_gateway.security.integrity import GENESIS_HASH, compute_entry_hash
from im_gateway.storage.sqlite import SQLiteRepository

logger = get_logger("storage.repos")


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _iso(dt: datetime) -> str:
    return dt.isoformat()


def _dt(s: str) -> datetime:
    return datetime.fromisoformat(s)


# =====================================================================
# Persistent event queue
# =====================================================================

class QueueRepository:
    def __init__(self, repo: SQLiteRepository) -> None:
        self.repo = repo

    def enqueue(
        self,
        envelope: EventEnvelope,
        *,
        handler: str = "agent",
        max_attempts: int = 4,
        delay_seconds: float = 0.0,
        priority: int | None = None,
        record_dedup: bool = True,
    ) -> bool:
        now = datetime.now(UTC)
        run_at = now + timedelta(seconds=max(0.0, delay_seconds))
        prio = int(envelope.priority if priority is None else priority)
        with self.repo.connection() as conn:
            try:
                if record_dedup:
                    cur = conn.execute(
                        "INSERT OR IGNORE INTO processed_events(event_id, processed_at) VALUES (?, ?)",
                        (envelope.event_id, _iso(now)),
                    )
                    if cur.rowcount == 0:
                        return False
                conn.execute(
                    """
                    INSERT INTO event_queue(
                        event_id, channel, chat_id, priority, payload, handler,
                        status, attempts, max_attempts, next_run_at, trace_id,
                        created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?, ?, ?)
                    """,
                    (
                        envelope.event_id,
                        envelope.channel.value,
                        envelope.chat_id,
                        prio,
                        envelope.model_dump_json(),
                        handler,
                        max_attempts,
                        _iso(run_at),
                        envelope.trace_id,
                        _iso(now),
                        _iso(now),
                    ),
                )
                return True
            except sqlite3.IntegrityError:
                return False

    def claim(
        self,
        *,
        worker_id: str,
        batch_size: int = 10,
        lease_seconds: float = 120.0,
        per_chat_serial: bool = True,
    ) -> list[dict[str, Any]]:
        now = datetime.now(UTC)
        now_s = _iso(now)
        lease_until = _iso(now + timedelta(seconds=lease_seconds))
        claimed: list[dict[str, Any]] = []
        with self.repo.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            active_chats: set[tuple[str, str]] = set()
            if per_chat_serial:
                for r in conn.execute(
                    "SELECT channel, chat_id FROM event_queue WHERE status='processing'"
                ).fetchall():
                    active_chats.add((r["channel"], r["chat_id"]))

            rows = conn.execute(
                """
                SELECT * FROM event_queue
                WHERE status='pending' AND next_run_at <= ?
                ORDER BY priority DESC, id ASC LIMIT ?
                """,
                (now_s, max(batch_size * 10, 100)),
            ).fetchall()

            batch_chats: set[tuple[str, str]] = set()
            for r in rows:
                if len(claimed) >= batch_size:
                    break
                key = (r["channel"], r["chat_id"])
                if per_chat_serial and (key in active_chats or key in batch_chats):
                    continue
                conn.execute(
                    """
                    UPDATE event_queue
                    SET status='processing', lease_until=?, worker_id=?,
                        attempts=attempts+1, updated_at=?
                    WHERE id=? AND status='pending'
                    """,
                    (lease_until, worker_id, now_s, r["id"]),
                )
                updated = dict(r)
                updated["status"] = "processing"
                updated["attempts"] = r["attempts"] + 1
                updated["lease_until"] = lease_until
                updated["worker_id"] = worker_id
                claimed.append(updated)
                batch_chats.add(key)
        return claimed

    def ack(self, queue_id: int) -> None:
        with self.repo.connection() as conn:
            conn.execute(
                "UPDATE event_queue SET status='done', lease_until=NULL, updated_at=? WHERE id=?",
                (_now(), queue_id),
            )

    def release_to_pending(
        self, queue_id: int, *, retry_delay_seconds: float = 0.0, error: str = ""
    ) -> bool:
        """Release lease back to pending. Returns True if still retryable."""
        now = datetime.now(UTC)
        with self.repo.connection() as conn:
            row = conn.execute(
                "SELECT attempts, max_attempts FROM event_queue WHERE id=?", (queue_id,)
            ).fetchone()
            if not row:
                return False
            if row["attempts"] >= row["max_attempts"]:
                return False
            next_run = _iso(now + timedelta(seconds=max(0.0, retry_delay_seconds)))
            conn.execute(
                """
                UPDATE event_queue
                SET status='pending', next_run_at=?, lease_until=NULL, worker_id=NULL,
                    last_error=?, updated_at=?
                WHERE id=?
                """,
                (next_run, error[:1000], _now(), queue_id),
            )
            return True

    def retry_item(self, queue_id: int, *, reset_attempts: bool = True) -> bool:
        """Operator-forced retry of a dead/done/failed/stuck item back to pending."""
        now_s = _now()
        with self.repo.connection() as conn:
            if reset_attempts:
                cur = conn.execute(
                    "UPDATE event_queue SET status='pending', attempts=0, next_run_at=?, lease_until=NULL, "
                    "worker_id=NULL, updated_at=? WHERE id=? AND status IN ('dead','done','failed','pending','processing')",
                    (now_s, now_s, queue_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE event_queue SET status='pending', next_run_at=?, lease_until=NULL, worker_id=NULL, updated_at=? WHERE id=?",
                    (now_s, now_s, queue_id),
                )
            return cur.rowcount > 0

    def extend_lease(self, queue_id: int, lease_seconds: float) -> None:
        lease_until = _iso(datetime.now(UTC) + timedelta(seconds=lease_seconds))
        with self.repo.connection() as conn:
            conn.execute(
                "UPDATE event_queue SET lease_until=?, updated_at=? WHERE id=?",
                (lease_until, _now(), queue_id),
            )

    def recover_expired_leases(self) -> int:
        """Crash recovery: reclaim 'processing' rows whose lease expired."""
        now_s = _now()
        with self.repo.connection() as conn:
            cur = conn.execute(
                """
                UPDATE event_queue
                SET status='pending', lease_until=NULL, worker_id=NULL, updated_at=?
                WHERE status='processing' AND (lease_until IS NULL OR lease_until < ?)
                """,
                (now_s, now_s),
            )
            return cur.rowcount

    def move_to_dlq(self, queue_id: int, last_error: str) -> bool:
        now_s = _now()
        with self.repo.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM event_queue WHERE id=?", (queue_id,)).fetchone()
            if not row:
                return False
            conn.execute(
                """
                INSERT INTO dead_letters(
                    event_id, channel, chat_id, handler, payload, last_error,
                    attempts, trace_id, failed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["event_id"], row["channel"], row["chat_id"], row["handler"],
                    row["payload"], last_error, row["attempts"], row["trace_id"], now_s,
                ),
            )
            conn.execute("DELETE FROM event_queue WHERE id=?", (queue_id,))
            return True

    def stats(self) -> dict[str, int]:
        with self.repo.connection() as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) AS c FROM event_queue GROUP BY status"
            ).fetchall()
            out = {r["status"]: int(r["c"]) for r in rows}
            for k in ("pending", "processing", "done"):
                out.setdefault(k, 0)
            out["dead_letters"] = int(
                conn.execute("SELECT COUNT(*) FROM dead_letters").fetchone()[0]
            )
            return out

    def list_items(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self.repo.connection() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM event_queue WHERE status=? ORDER BY id DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM event_queue ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
        return [dict(r) for r in rows]

    def cancel_chat(self, channel: str, chat_id: str) -> int:
        with self.repo.connection() as conn:
            cur = conn.execute(
                "DELETE FROM event_queue WHERE channel=? AND chat_id=? AND status='pending'",
                (channel, chat_id),
            )
            return cur.rowcount

    def cleanup_done(self, before: datetime) -> int:
        with self.repo.connection() as conn:
            cur = conn.execute(
                "DELETE FROM event_queue WHERE status='done' AND updated_at < ?",
                (_iso(before),),
            )
            return cur.rowcount


# =====================================================================
# Dead letter queue
# =====================================================================

class DeadLetterRepository:
    def __init__(self, repo: SQLiteRepository) -> None:
        self.repo = repo

    def add(
        self,
        envelope: EventEnvelope,
        *,
        handler: str,
        last_error: str,
        attempts: int,
    ) -> int:
        with self.repo.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO dead_letters(
                    event_id, channel, chat_id, handler, payload, last_error,
                    attempts, trace_id, failed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    envelope.event_id, envelope.channel.value, envelope.chat_id, handler,
                    envelope.model_dump_json(), last_error[:2000], attempts,
                    envelope.trace_id, _now(),
                ),
            )
            return int(cur.lastrowid)

    def list(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        channel: str | None = None,
        unreplayed_only: bool = False,
        chat_id: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if channel:
            clauses.append("channel=?")
            params.append(channel)
        if chat_id:
            clauses.append("chat_id=?")
            params.append(chat_id)
        if unreplayed_only:
            clauses.append("replayed=0")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.extend([limit, offset])
        with self.repo.connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM dead_letters {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def get(self, dlq_id: int) -> dict[str, Any] | None:
        with self.repo.connection() as conn:
            row = conn.execute("SELECT * FROM dead_letters WHERE id=?", (dlq_id,)).fetchone()
        return dict(row) if row else None

    def mark_replayed(self, ids: Iterable[int]) -> int:
        id_list = list(ids)
        if not id_list:
            return 0
        marks = ",".join("?" * len(id_list))
        with self.repo.connection() as conn:
            cur = conn.execute(
                f"UPDATE dead_letters SET replayed=1, replayed_at=? WHERE id IN ({marks})",
                [_now(), *id_list],
            )
            return cur.rowcount

    def delete(self, ids: Iterable[int]) -> int:
        id_list = list(ids)
        if not id_list:
            return 0
        marks = ",".join("?" * len(id_list))
        with self.repo.connection() as conn:
            cur = conn.execute(f"DELETE FROM dead_letters WHERE id IN ({marks})", id_list)
            return cur.rowcount

    def count(self, *, unreplayed_only: bool = False) -> int:
        sql = "SELECT COUNT(*) FROM dead_letters" + (" WHERE replayed=0" if unreplayed_only else "")
        with self.repo.connection() as conn:
            return int(conn.execute(sql).fetchone()[0])


# =====================================================================
# Message archive
# =====================================================================

class ArchiveRepository:
    def __init__(self, repo: SQLiteRepository) -> None:
        self.repo = repo

    def record(
        self,
        *,
        message_id: str,
        channel: str,
        chat_id: str,
        sender_id: str,
        direction: str,
        msg_type: str = "text",
        content: str = "",
        trace_id: str = "",
        extra: dict[str, Any] | None = None,
        ts: datetime | None = None,
    ) -> bool:
        with self.repo.connection() as conn:
            try:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO message_archive(
                        message_id, channel, chat_id, sender_id, direction, msg_type,
                        content, trace_id, ts, extra)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        message_id, channel, chat_id, sender_id, direction, msg_type,
                        content, trace_id, _iso(ts or datetime.now(UTC)),
                        json.dumps(extra or {}, ensure_ascii=False),
                    ),
                )
                return True
            except sqlite3.Error:
                return False

    def query(
        self,
        *,
        channel: str | None = None,
        chat_id: str | None = None,
        sender_id: str | None = None,
        direction: str | None = None,
        search: str = "",
        since: datetime | None = None,
        until: datetime | None = None,
        before_row_id: int | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        for col, val in (("channel", channel), ("chat_id", chat_id), ("sender_id", sender_id), ("direction", direction)):
            if val:
                clauses.append(f"{col}=?")
                params.append(val)
        if search:
            clauses.append("content LIKE ?")
            params.append(f"%{search}%")
        if since:
            clauses.append("ts >= ?")
            params.append(_iso(since))
        if until:
            clauses.append("ts <= ?")
            params.append(_iso(until))
        if before_row_id is not None:
            clauses.append("row_id < ?")
            params.append(before_row_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(limit, 500)))
        with self.repo.connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM message_archive {where} ORDER BY row_id DESC LIMIT ?", params
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["extra"] = json.loads(d.get("extra") or "{}")
            except json.JSONDecodeError:
                pass
            out.append(d)
        return out

    def delete_for_subject(self, subject_id: str) -> int:
        with self.repo.connection() as conn:
            cur = conn.execute(
                "DELETE FROM message_archive WHERE sender_id=? OR chat_id=?", (subject_id, subject_id)
            )
            return cur.rowcount

    def delete_before(self, cutoff: datetime) -> int:
        with self.repo.connection() as conn:
            cur = conn.execute("DELETE FROM message_archive WHERE ts < ?", (_iso(cutoff),))
            return cur.rowcount

    def count(self) -> int:
        with self.repo.connection() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM message_archive").fetchone()[0])


# =====================================================================
# Usage & cost ledger
# =====================================================================

class UsageRepository:
    def __init__(self, repo: SQLiteRepository) -> None:
        self.repo = repo

    def record(
        self,
        *,
        provider: str,
        model: str = "",
        channel: str = "",
        chat_id: str = "",
        sender_id: str = "",
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        cost_usd: float = 0.0,
        duration_ms: int = 0,
        status: str = "ok",
    ) -> None:
        with self.repo.connection() as conn:
            conn.execute(
                """
                INSERT INTO usage_ledger(
                    ts, channel, chat_id, sender_id, provider, model,
                    prompt_tokens, completion_tokens, cost_usd, duration_ms, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _now(), channel, chat_id, sender_id, provider, model,
                    prompt_tokens, completion_tokens, cost_usd, duration_ms, status,
                ),
            )

    def totals(self, *, since: datetime | None = None, sender_id: str | None = None) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if since:
            clauses.append("ts >= ?")
            params.append(_iso(since))
        if sender_id:
            clauses.append("sender_id=?")
            params.append(sender_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.repo.connection() as conn:
            row = conn.execute(
                f"""
                SELECT COUNT(*) AS turns,
                       COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
                       COALESCE(SUM(completion_tokens), 0) AS completion_tokens,
                       COALESCE(SUM(cost_usd), 0) AS cost_usd,
                       COALESCE(AVG(duration_ms), 0) AS avg_duration_ms
                FROM usage_ledger {where}
                """,
                params,
            ).fetchone()
        return dict(row)

    def by_provider(self, *, since: datetime | None = None) -> list[dict[str, Any]]:
        clauses = "WHERE ts >= ?" if since else ""
        params = [_iso(since)] if since else []
        with self.repo.connection() as conn:
            rows = conn.execute(
                f"""
                SELECT provider, COUNT(*) AS turns,
                       SUM(prompt_tokens + completion_tokens) AS tokens,
                       ROUND(SUM(cost_usd), 6) AS cost_usd
                FROM usage_ledger {clauses}
                GROUP BY provider ORDER BY cost_usd DESC
                """,
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def delete_before(self, cutoff: datetime) -> int:
        with self.repo.connection() as conn:
            cur = conn.execute("DELETE FROM usage_ledger WHERE ts < ?", (_iso(cutoff),))
            return cur.rowcount


# =====================================================================
# Long-term memory store
# =====================================================================

class MemoryRepository:
    def __init__(self, repo: SQLiteRepository) -> None:
        self.repo = repo

    def upsert(
        self,
        *,
        memory_id: str,
        scope: str,
        subject_id: str,
        kind: str,
        content: str,
        keywords: list[str],
        importance: float = 1.0,
        expires_at: datetime | None = None,
    ) -> None:
        now_s = _now()
        with self.repo.connection() as conn:
            conn.execute(
                """
                INSERT INTO memories(
                    id, scope, subject_id, kind, content, keywords, importance,
                    created_at, updated_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    kind=excluded.kind, content=excluded.content,
                    keywords=excluded.keywords, importance=excluded.importance,
                    updated_at=excluded.updated_at, expires_at=excluded.expires_at
                """,
                (
                    memory_id, scope, subject_id, kind, content,
                    json.dumps(keywords, ensure_ascii=False), importance,
                    now_s, now_s, _iso(expires_at) if expires_at else None,
                ),
            )

    def list_for_subject(self, scope: str, subject_id: str, *, limit: int = 500) -> list[dict[str, Any]]:
        now_s = _now()
        with self.repo.connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM memories
                WHERE scope=? AND subject_id=? AND (expires_at IS NULL OR expires_at > ?)
                ORDER BY importance DESC, updated_at DESC LIMIT ?
                """,
                (scope, subject_id, now_s, limit),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["keywords"] = json.loads(d.get("keywords") or "[]")
            except json.JSONDecodeError:
                d["keywords"] = []
            out.append(d)
        return out

    def get(self, memory_id: str) -> dict[str, Any] | None:
        with self.repo.connection() as conn:
            row = conn.execute("SELECT * FROM memories WHERE id=?", (memory_id,)).fetchone()
        return dict(row) if row else None

    def touch(self, memory_ids: Iterable[str]) -> None:
        ids = list(memory_ids)
        if not ids:
            return
        with self.repo.connection() as conn:
            for mid in ids:
                conn.execute(
                    "UPDATE memories SET last_used_at=?, access_count=access_count+1 WHERE id=?",
                    (_now(), mid),
                )

    def delete(self, memory_ids: Iterable[str]) -> int:
        ids = list(memory_ids)
        if not ids:
            return 0
        marks = ",".join("?" * len(ids))
        with self.repo.connection() as conn:
            cur = conn.execute(f"DELETE FROM memories WHERE id IN ({marks})", ids)
            return cur.rowcount

    def delete_for_subject(self, subject_id: str) -> int:
        with self.repo.connection() as conn:
            cur = conn.execute("DELETE FROM memories WHERE subject_id=?", (subject_id,))
            return cur.rowcount

    def purge_expired(self) -> int:
        with self.repo.connection() as conn:
            cur = conn.execute(
                "DELETE FROM memories WHERE expires_at IS NOT NULL AND expires_at <= ?", (_now(),)
            )
            return cur.rowcount


# =====================================================================
# Reminders (scheduled messages)
# =====================================================================

class ReminderRepository:
    def __init__(self, repo: SQLiteRepository) -> None:
        self.repo = repo

    def create(
        self,
        *,
        reminder_id: str,
        channel: str,
        chat_id: str,
        target_id: str,
        text: str,
        run_at: datetime,
        repeat_seconds: int = 0,
        created_by: str = "",
    ) -> None:
        with self.repo.connection() as conn:
            conn.execute(
                """
                INSERT INTO reminders(
                    id, channel, chat_id, target_id, text, run_at, repeat_seconds,
                    status, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    reminder_id, channel, chat_id, target_id, text, _iso(run_at),
                    repeat_seconds, created_by, _now(),
                ),
            )

    def due(self, now: datetime | None = None, *, limit: int = 50) -> list[dict[str, Any]]:
        now_s = _iso(now or datetime.now(UTC))
        with self.repo.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                "SELECT * FROM reminders WHERE status='pending' AND run_at <= ? ORDER BY run_at LIMIT ?",
                (now_s, limit),
            ).fetchall()
            for r in rows:
                conn.execute("UPDATE reminders SET status='running' WHERE id=?", (r["id"],))
        return [dict(r) for r in rows]

    def complete(self, reminder_id: str, *, success: bool = True) -> None:
        now = datetime.now(UTC)
        with self.repo.connection() as conn:
            row = conn.execute("SELECT * FROM reminders WHERE id=?", (reminder_id,)).fetchone()
            if not row:
                return
            if row["repeat_seconds"] > 0 and success:
                next_run = _iso(now + timedelta(seconds=row["repeat_seconds"]))
                conn.execute(
                    """
                    UPDATE reminders SET status='pending', run_at=?, last_run_at=?,
                        attempts=attempts+1 WHERE id=?
                    """,
                    (next_run, _now(), reminder_id),
                )
            else:
                conn.execute(
                    "UPDATE reminders SET status=? WHERE id=?",
                    ("done" if success else "failed", reminder_id),
                )

    def cancel(self, reminder_id: str, chat_id: str | None = None) -> bool:
        with self.repo.connection() as conn:
            if chat_id is not None:
                cur = conn.execute(
                    "UPDATE reminders SET status='cancelled' WHERE id=? AND chat_id=?",
                    (reminder_id, chat_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE reminders SET status='cancelled' WHERE id=?", (reminder_id,)
                )
            return cur.rowcount > 0

    def list(self, *, chat_id: str | None = None, status: str | None = None) -> list[dict[str, Any]]:
        clauses, params = [], []
        if chat_id:
            clauses.append("chat_id=?")
            params.append(chat_id)
        if status:
            clauses.append("status=?")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.repo.connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM reminders {where} ORDER BY run_at ASC", params
            ).fetchall()
        return [dict(r) for r in rows]


# =====================================================================
# Tamper-evident audit chain
# =====================================================================

class AuditChainRepository:
    def __init__(self, repo: SQLiteRepository, *, hmac_key: bytes | None = None) -> None:
        self.repo = repo
        self.hmac_key = hmac_key

    def append(
        self,
        *,
        event: str,
        actor: str,
        action: str = "",
        resource: str = "",
        outcome: str = "allow",
        detail: dict[str, Any] | None = None,
        trace_id: str = "",
    ) -> int:
        with self.repo.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            last = conn.execute(
                "SELECT hash FROM audit_entries ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = last["hash"] if last else GENESIS_HASH
            payload = {
                "event": event,
                "actor": actor,
                "action": action,
                "resource": resource,
                "outcome": outcome,
                "detail": detail or {},
                "trace_id": trace_id,
                "ts": _now(),
            }
            entry_hash = compute_entry_hash(prev_hash, payload, self.hmac_key)
            cur = conn.execute(
                """
                INSERT INTO audit_entries(
                    ts, event, actor, action, resource, outcome, detail,
                    trace_id, prev_hash, hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload["ts"], event, actor, action, resource, outcome,
                    json.dumps(detail or {}, ensure_ascii=False, default=str),
                    trace_id, prev_hash, entry_hash,
                ),
            )
            return int(cur.lastrowid)

    def list(
        self, *, limit: int = 100, before_seq: int | None = None, actor: str | None = None, event: str | None = None
    ) -> list[dict[str, Any]]:
        clauses, params = [], []
        if before_seq is not None:
            clauses.append("seq < ?")
            params.append(before_seq)
        if actor:
            clauses.append("actor=?")
            params.append(actor)
        if event:
            clauses.append("event=?")
            params.append(event)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(min(max(limit, 1), 1000))
        with self.repo.connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM audit_entries {where} ORDER BY seq DESC LIMIT ?", params
            ).fetchall()
        return [dict(r) for r in rows]

    def verify_all(self) -> Any:
        from im_gateway.security.integrity import verify_chain

        with self.repo.connection() as conn:
            rows = conn.execute(
                "SELECT seq, ts, event, actor, action, resource, outcome, detail, trace_id, prev_hash, hash FROM audit_entries ORDER BY seq ASC"
            ).fetchall()
        entries: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            try:
                d["detail"] = json.loads(d.get("detail") or "{}")
            except json.JSONDecodeError:
                d["detail"] = {}
            entries.append(d)
        return verify_chain(entries, hmac_key=self.hmac_key)

    def head(self) -> tuple[int, str]:
        with self.repo.connection() as conn:
            row = conn.execute(
                "SELECT seq, hash FROM audit_entries ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        return (int(row["seq"]), str(row["hash"])) if row else (0, GENESIS_HASH)


# =====================================================================
# RBAC persistence
# =====================================================================

class RBACRepository:
    def __init__(self, repo: SQLiteRepository) -> None:
        self.repo = repo

    def upsert_role(
        self, name: str, permissions: list[str], *, description: str = "", parent_role: str = "", builtin: bool = False
    ) -> None:
        with self.repo.connection() as conn:
            conn.execute(
                """
                INSERT INTO rbac_roles(name, permissions, description, parent_role, builtin)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    permissions=excluded.permissions, description=excluded.description,
                    parent_role=excluded.parent_role
                """,
                (name, json.dumps(permissions, ensure_ascii=False), description, parent_role, int(builtin)),
            )

    def get_role(self, name: str) -> dict[str, Any] | None:
        with self.repo.connection() as conn:
            row = conn.execute("SELECT * FROM rbac_roles WHERE name=?", (name,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["permissions"] = json.loads(d["permissions"])
        d["builtin"] = bool(d["builtin"])
        return d

    def list_roles(self) -> list[dict[str, Any]]:
        with self.repo.connection() as conn:
            rows = conn.execute("SELECT * FROM rbac_roles ORDER BY name").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["permissions"] = json.loads(d["permissions"])
            d["builtin"] = bool(d["builtin"])
            out.append(d)
        return out

    def delete_role(self, name: str) -> bool:
        with self.repo.connection() as conn:
            cur = conn.execute("DELETE FROM rbac_roles WHERE name=? AND builtin=0", (name,))
            if cur.rowcount:
                conn.execute("DELETE FROM rbac_assignments WHERE role_name=?", (name,))
            return cur.rowcount > 0

    def assign(self, subject_id: str, role_name: str, *, scope: str = "*", granted_by: str = "") -> None:
        with self.repo.connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO rbac_assignments(
                    subject_id, role_name, resource_scope, granted_by, granted_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (subject_id, role_name, scope, granted_by, _now()),
            )

    def revoke(self, subject_id: str, role_name: str, *, scope: str = "*") -> bool:
        with self.repo.connection() as conn:
            cur = conn.execute(
                "DELETE FROM rbac_assignments WHERE subject_id=? AND role_name=? AND resource_scope=?",
                (subject_id, role_name, scope),
            )
            return cur.rowcount > 0

    def assignments_for(self, subject_id: str) -> list[dict[str, Any]]:
        with self.repo.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM rbac_assignments WHERE subject_id=? ORDER BY role_name", (subject_id,)
            ).fetchall()
        return [dict(r) for r in rows]

    def list_assignments(self, limit: int = 500) -> list[dict[str, Any]]:
        with self.repo.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM rbac_assignments ORDER BY granted_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]


# =====================================================================
# Plugin state persistence
# =====================================================================

class PluginStateRepository:
    def __init__(self, repo: SQLiteRepository) -> None:
        self.repo = repo

    def save(
        self,
        name: str,
        *,
        version: str = "",
        enabled: bool = True,
        config: dict[str, Any] | None = None,
        status: str = "ok",
        last_error: str = "",
        stats: dict[str, Any] | None = None,
    ) -> None:
        now_s = _now()
        with self.repo.connection() as conn:
            existing = conn.execute(
                "SELECT config_json, stats_json, installed_at FROM plugin_states WHERE name=?", (name,)
            ).fetchone()
            config_s = json.dumps(config, ensure_ascii=False) if config is not None else (
                existing["config_json"] if existing else "{}"
            )
            stats_s = json.dumps(stats, ensure_ascii=False) if stats is not None else (
                existing["stats_json"] if existing else "{}"
            )
            installed = existing["installed_at"] if existing else now_s
            conn.execute(
                """
                INSERT INTO plugin_states(
                    name, version, enabled, config_json, installed_at, updated_at,
                    status, last_error, stats_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    version=excluded.version, enabled=excluded.enabled,
                    config_json=excluded.config_json, updated_at=excluded.updated_at,
                    status=excluded.status, last_error=excluded.last_error,
                    stats_json=excluded.stats_json
                """,
                (name, version, int(enabled), config_s, installed, now_s, status, last_error, stats_s),
            )

    def list(self) -> list[dict[str, Any]]:
        with self.repo.connection() as conn:
            rows = conn.execute("SELECT * FROM plugin_states ORDER BY name").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["enabled"] = bool(d["enabled"])
            for k in ("config_json", "stats_json"):
                try:
                    d[k] = json.loads(d[k] or "{}")
                except json.JSONDecodeError:
                    d[k] = {}
            out.append(d)
        return out

    def get(self, name: str) -> dict[str, Any] | None:
        items = [p for p in self.list() if p["name"] == name]
        return items[0] if items else None


# =====================================================================
# Distributed traces persistence
# =====================================================================

class TraceRepository:
    def __init__(self, repo: SQLiteRepository) -> None:
        self.repo = repo

    def save_spans(self, spans: Iterable[dict[str, Any]]) -> int:
        n = 0
        with self.repo.connection() as conn:
            for s in spans:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO traces(
                        trace_id, span_id, parent_span_id, name, service,
                        start_ns, end_ns, status, attrs)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        s["trace_id"], s["span_id"], s.get("parent_span_id", ""),
                        s["name"], s.get("service", "im-gateway"),
                        s["start_ns"], s["end_ns"], s.get("status", "ok"),
                        json.dumps(s.get("attrs", {}), ensure_ascii=False, default=str),
                    ),
                )
                n += 1
        return n

    def get_trace(self, trace_id: str) -> list[dict[str, Any]]:
        with self.repo.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM traces WHERE trace_id=? ORDER BY start_ns ASC", (trace_id,)
            ).fetchall()
        return [dict(r) for r in rows]

    def recent(self, *, limit: int = 50, service: str | None = None) -> list[dict[str, Any]]:
        where = "WHERE service=?" if service else ""
        params: list[Any] = [service] if service else []
        params.append(limit)
        with self.repo.connection() as conn:
            rows = conn.execute(
                f"""
                SELECT trace_id, MIN(start_ns) AS started_ns, MAX(end_ns) AS ended_ns,
                       COUNT(*) AS span_count,
                       SUM(CASE WHEN status != 'ok' THEN 1 ELSE 0 END) AS error_spans
                FROM traces {where}
                GROUP BY trace_id ORDER BY started_ns DESC LIMIT ?
                """,
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def purge_before(self, cutoff_ms: int) -> int:
        cutoff_ns = cutoff_ms * 1_000_000
        with self.repo.connection() as conn:
            cur = conn.execute("DELETE FROM traces WHERE end_ns < ?", (cutoff_ns,))
            return cur.rowcount


# =====================================================================
# Alerts & compliance repositories
# =====================================================================

class AlertRepository:
    def __init__(self, repo: SQLiteRepository) -> None:
        self.repo = repo

    def fire(self, *, rule: str, severity: str, message: str, labels: dict[str, str] | None = None) -> str:
        alert_id = uuid.uuid4().hex[:16]
        with self.repo.connection() as conn:
            conn.execute(
                """
                INSERT INTO alerts(id, rule, severity, message, fired_at, status, labels)
                VALUES (?, ?, ?, ?, ?, 'firing', ?)
                """,
                (alert_id, rule, severity, message, _now(), json.dumps(labels or {}, ensure_ascii=False)),
            )
        return alert_id

    def list(self, *, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        sql = "SELECT * FROM alerts"
        params: list[Any] = []
        if status:
            sql += " WHERE status=?"
            params.append(status)
        sql += " ORDER BY fired_at DESC LIMIT ?"
        params.append(limit)
        with self.repo.connection() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def resolve(self, alert_id: str) -> bool:
        with self.repo.connection() as conn:
            cur = conn.execute(
                "UPDATE alerts SET status='resolved', resolved_at=? WHERE id=? AND status='firing'",
                (_now(), alert_id),
            )
            return cur.rowcount > 0

    def firing_count(self) -> int:
        with self.repo.connection() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM alerts WHERE status='firing'").fetchone()[0])


class ComplianceRepository:
    def __init__(self, repo: SQLiteRepository) -> None:
        self.repo = repo

    def create_erasure(self, subject_id: str, *, scope: str = "all", requested_by: str = "") -> str:
        req_id = uuid.uuid4().hex
        with self.repo.connection() as conn:
            conn.execute(
                """
                INSERT INTO erasure_requests(request_id, subject_id, scope, status, requested_by, requested_at)
                VALUES (?, ?, ?, 'pending', ?, ?)
                """,
                (req_id, subject_id, scope, requested_by, _now()),
            )
        return req_id

    def complete_erasure(self, req_id: str, report: dict[str, Any]) -> None:
        with self.repo.connection() as conn:
            conn.execute(
                "UPDATE erasure_requests SET status='done', completed_at=?, report_json=? WHERE request_id=?",
                (_now(), json.dumps(report, ensure_ascii=False), req_id),
            )

    def get_erasure(self, req_id: str) -> dict[str, Any] | None:
        with self.repo.connection() as conn:
            row = conn.execute(
                "SELECT * FROM erasure_requests WHERE request_id=?", (req_id,)
            ).fetchone()
        return dict(row) if row else None

    def upsert_policy(self, policy_name: str, target: str, ttl_days: int, enabled: bool = True) -> None:
        with self.repo.connection() as conn:
            conn.execute(
                """
                INSERT INTO retention_policies(policy_name, target, ttl_days, enabled)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(policy_name) DO UPDATE SET
                    target=excluded.target, ttl_days=excluded.ttl_days, enabled=excluded.enabled
                """,
                (policy_name, target, ttl_days, int(enabled)),
            )

    def list_policies(self) -> list[dict[str, Any]]:
        with self.repo.connection() as conn:
            rows = conn.execute("SELECT * FROM retention_policies ORDER BY policy_name").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["enabled"] = bool(d["enabled"])
            out.append(d)
        return out

    def mark_policy_purged(self, policy_name: str, count: int) -> None:
        with self.repo.connection() as conn:
            conn.execute(
                "UPDATE retention_policies SET last_purge_at=?, last_purge_count=? WHERE policy_name=?",
                (_now(), count, policy_name),
            )

    def delete_audit_before(self, cutoff: datetime) -> int:
        with self.repo.connection() as conn:
            cur = conn.execute("DELETE FROM audit_log WHERE ts < ?", (_iso(cutoff),))
            return cur.rowcount

    def anonymize_audit_for_subject(self, subject_id: str) -> int:
        """Pseudonymize actor in immutable legacy audit_log without breaking chain."""
        pseudonym = f"erased:{uuid.uuid5(uuid.NAMESPACE_OID, subject_id).hex[:12]}"
        with self.repo.connection() as conn:
            cur = conn.execute(
                "UPDATE audit_log SET actor=? WHERE actor=?", (pseudonym, subject_id)
            )
            return cur.rowcount
