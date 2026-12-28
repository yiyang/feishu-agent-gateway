"""Data subject rights (export / erasure) and retention policy enforcement.

Design principles:
  * Immutable hash-chained audit entries (``audit_entries``) are NEVER mutated —
    tampering with them would break chain verification. Erasure appends a new
    signed audit entry attesting to the erasure instead.
  * Legacy non-chained ``audit_log`` actor names and ``usage_ledger`` subject IDs
    are pseudonymized via deterministic UUID5 so aggregate metrics survive
    without retaining raw personal identifiers.
  * All destructive steps execute inside a single SQLite transaction where
    possible and record a per-table deletion report on the erasure request.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from im_gateway.domain.sessions import Session
from im_gateway.observability.logging import get_logger

if TYPE_CHECKING:
    from im_gateway.storage.repositories import (
        ArchiveRepository,
        AuditChainRepository,
        ComplianceRepository,
        MemoryRepository,
    )
    from im_gateway.storage.sqlite import SQLiteRepository

logger = get_logger("security.compliance")

PSEUDONYM_NS = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")


def subject_pseudonym(subject_id: str) -> str:
    return f"pseudo:{uuid.uuid5(PSEUDONYM_NS, subject_id).hex[:16]}"


class ComplianceService:
    """Coordinates subject export/erasure and scheduled retention purges."""

    VALID_POLICY_TARGETS = {
        "message_archive": "ts",
        "outbound_messages": "created_at",
        "audit_log": "ts",
        "usage_ledger": "ts",
        "event_queue": "updated_at",  # completed rows only
        "traces": "start_ns",         # epoch nanoseconds (handled specially)
    }

    def __init__(
        self,
        repo: "SQLiteRepository",
        *,
        audit_chain: "AuditChainRepository | None" = None,
        archive_repo: "ArchiveRepository | None" = None,
        memory_repo: "MemoryRepository | None" = None,
        compliance_repo: "ComplianceRepository | None" = None,
    ) -> None:
        from im_gateway.storage.repositories import (
            ArchiveRepository,
            ComplianceRepository,
            MemoryRepository,
        )

        self.repo = repo
        self.audit_chain = audit_chain
        self.archive = archive_repo or ArchiveRepository(repo)
        self.memories = memory_repo or MemoryRepository(repo)
        self.compliance: ComplianceRepository = compliance_repo or ComplianceRepository(repo)

    # ------------------------------------------------------------------
    # Subject access / export (GDPR Art. 15 / PIPL Art. 45 style)
    # ------------------------------------------------------------------
    def export_subject(self, subject_id: str, *, scope: str = "all", include_raw: bool = True) -> dict[str, Any]:
        if not subject_id.strip():
            raise ValueError("subject_id 不能为空")
        pseudonym = subject_pseudonym(subject_id)
        payload: dict[str, Any] = {
            "subject_id": subject_id,
            "pseudonym": pseudonym,
            "scope": scope,
            "exported_at": datetime.now(UTC).isoformat(),
            "sections": {},
        }
        sections = payload["sections"]
        with self.repo.connection() as conn:
            if scope in ("all", "messages"):
                rows = conn.execute(
                    "SELECT row_id, message_id, channel, chat_id, sender_id, direction, msg_type, content, trace_id, ts "
                    "FROM message_archive WHERE sender_id=? OR chat_id=? ORDER BY ts ASC LIMIT 50000",
                    (subject_id, subject_id),
                ).fetchall()
                sections["messages"] = [dict(r) for r in rows]

            if scope in ("all", "sessions"):
                rows = conn.execute(
                    "SELECT session_id, channel, chat_id, state, payload, updated_at FROM sessions "
                    "WHERE chat_id=? OR instr(payload, ?) > 0 LIMIT 10000",
                    (subject_id, subject_id),
                ).fetchall()
                sessions_out = []
                for r in rows:
                    item = dict(r)
                    try:
                        s = Session.model_validate_json(item["payload"])
                        item["message_count"] = len(s.messages)
                        if not include_raw:
                            item["messages"] = []
                        item.pop("payload")
                    except Exception:
                        pass
                    sessions_out.append(item)
                sections["sessions"] = sessions_out

            if scope in ("all", "outbound"):
                rows = conn.execute(
                    "SELECT message_id, channel, chat_id, target_id, content, status, created_at FROM outbound_messages "
                    "WHERE target_id=? OR chat_id=? ORDER BY created_at ASC LIMIT 50000",
                    (subject_id, subject_id),
                ).fetchall()
                sections["outbound_messages"] = [dict(r) for r in rows]

        if scope in ("all", "memories"):
            sections["memories"] = self.memories.list_for_subject("*", subject_id) if self._supports_wildcard_mem() else self._query_memories(subject_id)
        if scope in ("all", "reminders"):
            with self.repo.connection() as conn:
                rows = conn.execute(
                    "SELECT id, channel, chat_id, target_id, text, run_at, repeat_seconds, status, created_at "
                    "FROM reminders WHERE target_id=? OR created_by=? ORDER BY created_at DESC LIMIT 10000",
                    (subject_id, subject_id),
                ).fetchall()
                sections["reminders"] = [dict(r) for r in rows]
        if scope in ("all", "usage"):
            with self.repo.connection() as conn:
                row = conn.execute(
                    "SELECT COUNT(*) AS turns, COALESCE(SUM(prompt_tokens),0) AS prompt_tokens, "
                    "COALESCE(SUM(completion_tokens),0) AS completion_tokens, COALESCE(SUM(cost_usd),0) AS cost_usd "
                    "FROM usage_ledger WHERE sender_id=?",
                    (subject_id,),
                ).fetchone()
                sections["usage_summary"] = dict(row) if row else {}

        sections_counts = {k: (len(v) if isinstance(v, list) else 1) for k, v in sections.items()}
        payload["summary_counts"] = sections_counts
        self._audit("compliance.export", actor=subject_id, detail={"pseudonym": pseudonym, "counts": sections_counts, "scope": scope})
        return payload

    def _supports_wildcard_mem(self) -> bool:
        return False

    def _query_memories(self, subject_id: str) -> list[dict[str, Any]]:
        with self.repo.connection() as conn:
            rows = conn.execute(
                "SELECT id, scope, subject_id, kind, content, importance, created_at, updated_at, expires_at "
                "FROM memories WHERE subject_id=? ORDER BY updated_at DESC LIMIT 5000",
                (subject_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Right to erasure / right to be forgotten
    # ------------------------------------------------------------------
    def erase_subject(
        self,
        subject_id: str,
        *,
        requested_by: str = "admin",
        scope: str = "all",
        reason: str = "data_subject_request",
    ) -> dict[str, Any]:
        if not subject_id.strip():
            raise ValueError("subject_id 不能为空")
        req_id = self.compliance.create_erasure(subject_id, scope=scope, requested_by=requested_by)
        pseudo = subject_pseudonym(subject_id)
        report: dict[str, Any] = {"request_id": req_id, "subject_pseudonym": pseudo, "scope": scope, "deleted": {}, "pseudonymized": {}}
        now_iso = datetime.now(UTC).isoformat()

        # Cross-table cleanup inside one atomic transaction (audit chain excluded by design).
        with self.repo.connection() as conn:
            cur = conn.execute("BEGIN IMMEDIATE")
            try:
                if scope in ("all", "messages"):
                    report["deleted"]["message_archive"] = conn.execute(
                        "DELETE FROM message_archive WHERE sender_id=? OR chat_id=?", (subject_id, subject_id)
                    ).rowcount
                    report["deleted"]["outbound_messages"] = conn.execute(
                        "DELETE FROM outbound_messages WHERE target_id=? OR chat_id=?", (subject_id, subject_id)
                    ).rowcount
                if scope in ("all", "sessions"):
                    # Delete 1:1 sessions keyed by chat_id; scrub group-session history & variables mentioning subject.
                    report["deleted"]["sessions"] = conn.execute(
                        "DELETE FROM sessions WHERE chat_id=?", (subject_id,)
                    ).rowcount
                    rows = conn.execute(
                        "SELECT session_id, payload FROM sessions WHERE instr(payload, ?) > 0", (subject_id,)
                    ).fetchall()
                    scrubbed = 0
                    for r in rows:
                        s = Session.model_validate_json(r["payload"])
                        before = len(s.messages)
                        s.messages = [m for m in s.messages if subject_id not in m.plain_text]
                        s.context.summary = s.context.summary.replace(subject_id, pseudo)
                        s.context.system_prompt = s.context.system_prompt.replace(subject_id, pseudo)
                        for k in list(s.context.variables.keys()):
                            s.context.variables[k] = s.context.variables[k].replace(subject_id, pseudo)
                        s.touch()
                        conn.execute(
                            "UPDATE sessions SET payload=?, updated_at=? WHERE session_id=?",
                            (s.model_dump_json(), now_iso, r["session_id"]),
                        )
                        scrubbed += max(1, before - len(s.messages)) if before != len(s.messages) else 1
                    report["pseudonymized"]["sessions_messages_scrubbed"] = scrubbed
                if scope in ("all", "memories"):
                    report["deleted"]["memories"] = conn.execute(
                        "DELETE FROM memories WHERE subject_id=? OR content LIKE ?",
                        (subject_id, f"%{subject_id}%"),
                    ).rowcount
                if scope in ("all", "reminders"):
                    report["deleted"]["reminders"] = conn.execute(
                        "DELETE FROM reminders WHERE target_id=? OR chat_id=? OR created_by=?",
                        (subject_id, subject_id, subject_id),
                    ).rowcount
                if scope in ("all", "usage"):
                    report["pseudonymized"]["usage_ledger"] = conn.execute(
                        "UPDATE usage_ledger SET sender_id=?, chat_id=CASE WHEN chat_id=? THEN ? ELSE chat_id END WHERE sender_id=?",
                        (pseudo, subject_id, pseudo, subject_id),
                    ).rowcount
                    report["pseudonymized"]["audit_log"] = conn.execute(
                        "UPDATE audit_log SET actor=?, detail=replace(detail, ?, ?) WHERE actor=? OR instr(detail, ?) > 0",
                        (pseudo, subject_id, pseudo, subject_id, subject_id),
                    ).rowcount
                    # Redact subject strings inside audit chain detail? NO — chain is immutable by design.
                    report["audit_chain_policy"] = "immutable_preserved_new_entry_appended"
                conn.commit()
            except Exception:
                conn.rollback()
                self.compliance.complete_erasure(req_id, {**report, "status": "failed"})
                raise

        self.compliance.complete_erasure(req_id, report)
        self._audit(
            "compliance.erase",
            actor=requested_by,
            detail={"request_id": req_id, "pseudonym": pseudo, "scope": scope, "reason": reason, "report": report},
        )
        logger.info("subject_erased", extra={"request_id": req_id, "scope": scope})
        return report

    def get_erasure(self, request_id: str) -> dict[str, Any] | None:
        return self.compliance.get_erasure(request_id)

    def list_policies(self) -> list[dict[str, Any]]:
        return self.compliance.list_policies()

    def set_policy(self, policy_name: str, target: str, ttl_days: int, *, enabled: bool = True) -> None:
        if target not in self.VALID_POLICY_TARGETS:
            raise ValueError(f"不支持的保留目标 {target}，可选 {sorted(self.VALID_POLICY_TARGETS)}")
        if ttl_days < 1:
            raise ValueError("ttl_days 必须 >= 1")
        self.compliance.upsert_policy(policy_name, target, ttl_days, enabled=enabled)

    def enforce_policies(self, *, now: datetime | None = None) -> dict[str, int]:
        now = now or datetime.now(UTC)
        results: dict[str, int] = {}
        for p in self.compliance.list_policies():
            if not p.get("enabled"):
                continue
            target = p["target"]
            col = self.VALID_POLICY_TARGETS.get(target)
            if not col:
                continue
            cutoff = now - timedelta(days=int(p["ttl_days"]))
            with self.repo.connection() as conn:
                if target == "event_queue":
                    cur = conn.execute(
                        "DELETE FROM event_queue WHERE status IN ('done','failed') AND updated_at < ?",
                        (cutoff.isoformat(),),
                    )
                    n = cur.rowcount
                elif target == "traces":
                    cutoff_ns = int(cutoff.timestamp() * 1_000_000_000)
                    n = conn.execute("DELETE FROM traces WHERE start_ns < ?", (cutoff_ns,)).rowcount
                else:
                    # Timestamps stored as ISO strings compare lexicographically when consistently formatted.
                    cur = conn.execute(f"DELETE FROM {target} WHERE {col} < ?", (cutoff.isoformat(),))
                    n = cur.rowcount
            results[p["policy_name"]] = n
            self.compliance.mark_policy_purged(p["policy_name"], n)
        return results

    def _audit(self, event: str, *, actor: str, detail: dict[str, Any]) -> None:
        if self.audit_chain is not None:
            self.audit_chain.append(event=event, actor=actor, action=event, outcome="allow", detail=detail)
        else:
            self.repo.append_audit(event, actor=actor, detail=json.dumps(detail, ensure_ascii=False)[:500])
