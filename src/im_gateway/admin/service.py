"""Business service layer for the management API and SPA console.

Wraps typed repositories, runtime services and orchestrator handles so HTTP
handlers stay thin and every mutating action records an audit-chain entry.
Dynamic operator overrides (default profile, fallback chain, routing rules,
queue pause state, plugin enablement) are persisted to ``runtime_state_path``
and restored on startup.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import SecretStr

from im_gateway.admin.schemas import (
    AgentTestRequest,
    ArchiveReplayRequest,
    ConfigValidateRequest,
    DLQDeleteRequest,
    DLQReplayRequest,
    FallbackChainRequest,
    MemoryCreateRequest,
    ReminderCreateRequest,
    RetentionPolicyRequest,
    RoleAssignRequest,
    RoleCreateRequest,
    SimulateChatRequest,
    ThreatInspectRequest,
    ABACRulesUpdateRequest,
    ABACTestRequest,
    ApprovalDecideRequest,
    CronJobCreateRequest,
    CronJobUpdateRequest,
    KBAttachmentIngestRequest,
    KBCreateRequest,
    KBIngestRequest,
    KBSearchRequest,
    KBUpdateRequest,
)
from im_gateway.agent.memory import MemoryManager
from im_gateway.agent.slash import parse_remind_when
from im_gateway.config.redaction import Redactor
from im_gateway.config.settings import Settings
from im_gateway.config.snapshots import SnapshotStore
from im_gateway.config.validation import diff_settings, validate_deep
from im_gateway.domain.enums import ChannelType
from im_gateway.domain.events import EventEnvelope
from im_gateway.observability.alerts import AlertManager, generate_operations_report, render_report_markdown
from im_gateway.observability.logging import get_logger
from im_gateway.observability.metrics import metrics
from im_gateway.observability.otel import Tracer, waterfall
from im_gateway.security.compliance import ComplianceService
from im_gateway.security.integrity import sign_checkpoint
from im_gateway.security.policy import PolicyEngine
from im_gateway.security.rbac import PERMISSIONS_CATALOG, RBACEngine
from im_gateway.security.threat import ThreatDetector
from im_gateway.storage.attachments import AttachmentRepository
from im_gateway.storage.query import F, builder_for
from im_gateway.storage.repositories import (
    AlertRepository,
    ArchiveRepository,
    AuditChainRepository,
    ComplianceRepository,
    DeadLetterRepository,
    MemoryRepository,
    PluginStateRepository,
    QueueRepository,
    RBACRepository,
    ReminderRepository,
    TraceRepository,
    UsageRepository,
)

logger = get_logger("admin.service")

_RUNTIME_MUTABLE_FIELDS = {
    "log_level", "agent_timeout_seconds", "rate_limit_per_minute",
    "max_history_tokens", "cleanup_interval_seconds", "event_max_retries",
    "agent_provider", "enable_builtin_plugins", "enable_pii_outbound_mask",
}


@dataclass
class AdminContext:
    settings: Settings
    repo: Any
    orchestrator: Any = None
    runtime: Any = None
    profiles: Any = None
    workers: Any = None
    adapters: Any = None
    rule_engine: Any = None
    plugins_inprocess: Any = None
    plugins_sandbox: Any = None
    pkg_manager: Any = None
    hook_bus: Any = None
    snapshot_store: SnapshotStore | None = None
    alert_manager: AlertManager | None = None
    health_service: Any = None
    tracer: Tracer | None = None
    rbac_engine: RBACEngine | None = None
    compliance_service: ComplianceService | None = None
    policy_engine: PolicyEngine | None = None
    threat_detector: ThreatDetector | None = None
    redactor: Redactor = field(default_factory=Redactor)
    runtime_state_path: Path | None = None
    abac_engine: Any = None
    approval_service: Any = None
    cron_store: Any = None
    cron_runner: Any = None
    kb_service: Any = None
    started_at: float = field(default_factory=time.time)

    @property
    def is_postgres(self) -> bool:
        from im_gateway.storage.postgres import PostgresRepository

        return isinstance(self.repo, PostgresRepository)


class AdminService:
    def __init__(self, ctx: AdminContext) -> None:
        self.ctx = ctx
        r = ctx.repo
        self.queue_repo = QueueRepository(r)
        self.dlq_repo = DeadLetterRepository(r)
        self.archive_repo = ArchiveRepository(r)
        self.usage_repo = UsageRepository(r)
        self.memory_repo = MemoryRepository(r)
        self.reminder_repo = ReminderRepository(r)
        self.audit_chain = AuditChainRepository(r)
        self.rbac_repo = RBACRepository(r)
        self.plugin_state_repo = PluginStateRepository(r)
        self.trace_repo = TraceRepository(r)
        self.alert_repo = AlertRepository(r)
        self.compliance_repo = ComplianceRepository(r)
        self.attachment_repo = AttachmentRepository(r, postgres=self.ctx.is_postgres)

        self.rbac = ctx.rbac_engine or RBACEngine(self.rbac_repo)
        self.compliance = ctx.compliance_service or ComplianceService(
            r, audit_chain=self.audit_chain, compliance_repo=self.compliance_repo
        )
        self.memory_manager = MemoryManager(self.memory_repo)
        self.snapshots = ctx.snapshot_store or SnapshotStore(Path("data/config_snapshots"))
        self.redactor = ctx.redactor or Redactor()
        self.threat = ctx.threat_detector or ThreatDetector(redactor=self.redactor)
        self._state = self._load_state()
        self._apply_saved_state()


    # ==================================================================
    # ABAC data-scope enforcement helpers
    # ==================================================================
    def _abac_active(self, principal: Any) -> bool:
        return self.ctx.abac_engine is not None and principal is not None and getattr(principal, "via", "") != "bootstrap"

    def _abac_check(self, action: str, resource: dict[str, Any], principal: Any = None, client_ip: str = "") -> None:
        eng = self.ctx.abac_engine
        if eng is None or principal is None:
            return
        if not self._abac_active(principal):
            return  # emergency superuser escape hatch (documented)
        dec = eng.authorize(
            subject=getattr(principal, "subject", "unknown"),
            action=action, resource=resource,
            attributes={"via": getattr(principal, "via", ""), "scopes": list(getattr(principal, "scopes", None) or [])},
            client_ip=client_ip or getattr(principal, "client_ip", ""),
        )
        if not dec.allowed:
            self._audit("abac.denied", actor=getattr(principal, "subject", "unknown"), resource=action, outcome="deny")
            raise PermissionError(f"ABAC 数据权限拒绝：{dec.reason}")

    def _abac_filter_items(self, items: list[dict[str, Any]], action: str, mapper: Any, principal: Any = None, client_ip: str = "") -> list[dict[str, Any]]:
        eng = self.ctx.abac_engine
        if not self._abac_active(principal):
            return items
        return eng.filter_resources(
            items, subject=getattr(principal, "subject", "unknown"), action=action,
            attributes={"via": getattr(principal, "via", ""), "scopes": list(getattr(principal, "scopes", None) or [])},
            client_ip=client_ip or getattr(principal, "client_ip", ""), resource_mapper=mapper,
        )
    # ==================================================================
    # Runtime state persistence
    # ==================================================================
    def _load_state(self) -> dict[str, Any]:
        p = self.ctx.runtime_state_path
        if p and p.exists():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                pass
        return {}

    def _save_state(self) -> None:
        p = self.ctx.runtime_state_path
        if not p:
            return
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._state, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(p)
        except OSError as exc:
            logger.warning("runtime_state_save_failed", extra={"error": str(exc)})

    def _apply_saved_state(self) -> None:
        st = self._state
        default_profile = st.get("default_profile")
        if default_profile and self.ctx.orchestrator is not None:
            self.ctx.orchestrator.default_profile = default_profile
        chain = st.get("fallback_chain")
        if isinstance(chain, list) and self.ctx.orchestrator is not None:
            self.ctx.orchestrator.fallback_chain = list(chain)
        rules = st.get("routing_rules")
        if isinstance(rules, list) and self.ctx.rule_engine is not None:
            try:
                self.ctx.rule_engine.replace_all(rules)
            except Exception as exc:
                logger.warning("saved_rules_invalid", extra={"error": str(exc)})
        if st.get("queue_paused") and self.ctx.workers is not None:
            self.ctx.workers.pause()
        enabled_map = st.get("plugin_enabled") or {}
        for name, enabled in enabled_map.items():
            if self.ctx.plugins_inprocess is not None:
                self.ctx.plugins_inprocess.set_enabled(name, bool(enabled))
            if self.ctx.plugins_sandbox is not None:
                self.ctx.plugins_sandbox.set_enabled(name, bool(enabled))

    def _audit(self, event: str, *, actor: str, action: str = "", resource: str = "", detail: dict[str, Any] | None = None, outcome: str = "allow") -> None:
        safe_detail = self.redactor.redact_obj(detail or {})
        try:
            self.audit_chain.append(
                event=event, actor=actor, action=action or event,
                resource=resource, outcome=outcome, detail=safe_detail,
            )
        except Exception as exc:
            logger.warning("admin_audit_append_failed", extra={"error": str(exc)})
        if self.ctx.repo is not None and hasattr(self.ctx.repo, "append_audit"):
            try:
                self.ctx.repo.append_audit(event, actor=actor, detail=json.dumps(safe_detail, ensure_ascii=False)[:1000])
            except Exception:
                pass

    # ==================================================================
    # Overview & dashboard
    # ==================================================================
    def overview(self) -> dict[str, Any]:
        now = datetime.now(UTC)
        queue_stats = self.ctx.workers.stats() if self.ctx.workers is not None else (self.queue_repo.stats() if self.queue_repo else {})
        usage_today = self.usage_repo.totals(since=now - timedelta(hours=24))
        by_provider = self.usage_repo.by_provider(since=now - timedelta(hours=24))
        with self.ctx.repo.connection() as conn:
            active_sessions = int(conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0])
            pending_reminders = int(conn.execute("SELECT COUNT(*) FROM reminders WHERE status='pending'").fetchone()[0])
        health_report = []
        if self.ctx.orchestrator is not None:
            for h in self.ctx.orchestrator.health_report():
                health_report.append(h.__dict__ if hasattr(h, "__dict__") else dict(h))
        available_backends = sum(1 for h in health_report if h.get("available"))
        plugins = self.list_plugins()
        enabled_plugins = sum(1 for p in plugins if p.get("enabled"))
        recent_audit = self.audit_chain.list(limit=12)
        return {
            "service": self.ctx.settings.app_name,
            "environment": self.ctx.settings.environment,
            "uptime_seconds": round(time.time() - self.ctx.started_at, 1),
            "default_profile": self.ctx.orchestrator.default_profile if self.ctx.orchestrator else self.ctx.settings.agent_provider,
            "fallback_chain": list(self.ctx.orchestrator.fallback_chain) if self.ctx.orchestrator else [],
            "queue": queue_stats,
            "dlq_unreplayed": self.dlq_repo.count(unreplayed_only=True) if self.dlq_repo else 0,
            "dlq_total": self.dlq_repo.count() if self.dlq_repo else 0,
            "sessions_total": active_sessions,
            "archive_messages_total": self.archive_repo.count(),
            "pending_reminders": pending_reminders,
            "usage_24h": usage_today,
            "by_provider_24h": by_provider,
            "agents": {"profiles_total": len(health_report), "available": available_backends, "health": health_report},
            "plugins": {"total": len(plugins), "enabled": enabled_plugins},
            "alerts_firing": self.alert_repo.firing_count(),
            "adapters": self.ctx.adapters.summary() if self.ctx.adapters is not None else [],
            "recent_audit": recent_audit,
        }

    # ==================================================================
    # Sessions & messages
    # ==================================================================
    def list_sessions(
        self, *, channel: str | None = None, state: str | None = None,
        search: str = "", limit: int = 50, offset: int = 0,
        principal: Any = None, client_ip: str = "",
    ) -> dict[str, Any]:
        qb = builder_for("sessions", postgres=self.ctx.is_postgres)
        if channel:
            qb.where(F("channel") == channel)
        if state:
            qb.where(F("state") == state)
        if search:
            qb.where(F("chat_id").contains(search))
        if self._abac_active(principal):
            qb.order_by(F("last_active_at").desc()).limit(2000).offset(0)
        else:
            qb.order_by(F("last_active_at").desc()).limit(limit).offset(max(0, offset))
        with self.ctx.repo.connection() as conn:
            page = qb.execute_page(conn)
        all_items = []
        for row in page.items:
            s = self.ctx.repo.load_session(row["channel"], row["chat_id"])
            all_items.append({
                **row,
                "session_id": row["session_id"],
                "persona": s.context.persona if s else "",
                "profile": (s.context.variables.get("profile", "") if s else ""),
                "message_count": len(s.messages) if s else 0,
                "summary_preview": (s.context.summary[:120] if s and s.context.summary else ""),
            })
        filtered = self._abac_filter_items(
            all_items, "sessions:read",
            lambda it: {"chat_id": it.get("chat_id", ""), "channel": it.get("channel", ""), "chat_type": it.get("chat_type", "")},
            principal=principal, client_ip=client_ip,
        )
        sliced = filtered[offset:offset + limit]
        out = {**page.to_dict(), "items": sliced, "total": len(filtered) if self._abac_active(principal) else page.total}
        return out

    def get_session(self, channel: str, chat_id: str, *, principal: Any = None, client_ip: str = "") -> dict[str, Any] | None:
        self._abac_check("sessions:read", {"chat_id": chat_id, "channel": channel}, principal=principal, client_ip=client_ip)
        s = self.ctx.repo.load_session(channel, chat_id)
        if s is None:
            return None
        data = s.model_dump(mode="json")
        data["messages"] = [
            {
                "message_id": m.message_id, "role": m.role,
                "text": m.plain_text, "created_at": m.created_at.isoformat(),
            }
            for m in s.messages
        ]
        runtime_state = ""
        if self.ctx.runtime is not None and getattr(self.ctx.runtime, "fsm", None) is not None:
            try:
                runtime_state = self.ctx.runtime.fsm.current_state(s).value
            except Exception:
                pass
        data["runtime_state"] = runtime_state
        data["message_count"] = len(s.messages)
        return data

    def patch_session(self, channel: str, chat_id: str, *, profile: str | None = None, persona: str | None = None, system_prompt: str | None = None, clear_profile: bool = False, actor: str = "admin") -> dict[str, Any]:
        s = self.ctx.repo.load_session(channel, chat_id)
        if s is None:
            raise KeyError("会话不存在")
        if clear_profile:
            s.context.variables.pop("profile", None)
        elif profile:
            if self.ctx.profiles is not None:
                self.ctx.profiles.get(profile)  # raises KeyError if unknown
            s.context.variables["profile"] = profile
        if persona:
            s.context.persona = persona
        if system_prompt is not None:
            s.context.system_prompt = system_prompt
        s.touch()
        self.ctx.repo.save_session(s)
        self._audit("admin.session_patch", actor=actor, resource=f"{channel}:{chat_id}", detail={"profile": profile, "persona": persona, "clear_profile": clear_profile})
        return self.get_session(channel, chat_id) or {}

    def delete_session(self, channel: str, chat_id: str, *, actor: str = "admin", keep_messages_only: bool = False) -> bool:
        if self.ctx.runtime is not None:
            self.ctx.runtime.cancel(chat_id)
        if keep_messages_only:
            s = self.ctx.repo.load_session(channel, chat_id)
            if s is not None:
                s.messages.clear()
                s.context.summary = ""
                s.touch()
                self.ctx.repo.save_session(s)
        else:
            with self.ctx.repo.connection() as conn:
                conn.execute("DELETE FROM sessions WHERE channel=? AND chat_id=?" if not self.ctx.is_postgres else "DELETE FROM sessions WHERE channel=%s AND chat_id=%s", (channel, chat_id))
        self._audit("admin.session_delete", actor=actor, resource=f"{channel}:{chat_id}", detail={"messages_only": keep_messages_only})
        return True

    def list_messages(
        self, *, channel: str | None = None, chat_id: str | None = None,
        sender_id: str | None = None, direction: str | None = None,
        search: str = "", limit: int = 50, offset: int = 0,
        principal: Any = None, client_ip: str = "",
    ) -> dict[str, Any]:
        qb = builder_for("message_archive", postgres=self.ctx.is_postgres)
        for col, val in (("channel", channel), ("chat_id", chat_id), ("sender_id", sender_id), ("direction", direction)):
            if val:
                qb.where(F(col) == val)
        if search:
            qb.where(F("content").contains(search))
        qb.select("row_id", "message_id", "channel", "chat_id", "sender_id", "direction", "msg_type", "content", "trace_id", "ts")
        if self._abac_active(principal):
            qb.order_by(F("row_id").desc()).limit(2000).offset(0)
        else:
            qb.order_by(F("row_id").desc()).limit(limit).offset(max(0, offset))
        with self.ctx.repo.connection() as conn:
            page = qb.execute_page(conn)
        data = page.to_dict()
        filtered = self._abac_filter_items(
            data.get("items", []), "messages:read",
            lambda it: {k: it.get(k, "") for k in ("chat_id", "channel", "sender_id", "direction")},
            principal=principal, client_ip=client_ip,
        )
        data["items"] = filtered[offset:offset + limit]
        if self._abac_active(principal):
            data["total"] = len(filtered)
        return data

    # ==================================================================
    # Attachments metadata & extracted text preview
    # ==================================================================
    def list_attachments(
        self, *, channel: str | None = None, chat_id: str | None = None,
        sender_id: str | None = None, kind: str | None = None, status: str | None = None,
        search: str = "", limit: int = 50, offset: int = 0,
        principal: Any = None, client_ip: str = "",
    ) -> dict[str, Any]:
        abac_on = self._abac_active(principal)
        data = self.attachment_repo.list(
            channel=channel, chat_id=chat_id, sender_id=sender_id, kind=kind, status=status,
            search=search, limit=limit, offset=offset, cap_limit=(2000 if abac_on else None),
        )
        filtered = self._abac_filter_items(
            data.get("items", []), "messages:read",
            lambda it: {k: it.get(k, "") for k in ("chat_id", "channel", "sender_id")},
            principal=principal, client_ip=client_ip,
        )
        if abac_on:
            data["items"] = filtered[offset:offset + limit]
            data["total"] = len(filtered)
            data["has_more"] = offset + len(data["items"]) < data["total"]
        else:
            data["items"] = filtered
        return data

    def get_attachment(self, attachment_ref: str, *, principal: Any = None, client_ip: str = "") -> dict[str, Any] | None:
        row = self.attachment_repo.get(attachment_ref)
        if row is None:
            return None
        self._abac_check(
            "messages:read",
            {"chat_id": row.get("chat_id", ""), "channel": row.get("channel", ""), "sender_id": row.get("sender_id", "")},
            principal=principal, client_ip=client_ip,
        )
        preview = ""
        sidecar = str(row.get("extracted_path") or "")
        if sidecar and sidecar.endswith(".txt"):
            try:
                p = Path(sidecar)
                if p.is_file():
                    with p.open("rb") as fh:
                        preview = fh.read(65_536).decode("utf-8", errors="replace")[:4000]
            except OSError:
                preview = ""
        row["extracted_text_preview"] = preview
        row["blob_exists"] = bool(row.get("storage_path") and Path(str(row["storage_path"])).is_file())
        return row

    # ==================================================================
    # Queue, events & DLQ
    # ==================================================================
    def list_events(self, *, status: str | None = None, channel: str | None = None, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        qb = builder_for("event_queue", postgres=self.ctx.is_postgres).select(
            "id", "event_id", "channel", "chat_id", "priority", "handler", "status",
            "attempts", "max_attempts", "next_run_at", "worker_id", "last_error", "created_at", "updated_at",
        )
        if status:
            qb.where(F("status") == status)
        if channel:
            qb.where(F("channel") == channel)
        qb.order_by(F("id").desc()).limit(limit).offset(max(0, offset))
        with self.ctx.repo.connection() as conn:
            page = qb.execute_page(conn)
        return {**page.to_dict(), "stats": self.ctx.workers.stats() if self.ctx.workers else (self.queue_repo.stats() if self.queue_repo else {})}

    def set_queue_paused(self, paused: bool, *, actor: str = "admin") -> dict[str, Any]:
        if self.ctx.workers is not None:
            if paused:
                self.ctx.workers.pause()
            else:
                self.ctx.workers.resume()
        self._state["queue_paused"] = paused
        self._save_state()
        self._audit("admin.queue_pause" if paused else "admin.queue_resume", actor=actor)
        return {"paused": paused}

    def retry_events(self, queue_ids: list[int], *, actor: str = "admin") -> dict[str, Any]:
        ok = 0
        for qid in queue_ids:
            if self.queue_repo is not None and self.queue_repo.retry_item(int(qid)):
                ok += 1
        self._audit("admin.queue_retry", actor=actor, detail={"requested": len(queue_ids), "retried": ok})
        return {"requested": len(queue_ids), "retried": ok}

    def list_dlq(self, *, limit: int = 50, offset: int = 0, channel: str | None = None, unreplayed_only: bool = False, chat_id: str | None = None) -> dict[str, Any]:
        if self.dlq_repo is None:
            return {"items": [], "total": 0, "limit": limit, "offset": offset}
        items = self.dlq_repo.list(limit=limit, offset=offset, channel=channel, unreplayed_only=unreplayed_only, chat_id=chat_id)
        for it in items:
            it["payload_preview"] = (it.get("payload") or "")[:200]
        return {"items": items, "total": self.dlq_repo.count(unreplayed_only=unreplayed_only), "limit": limit, "offset": offset}

    def replay_dlq(self, req: DLQReplayRequest, *, actor: str = "admin") -> dict[str, Any]:
        if self.ctx.repo is None or self.dlq_repo is None or self.queue_repo is None:
            raise RuntimeError("DLQ 重放需要 SQLite 队列仓储支持")
        from im_gateway.gateway.replay import ReplayService

        svc = ReplayService(
            repo=self.ctx.repo, dlq_repo=self.dlq_repo,
            queue_repo=self.queue_repo, archive_repo=self.archive_repo,
        )
        result = svc.replay_dlq(
            ids=req.ids, channel=req.channel, limit=req.limit,
            dry_run=req.dry_run, actor=actor,
        )
        self._audit("admin.dlq_replay", actor=actor, detail={"req": req.model_dump(), "result": {k: result.get(k) for k in ("job_id", "total", "succeeded", "failed", "dry_run")}})
        return result

    def delete_dlq(self, req: DLQDeleteRequest, *, actor: str = "admin") -> dict[str, Any]:
        n = self.dlq_repo.delete(req.ids) if self.dlq_repo else 0
        self._audit("admin.dlq_delete", actor=actor, detail={"ids": req.ids, "deleted": n})
        return {"deleted": n}

    async def replay_archive(self, req: ArchiveReplayRequest, *, actor: str = "admin") -> dict[str, Any]:
        items = self.archive_repo.query(
            chat_id=req.chat_id, channel=req.channel,
            since=datetime.now(UTC) - timedelta(minutes=req.since_minutes),
            limit=req.limit,
        )
        candidates = []
        for r in items:
            if r.get("direction") != "inbound":
                continue
            env = EventEnvelope(
                event_id=f"{r['message_id']}-replay-{uuid.uuid4().hex[:8]}",
                channel=ChannelType(r["channel"]), event_type="im.message.replay",
                chat_id=r["chat_id"], sender_id=r["sender_id"],
                message_id=r["message_id"], text=r.get("content") or "",
                trace_id=r.get("trace_id") or "",
            )
            candidates.append(env)
        enqueued = 0
        if not req.dry_run:
            for ev in candidates:
                if self.ctx.workers is not None:
                    ok = await self.ctx.workers.submit(ev, handler=req.handler)
                elif self.queue_repo is not None:
                    ok = self.queue_repo.enqueue(ev, handler=req.handler, record_dedup=False)
                else:
                    ok = False
                if ok:
                    enqueued += 1
        result = {
            "dry_run": req.dry_run, "matched": len(candidates), "enqueued": enqueued,
            "sample_ids": [e.event_id for e in candidates[:10]],
        }
        self._audit("admin.archive_replay", actor=actor, detail={**req.model_dump(), "result": {k: result[k] for k in ("matched", "enqueued")}})
        return result

    # ==================================================================
    # Plugins & hooks
    # ==================================================================
    def list_plugins(self) -> list[dict[str, Any]]:
        merged: dict[str, dict[str, Any]] = {}
        for row in self.plugin_state_repo.list():
            merged[row["name"]] = {
                "name": row["name"], "version": row.get("version", ""),
                "enabled": bool(row.get("enabled", True)), "config": row.get("config", {}),
                "status": row.get("status", "ok"), "last_error": row.get("last_error", ""),
                "mode": "state-only", "loaded": False, "stats": row.get("stats", {}),
            }
        if self.ctx.plugins_inprocess is not None and hasattr(self.ctx.plugins_inprocess, "details"):
            for d in self.ctx.plugins_inprocess.details():
                prev = merged.get(d["name"], {})
                merged[d["name"]] = {**prev, **d, "config": prev.get("config", {})}
        if self.ctx.plugins_sandbox is not None:
            for s in self.ctx.plugins_sandbox.stats():
                prev = merged.get(s["name"], {})
                merged[s["name"]] = {
                    **prev, "name": s["name"], "enabled": s.get("enabled", True),
                    "mode": "subprocess", "loaded": True, "stats": s,
                }
        if self.ctx.pkg_manager is not None:
            for pkg in self.ctx.pkg_manager.list_installed():
                name = pkg.get("name", "")
                if not name:
                    continue
                prev = merged.get(name, {})
                if prev.get("mode") in (None, "state-only") or not prev.get("version"):
                    merged[name] = {**prev, "version": pkg.get("version", prev.get("version", "")), "package": pkg}
                    merged[name].setdefault("mode", "package")
                    merged[name].setdefault("enabled", True)
        overrides = self._state.get("plugin_enabled") or {}
        for name, enabled in overrides.items():
            if name in merged:
                merged[name]["enabled"] = bool(enabled)
        return sorted(merged.values(), key=lambda x: x["name"])

    def set_plugin_enabled(self, name: str, enabled: bool, *, actor: str = "admin") -> dict[str, Any]:
        found = False
        if self.ctx.plugins_inprocess is not None and self.ctx.plugins_inprocess.set_enabled(name, enabled):
            found = True
        if self.ctx.plugins_sandbox is not None and self.ctx.plugins_sandbox.set_enabled(name, enabled):
            found = True
        existing = self.plugin_state_repo.get(name) or {}
        self.plugin_state_repo.save(name, enabled=enabled, version=existing.get("version", ""))
        overrides = self._state.setdefault("plugin_enabled", {})
        overrides[name] = enabled
        self._save_state()
        self._audit("admin.plugin_enable" if enabled else "admin.plugin_disable", actor=actor, resource=name)
        if not found and not existing:
            raise KeyError(f"插件 {name} 未找到")
        return {"name": name, "enabled": enabled}

    def reload_plugin(self, name: str | None = None, *, actor: str = "admin") -> dict[str, Any]:
        results: dict[str, bool] = {}
        if self.ctx.plugins_inprocess is not None:
            if name:
                try:
                    results[f"inprocess:{name}"] = bool(self.ctx.plugins_inprocess.reload_plugin(name))
                except Exception as exc:
                    self.plugin_state_repo.save(name, status="error", last_error=str(exc)[:300])
                    results[f"inprocess:{name}"] = False
            else:
                self.ctx.plugins_inprocess.reload_all()
                results["inprocess:*"] = True
        if self.ctx.plugins_sandbox is not None:
            if name:
                results[f"subprocess:{name}"] = bool(self.ctx.plugins_sandbox.reload_plugin(name))
            elif hasattr(self.ctx.plugins_sandbox, "reload_all"):
                self.ctx.plugins_sandbox.reload_all()
                results["subprocess:*"] = True
            else:
                self.ctx.plugins_sandbox.close_all()
                self.ctx.plugins_sandbox.load_all()
                results["subprocess:*"] = True
        self._audit("admin.plugin_reload", actor=actor, resource=name or "*", detail={"results": results})
        return {"results": results}

    def update_plugin_config(self, name: str, config: dict[str, Any], *, actor: str = "admin") -> dict[str, Any]:
        # Validate against manifest config_schema if present on disk
        manifest = self._find_manifest(name)
        if manifest is not None and hasattr(manifest, "validate_config"):
            errs = manifest.validate_config(config)
            if errs:
                raise ValueError("插件配置校验失败: " + "; ".join(errs))
        existing = self.plugin_state_repo.get(name) or {}
        self.plugin_state_repo.save(name, config=config, version=existing.get("version", ""))
        # Push config live to running instances so no manual restart is required.
        applied_live = False
        for loader in (self.ctx.plugins_inprocess, self.ctx.plugins_sandbox):
            if loader is not None and hasattr(loader, "set_config"):
                try:
                    if loader.set_config(name, config):
                        applied_live = True
                except Exception as exc:
                    logger.warning("plugin_live_config_failed", extra={"plugin": name, "error": str(exc)})
        self._audit("admin.plugin_config", actor=actor, resource=name, detail={"keys": list(config.keys()), "applied_live": applied_live})
        return {"name": name, "config": config, "applied_live": applied_live}

    def _find_manifest(self, name: str) -> Any:
        roots: list[Path] = []
        for loader in (self.ctx.plugins_inprocess, self.ctx.plugins_sandbox):
            root = getattr(loader, "root", None)
            if root:
                roots.append(Path(root))
        for r in roots:
            p = r / name / "plugin.yaml"
            if p.exists():
                from im_gateway.plugins.permissions import PluginManifest

                return PluginManifest.from_file(p)
        return None

    def install_plugin(self, archive_path: str, *, actor: str = "admin") -> dict[str, Any]:
        if self.ctx.pkg_manager is None:
            raise RuntimeError("插件包管理器未启用")
        p = Path(archive_path).resolve()
        if not p.exists() or not p.is_file():
            raise ValueError(f"插件包不存在: {archive_path}")
        info = self.ctx.pkg_manager.install_from_archive(p)
        self._audit("admin.plugin_install", actor=actor, resource=str(info.get("name", "")), detail={"version": info.get("version")})
        return info

    def rollback_plugin(self, name: str, *, actor: str = "admin") -> dict[str, Any]:
        if self.ctx.pkg_manager is None:
            raise RuntimeError("插件包管理器未启用")
        info = self.ctx.pkg_manager.rollback(name)
        self._audit("admin.plugin_rollback", actor=actor, resource=name)
        return info

    def hooks_status(self) -> dict[str, Any]:
        bus = self.ctx.hook_bus
        return {"hooks": bus.stats() if bus is not None else []}

    # ==================================================================
    # Agents, profiles & routing rules
    # ==================================================================
    def list_tools(self) -> dict[str, Any]:
        """List registered gateway tools with risk/permission metadata and governor policy."""
        runtime = self.ctx.runtime
        registry = getattr(runtime, "tools", None) if runtime is not None else None
        governor = getattr(runtime, "tool_governor", None) if runtime is not None else None
        items: list[dict[str, Any]] = []
        if registry is not None:
            for name in registry.names():
                spec = registry.get(name)
                if spec is None:
                    continue
                items.append({
                    "name": spec.name,
                    "description": spec.description,
                    "permission": spec.permission,
                    "risk_level": spec.risk_level,
                    "timeout_seconds": spec.timeout_seconds,
                    "max_result_chars": spec.max_result_chars,
                    "policy": governor.policy_for(spec) if governor is not None else "ungoverned",
                })
        return {
            "enabled": registry is not None,
            "governance_enabled": governor is not None,
            "policy": governor.describe_policy() if governor is not None else None,
            "items": items,
        }

    # ---- Knowledge Base & RAG --------------------------------------------

    def _kb(self) -> Any:
        if self.ctx.kb_service is None:
            raise RuntimeError("知识库功能未启用（IMGW_ENABLE_KB=false）")
        return self.ctx.kb_service

    def list_kb_collections(self) -> dict[str, Any]:
        kb = self._kb()
        items = kb.kb_repo.list_collections(limit=500)
        return {"enabled": True, "items": items, "count": len(items)}

    def create_kb_collection(self, body: KBCreateRequest, *, actor: str = "admin") -> dict[str, Any]:
        kb = self._kb()
        col = kb.create_collection(
            name=body.name, title=body.title, description=body.description,
            visibility=body.visibility, owner_id=body.owner_id, acl=body.acl,
            chunk_chars=body.chunk_chars, chunk_overlap=body.chunk_overlap, is_admin=True,
        )
        self._audit("admin.kb_collection_create", actor=actor, resource=col["collection_id"], detail={"name": col["name"], "visibility": col["visibility"]})
        return col

    def update_kb_collection(self, collection_ref: str, body: KBUpdateRequest, *, actor: str = "admin") -> dict[str, Any]:
        kb = self._kb()
        patch = body.model_dump(exclude_none=True)
        updated = kb.kb_repo.update_collection(collection_ref, patch)
        if updated is None:
            raise KeyError(f"知识库不存在：{collection_ref}")
        self._audit("admin.kb_collection_update", actor=actor, resource=updated["collection_id"], detail={"patch_keys": sorted(patch.keys())})
        out = dict(updated)
        if "chunk_chars" in patch or "chunk_overlap" in patch:
            out["note"] = "分块参数仅影响后续导入或内容变更重新导入的文档"
        return out

    def delete_kb_collection(self, collection_ref: str, *, actor: str = "admin") -> dict[str, Any]:
        kb = self._kb()
        col = kb.kb_repo.get_collection(collection_ref)
        if col is None:
            raise KeyError(f"知识库不存在：{collection_ref}")
        kb.kb_repo.delete_collection(col["collection_id"])
        self._audit("admin.kb_collection_delete", actor=actor, resource=col["collection_id"], detail={"name": col["name"]})
        return {"deleted": True, "collection_id": col["collection_id"], "name": col["name"]}

    def list_kb_documents(
        self, *, collection: str = "", status: str | None = None, search: str = "",
        limit: int = 50, offset: int = 0,
    ) -> dict[str, Any]:
        kb = self._kb()
        cid: str | None = None
        if collection:
            col = kb.kb_repo.get_collection(collection)
            if col is None:
                raise KeyError(f"知识库不存在：{collection}")
            cid = col["collection_id"]
        return kb.kb_repo.list_documents(collection_id=cid, status=status, search=search, limit=limit, offset=offset)

    def get_kb_document(self, doc_ref: str) -> dict[str, Any] | None:
        kb = self._kb()
        doc = kb.kb_repo.get_document(doc_ref)
        if doc is None:
            return None
        chunks = kb.kb_repo.list_document_chunks(doc["doc_id"], limit=200)
        doc["chunks"] = [
            {
                "chunk_id": c["chunk_id"], "chunk_index": c["chunk_index"],
                "heading": c["heading"], "start_char": c["start_char"],
                "end_char": c["end_char"], "token_estimate": c["token_estimate"],
                "text": c["text"][:2000], "metadata": c["metadata"],
            }
            for c in chunks
        ]
        return doc

    def delete_kb_document(self, doc_ref: str, *, actor: str = "admin") -> dict[str, Any]:
        res = self._kb().delete_document(doc_ref, is_admin=True)
        self._audit("admin.kb_document_delete", actor=actor, resource=res["deleted_doc_id"], detail={"title": res["title"]})
        return res

    def ingest_kb_text(self, body: KBIngestRequest, *, actor: str = "admin") -> dict[str, Any]:
        res = self._kb().ingest_text(
            collection_ref=body.collection, title=body.title, text=body.text,
            source_ref=body.source_ref, tags=body.tags, sender_id=actor, is_admin=True,
            chunk_chars=body.chunk_chars, chunk_overlap=body.chunk_overlap,
        )
        self._audit("admin.kb_ingest", actor=actor, resource=res["doc_id"], detail={"collection": res["collection"], "chunks": res["chunks"], "action": res["action"]})
        return res

    def ingest_kb_attachment(self, body: KBAttachmentIngestRequest, *, actor: str = "admin") -> dict[str, Any]:
        kb = self._kb()
        row = self.attachment_repo.get(body.attachment_id)
        if row is None:
            raise KeyError(f"附件记录不存在或前缀有歧义：{body.attachment_id}")
        if row.get("status") == "blocked":
            # Security invariant: never bypass message-level prompt-injection block via KB ingest
            self._audit("admin.kb_ingest_attachment_denied", actor=actor, resource=row["attachment_id"], outcome="deny", detail={"reason": "attachment blocked by security policy"})
            raise PermissionError("该附件已被内容安全策略拦截，不能导入知识库")
        storage_path = str(row.get("storage_path") or "")
        p = Path(storage_path)
        if not storage_path or not p.is_file():
            raise KeyError("附件原始文件已不存在（可能已被配额或过期策略清理）")
        data = p.read_bytes()
        res = kb.ingest_bytes(
            collection_ref=body.collection, data=data, filename=str(row.get("file_name") or "document.txt"),
            title=body.title or str(row.get("file_name") or ""), source_ref=f"attachment:{row['attachment_id']}",
            tags=["from-attachment"], sender_id=actor, is_admin=True,
        )
        res["attachment_id"] = row["attachment_id"]
        self._audit("admin.kb_ingest_attachment", actor=actor, resource=res["doc_id"], detail={"attachment_id": row["attachment_id"], "chunks": res["chunks"], "action": res["action"]})
        return res

    def search_kb(self, body: KBSearchRequest) -> dict[str, Any]:
        return self._kb().search(
            body.query, collection_refs=body.collection_refs, top_k=body.top_k,
            mmr=body.mmr, include_all=True, record_citations=False,
        )

    def list_agents(self) -> dict[str, Any]:
        default_profile = self.ctx.orchestrator.default_profile if self.ctx.orchestrator else self.ctx.settings.agent_provider
        fallback_chain = list(self.ctx.orchestrator.fallback_chain) if self.ctx.orchestrator else []
        profiles: dict[str, Any] = {}
        if self.ctx.profiles is not None:
            for n, p in self.ctx.profiles.all().items():
                profiles[n] = {
                    "name": n, "description": p.description, "command": list(p.command),
                    "prompt_mode": getattr(p.prompt_mode, "value", str(p.prompt_mode)),
                    "output_format": getattr(p.output_format, "value", str(p.output_format)),
                    "deprecated": p.deprecated,
                }
        health = []
        if self.ctx.orchestrator is not None:
            for h in self.ctx.orchestrator.health_report():
                health.append(h.__dict__ if hasattr(h, "__dict__") else dict(h))
        return {
            "default_profile": default_profile,
            "fallback_chain": fallback_chain,
            "profiles": profiles,
            "health": health,
        }

    def switch_default_profile(self, profile: str, *, actor: str = "admin") -> dict[str, Any]:
        if self.ctx.profiles is not None:
            p = self.ctx.profiles.get(profile)
            if p is None:
                raise KeyError(f"模型 profile 不存在: {profile}")
        if self.ctx.orchestrator is not None:
            self.ctx.orchestrator.default_profile = profile
        if self.ctx.runtime is not None and hasattr(self.ctx.runtime, "_provider") and self.ctx.orchestrator is None:
            from im_gateway.agent.provider import HeadlessAgentProvider

            self.ctx.runtime._provider = HeadlessAgentProvider(p, default_timeout=self.ctx.settings.agent_timeout_seconds, working_dir=self.ctx.settings.agent_working_dir)
        self._state["default_profile"] = profile
        self._save_state()
        self._audit("admin.agent_switch", actor=actor, resource=profile)
        return {"default_profile": profile, "ok": True}

    def set_fallback_chain(self, req: FallbackChainRequest, *, actor: str = "admin") -> dict[str, Any]:
        names = list(dict.fromkeys(req.chain))
        for n in names:
            if self.ctx.profiles is not None:
                self.ctx.profiles.get(n)
        if self.ctx.orchestrator is not None:
            self.ctx.orchestrator.fallback_chain = names
        self._state["fallback_chain"] = names
        self._save_state()
        self._audit("admin.agent_fallback_chain", actor=actor, detail={"chain": names})
        return {"fallback_chain": names}

    async def test_agent(self, req: AgentTestRequest, *, actor: str = "admin") -> dict[str, Any]:
        if self.ctx.orchestrator is None:
            raise RuntimeError("未配置多后端编排器")
        started = time.perf_counter()
        res = await asyncio.wait_for(
            self.ctx.orchestrator.complete(
                req.prompt, preferred_profile=req.profile,
                allow_fallback=req.allow_fallback,
            ),
            timeout=self.ctx.settings.agent_timeout_seconds + 10,
        )
        out = {
            "reply": res.reply, "profile": res.profile, "session_id": res.session_id,
            "elapsed_seconds": round(res.elapsed_seconds or (time.perf_counter() - started), 3),
            "fell_back": res.fell_back, "attempts": res.attempts,
        }
        self._audit("admin.agent_test", actor=actor, resource=req.profile or "default", detail={"chars": len(req.prompt), "reply_chars": len(res.reply), "fell_back": res.fell_back})
        return out

    def list_rules(self) -> dict[str, Any]:
        rules = self.ctx.rule_engine.list_rules() if self.ctx.rule_engine is not None else []
        return {"rules": rules, "stats": self.ctx.rule_engine.stats if self.ctx.rule_engine is not None else {}}

    def replace_rules(self, raw_rules: list[dict[str, Any]], *, actor: str = "admin") -> dict[str, Any]:
        if self.ctx.rule_engine is None:
            raise RuntimeError("规则引擎未配置")
        self.ctx.rule_engine.replace_all(raw_rules)  # raises ValueError on malformed rules
        self._state["routing_rules"] = raw_rules
        self._save_state()
        self._audit("admin.rules_update", actor=actor, detail={"count": len(raw_rules)})
        return self.list_rules()

    # ==================================================================
    # Configuration & snapshots
    # ==================================================================
    def redacted_config(self) -> dict[str, Any]:
        raw = self.ctx.settings.model_dump(mode="python")
        masked: dict[str, Any] = {}
        for k, v in raw.items():
            if isinstance(v, SecretStr):
                s = v.get_secret_value()
                masked[k] = "<unset>" if not s else f"********(len={len(s)})"
            elif k == "admin_api_tokens":
                masked[k] = {f"<token:{i}>": subj for i, subj in enumerate(v.values())}
            elif k == "postgres_dsn":
                masked[k] = self.redactor.redact(str(v)) if str(v) else "<unset>"
            else:
                masked[k] = self.redactor.redact_obj(v)
        return masked

    def validate_config(self, req: ConfigValidateRequest) -> dict[str, Any]:
        patch = dict(req.patch)
        for secret_key in ("admin_token", "master_key", "feishu_app_secret"):
            if secret_key in patch and isinstance(patch[secret_key], str):
                patch[secret_key] = SecretStr(patch[secret_key])
        try:
            merged = self.ctx.settings.model_dump(mode="python")
            merged.update(patch)
            candidate = Settings.model_validate(merged)
        except Exception as exc:
            return {"ok": False, "validation_error": str(exc), "report": None}
        report = validate_deep(candidate, check_agent_binary=False, check_fs=False)
        diff = diff_settings(self.ctx.settings, candidate)
        safe_diff = {
            k: [self.redactor.redact(str(v[0])) if v[0] is not None else None, self.redactor.redact(str(v[1])) if v[1] is not None else None]
            for k, v in diff.items()
        }
        return {"ok": report.ok, "report": report.to_dict(), "changes": safe_diff}

    def create_snapshot(self, note: str, author: str, *, actor: str = "admin") -> dict[str, Any]:
        snap = self.snapshots.save(self.redacted_config(), author=author or actor, note=note)
        self._audit("admin.config_snapshot", actor=actor, detail={"version": snap.version, "note": note})
        return snap.to_dict()

    def list_snapshots(self, limit: int = 50) -> list[dict[str, Any]]:
        return [s.to_dict() for s in self.snapshots.list(limit=limit)]

    def diff_snapshots(self, from_v: int, to_v: int) -> dict[str, Any]:
        return self.snapshots.diff(from_v, to_v)

    def rollback_snapshot(self, version: int, *, actor: str = "admin") -> dict[str, Any]:
        snap = self.snapshots.rollback(version, author=actor)
        applied, skipped = [], []
        for k, v in snap.data.items():
            if k in _RUNTIME_MUTABLE_FIELDS and v is not None:
                setattr(self.ctx.settings, k, v)
                applied.append(k)
            else:
                skipped.append(k)
        self._audit("admin.config_rollback", actor=actor, detail={"version": version, "applied": applied})
        return {"version": snap.version, "applied_fields": applied, "restart_required_fields": skipped, "note": "敏感字段与密钥不会被快照回滚覆盖"}

    # ==================================================================
    # Audit, metrics, traces, health, alerts & reports
    # ==================================================================
    def list_audit(self, *, limit: int = 100, before_seq: int | None = None, actor: str | None = None, event: str | None = None) -> dict[str, Any]:
        rows = self.audit_chain.list(limit=min(limit, 500), before_seq=before_seq, actor=actor, event=event)
        for r in rows:
            if isinstance(r.get("detail"), str):
                try:
                    r["detail"] = json.loads(r["detail"])
                except json.JSONDecodeError:
                    pass
        return {"items": rows, "head": {"seq": self.audit_chain.head()[0], "hash": self.audit_chain.head()[1]}}

    def verify_audit(self) -> dict[str, Any]:
        v = self.audit_chain.verify_all()
        seq, head_hash = self.audit_chain.head()
        return {
            "ok": v.ok, "checked": v.checked, "first_bad_seq": v.first_bad_seq,
            "reason": v.reason, "head_hash": head_hash, "head_seq": seq,
        }

    def create_audit_checkpoint(self, *, actor: str = "admin") -> dict[str, Any]:
        seq, head_hash = self.audit_chain.head()
        secret = (self.ctx.settings.master_key.get_secret_value() or "imgw-dev-checkpoint").encode()
        sig = sign_checkpoint(head_hash, seq, secret)
        self._audit("admin.audit_checkpoint", actor=actor, detail={"seq": seq, "head_hash": head_hash, "signature": sig})
        return {"seq": seq, "head_hash": head_hash, "signature": sig, "algorithm": "hmac-sha256"}

    def metrics_summary(self) -> dict[str, Any]:
        snap = metrics.snapshot()
        return {
            "metrics": snap,
            "usage_total": self.usage_repo.totals(),
            "usage_24h": self.usage_repo.totals(since=datetime.now(UTC) - timedelta(hours=24)),
            "by_provider_24h": self.usage_repo.by_provider(since=datetime.now(UTC) - timedelta(hours=24)),
        }

    def list_traces(self, *, limit: int = 50, service: str | None = None) -> dict[str, Any]:
        if self.ctx.tracer is not None:
            self.ctx.tracer.flush()
        return {"items": self.trace_repo.recent(limit=limit, service=service)}

    def get_trace(self, trace_id: str) -> dict[str, Any]:
        return waterfall(self.trace_repo.get_trace(trace_id))

    def health(self) -> tuple[int, dict[str, Any]]:
        if self.ctx.health_service is not None:
            return self.ctx.health_service.readiness(force=True)
        return 200, {"status": "healthy", "ok": True}

    def collect_alert_values(self) -> dict[str, float]:
        q = self.queue_repo.stats() if self.queue_repo is not None else {}
        values = {
            "queue.pending": float(q.get("pending", 0)),
            "queue.processing": float(q.get("processing", 0)),
            "queue.dlq_unreplayed": float(self.dlq_repo.count(unreplayed_only=True)) if self.dlq_repo else 0.0,
        }
        hsum = self.metrics_summary()["metrics"]["timers"].get("gateway.handle_seconds", {})
        values["latency.handle_p95_seconds"] = float(hsum.get("p95", 0.0) or 0.0)
        if self.ctx.orchestrator is not None:
            values["agent.available_profiles"] = float(sum(1 for h in self.ctx.orchestrator.health_report() if h.available))
        values["audit.chain_ok"] = 1.0 if self.audit_chain.verify_all().ok else 0.0
        return values

    def list_alerts(self, status: str | None = None, limit: int = 100) -> dict[str, Any]:
        return {
            "items": self.alert_repo.list(status=status, limit=limit),
            "firing_count": self.alert_repo.firing_count(),
            "rules": self.ctx.alert_manager.list_rules() if self.ctx.alert_manager is not None else [],
            "values": self.collect_alert_values(),
        }

    def resolve_alert(self, alert_id: str, *, actor: str = "admin") -> dict[str, Any]:
        ok = self.alert_repo.resolve(alert_id)
        self._audit("admin.alert_resolve", actor=actor, resource=alert_id, outcome="allow" if ok else "deny")
        return {"resolved": ok}

    async def evaluate_alerts(self, *, actor: str = "admin") -> dict[str, Any]:
        if self.ctx.alert_manager is None:
            return {"evaluated": False, "events": []}
        events = await self.ctx.alert_manager.evaluate(self.collect_alert_values())
        self._audit("admin.alert_evaluate", actor=actor, detail={"emitted": len(events)})
        return {"evaluated": True, "events": events}

    def operations_report(self, hours: int = 24, *, markdown: bool = False) -> Any:
        rep = generate_operations_report(
            usage_repo=self.usage_repo, queue_repo=self.queue_repo,
            dlq_repo=self.dlq_repo, archive_repo=self.archive_repo,
            alert_repo=self.alert_repo, audit_chain=self.audit_chain, hours=hours,
        )
        return render_report_markdown(rep) if markdown else rep

    # ==================================================================
    # RBAC management
    # ==================================================================
    def list_roles(self) -> dict[str, Any]:
        self.rbac.ensure_default_roles()
        return {"roles": self.rbac_repo.list_roles(), "permissions_catalog": PERMISSIONS_CATALOG}

    def create_role(self, req: RoleCreateRequest, *, actor: str = "admin") -> dict[str, Any]:
        role = self.rbac.create_role(req.name, req.permissions, description=req.description, parent_role=req.parent_role)
        self._audit("admin.rbac_role_create", actor=actor, resource=req.name, detail={"permissions": req.permissions})
        return role

    def update_role(self, name: str, permissions: list[str], *, actor: str = "admin") -> dict[str, Any]:
        role = self.rbac.update_role_permissions(name, permissions)
        self._audit("admin.rbac_role_update", actor=actor, resource=name, detail={"permissions": permissions})
        return role

    def delete_role(self, name: str, *, actor: str = "admin") -> dict[str, Any]:
        self.rbac.delete_role(name)
        self._audit("admin.rbac_role_delete", actor=actor, resource=name)
        return {"deleted": True}

    def assign_role(self, req: RoleAssignRequest, *, actor: str = "admin") -> dict[str, Any]:
        self.rbac.assign(req.subject_id, req.role_name, scope=req.scope, granted_by=actor)
        self._audit("admin.rbac_assign", actor=actor, resource=req.subject_id, detail={"role": req.role_name, "scope": req.scope})
        return {"assigned": True, "subject_id": req.subject_id, "role_name": req.role_name, "scope": req.scope}

    def revoke_role(self, req: RoleAssignRequest, *, actor: str = "admin") -> dict[str, Any]:
        ok = self.rbac.revoke(req.subject_id, req.role_name, scope=req.scope)
        self._audit("admin.rbac_revoke", actor=actor, resource=req.subject_id, detail={"role": req.role_name, "scope": req.scope})
        return {"revoked": ok}

    def list_assignments(self, limit: int = 500) -> dict[str, Any]:
        return {"items": self.rbac_repo.list_assignments(limit=limit)}

    def explain_permission(self, subject_id: str, permission: str) -> dict[str, Any]:
        return self.rbac.explain(subject_id, permission).to_dict()

    # ==================================================================
    # Memories & reminders
    # ==================================================================
    def list_memories(self, *, subject_id: str = "", scope: str = "user", limit: int = 200) -> dict[str, Any]:
        if subject_id:
            rows = self.memory_repo.list_for_subject(scope, subject_id, limit=limit)
        else:
            ph = "%s" if self.ctx.is_postgres else "?"
            with self.ctx.repo.connection() as conn:
                rows = [dict(r) for r in conn.execute(f"SELECT * FROM memories ORDER BY updated_at DESC LIMIT {ph}", (min(limit, 500),)).fetchall()]
        return {"items": rows, "count": len(rows)}

    def create_memory(self, req: MemoryCreateRequest, *, actor: str = "admin") -> dict[str, Any]:
        mid = self.memory_manager.remember(
            scope=req.scope, subject_id=req.subject_id, content=req.content,
            kind=req.kind, importance=req.importance,
        )
        self._audit("admin.memory_create", actor=actor, resource=mid, detail={"subject_id": req.subject_id, "kind": req.kind})
        return self.memory_repo.get(mid) or {"id": mid}

    def delete_memories(self, memory_ids: list[str], *, actor: str = "admin") -> dict[str, Any]:
        n = self.memory_repo.delete(memory_ids)
        self._audit("admin.memory_delete", actor=actor, detail={"count": n})
        return {"deleted": n}

    def list_reminders(self, *, chat_id: str | None = None, status: str | None = None) -> dict[str, Any]:
        return {"items": self.reminder_repo.list(chat_id=chat_id, status=status)}

    def create_reminder(self, req: ReminderCreateRequest, *, actor: str = "admin") -> dict[str, Any]:
        run_at, parsed_repeat = parse_remind_when(req.when)
        repeat = req.repeat_seconds or parsed_repeat
        rid = uuid.uuid4().hex[:16]
        self.reminder_repo.create(
            reminder_id=rid, channel=req.channel, chat_id=req.chat_id,
            target_id=req.target_id or req.chat_id,
            text=req.text, run_at=run_at, repeat_seconds=repeat, created_by=actor,
        )
        self._audit("admin.reminder_create", actor=actor, resource=rid, detail={"run_at": run_at.isoformat(), "repeat_seconds": repeat})
        return {"id": rid, "run_at": run_at.isoformat(), "repeat_seconds": repeat}

    def cancel_reminder(self, reminder_id: str, *, actor: str = "admin") -> dict[str, Any]:
        ok = self.reminder_repo.cancel(reminder_id)
        self._audit("admin.reminder_cancel", actor=actor, resource=reminder_id, detail={"ok": ok})
        return {"cancelled": ok}

    # ==================================================================
    # Approvals, Cron jobs & ABAC administration
    # ==================================================================
    def list_approvals(self, status: str | None = None, limit: int = 50) -> dict[str, Any]:
        if self.ctx.approval_service is None:
            return {"items": [], "enabled": False}
        return {"items": self.ctx.approval_service.list_requests(status=status, limit=limit), "enabled": True}

    async def decide_approval(self, request_id: str, req: ApprovalDecideRequest, *, actor: str = "admin") -> dict[str, Any]:
        if self.ctx.approval_service is None:
            raise RuntimeError("审批服务未启用")
        dec = self.ctx.approval_service.decide(request_id, req.action, actor_id=actor, reason=req.reason)
        requeued = False
        if dec.ok and dec.status == "approved" and dec.request is not None and self.ctx.workers is not None:
            env = self.ctx.approval_service.make_replay_envelope(dec.request)
            if env is not None:
                requeued = await self.ctx.workers.submit(env, handler="agent", max_attempts=2, dedup=False)
        return {"ok": dec.ok, "status": dec.status, "message": dec.message, "requeued": requeued, "request": dec.request}

    def list_cron_jobs(self, enabled_only: bool = False) -> dict[str, Any]:
        if self.ctx.cron_store is None:
            return {"items": [], "enabled": False}
        items = self.ctx.cron_store.list(enabled_only=enabled_only)
        return {"items": items, "enabled": True, "running_job_ids": self.ctx.cron_runner.running_job_ids() if self.ctx.cron_runner else []}

    def create_cron_job(self, body: CronJobCreateRequest, *, actor: str = "admin") -> dict[str, Any]:
        if self.ctx.cron_store is None:
            raise RuntimeError("Cron 存储未启用")
        data = body.model_dump()
        data.pop("enabled", None)
        row = self.ctx.cron_store.create(**data, enabled=body.enabled)
        self._audit("admin.cron_create", actor=actor, resource=body.name, detail={"cron": body.cron_expr})
        return row

    def update_cron_job(self, job_id: str, body: CronJobUpdateRequest, *, actor: str = "admin") -> dict[str, Any]:
        if self.ctx.cron_store is None:
            raise RuntimeError("Cron 存储未启用")
        patch = {k: v for k, v in body.model_dump().items() if v is not None}
        row = self.ctx.cron_store.update(job_id, patch)
        self._audit("admin.cron_update", actor=actor, resource=row["name"], detail=patch)
        return row

    def delete_cron_job(self, job_id: str, *, actor: str = "admin") -> dict[str, Any]:
        if self.ctx.cron_store is None:
            raise RuntimeError("Cron 存储未启用")
        row = self.ctx.cron_store.get(job_id)
        if row is None:
            raise KeyError(f"未知 cron 任务: {job_id}")
        self.ctx.cron_store.delete(job_id)
        self._audit("admin.cron_delete", actor=actor, resource=row["name"])
        return {"ok": True, "deleted": job_id}

    def cron_job_runs(self, job_id: str, limit: int = 20) -> dict[str, Any]:
        if self.ctx.cron_store is None:
            raise RuntimeError("Cron 存储未启用")
        if self.ctx.cron_store.get(job_id) is None:
            raise KeyError(f"未知 cron 任务: {job_id}")
        return {"items": self.ctx.cron_store.runs_for(job_id, limit=limit)}

    async def run_cron_job_now(self, job_id: str, *, actor: str = "admin") -> dict[str, Any]:
        if self.ctx.cron_runner is None:
            raise RuntimeError("Cron 执行器未启用")
        self._audit("admin.cron_trigger", actor=actor, resource=job_id)
        return await self.ctx.cron_runner.trigger_now(job_id)

    def get_abac_rules(self) -> dict[str, Any]:
        eng = self.ctx.abac_engine
        return eng.to_dict() if eng is not None else {"default_allow": True, "rules": []}

    def update_abac_rules(self, body: ABACRulesUpdateRequest, *, actor: str = "admin") -> dict[str, Any]:
        if self.ctx.abac_engine is None:
            raise RuntimeError("ABAC 引擎未配置")
        path = getattr(self.ctx.settings, "abac_policy_file", None)
        old = self.ctx.abac_engine.to_dict()
        try:
            self.ctx.abac_engine.replace_rules(body.rules, default_allow=body.default_allow)
            if path:
                self.ctx.abac_engine.save_file(path)
        except Exception:
            self.ctx.abac_engine.replace_rules(old["rules"], default_allow=old["default_allow"])
            raise
        self._audit("admin.abac_update", actor=actor, detail={"rules": len(body.rules)})
        return self.ctx.abac_engine.to_dict()

    def test_abac(self, body: ABACTestRequest) -> dict[str, Any]:
        if self.ctx.abac_engine is None:
            return {"allowed": True, "effect": "allow", "matched_rule": "", "reason": "ABAC 引擎未配置"}
        return self.ctx.abac_engine.explain(
            subject=body.subject, action=body.action, resource=body.resource,
            roles=body.roles, client_ip=body.client_ip,
        )

    # ==================================================================
    # Adapters, chat simulator, compliance & threat & policy
    # ==================================================================
    def adapters_info(self) -> dict[str, Any]:
        if self.ctx.adapters is None:
            return {"channels": [], "capabilities": {}}
        caps = {}
        for ch in self.ctx.adapters.channels():
            c = self.ctx.adapters.capabilities(ch)
            caps[ch.value] = {k: (v.value if hasattr(v, "value") else v) for k, v in c.__dict__.items()}
        return {"channels": self.ctx.adapters.summary(), "capabilities": caps}

    async def simulate_chat(self, req: SimulateChatRequest, *, actor: str = "admin") -> dict[str, Any]:
        if self.ctx.runtime is None:
            raise RuntimeError("AgentRuntime 未配置")
        try:
            channel = ChannelType(req.channel)
        except ValueError as exc:
            raise ValueError(f"不支持的消息渠道: {req.channel}") from exc

        policy_info: dict[str, Any] = {}
        if req.run_policy and self.ctx.policy_engine is not None:
            pd = self.ctx.policy_engine.evaluate(
                EventEnvelope(event_id=uuid.uuid4().hex, channel=channel, event_type="sim", chat_id=req.chat_id, sender_id=req.sender_id, text=req.text)
            )
            policy_info = {"allowed": pd.allowed, "rule": pd.matched_rule, "reason": pd.reason}
            if not pd.allowed:
                return {"blocked": True, "policy": policy_info, "reply": f"已被安全策略拦截：{pd.reason}"}

        threat_info = None
        if req.run_policy:
            ta = self.threat.inspect_inbound(req.text)
            threat_info = ta.to_dict()
            if not ta.allowed:
                self._audit("security.threat_blocked", actor=req.sender_id, resource=req.chat_id, detail=threat_info, outcome="deny")
                return {"blocked": True, "threat": threat_info, "policy": policy_info, "reply": "检测到高风险提示词注入，已拦截。"}
            if ta.action == "sanitize":
                req = req.model_copy(update={"text": ta.sanitized_text})

        env = EventEnvelope(
            event_id=f"sim-{uuid.uuid4().hex}", channel=channel, event_type="sim.message",
            chat_id=req.chat_id, sender_id=req.sender_id, message_id=f"m-{uuid.uuid4().hex[:10]}",
            text=req.text, trace_id=uuid.uuid4().hex,
        )
        if req.profile:
            env.metadata["target_profile"] = req.profile
        res = await self.ctx.runtime.handle(env)
        outbound_scan = self.threat.scan_outbound(res.reply, mask_pii=self.ctx.settings.enable_pii_outbound_mask)
        return {
            "blocked": False, "reply": outbound_scan.sanitized_text,
            "provider": res.provider, "session_id": res.session_id,
            "elapsed_seconds": round(res.elapsed_seconds, 3), "fell_back": res.fell_back,
            "handled_by": res.handled_by, "threat": threat_info, "policy": policy_info,
        }

    def compliance_export(self, subject_id: str, scope: str = "all", *, actor: str = "admin", principal: Any = None, client_ip: str = "") -> dict[str, Any]:
        self._abac_check("compliance:export", {"subject_id": subject_id, "scope": scope}, principal=principal, client_ip=client_ip)
        return self.compliance.export_subject(subject_id, scope=scope)

    def compliance_erase(self, subject_id: str, scope: str, confirm: bool, reason: str, *, actor: str = "admin") -> dict[str, Any]:
        if not confirm:
            raise ValueError("擦除操作不可恢复，必须将 confirm 设为 true")
        return self.compliance.erase_subject(subject_id, requested_by=actor, scope=scope, reason=reason)

    def list_policies(self) -> dict[str, Any]:
        return {"retention": self.compliance.list_policies(), "access_rules": self.ctx.policy_engine.list_rules() if self.ctx.policy_engine else [], "default_allow": self.ctx.policy_engine.default_allow if self.ctx.policy_engine else True}

    def set_retention_policy(self, req: RetentionPolicyRequest, *, actor: str = "admin") -> dict[str, Any]:
        self.compliance.set_policy(req.policy_name, req.target, req.ttl_days, enabled=req.enabled)
        self._audit("admin.retention_policy", actor=actor, resource=req.policy_name, detail=req.model_dump())
        return {"ok": True}

    def replace_policy_rules(self, default_allow: bool, rules: list[dict[str, Any]], *, actor: str = "admin") -> dict[str, Any]:
        if self.ctx.policy_engine is None:
            self.ctx.policy_engine = PolicyEngine([], default_allow=default_allow)
        self.ctx.policy_engine.default_allow = default_allow
        self.ctx.policy_engine.replace_all(rules)
        self._audit("admin.policy_rules_update", actor=actor, detail={"count": len(rules), "default_allow": default_allow})
        return self.list_policies()

    def threat_inspect(self, req: ThreatInspectRequest) -> dict[str, Any]:
        if req.direction == "command":
            allowed, rules = self.threat.check_command(req.text)
            return {"allowed": allowed, "matched_rules": rules}
        if req.direction == "outbound":
            res = self.threat.scan_outbound(req.text, mask_pii=True)
            return {**res.to_dict(), "text": res.sanitized_text}
        res = self.threat.inspect_inbound(req.text)
        return {**res.to_dict(), "text": res.sanitized_text}
