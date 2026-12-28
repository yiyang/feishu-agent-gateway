"""Human-in-the-loop approval gateway for high-risk agent operations.

Design guarantees:
  * Every approval decision is an atomic compare-and-swap (``status='pending'``),
    so concurrent clicks on Feishu card buttons cannot double-approve.
  * Approved executions carry an HMAC-signed, single-use token bound to the
    original ``request_id``, ``event_id`` and ``chat_id`` — users cannot forge
    approval by sending text like "已批准" or editing metadata.
  * ``audit_entries`` receives append-only records for create/approve/reject/expire.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from im_gateway.domain.enums import ChannelType, EventPriority, MessageType
from im_gateway.domain.events import EventEnvelope
from im_gateway.observability.logging import get_logger

logger = get_logger("security.approval")

ACTION_CARD_TYPE = "imgw_approval"

# (compiled regex, human-readable risk label)
DEFAULT_RISK_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:^|\s)/(?:exec|shell|sudo|run_cmd|system)\b", re.I), "高危系统执行命令"),
    (re.compile(r"\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\b"), "递归/强制删除文件 (rm -rf)"),
    (re.compile(r"\bmkfs(?:\.[a-z0-9]+)?\b|\bdd\s+[^;\n]*\bof=/dev/"), "磁盘格式化或覆写设备"),
    (re.compile(r"\b(?:shutdown|reboot|poweroff|halt)\b"), "系统关机/重启命令"),
    (re.compile(r"\bgit\s+push\b[^;\n]*(?:--force|-f\b)"), "Git 强制推送覆盖远端"),
    (re.compile(r"\bgit\s+reset\s+--hard\b"), "Git 硬重置丢弃工作区改动"),
    (re.compile(r"\bdrop\s+(?:table|database|schema)\b|\btruncate\s+table\b", re.I), "删库/删表/清空表操作"),
    (re.compile(r"\bkubectl\s+delete\b|\bdocker\s+system\s+prune\b"), "容器/集群资源删除"),
    (re.compile(r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b"), "远程脚本管道执行 (curl|sh)"),
    (re.compile(r"(?:删除整个数据库|清空所有数据|强制删除生产|删除生产环境)"), "自然语言高危破坏性意图"),
]


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


def _parse_iso(s: str) -> datetime:
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=UTC)


@dataclass(frozen=True)
class ApprovalDecision:
    ok: bool
    status: str
    message: str
    request: dict[str, Any] | None = None


class ApprovalStore:
    """SQLite persistence for approval requests."""

    def __init__(self, repo: Any) -> None:
        self.repo = repo

    def insert(self, row: dict[str, Any]) -> None:
        with self.repo.connection() as conn:
            conn.execute(
                """INSERT INTO approval_requests(
                    request_id, event_id, channel, chat_id, requester_id, kind,
                    summary, payload_json, status, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)""",
                (
                    row["request_id"], row["event_id"], row["channel"], row["chat_id"],
                    row["requester_id"], row["kind"], row["summary"], row["payload_json"],
                    row["created_at"], row["expires_at"],
                ),
            )

    def get(self, request_id: str) -> dict[str, Any] | None:
        with self.repo.connection() as conn:
            r = conn.execute(
                "SELECT * FROM approval_requests WHERE request_id=?", (request_id,)
            ).fetchone()
        return dict(r) if r else None

    def resolve(self, ref: str) -> dict[str, Any] | None:
        """Resolve full request_id or unique short prefix."""
        ref = (ref or "").strip()
        if not ref:
            return None
        direct = self.get(ref)
        if direct is not None:
            return direct
        with self.repo.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM approval_requests WHERE request_id LIKE ? ORDER BY created_at DESC LIMIT 3",
                (ref + "%",),
            ).fetchall()
        return dict(rows[0]) if len(rows) == 1 else None

    def list(
        self, *, status: str | None = None, chat_id: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        clauses, params = [], []
        if status:
            clauses.append("status=?")
            params.append(status)
        if chat_id:
            clauses.append("chat_id=?")
            params.append(chat_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(min(max(limit, 1), 200))
        with self.repo.connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM approval_requests {where} ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def cas_transition(
        self, request_id: str, new_status: str, *, decided_by: str, reason: str, now_iso: str
    ) -> bool:
        with self.repo.connection() as conn:
            cur = conn.execute(
                """UPDATE approval_requests
                   SET status=?, decided_by=?, decision_reason=?, decided_at=?
                   WHERE request_id=? AND status='pending'""",
                (new_status, decided_by, reason[:500], now_iso, request_id),
            )
            return cur.rowcount == 1

    def set_card_message_id(self, request_id: str, message_id: str) -> None:
        with self.repo.connection() as conn:
            conn.execute(
                "UPDATE approval_requests SET card_message_id=? WHERE request_id=?",
                (message_id, request_id),
            )

    def expire_due(self, now_iso: str) -> list[dict[str, Any]]:
        with self.repo.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM approval_requests WHERE status='pending' AND expires_at<=?",
                (now_iso,),
            ).fetchall()
        expired: list[dict[str, Any]] = []
        for r in rows:
            ok = self.cas_transition(
                r["request_id"], "expired", decided_by="system",
                reason="审批超时自动失效", now_iso=now_iso,
            )
            if ok:
                row = dict(r)
                row["status"] = "expired"
                expired.append(row)
        return expired

    def consume_once(self, request_id: str) -> bool:
        """Atomically mark an approved request as consumed (single execution)."""
        with self.repo.connection() as conn:
            cur = conn.execute(
                """UPDATE approval_requests SET consumed=1
                   WHERE request_id=? AND status='approved' AND consumed=0""",
                (request_id,),
            )
            return cur.rowcount == 1


class ApprovalService:
    """High-risk command detection, approval lifecycle and execution tokens."""

    def __init__(
        self,
        repo: Any,
        *,
        hmac_key: bytes | str,
        audit_chain: Any = None,
        default_ttl_seconds: int = 600,
        approver_ids: list[str] | None = None,
        extra_patterns: list[str] | None = None,
    ) -> None:
        self.store = ApprovalStore(repo)
        self.key = hmac_key.encode() if isinstance(hmac_key, str) else hmac_key
        self.audit_chain = audit_chain
        self.default_ttl_seconds = max(30, int(default_ttl_seconds))
        self.approver_ids = set(approver_ids or [])
        self.patterns = list(DEFAULT_RISK_PATTERNS)
        for p in extra_patterns or []:
            self.patterns.append((re.compile(p, re.I), f"自定义高危规则 {p}"))

    # ---- Risk assessment ----------------------------------------------
    def assess(self, text: str) -> tuple[bool, str]:
        stripped = (text or "").strip()
        if not stripped:
            return False, ""
        for pattern, label in self.patterns:
            if pattern.search(stripped):
                return True, label
        return False, ""

    # ---- HMAC tokens ----------------------------------------------------
    def _sign(self, payload: str) -> str:
        return hmac.new(self.key, payload.encode(), hashlib.sha256).hexdigest()

    def make_execution_token(self, req: dict[str, Any]) -> str:
        msg = f"{req['request_id']}:{req['event_id']}:{req['chat_id']}"
        return self._sign(msg)

    def verify_execution_envelope(self, event: EventEnvelope) -> tuple[bool, str, str]:
        """Validate & consume the single-use approval token on an approved event.

        Returns ``(ok, message, request_id)``.
        """
        req_id = event.metadata.get("approval_id", "")
        token = event.metadata.get("approval_token", "")
        if not req_id or not token:
            return False, "缺少审批令牌", ""
        req = self.store.get(req_id)
        if req is None or req["status"] != "approved":
            return False, "审批单不存在或未批准", req_id
        if req["chat_id"] != event.chat_id:
            return False, "审批令牌绑定的会话与实际会话不一致", req_id
        expected = self.make_execution_token(req)
        if not hmac.compare_digest(expected, token):
            return False, "审批令牌签名校验失败", req_id
        if not self.store.consume_once(req_id):
            return False, "审批单已被消费或失效（一次性令牌不可重复使用）", req_id
        return True, "审批校验通过", req_id

    # ---- Lifecycle ------------------------------------------------------
    def create_request(
        self,
        event: EventEnvelope,
        *,
        kind: str = "command",
        risk_reason: str = "",
        ttl_seconds: int | None = None,
        summary_override: str | None = None,
    ) -> dict[str, Any]:
        now = datetime.now(UTC)
        ttl = int(ttl_seconds or self.default_ttl_seconds)
        row = {
            "request_id": uuid.uuid4().hex,
            "event_id": event.event_id,
            "channel": event.channel.value,
            "chat_id": event.chat_id,
            "requester_id": event.sender_id,
            "kind": kind,
            "summary": (summary_override if summary_override is not None else event.text)[:1000],
            "payload_json": json.dumps(
                {"text": event.text, "risk_reason": risk_reason, "raw_content": event.raw_content, "requester_id": event.sender_id, "metadata": dict(event.metadata)},
                ensure_ascii=False, default=str,
            ),
            "created_at": _iso(now),
            "expires_at": _iso(now + timedelta(seconds=ttl)),
        }
        self.store.insert(row)
        row["status"] = "pending"
        self._audit("approval.created", event.sender_id, row["request_id"], risk_reason)
        return row

    def build_card(self, req: dict[str, Any]) -> dict[str, Any]:
        payload = json.loads(req.get("payload_json") or "{}")
        expires_dt = _parse_iso(req["expires_at"]).strftime("%H:%M:%S")
        status_label = {
            "pending": "⏳ 待审批", "approved": "✅ 已批准", "rejected": "❌ 已拒绝",
            "expired": "⌛ 已过期", "cancelled": "🚫 已取消",
        }.get(req["status"], req["status"])
        elements: list[dict[str, Any]] = [
            {"tag": "div", "text": {"tag": "lark_md", "content": f"**风险类型**：{payload.get('risk_reason', req['kind'])}\n**发起人**：`{req['requester_id']}`\n**有效期至**：{expires_dt} (UTC)\n**单据号**：`{req['request_id'][:12]}`"}},
            {"tag": "div", "text": {"tag": "lark_md", "content": f"```\n{req['summary'][:600]}\n```"}},
        ]
        if req["status"] == "pending":
            elements.append({
                "tag": "action",
                "actions": [
                    {
                        "tag": "button", "type": "primary",
                        "text": {"tag": "plain_text", "content": "批准执行"},
                        "value": {"type": ACTION_CARD_TYPE, "approval_id": req["request_id"], "action": "approve"},
                    },
                    {
                        "tag": "button", "type": "danger",
                        "text": {"tag": "plain_text", "content": "拒绝"},
                        "value": {"type": ACTION_CARD_TYPE, "approval_id": req["request_id"], "action": "reject"},
                    },
                ],
            })
        else:
            elements.append({
                "tag": "div",
                "text": {"tag": "lark_md", "content": f"**当前状态**：{status_label}　**操作人**：`{req.get('decided_by', '')}`　{req.get('decision_reason', '')}"},
            })
        kind_title = "Agent 工具调用审批" if req.get("kind") == "tool_call" else "高危操作人工审批"
        return {
            "schema": "2.0",
            "config": {"wide_screen_mode": True},
            "header": {
                "template": "orange" if req["status"] == "pending" else ("green" if req["status"] == "approved" else "grey"),
                "title": {"tag": "plain_text", "content": f"{status_label} · {kind_title}"},
            },
            "elements": elements,
        }

    def decide(
        self,
        request_ref: str,
        action: str,
        *,
        actor_id: str,
        reason: str = "",
        now: datetime | None = None,
    ) -> ApprovalDecision:
        now_dt = now or datetime.now(UTC)
        req = self.store.resolve(request_ref)
        if req is None:
            return ApprovalDecision(False, "not_found", f"未找到审批单 {request_ref}")
        if req["status"] != "pending":
            return ApprovalDecision(False, req["status"], f"该审批单已处理（当前状态 {req['status']}），请勿重复操作。", req)
        if _parse_iso(req["expires_at"]) <= now_dt:
            self.store.cas_transition(req["request_id"], "expired", decided_by="system", reason="审批已超时", now_iso=_iso(now_dt))
            return ApprovalDecision(False, "expired", "该审批单已超时失效。", req)

        action_norm = action.strip().lower()
        if action_norm in ("approve", "yes", "批准"):
            # Authorization: configured approver list OR original requester (self-confirm) OR admin wildcard
            if self.approver_ids and actor_id not in self.approver_ids and actor_id != req["requester_id"] and "*" not in self.approver_ids:
                return ApprovalDecision(False, "forbidden", "你不在该审批单的审批人白名单中。", req)
            ok = self.store.cas_transition(
                req["request_id"], "approved", decided_by=actor_id, reason=reason or "审批通过",
                now_iso=_iso(now_dt),
            )
            status, msg = "approved", "已批准，原始请求将重新进入执行队列。"
        elif action_norm in ("reject", "no", "拒绝"):
            ok = self.store.cas_transition(
                req["request_id"], "rejected", decided_by=actor_id, reason=reason or "审批拒绝",
                now_iso=_iso(now_dt),
            )
            status, msg = "rejected", "已拒绝该高危操作请求。"
        else:
            return ApprovalDecision(False, req["status"], f"不支持的审批动作：{action}", req)

        if not ok:
            return ApprovalDecision(False, "conflict", "该审批单刚被其他操作人处理，请以最新状态为准。", req)

        updated = self.store.get(req["request_id"])
        self._audit(f"approval.{status}", actor_id, req["request_id"], reason)
        return ApprovalDecision(True, status, msg, updated)

    def build_approved_envelope(self, original: EventEnvelope, req: dict[str, Any]) -> EventEnvelope:
        meta = dict(original.metadata)
        meta["approval_id"] = req["request_id"]
        meta["approval_token"] = self.make_execution_token(req)
        return original.model_copy(update={
            "event_id": f"{original.event_id}-appr-{uuid.uuid4().hex[:8]}",
            "metadata": meta,
            "priority": EventPriority.HIGH,
        })

    # ---- Event-driven handling -----------------------------------------
    def is_card_approval_event(self, event: EventEnvelope) -> bool:
        if event.message_type is MessageType.INTERACTIVE or event.event_type == "card.action.trigger":
            value = (event.raw_content.get("action") or {}).get("value") or {}
            if isinstance(value, dict) and value.get("type") == ACTION_CARD_TYPE:
                return True
        # Text slash commands: /approve <id> /reject <id>
        return bool(re.match(r"^/(approve|reject)\b", event.text.strip(), re.I))

    def handle_event(self, event: EventEnvelope, *, now: datetime | None = None) -> tuple[str, str, dict[str, Any] | None]:
        """Process a card button or /approve /reject slash command.

        Returns ``(result_kind, human_message, request_or_None)`` where result_kind
        is ``approved``, ``rejected`` or ``failed``. On ``approved`` the caller
        builds an execution envelope via :meth:`make_replay_envelope`.
        """
        if event.message_type is MessageType.INTERACTIVE or event.event_type == "card.action.trigger":
            value = (event.raw_content.get("action") or {}).get("value") or {}
            req_id = str(value.get("approval_id", ""))
            action = str(value.get("action", ""))
            dec = self.decide(req_id, action, actor_id=event.sender_id, now=now)
            kind = "approved" if dec.status == "approved" else ("rejected" if dec.status == "rejected" else "failed")
            return kind, dec.message, dec.request

        parts = event.text.strip().split(maxsplit=2)
        cmd = parts[0].lstrip("/").lower()
        ref = parts[1] if len(parts) > 1 else ""
        reason = parts[2] if len(parts) > 2 else ""
        dec = self.decide(ref, cmd, actor_id=event.sender_id, reason=reason, now=now)
        kind = "approved" if dec.status == "approved" else ("rejected" if dec.status == "rejected" else "failed")
        return kind, dec.message, dec.request

    def make_replay_envelope(self, approved_req: dict[str, Any]) -> EventEnvelope | None:
        """Reconstruct the original event envelope for an approved request."""
        if approved_req.get("status") != "approved":
            return None
        payload_data = json.loads(approved_req.get("payload_json") or "{}")
        meta = dict(payload_data.get("metadata") or {})
        meta["approval_id"] = approved_req["request_id"]
        meta["approval_token"] = self.make_execution_token(approved_req)
        try:
            ch = ChannelType(approved_req["channel"])
        except ValueError:
            ch = ChannelType.FEISHU
        return EventEnvelope(
            event_id=f"{approved_req['event_id']}-appr-{uuid.uuid4().hex[:8]}",
            channel=ch,
            event_type="approval.replay",
            chat_id=approved_req["chat_id"],
            sender_id=payload_data.get("requester_id") or approved_req["requester_id"],
            message_id=approved_req["event_id"],
            text=payload_data.get("text") or approved_req["summary"],
            raw_content=payload_data.get("raw_content") or {},
            trace_id="",
            metadata=meta,
            priority=EventPriority.HIGH,
        )

    def expire_due(self, now: datetime | None = None) -> list[dict[str, Any]]:
        now_iso = _iso(now or datetime.now(UTC))
        expired = self.store.expire_due(now_iso)
        for row in expired:
            self._audit("approval.expired", "system", row["request_id"], "timeout")
        return expired

    def list_requests(self, *, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.store.list(status=status, limit=limit)
        for r in rows:
            try:
                r["payload"] = json.loads(r.get("payload_json") or "{}")
            except json.JSONDecodeError:
                r["payload"] = {}
        return rows

    def _audit(self, event_name: str, actor: str, req_id: str, detail: str) -> None:
        if self.audit_chain is not None:
            try:
                self.audit_chain.append(
                    event=event_name, actor=actor, action="approval", resource=req_id,
                    outcome="allow" if event_name != "approval.rejected" else "deny",
                    detail={"message": detail[:300]},
                )
            except Exception as exc:  # pragma: no cover - audit best effort
                logger.warning("approval_audit_failed", extra={"error": str(exc)})
