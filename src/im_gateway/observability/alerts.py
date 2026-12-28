"""Alerting rules engine with hysteresis, cooldown, webhook fan-out and reports."""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Awaitable, Callable

import httpx

from im_gateway.observability.logging import get_logger

logger = get_logger("observability.alerts")

AlertNotifier = Callable[[dict[str, Any]], Awaitable[None]]

_COMPARATORS: dict[str, Callable[[float, float], bool]] = {
    "gt": lambda a, b: a > b,
    "gte": lambda a, b: a >= b,
    "lt": lambda a, b: a < b,
    "lte": lambda a, b: a <= b,
    "eq": lambda a, b: a == b,
}


@dataclass
class AlertRule:
    name: str
    metric: str
    comparator: str
    threshold: float
    severity: str = "warning"            # info | warning | critical
    for_seconds: float = 0.0             # must breach continuously for this duration
    cooldown_seconds: float = 300.0      # minimum interval between repeated fires
    enabled: bool = True
    description: str = ""
    labels: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.comparator not in _COMPARATORS:
            raise ValueError(f"unsupported comparator: {self.comparator}")
        if self.severity not in ("info", "warning", "critical"):
            raise ValueError(f"unsupported severity: {self.severity}")


@dataclass
class AlertState:
    rule_name: str
    status: str = "inactive"             # inactive | pending | firing | resolved
    since_ts: float = 0.0
    last_fired_ts: float = 0.0
    last_value: float = 0.0
    alert_id: str = ""
    fire_count: int = 0


class AlertManager:
    """Evaluates alert rules against a metrics/snapshot dictionary.

    Persists state transitions to ``AlertRepository`` and fans out notifications
    to async webhook notifiers (Feishu custom bot, DingTalk bot, generic HTTP).
    """

    def __init__(
        self,
        *,
        alert_repo: Any = None,
        rules: list[AlertRule] | None = None,
        notifiers: list[AlertNotifier] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.alert_repo = alert_repo
        self.clock = clock
        self.rules: dict[str, AlertRule] = {}
        self.states: dict[str, AlertState] = {}
        self.notifiers: list[AlertNotifier] = list(notifiers or [])
        self._lock = threading.Lock()
        self.evaluations = 0
        self.notifications_sent = 0
        self.notification_errors = 0
        for r in rules or []:
            self.add_rule(r)

    def add_rule(self, rule: AlertRule) -> None:
        self.rules[rule.name] = rule
        self.states.setdefault(rule.name, AlertState(rule_name=rule.name))

    def remove_rule(self, name: str) -> bool:
        if name not in self.rules:
            return False
        del self.rules[name]
        self.states.pop(name, None)
        return True

    def list_rules(self) -> list[dict[str, Any]]:
        out = []
        for name, r in self.rules.items():
            st = self.states[name]
            out.append({
                "name": name, "metric": r.metric, "comparator": r.comparator,
                "threshold": r.threshold, "severity": r.severity, "enabled": r.enabled,
                "for_seconds": r.for_seconds, "cooldown_seconds": r.cooldown_seconds,
                "description": r.description,
                "state": st.status, "last_value": st.last_value, "fire_count": st.fire_count,
            })
        return out

    def register_http_notifier(self, url: str, *, kind: str = "generic", timeout: float = 5.0) -> None:
        """Register an outbound webhook notifier (generic JSON, Feishu or DingTalk)."""
        async def _send(alert: dict[str, Any]) -> None:
            async with httpx.AsyncClient(timeout=timeout) as client:
                if kind == "feishu":
                    payload = {
                        "msg_type": "text",
                        "content": {
                            "text": f"[{alert.get('status', 'firing').upper()}] {alert.get('severity', '').upper()} {alert.get('rule')}: {alert.get('message')}"
                        },
                    }
                elif kind == "dingtalk":
                    payload = {
                        "msgtype": "markdown",
                        "markdown": {
                            "title": f"告警 {alert.get('rule')}",
                            "text": f"### {alert.get('rule')}\n\n- 级别：{alert.get('severity')}\n- 状态：{alert.get('status')}\n- 详情：{alert.get('message')}",
                        },
                    }
                else:
                    payload = alert
                resp = await client.post(url, json=payload)
                resp.raise_for_status()

        self.notifiers.append(_send)

    async def evaluate(self, values: dict[str, float], *, notify: bool = True) -> list[dict[str, Any]]:
        """Evaluate rules against metric values; returns emitted alert events."""
        now = self.clock()
        emitted: list[dict[str, Any]] = []
        self.evaluations += 1
        for name, rule in self.rules.items():
            if not rule.enabled or rule.metric not in values or values[rule.metric] is None:
                continue
            val = float(values[rule.metric])
            breached = _COMPARATORS[rule.comparator](val, rule.threshold)
            st = self.states[name]
            with self._lock:
                if breached:
                    if st.status in ("inactive", "resolved"):
                        st.status = "pending"
                        st.since_ts = now
                    st.last_value = val
                    sustained = (now - st.since_ts) >= rule.for_seconds
                    cooldown_ok = (now - st.last_fired_ts) >= rule.cooldown_seconds
                    if sustained and (st.status != "firing" or cooldown_ok):
                        is_repeat = st.status == "firing"
                        st.status = "firing"
                        st.last_fired_ts = now
                        st.fire_count += 1
                        if not st.alert_id:
                            st.alert_id = uuid.uuid4().hex
                        event = {
                            "id": st.alert_id if not is_repeat else f"{st.alert_id}-{st.fire_count}",
                            "rule": name, "severity": rule.severity, "metric": rule.metric,
                            "value": val, "threshold": rule.threshold, "comparator": rule.comparator,
                            "status": "firing", "fired_at": datetime.now(UTC).isoformat(),
                            "message": f"{rule.description or name}: {rule.metric}={val:.4g} ({rule.comparator} {rule.threshold})",
                            "labels": {**rule.labels, "repeat": str(is_repeat).lower()},
                            "event_type": "alert.repeat" if is_repeat else "alert.fire",
                        }
                        if self.alert_repo is not None and not is_repeat:
                            try:
                                real_id = self.alert_repo.fire(
                                    rule=name, severity=rule.severity, message=event["message"], labels=event["labels"]
                                )
                                event["id"] = real_id
                                st.alert_id = real_id
                            except Exception as exc:
                                logger.warning("alert_repo_fire_failed", extra={"error": str(exc)})
                        emitted.append(event)
                else:
                    was_firing = st.status == "firing"
                    if was_firing or st.status == "pending":
                        old_id = st.alert_id
                        if was_firing:
                            event = {
                                "id": old_id or uuid.uuid4().hex,
                                "rule": name, "severity": rule.severity, "metric": rule.metric,
                                "value": val, "threshold": rule.threshold, "comparator": rule.comparator,
                                "status": "resolved", "resolved_at": datetime.now(UTC).isoformat(),
                                "message": f"{name} 已恢复（{rule.metric}={val:.4g}）",
                                "labels": dict(rule.labels), "event_type": "alert.resolve",
                            }
                            if self.alert_repo is not None and old_id:
                                try:
                                    self.alert_repo.resolve(old_id)
                                except Exception as exc:
                                    logger.warning("alert_repo_resolve_failed", extra={"error": str(exc)})
                            emitted.append(event)
                    st.status = "inactive"
                    st.alert_id = ""
                    st.last_value = val

        for ev in emitted:
            if notify and self.notifiers:
                await self._notify(ev)
        return emitted

    async def _notify(self, event: dict[str, Any]) -> None:
        for fn in self.notifiers:
            try:
                await fn(event)
                self.notifications_sent += 1
            except Exception as exc:
                self.notification_errors += 1
                logger.warning("alert_notify_failed", extra={"error": str(exc), "rule": event.get("rule")})


def default_alert_rules() -> list[AlertRule]:
    return [
        AlertRule(
            name="queue_backlog_high", metric="queue.pending", comparator="gt", threshold=500,
            severity="warning", for_seconds=30, cooldown_seconds=600,
            description="事件队列待处理积压过高",
        ),
        AlertRule(
            name="dlq_unreplayed_growth", metric="queue.dlq_unreplayed", comparator="gt", threshold=10,
            severity="critical", for_seconds=0, cooldown_seconds=300,
            description="死信队列存在未重放消息",
        ),
        AlertRule(
            name="handle_latency_p95_high", metric="latency.handle_p95_seconds", comparator="gt", threshold=30.0,
            severity="warning", for_seconds=60, cooldown_seconds=600,
            description="消息处理 P95 延迟过高",
        ),
        AlertRule(
            name="agent_no_backend_available", metric="agent.available_profiles", comparator="lt", threshold=1,
            severity="critical", for_seconds=15, cooldown_seconds=120,
            description="没有任何可用的 headless agent 后端",
        ),
        AlertRule(
            name="audit_chain_broken", metric="audit.chain_ok", comparator="lt", threshold=1,
            severity="critical", for_seconds=0, cooldown_seconds=300,
            description="审计哈希链校验失败（疑似篡改）",
        ),
    ]


def generate_operations_report(
    *,
    usage_repo: Any = None,
    queue_repo: Any = None,
    dlq_repo: Any = None,
    archive_repo: Any = None,
    alert_repo: Any = None,
    audit_chain: Any = None,
    hours: int = 24,
) -> dict[str, Any]:
    """Build a structured operations report for an admin shift handoff."""
    since = datetime.now(UTC) - timedelta(hours=hours)
    report: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(),
        "window_hours": hours,
    }
    if usage_repo is not None:
        try:
            report["usage"] = usage_repo.totals(since=since)
            report["by_provider"] = usage_repo.by_provider(since=since)
        except Exception as exc:
            report["usage_error"] = str(exc)
    if queue_repo is not None:
        report["queue"] = queue_repo.stats()
    if dlq_repo is not None:
        report["dlq_unreplayed"] = dlq_repo.count(unreplayed_only=True)
        report["dlq_total"] = dlq_repo.count()
    if archive_repo is not None:
        report["archive_total_messages"] = archive_repo.count()
    if alert_repo is not None:
        report["alerts_firing"] = alert_repo.firing_count()
        report["recent_alerts"] = alert_repo.list(limit=10)
    if audit_chain is not None:
        ver = audit_chain.verify_all()
        report["audit_chain"] = {
            "ok": bool(getattr(ver, "ok", False)),
            "checked": int(getattr(ver, "checked", 0)),
            "head_hash": str(getattr(ver, "head_hash", "")),
            "reason": str(getattr(ver, "reason", "")),
        }
    return report


def render_report_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# IM Agent Gateway 运维报告",
        "",
        f"- 生成时间：`{report.get('generated_at', '')}`",
        f"- 统计窗口：最近 {report.get('window_hours', 24)} 小时",
        "",
        "## 核心指标",
        "",
        "| 指标 | 数值 |",
        "| --- | --- |",
        f"| 累计归档消息 | {report.get('archive_total_messages', 0)} |",
        f"| 未重放死信 | {report.get('dlq_unreplayed', 0)} |",
        f"| 当前触发中告警 | {report.get('alerts_firing', 0)} |",
    ]
    q = report.get("queue") or {}
    for k in ("pending", "processing", "done", "failed"):
        lines.append(f"| 队列 {k} | {q.get(k, 0)} |")
    usage = report.get("usage") or {}
    if usage:
        lines += [
            "",
            "## 用量统计",
            "",
            f"- 调用次数：{usage.get('turns', usage.get('count', 0))}",
            f"- Prompt Tokens：{usage.get('prompt_tokens', 0)}",
            f"- Completion Tokens：{usage.get('completion_tokens', 0)}",
            f"- 估算费用（USD）：{usage.get('cost_usd', 0):.4f}" if isinstance(usage.get("cost_usd"), (int, float)) else f"- 估算费用：{usage.get('cost_usd')}",
        ]
    ac = report.get("audit_chain") or {}
    if ac:
        lines += [
            "",
            "## 审计链完整性",
            "",
            f"- 校验结果：{'通过' if ac.get('ok') else '失败'}",
            f"- 校验条数：{ac.get('checked', 0)}",
            f"- 最新块哈希：`{ac.get('head_hash', '')[:24]}...`",
        ]
    return "\n".join(lines) + "\n"
