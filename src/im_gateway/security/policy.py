"""Fine-grained access & content policy rules for inbound events.

Supports network CIDR allow/deny, chat and sender allowlists/blocklists, time-of-day
windows (including overnight windows like 22:00-07:00), slash-command policies,
regex content rules and payload size caps. Rules serialize to/from JSON or YAML
so operators can version and roll them back via configuration snapshots.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import yaml

from im_gateway.domain.events import EventEnvelope

_VALID_EFFECTS = {"allow", "deny"}


@dataclass(frozen=True)
class PolicyMatchContext:
    client_ip: str = ""
    now: datetime | None = None


@dataclass
class PolicyRule:
    name: str
    effect: str  # "allow" | "deny"
    priority: int = 100
    enabled: bool = True
    description: str = ""
    cidrs: list[str] = field(default_factory=list)          # matches client_ip
    chat_ids: list[str] = field(default_factory=list)       # exact or glob
    sender_ids: list[str] = field(default_factory=list)     # exact or glob
    channels: list[str] = field(default_factory=list)       # feishu/wecom/...
    text_regex: str = ""
    slash_commands: list[str] = field(default_factory=list)  # e.g. ["/reset", "/exec"]
    max_text_chars: int = 0                                  # 0 = unlimited
    start_hour: int | None = None                             # 0..23 inclusive
    end_hour: int | None = None                               # 0..23 exclusive
    timezone: str = "Asia/Shanghai"
    reason: str = ""

    def __post_init__(self) -> None:
        if self.effect not in _VALID_EFFECTS:
            raise ValueError(f"effect 必须为 allow/deny，收到 {self.effect!r}")
        if not self.name.strip():
            raise ValueError("规则名不能为空")
        for c in self.cidrs:
            ipaddress.ip_network(c, strict=False)
        if self.text_regex:
            re.compile(self.text_regex)
        if self.start_hour is not None and not (0 <= self.start_hour <= 23):
            raise ValueError("start_hour 须在 0..23 之间")
        if self.end_hour is not None and not (0 <= self.end_hour <= 24):
            raise ValueError("end_hour 须在 0..24 之间")
        ZoneInfo(self.timezone)

    def _matches_any(self, value: str, patterns: list[str]) -> bool:
        for pat in patterns:
            if pat.endswith("*"):
                if value.startswith(pat[:-1]):
                    return True
            elif value == pat:
                return True
        return False

    def _has_constraints(self) -> bool:
        return any([
            self.cidrs, self.chat_ids, self.sender_ids, self.channels,
            self.text_regex, self.slash_commands, self.max_text_chars > 0,
            self.start_hour is not None,
        ])

    def matches(self, event: EventEnvelope, ctx: PolicyMatchContext) -> bool:
        if not self.enabled:
            return False
        # Each specified dimension must match (AND across dimensions).
        if self.channels and event.channel.value not in self.channels:
            return False
        if self.cidrs:
            if not ctx.client_ip:
                return False
            ip = ipaddress.ip_address(ctx.client_ip)
            if not any(ip in ipaddress.ip_network(c, strict=False) for c in self.cidrs):
                return False
        if self.chat_ids and not self._matches_any(event.chat_id, self.chat_ids):
            return False
        if self.sender_ids and not self._matches_any(event.sender_id, self.sender_ids):
            return False
        if self.text_regex and not re.search(self.text_regex, event.text or "", re.IGNORECASE):
            return False
        if self.slash_commands:
            cmd = (event.text or "").strip().split()[0] if (event.text or "").strip() else ""
            if not any(cmd == sc or cmd.startswith(sc + "@") for sc in self.slash_commands):
                return False
        # max_text_chars is a size-exceedance condition: matches when text is longer than the cap.
        if self.max_text_chars > 0 and len(event.text or "") <= self.max_text_chars:
            return False
        if self.start_hour is not None and self.end_hour is not None:
            now = ctx.now or datetime.now(ZoneInfo(self.timezone))
            hour = now.astimezone(ZoneInfo(self.timezone)).hour
            sh, eh = self.start_hour, self.end_hour % 24
            in_window = (sh <= hour < eh) if sh <= eh else (hour >= sh or hour < eh)
            if not in_window:
                return False
        if not self._has_constraints() and self.effect == "deny":
            # Catch-all rule only if explicitly configured without constraints.
            return True
        return True

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "name": self.name, "effect": self.effect, "priority": self.priority,
            "enabled": self.enabled, "description": self.description,
            "cidrs": list(self.cidrs), "chat_ids": list(self.chat_ids),
            "sender_ids": list(self.sender_ids), "channels": list(self.channels),
            "timezone": self.timezone, "reason": self.reason,
        }
        for k in ("text_regex", "max_text_chars", "slash_commands", "start_hour", "end_hour"):
            v = getattr(self, k)
            if v:
                d[k] = v
        return d

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "PolicyRule":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in raw.items() if k in known})


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    matched_rule: str
    reason: str
    effect: str


class PolicyEngine:
    """First-match-wins priority rule engine with configurable default posture."""

    def __init__(self, rules: list[PolicyRule] | None = None, *, default_allow: bool = True) -> None:
        self.default_allow = default_allow
        self._rules: list[PolicyRule] = []
        self.replace_all([r.to_dict() for r in (rules or [])])

    def replace_all(self, raw_rules: list[dict[str, Any]]) -> None:
        rules = [PolicyRule.from_dict(r) for r in raw_rules]
        names = [r.name for r in rules]
        if len(names) != len(set(names)):
            raise ValueError("策略规则名存在重复")
        rules.sort(key=lambda r: (-r.priority, r.name))
        self._rules = rules

    def list_rules(self) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self._rules]

    def evaluate(self, event: EventEnvelope, *, client_ip: str = "", now: datetime | None = None) -> PolicyDecision:
        ctx = PolicyMatchContext(client_ip=client_ip, now=now)
        for rule in self._rules:
            if not rule.enabled:
                continue
            if rule.matches(event, ctx):
                allowed = rule.effect == "allow"
                return PolicyDecision(
                    allowed=allowed,
                    matched_rule=rule.name,
                    reason=rule.reason or (rule.description or f"命中{ '放行' if allowed else '拒绝' }规则 {rule.name}"),
                    effect=rule.effect,
                )
        return PolicyDecision(
            allowed=self.default_allow,
            matched_rule="default",
            reason="默认策略" + ("放行" if self.default_allow else "拒绝"),
            effect="allow" if self.default_allow else "deny",
        )

    def save_file(self, path: str | Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(
            yaml.safe_dump({"default_allow": self.default_allow, "rules": self.list_rules()}, allow_unicode=True, sort_keys=False),
            encoding="utf-8",
        )

    @classmethod
    def load_file(cls, path: str | Path) -> "PolicyEngine":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        if isinstance(data, list):
            return cls([PolicyRule.from_dict(r) for r in data])
        return cls(
            [PolicyRule.from_dict(r) for r in data.get("rules", [])],
            default_allow=bool(data.get("default_allow", True)),
        )
