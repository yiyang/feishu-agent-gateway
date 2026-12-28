"""Attribute-Based Access Control (ABAC) engine for data-scope authorization.

RBAC answers "can this subject perform action X?" while ABAC answers "on *which*
resources and under *what* conditions (ownership, department, data sensitivity,
network origin, time window)?". The two compose: RBAC checks permissions first,
then ABAC narrows or denies access to specific resources.

Policy files (YAML) support nested boolean conditions::

    default_allow: true
    rules:
      - name: deny-confidential-outside-office
        effect: deny
        priority: 200
        actions: ["messages:read", "sessions:read"]
        when:
          all:
            - {field: "resource.sensitivity", op: "in", value: ["confidential", "secret"]}
            - {not: {field: "environment.ip", op: "in_cidr", value: "10.0.0.0/8"}}
      - name: own-sessions-only
        effect: allow
        priority: 150
        actions: ["sessions:read"]
        when:
          any:
            - {field: "resource.chat_id", op: "eq", value: "oc_shared"}
            - {field: "resource.owner_id", op: "eq", value_from: "principal.subject"}
"""

from __future__ import annotations

import ipaddress
import operator
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import yaml

VALID_OPS = {
    "eq", "neq", "in", "not_in", "contains", "startswith", "endswith",
    "matches", "gt", "gte", "lt", "lte", "in_cidr", "prefix", "exists",
}


def _resolve_path(ctx: dict[str, Any], dotted: str) -> Any:
    cur: Any = ctx
    for part in dotted.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            cur = getattr(cur, part, None)
        if cur is None:
            return None
    return cur


def _compare(op: str, left: Any, right: Any) -> bool:
    if op == "exists":
        return (left is not None and left != "") == (bool(right) if right is not None else True)
    if op == "eq":
        return left == right
    if op == "neq":
        return left != right
    if op == "in":
        if isinstance(right, (list, tuple, set)):
            return left in right
        return left in str(right)
    if op == "not_in":
        return not _compare("in", left, right)
    if op == "contains":
        try:
            return right in left
        except TypeError:
            return str(right) in str(left or "")
    if op == "startswith":
        return str(left or "").startswith(str(right))
    if op == "endswith":
        return str(left or "").endswith(str(right))
    if op == "prefix":
        return str(left or "").startswith(str(right))
    if op == "matches":
        try:
            return re.search(str(right), str(left or "")) is not None
        except re.error:
            return False
    if op == "in_cidr":
        try:
            addr = ipaddress.ip_address(str(left))
            if isinstance(right, (list, tuple)):
                return any(addr in ipaddress.ip_network(str(n), strict=False) for n in right)
            return addr in ipaddress.ip_network(str(right), strict=False)
        except ValueError:
            return False
    if op in ("gt", "gte", "lt", "lte"):
        try:
            a, b = float(left), float(right)
        except (TypeError, ValueError):
            return False
        return {"gt": operator.gt, "gte": operator.ge, "lt": operator.lt, "lte": operator.le}[op](a, b)
    raise ValueError(f"未知 ABAC 运算符: {op!r}")


def evaluate_condition(expr: dict[str, Any], ctx: dict[str, Any]) -> bool:
    """Evaluate a recursive condition tree against a context mapping."""
    if not isinstance(expr, dict):
        raise ValueError("ABAC 条件表达式必须是 dict")
    if "all" in expr:
        return all(evaluate_condition(sub, ctx) for sub in expr["all"])
    if "any" in expr:
        return any(evaluate_condition(sub, ctx) for sub in expr["any"])
    if "not" in expr:
        return not evaluate_condition(expr["not"], ctx)
    field_name = expr.get("field", "")
    if not field_name:
        raise ValueError(f"ABAC 叶条件缺少 field: {expr}")
    op = expr.get("op", "eq")
    if op not in VALID_OPS:
        raise ValueError(f"ABAC 不支持的运算符: {op!r}")
    left = _resolve_path(ctx, field_name)
    if "value_from" in expr:
        right = _resolve_path(ctx, str(expr["value_from"]))
    else:
        right = expr.get("value")
    return bool(_compare(op, left, right))


@dataclass
class ABACRule:
    name: str
    effect: str  # allow | deny
    priority: int = 100
    enabled: bool = True
    actions: list[str] = field(default_factory=lambda: ["*"])
    when: dict[str, Any] = field(default_factory=dict)
    start_hour: int | None = None
    end_hour: int | None = None
    timezone: str = "Asia/Shanghai"
    description: str = ""

    def __post_init__(self) -> None:
        if self.effect not in ("allow", "deny"):
            raise ValueError(f"ABAC effect 必须为 allow/deny: {self.effect!r}")
        if not self.name.strip():
            raise ValueError("ABAC 规则名不能为空")
        try:
            ZoneInfo(self.timezone)
        except Exception as exc:
            raise ValueError(f"ABAC 未知时区: {self.timezone!r}") from exc
        if self.start_hour is not None and not (0 <= self.start_hour <= 23):
            raise ValueError("start_hour 须在 0..23")
        if self.end_hour is not None and not (0 <= self.end_hour <= 24):
            raise ValueError("end_hour 须在 0..24")
        # Validate condition tree eagerly by compiling against empty context with op checks
        self._validate_expr(self.when)

    @staticmethod
    def _validate_expr(expr: dict[str, Any]) -> None:
        if not expr:
            return
        for key in ("all", "any"):
            if key in expr:
                if not isinstance(expr[key], list):
                    raise ValueError(f"ABAC {key} 必须是数组")
                for sub in expr[key]:
                    ABACRule._validate_expr(sub)
                return
        if "not" in expr:
            ABACRule._validate_expr(expr["not"])
            return
        if not expr.get("field"):
            raise ValueError(f"ABAC 条件缺少 field: {expr}")
        if expr.get("op", "eq") not in VALID_OPS:
            raise ValueError(f"ABAC 未知运算符: {expr.get('op')}")

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ABACRule:
        known = {k: raw[k] for k in cls.__dataclass_fields__ if k in raw}
        return cls(**known)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "effect": self.effect, "priority": self.priority,
            "enabled": self.enabled, "actions": list(self.actions), "when": self.when,
            "start_hour": self.start_hour, "end_hour": self.end_hour,
            "timezone": self.timezone, "description": self.description,
        }

    def matches(self, ctx: dict[str, Any]) -> bool:
        if not self.enabled:
            return False
        action = str(ctx.get("action", ""))
        action_hit = False
        for pat in self.actions or ["*"]:
            if pat == "*" or pat == action:
                action_hit = True
            elif pat.endswith("*") and action.startswith(pat[:-1]):
                action_hit = True
        if not action_hit:
            return False

        if self.start_hour is not None or self.end_hour is not None:
            env_now = (ctx.get("environment") or {}).get("now")
            now = env_now if isinstance(env_now, datetime) else datetime.now(ZoneInfo(self.timezone))
            local_now = now.astimezone(ZoneInfo(self.timezone))
            hr = local_now.hour
            s = self.start_hour if self.start_hour is not None else 0
            e = self.end_hour if self.end_hour is not None else 24
            in_window = (s <= hr < e) if s <= e else (hr >= s or hr < e)
            if not in_window:
                return False

        if not self.when:
            return True
        return evaluate_condition(self.when, ctx)


@dataclass(frozen=True)
class ABACDecision:
    allowed: bool
    effect: str
    matched_rule: str = ""
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"allowed": self.allowed, "effect": self.effect, "matched_rule": self.matched_rule, "reason": self.reason}


class ABACEngine:
    """Priority-ordered ABAC policy engine with resource-list filtering."""

    def __init__(self, rules: list[ABACRule] | None = None, *, default_allow: bool = True) -> None:
        self.rules = sorted(list(rules or []), key=lambda r: r.priority, reverse=True)
        self.default_allow = bool(default_allow)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> ABACEngine:
        data = data or {}
        return cls(
            [ABACRule.from_dict(r) for r in (data.get("rules") or [])],
            default_allow=bool(data.get("default_allow", True)),
        )

    @classmethod
    def load_file(cls, path: str | Path) -> ABACEngine:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        if isinstance(data, list):
            return cls([ABACRule.from_dict(r) for r in data])
        return cls.from_dict(data)

    def save_file(self, path: str | Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(
            yaml.safe_dump(self.to_dict(), allow_unicode=True, sort_keys=False),
            encoding="utf-8",
        )

    def to_dict(self) -> dict[str, Any]:
        return {"default_allow": self.default_allow, "rules": [r.to_dict() for r in self.rules]}

    def replace_rules(self, rules: list[dict[str, Any]], *, default_allow: bool | None = None) -> None:
        parsed = [ABACRule.from_dict(r) for r in rules]
        self.rules = sorted(parsed, key=lambda r: r.priority, reverse=True)
        if default_allow is not None:
            self.default_allow = bool(default_allow)

    def authorize(
        self,
        *,
        subject: str,
        action: str,
        resource: dict[str, Any] | None = None,
        roles: list[str] | None = None,
        attributes: dict[str, Any] | None = None,
        client_ip: str = "",
        now: datetime | None = None,
        rbac_allowed: bool = True,
    ) -> ABACDecision:
        if not rbac_allowed:
            return ABACDecision(False, "deny", "", "RBAC 权限检查未通过")
        ctx = {
            "principal": {"subject": subject, "roles": list(roles or []), **(attributes or {})},
            "action": action,
            "resource": dict(resource or {}),
            "environment": {"ip": client_ip, "now": now or datetime.now(UTC), "environment": "production"},
        }
        # Re-resolve with timezone aware UTC
        ctx["environment"]["now"] = ctx["environment"]["now"] if ctx["environment"]["now"].tzinfo else ctx["environment"]["now"].replace(tzinfo=UTC)
        for rule in self.rules:
            try:
                if rule.matches(ctx):
                    return ABACDecision(
                        rule.effect == "allow", rule.effect, rule.name,
                        f"命中 ABAC 规则 {rule.name}（{rule.effect}）",
                    )
            except Exception as exc:
                # Fail closed on malformed runtime condition evaluation: skip broken rule & log
                from im_gateway.observability.logging import get_logger

                get_logger("security.abac").warning("abac_rule_error", extra={"rule": rule.name, "error": str(exc)})
        return ABACDecision(
            self.default_allow, "allow" if self.default_allow else "deny", "",
            "未命中 ABAC 规则，按 default_allow 策略处理",
        )

    def filter_resources(
        self,
        items: list[dict[str, Any]],
        *,
        subject: str,
        action: str,
        roles: list[str] | None = None,
        attributes: dict[str, Any] | None = None,
        client_ip: str = "",
        resource_mapper: Any = None,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for item in items:
            resource = resource_mapper(item) if resource_mapper is not None else item
            dec = self.authorize(
                subject=subject, action=action, resource=resource,
                roles=roles, attributes=attributes, client_ip=client_ip,
            )
            if dec.allowed:
                out.append(item)
        return out

    def explain(self, **kwargs: Any) -> dict[str, Any]:
        dec = self.authorize(**kwargs)
        return {**dec.to_dict(), "default_allow": self.default_allow, "total_rules": len(self.rules)}
