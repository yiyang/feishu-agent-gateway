"""Declarative condition tree and weighted routing rule engine.

Supports composable conditions (all/any/not) over EventEnvelope fields and
metadata, weighted canary routing with sticky user hashing, shadow (observe-
only) rules, and rule statistics. Pure data structures -> JSON/YAML loadable.
"""

from __future__ import annotations

import hashlib
import operator
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from im_gateway.domain.events import EventEnvelope

_OPS = {
    "eq": operator.eq,
    "neq": operator.ne,
    "in": lambda a, b: a in b,
    "not_in": lambda a, b: a not in b,
    "contains": lambda a, b: str(b) in str(a),
    "not_contains": lambda a, b: str(b) not in str(a),
    "startswith": lambda a, b: str(a).startswith(str(b)),
    "endswith": lambda a, b: str(a).endswith(str(b)),
    "gt": lambda a, b: float(a) > float(b),
    "gte": lambda a, b: float(a) >= float(b),
    "lt": lambda a, b: float(a) < float(b),
    "lte": lambda a, b: float(a) <= float(b),
}


@dataclass(frozen=True)
class Condition:
    field: str = ""
    op: str = "eq"
    value: Any = None
    all_of: tuple[Condition, ...] = ()
    any_of: tuple[Condition, ...] = ()
    negate: Condition | None = None

    def __post_init__(self) -> None:
        if self.field and self.op not in _OPS and self.op not in ("regex", "exists"):
            raise ValueError(f"unknown condition op: {self.op}")

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Condition:
        return cls(
            field=raw.get("field", ""),
            op=raw.get("op", "eq"),
            value=raw.get("value"),
            all_of=tuple(cls.from_dict(c) for c in raw.get("all", [])),
            any_of=tuple(cls.from_dict(c) for c in raw.get("any", [])),
            negate=cls.from_dict(raw["not"]) if raw.get("not") is not None else None,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.field:
            out.update({"field": self.field, "op": self.op, "value": self.value})
        if self.all_of:
            out["all"] = [c.to_dict() for c in self.all_of]
        if self.any_of:
            out["any"] = [c.to_dict() for c in self.any_of]
        if self.negate is not None:
            out["not"] = self.negate.to_dict()
        return out

    def resolve_field(self, event: EventEnvelope) -> Any:
        if self.field.startswith("meta."):
            return event.metadata.get(self.field[5:], "")
        if self.field.startswith("raw."):
            cur: Any = event.raw_content
            for part in self.field[4:].split("."):
                if isinstance(cur, dict):
                    cur = cur.get(part)
                else:
                    return None
            return cur
        if self.field in ("hour", "weekday"):
            now = datetime.now()
            return now.hour if self.field == "hour" else now.weekday()
        if self.field == "channel":
            return event.channel.value
        return getattr(event, self.field, None)

    def evaluate(self, event: EventEnvelope) -> bool:
        result = True
        if self.all_of:
            result = all(c.evaluate(event) for c in self.all_of)
        elif self.any_of:
            result = any(c.evaluate(event) for c in self.any_of)
        elif self.negate is not None:
            result = not self.negate.evaluate(event)
        elif self.field:
            val = self.resolve_field(event)
            if self.op == "exists":
                result = (val is not None and val != "") == bool(self.value)
            elif self.op == "regex":
                try:
                    result = re.search(str(self.value), str(val or "")) is not None
                except re.error:
                    result = False
            else:
                try:
                    result = bool(_OPS[self.op](val, self.value))
                except (TypeError, ValueError):
                    result = False
        return result


@dataclass
class RoutingRule:
    name: str
    condition: Condition
    handler: str = "agent"
    target_profile: str = ""
    priority: int = 0
    weight: int = 100
    enabled: bool = True
    shadow: bool = False
    tags: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> RoutingRule:
        return cls(
            name=raw["name"],
            condition=Condition.from_dict(raw.get("when", {})),
            handler=raw.get("handler", "agent"),
            target_profile=raw.get("profile", ""),
            priority=int(raw.get("priority", 0)),
            weight=int(raw.get("weight", 100)),
            enabled=bool(raw.get("enabled", True)),
            shadow=bool(raw.get("shadow", False)),
            tags=list(raw.get("tags", [])),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "when": self.condition.to_dict(), "handler": self.handler,
            "profile": self.target_profile, "priority": self.priority, "weight": self.weight,
            "enabled": self.enabled, "shadow": self.shadow, "tags": self.tags,
        }


@dataclass
class RouteDecision:
    handler: str
    rule_name: str
    target_profile: str = ""
    shadow_matches: list[str] = field(default_factory=list)
    is_default: bool = False


class RuleEngine:
    def __init__(
        self,
        rules: list[RoutingRule] | None = None,
        *,
        default_handler: str = "agent",
        default_profile: str = "",
    ) -> None:
        self._rules: list[RoutingRule] = []
        self.default_handler = default_handler
        self.default_profile = default_profile
        self._stats: dict[str, int] = {}
        self._lock = threading.Lock()
        for r in rules or []:
            self.add(r)

    def add(self, rule: RoutingRule) -> None:
        with self._lock:
            self._rules = [r for r in self._rules if r.name != rule.name] + [rule]
            self._rules.sort(key=lambda r: -r.priority)

    def remove(self, name: str) -> bool:
        with self._lock:
            before = len(self._rules)
            self._rules = [r for r in self._rules if r.name != name]
            return len(self._rules) != before

    def list_rules(self) -> list[dict[str, Any]]:
        with self._lock:
            return [r.to_dict() for r in self._rules]

    def replace_all(self, raw_rules: list[dict[str, Any]]) -> None:
        parsed = [RoutingRule.from_dict(r) for r in raw_rules]
        with self._lock:
            self._rules = sorted(parsed, key=lambda r: -r.priority)

    def resolve(self, event: EventEnvelope) -> RouteDecision:
        with self._lock:
            rules = list(self._rules)

        active_matches: list[RoutingRule] = []
        shadow_matches: list[str] = []
        for r in rules:
            if not r.enabled:
                continue
            if r.condition.evaluate(event):
                if r.shadow:
                    shadow_matches.append(r.name)
                else:
                    active_matches.append(r)

        if not active_matches:
            self._record("__default__")
            return RouteDecision(
                handler=self.default_handler,
                rule_name="__default__",
                target_profile=self.default_profile,
                shadow_matches=shadow_matches,
                is_default=True,
            )

        # Same top priority group -> sticky weighted choice among group
        top_prio = active_matches[0].priority
        group = [r for r in active_matches if r.priority == top_prio]
        chosen = self._weighted_pick(group, event)
        self._record(chosen.name)
        return RouteDecision(
            handler=chosen.handler,
            rule_name=chosen.name,
            target_profile=chosen.target_profile,
            shadow_matches=shadow_matches,
        )

    def _weighted_pick(self, group: list[RoutingRule], event: EventEnvelope) -> RoutingRule:
        if len(group) == 1:
            return group[0]
        total = sum(max(0, r.weight) for r in group)
        if total <= 0:
            return group[0]
        # Sticky hash on sender_id so same user lands on same canary variant
        digest = hashlib.blake2b(
            f"{group[0].name}:{event.sender_id or event.chat_id}".encode(), digest_size=8
        ).digest()
        point = int.from_bytes(digest, "big") % total
        acc = 0
        for r in group:
            acc += max(0, r.weight)
            if point < acc:
                return r
        return group[-1]

    def _record(self, rule_name: str) -> None:
        self._stats[rule_name] = self._stats.get(rule_name, 0) + 1

    @property
    def stats(self) -> dict[str, int]:
        return dict(self._stats)
