"""Secret and PII redaction engine for logs, audit records and outbound text.

Supports built-in high-precision detectors plus caller-defined regex rules,
multiple replacement strategies, and structured redaction reports. The goal is
high recall on credentials with low false positives on ordinary prose.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class RedactStyle(StrEnum):
    MASK = "mask"  # keep first/last few chars, e.g. sk-****abcd
    PLACEHOLDER = "placeholder"  # [REDACTED:<rule>]
    HASH = "hash"  # sha256:<12 hex> — correlatable without leaking


@dataclass(frozen=True)
class RedactRule:
    name: str
    pattern: re.Pattern[str]
    group: int = 0
    category: str = "secret"
    min_entropy: float = 0.0  # optional Shannon entropy floor (bits/char)

    def __post_init__(self) -> None:
        if self.group < 0:
            raise ValueError("group must be >= 0")


@dataclass
class RedactionStats:
    total: int = 0
    by_rule: dict[str, int] = field(default_factory=dict)

    def record(self, rule: str) -> None:
        self.total += 1
        self.by_rule[rule] = self.by_rule.get(rule, 0) + 1


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _compile(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


DEFAULT_RULES: tuple[RedactRule, ...] = (
    RedactRule("openai_key", _compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), category="api_key"),
    RedactRule("github_pat", _compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), category="api_key"),
    RedactRule(
        "github_fine_pat", _compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), category="api_key"
    ),
    RedactRule(
        "aws_access_key", _compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), category="cloud_key"
    ),
    RedactRule("anthropic_key", _compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), category="api_key"),
    RedactRule("slack_token", _compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), category="api_key"),
    RedactRule(
        "feishu_app_secret",
        _compile(r"(?i)(app_secret[\"'\s:=]+)([A-Za-z0-9]{24,})"),
        group=2,
        category="app_secret",
    ),
    RedactRule(
        "bearer_token",
        _compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{20,})"),
        group=1,
        category="token",
    ),
    RedactRule("jwt", _compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    RedactRule(
        "private_key",
        _compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END [^-]+-----"),
    ),
    RedactRule(
        "kv_password",
        _compile(r"(?i)\b(password|passwd|pwd|secret|token|api_key)\b\s*[=:]\s*['\"]?([^\s'\"]{8,})"),
        group=2,
        category="credential",
    ),
    RedactRule(
        "dsn_password",
        _compile(r"\b(?:postgres(?:ql)?|mysql|redis|mongodb)://[^:\s/@]+:([^@\s]+)@"),
        group=1,
        category="credential",
    ),
    RedactRule("cn_mobile", _compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), category="pii"),
    RedactRule("email", _compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), category="pii"),
    RedactRule("ipv4", _compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), category="network"),
)


class Redactor:
    """Applies ordered redaction rules to strings and JSON-like structures."""

    def __init__(
        self,
        rules: Iterable[RedactRule] | None = None,
        *,
        style: RedactStyle = RedactStyle.PLACEHOLDER,
        extra_rules: Iterable[RedactRule] = (),
        redact_pii: bool = True,
        entropy_threshold: float | None = None,
    ) -> None:
        self.rules = list(rules) if rules is not None else list(DEFAULT_RULES)
        self.rules.extend(extra_rules)
        self.style = style
        self.redact_pii = redact_pii
        self.entropy_threshold = entropy_threshold

    @classmethod
    def from_patterns(
        cls, patterns: dict[str, str], *, style: RedactStyle = RedactStyle.PLACEHOLDER
    ) -> Redactor:
        return cls(
            [RedactRule(name=k, pattern=re.compile(v)) for k, v in patterns.items()], style=style
        )

    def _replacement(self, text: str, rule: RedactRule) -> str:
        if self.style is RedactStyle.PLACEHOLDER:
            return f"[REDACTED:{rule.name}]"
        if self.style is RedactStyle.HASH:
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]
            return f"sha256:{digest}"
        if len(text) <= 8:
            return "*" * len(text)
        return f"{text[:4]}{'*' * min(8, len(text) - 6)}{text[-2:]}"

    def _apply_rule(self, text: str, rule: RedactRule, stats: RedactionStats) -> str:
        def repl(m: re.Match[str]) -> str:
            start, end = m.span(rule.group)
            target = m.group(rule.group)
            if not target:
                return m.group(0)
            if rule.min_entropy and shannon_entropy(target) < rule.min_entropy:
                return m.group(0)
            stats.record(rule.name)
            replacement = self._replacement(target, rule)
            return m.group(0)[: start - m.start()] + replacement + m.group(0)[end - m.start() :]

        return rule.pattern.sub(repl, text)

    def redact(self, text: str) -> str:
        if not text:
            return text
        stats = RedactionStats()
        out = text
        for rule in self.rules:
            if not self.redact_pii and rule.category == "pii":
                continue
            out = self._apply_rule(out, rule, stats)
        if self.entropy_threshold is not None:
            out = self._entropy_sweep(out)
        return out

    def _entropy_sweep(self, text: str) -> str:
        token_re = re.compile(r"\b[A-Za-z0-9_+/=-]{24,}\b")

        def repl(m: re.Match[str]) -> str:
            tok = m.group(0)
            # Avoid redacting hashes already produced by the engine.
            if tok.startswith("REDACTED") or shannon_entropy(tok) < (self.entropy_threshold or 4.5):
                return tok
            return self._replacement(tok, RedactRule("high_entropy", token_re))

        return token_re.sub(repl, text)

    def redact_with_report(self, text: str) -> tuple[str, dict[str, Any]]:
        stats = RedactionStats()
        out = text
        for rule in self.rules:
            if not self.redact_pii and rule.category == "pii":
                continue
            out = self._apply_rule(out, rule, stats)
        return out, {"count": stats.total, "by_rule": stats.by_rule}

    def redact_obj(self, value: Any, *, _depth: int = 0) -> Any:
        if _depth > 32:
            return "<max-depth>"
        if isinstance(value, str):
            return self.redact(value)
        if isinstance(value, dict):
            return {str(k): self.redact_obj(v, _depth=_depth + 1) for k, v in value.items()}
        if isinstance(value, (list, tuple, set)):
            return [self.redact_obj(v, _depth=_depth + 1) for v in value]
        if isinstance(value, bytes):
            return self.redact(value.decode("utf-8", errors="replace"))
        return value
