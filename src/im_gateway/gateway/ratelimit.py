"""Rate limiting algorithms and hierarchical rate limiter.

Provides TokenBucket (burst-friendly), SlidingWindowLog (exact), and
FixedWindow (low memory) limiters with an injectable monotonic clock for
deterministic testing. ``HierarchicalRateLimiter`` enforces global, channel,
user and chat budgets atomically (rolls back buckets on partial rejection so a
blocked user doesn't drain the chat budget unnecessarily — or drains it if
configured to penalize over-limit requests).
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from im_gateway.domain.enums import ChannelType
from im_gateway.domain.events import EventEnvelope


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: float
    scope: str


class TokenBucket:
    def __init__(
        self, capacity: float, refill_rate: float, *, clock: Callable[[], float] = time.monotonic
    ) -> None:
        if capacity <= 0 or refill_rate <= 0:
            raise ValueError("capacity and refill_rate must be positive")
        self.capacity = float(capacity)
        self.refill_rate = float(refill_rate)
        self.tokens = float(capacity)
        self.clock = clock
        self.last_ts = clock()
        self._lock = threading.Lock()

    def _refill(self, now: float) -> None:
        elapsed = max(0.0, now - self.last_ts)
        self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_rate)
        self.last_ts = now

    def try_acquire(self, tokens: float = 1.0, *, commit: bool = True) -> tuple[bool, float, float]:
        """Return (allowed, retry_after, remaining_tokens)."""
        with self._lock:
            self._refill(self.clock())
            if self.tokens >= tokens:
                if commit:
                    self.tokens -= tokens
                return True, 0.0, self.tokens
            deficit = tokens - self.tokens
            retry_after = deficit / self.refill_rate
            return False, retry_after, self.tokens


class SlidingWindowLog:
    """Exact sliding window per key using timestamp deque/list."""

    def __init__(self, max_events: int, window_seconds: float, *, clock: Callable[[], float] = time.monotonic) -> None:
        self.max_events = max_events
        self.window = window_seconds
        self.clock = clock
        self._events: list[float] = []
        self._lock = threading.Lock()

    def try_acquire(self, n: int = 1, *, commit: bool = True) -> tuple[bool, float, int]:
        now = self.clock()
        cutoff = now - self.window
        with self._lock:
            self._events = [t for t in self._events if t > cutoff]
            if len(self._events) + n <= self.max_events:
                if commit:
                    self._events.extend([now] * n)
                return True, 0.0, max(0, self.max_events - len(self._events) - (n if commit else 0))
            retry_after = (self._events[0] - cutoff) if self._events else self.window
            return False, max(0.01, retry_after), max(0, self.max_events - len(self._events))


@dataclass
class LimitRule:
    name: str
    limit: int
    window_seconds: float
    burst: float | None = None  # optional token bucket capacity

    def __post_init__(self) -> None:
        if self.limit <= 0 or self.window_seconds <= 0:
            raise ValueError(f"invalid limit rule {self.name}")


class HierarchicalRateLimiter:
    """Composite limiter checking global -> channel -> user -> chat rules."""

    def __init__(
        self,
        *,
        global_rule: LimitRule | None = None,
        channel_rules: dict[str, LimitRule] | None = None,
        user_rule: LimitRule | None = None,
        chat_rule: LimitRule | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.clock = clock
        self.global_rule = global_rule
        self.channel_rules = channel_rules or {}
        self.user_rule = user_rule
        self.chat_rule = chat_rule
        self._global: TokenBucket | None = self._mk_bucket(global_rule) if global_rule else None
        self._channel_buckets: dict[str, TokenBucket] = {}
        self._channel_windows: dict[str, SlidingWindowLog] = {}
        self._user_buckets: dict[str, TokenBucket] = {}
        self._user_windows: dict[str, SlidingWindowLog] = {}
        self._chat_windows: dict[str, SlidingWindowLog] = {}
        self._lock = threading.Lock()

    def _mk_bucket(self, rule: LimitRule | None) -> TokenBucket | None:
        if rule is None:
            return None
        cap = rule.burst or rule.limit
        return TokenBucket(cap, rule.limit / rule.window_seconds, clock=self.clock)

    def _check_limiter(
        self, cache: dict[str, TokenBucket] | dict[str, SlidingWindowLog],
        key: str, rule: LimitRule, *, is_bucket: bool, commit: bool
    ):
        limiter = cache.get(key)
        if limiter is None:
            if is_bucket:
                limiter = TokenBucket(rule.burst or rule.limit, rule.limit / rule.window_seconds, clock=self.clock)
            else:
                limiter = SlidingWindowLog(rule.limit, rule.window_seconds, clock=self.clock)
            cache[key] = limiter
        return limiter.try_acquire(commit=commit), limiter  # type: ignore[return-value]

    def check(self, event: EventEnvelope, *, penalize_on_block: bool = False) -> RateLimitDecision:
        with self._lock:
            # Pass 1: dry-run all budgets with commit=False
            checks: list[tuple[str, LimitRule, tuple[bool, float, float], str, dict, bool]] = []
            if self.global_rule and self._global:
                checks.append(("global", self.global_rule, self._global.try_acquire(commit=False), "*", {}, True))
            ch_rule = self.channel_rules.get(event.channel.value)
            if ch_rule:
                res, _ = self._check_limiter(self._channel_buckets if ch_rule.burst else self._channel_windows, event.channel.value, ch_rule, is_bucket=bool(ch_rule.burst), commit=False)
                checks.append(("channel", ch_rule, res, event.channel.value, {}, bool(ch_rule.burst)))
            if self.user_rule:
                res, _ = self._check_limiter(self._user_buckets if self.user_rule.burst else self._user_windows, event.sender_id, self.user_rule, is_bucket=bool(self.user_rule.burst), commit=False)
                checks.append(("user", self.user_rule, res, event.sender_id, {}, bool(self.user_rule.burst)))
            if self.chat_rule:
                res, _ = self._check_limiter(self._chat_windows, f"{event.channel.value}:{event.chat_id}", self.chat_rule, is_bucket=False, commit=False)
                checks.append(("chat", self.chat_rule, res, f"{event.channel.value}:{event.chat_id}", {}, False))

            # Determine blocking scopes
            blockers = [c for c in checks if not c[2][0]]
            if blockers:
                # Longest retry_after among blocking scopes is the honest retry hint
                scope, rule, res, _, _, _ = min(blockers, key=lambda c: c[2][1])
                retry_after = max(c[2][1] for c in blockers)
                if penalize_on_block:
                    for c in checks:
                        self._commit_check(c)
                return RateLimitDecision(False, rule.limit, 0, round(retry_after, 3), scope)

            # All pass: commit
            for c in checks:
                self._commit_check(c)
            remaining = min(int(c[2][2]) for c in checks) if checks else -1
            limit = min(c[1].limit for c in checks) if checks else -1
            scope = checks[-1][0] if checks else "none"
            return RateLimitDecision(True, limit, max(0, remaining), 0.0, scope)

    def _commit_check(self, check_tuple) -> None:
        scope, rule, _, key, _, is_bucket = check_tuple
        if scope == "global":
            assert self._global is not None
            self._global.try_acquire(commit=True)
        elif scope == "channel":
            self._check_limiter(
                self._channel_buckets if is_bucket else self._channel_windows, key, rule, is_bucket=is_bucket, commit=True
            )
        elif scope == "user":
            self._check_limiter(
                self._user_buckets if is_bucket else self._user_windows, key, rule, is_bucket=is_bucket, commit=True
            )
        elif scope == "chat":
            self._check_limiter(self._chat_windows, key, rule, is_bucket=False, commit=True)
