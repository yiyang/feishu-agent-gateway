"""Cost model and token/turn budget guardrails."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from im_gateway.storage.repositories import UsageRepository

# USD per 1M tokens (approx public pricing for budget estimation; local
# subscription CLIs often have $0 marginal token fee, tracked separately).
MODEL_PRICES: dict[str, tuple[float, float]] = {
    "claude-sonnet": (3.0, 15.0),
    "claude-opus": (15.0, 75.0),
    "claude-haiku": (0.8, 4.0),
    "gpt-4o": (2.5, 10.0),
    "gpt-4o-mini": (0.15, 0.6),
    "gemini-1.5-pro": (1.25, 5.0),
    "gemini-2.5-pro": (1.25, 10.0),
    "deepseek-chat": (0.27, 1.1),
    "local": (0.0, 0.0),
}


@dataclass(frozen=True)
class BudgetPolicy:
    max_turns_per_user_daily: int = 200
    max_tokens_per_user_daily: int = 1_000_000
    max_cost_usd_per_user_daily: float = 10.0
    max_cost_usd_global_daily: float = 100.0


@dataclass(frozen=True)
class BudgetCheck:
    allowed: bool
    reason: str = ""
    user_turns_today: int = 0
    user_tokens_today: int = 0
    user_cost_today: float = 0.0


def estimate_cost_usd(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    for prefix, (in_p, out_p) in MODEL_PRICES.items():
        if model.startswith(prefix):
            return (prompt_tokens * in_p + completion_tokens * out_p) / 1_000_000
    return 0.0


class BudgetGuard:
    def __init__(self, usage_repo: UsageRepository, policy: BudgetPolicy | None = None) -> None:
        self.usage_repo = usage_repo
        self.policy = policy or BudgetPolicy()

    def check_user(self, sender_id: str) -> BudgetCheck:
        start = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        tot = self.usage_repo.totals(since=start, sender_id=sender_id)
        turns = int(tot["turns"])
        tokens = int(tot["prompt_tokens"]) + int(tot["completion_tokens"])
        cost = float(tot["cost_usd"])
        if turns >= self.policy.max_turns_per_user_daily:
            return BudgetCheck(False, f"已达今日对话轮次上限（{self.policy.max_turns_per_user_daily} 轮）", turns, tokens, cost)
        if tokens >= self.policy.max_tokens_per_user_daily:
            return BudgetCheck(False, f"已达今日 Token 预算上限（{self.policy.max_tokens_per_user_daily}）", turns, tokens, cost)
        if cost >= self.policy.max_cost_usd_per_user_daily:
            return BudgetCheck(False, f"已达今日费用预算上限（${self.policy.max_cost_usd_per_user_daily}）", turns, tokens, cost)

        glob = self.usage_repo.totals(since=start)
        if float(glob["cost_usd"]) >= self.policy.max_cost_usd_global_daily:
            return BudgetCheck(False, "已达网关全局今日费用预算上限", turns, tokens, cost)
        return BudgetCheck(True, "", turns, tokens, cost)
