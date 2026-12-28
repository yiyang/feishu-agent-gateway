"""Unified webhook ingress pipeline.

Connects: channel verification/parsing -> rate limiting -> routing rules ->
persistent worker pool submission. Returns structured ingress results so HTTP
handlers can map outcomes to channel-specific acknowledgements.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from im_gateway.domain.events import EventEnvelope
from im_gateway.gateway.ratelimit import HierarchicalRateLimiter
from im_gateway.gateway.rules import RuleEngine
from im_gateway.gateway.worker import PersistentWorkerPool
from im_gateway.im.registry import AdapterRegistry
from im_gateway.observability.logging import get_logger

logger = get_logger("gateway.ingress")


@dataclass(frozen=True)
class IngressResult:
    status: str  # accepted | duplicate | rate_limited | ignored | challenge | error
    event_id: str = ""
    detail: str = ""
    retry_after: float = 0.0
    challenge: str | None = None
    routed_handler: str = ""


class IngressPipeline:
    def __init__(
        self,
        *,
        registry: AdapterRegistry,
        workers: PersistentWorkerPool,
        rules: RuleEngine,
        rate_limiter: HierarchicalRateLimiter | None = None,
        max_attempts: int = 4,
    ) -> None:
        self.registry = registry
        self.workers = workers
        self.rules = rules
        self.rate_limiter = rate_limiter
        self.max_attempts = max_attempts

    async def handle_webhook(
        self,
        channel_name: str,
        headers: dict[str, str],
        body: bytes,
        *,
        dedup: bool = True,
    ) -> IngressResult:
        adapter = self.registry.get(channel_name)
        if adapter is None:
            return IngressResult(status="error", detail=f"unknown channel: {channel_name}")

        try:
            envelope = adapter.verify_and_parse(headers, body)
        except Exception as exc:
            logger.warning("webhook_verify_failed", extra={"channel": channel_name, "error": str(exc)})
            return IngressResult(status="error", detail=f"verification failed: {exc}")

        if envelope is None:
            # Channel-specific challenge values kept on adapter attributes
            for attr in ("last_echostr",):
                val = getattr(adapter, attr, None)
                if val:
                    return IngressResult(status="challenge", challenge=str(val))
            challenges = getattr(adapter, "_challenges", None)
            if challenges:
                return IngressResult(status="challenge", challenge=str(challenges[-1]))
            return IngressResult(status="ignored", detail="event ignored by adapter")

        decision = self.rules.resolve(envelope)
        envelope.metadata["route_rule"] = decision.rule_name
        if decision.target_profile:
            envelope.metadata["target_profile"] = decision.target_profile

        if self.rate_limiter is not None:
            rl = self.rate_limiter.check(envelope)
            if not rl.allowed:
                metrics_inc("gateway.rate_limited", channel_name)
                return IngressResult(
                    status="rate_limited",
                    event_id=envelope.event_id,
                    detail=f"rate limit scope: {rl.scope}",
                    retry_after=rl.retry_after_seconds,
                )

        accepted = await self.workers.submit(
            envelope,
            handler=decision.handler,
            max_attempts=self.max_attempts,
            dedup=dedup,
        )
        if not accepted:
            return IngressResult(status="duplicate", event_id=envelope.event_id)
        return IngressResult(
            status="accepted",
            event_id=envelope.event_id,
            routed_handler=decision.handler,
        )


def metrics_inc(name: str, label: str) -> None:
    from im_gateway.observability.metrics import metrics

    metrics.counter(name).inc(label)
