"""Multi-backend orchestration: health checks, circuit breaking and fallback.

Crucial design rules:
  * A ``provider_conversation_id`` (``--resume`` session id) is only valid on
    the exact profile/backend that created it. When falling back to a different
    profile, NEVER pass a foreign session id — pass conversation summary in the
    prompt instead and bind the new session id to that profile.
  * Each profile gets its own CircuitBreaker so a broken CLI is skipped quickly
    until cooldown elapses, instead of stalling every user turn.
  * Per-session profile override is supported (``/model codex``) via a callback
    supplied by the runtime.
"""

from __future__ import annotations

import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from im_gateway.agent.profiles import ProfileRegistry
from im_gateway.agent.provider import (
    AgentError,
    AgentExecutableNotFoundError,
    AgentResult,
    AgentTimeoutError,
    HeadlessAgentProvider,
)
from im_gateway.gateway.circuit import CircuitBreaker
from im_gateway.observability.logging import get_logger
from im_gateway.storage.repositories import UsageRepository

logger = get_logger("agent.orchestrator")


@dataclass
class ProfileHealth:
    name: str
    binary: str
    installed: bool
    circuit_state: str
    available: bool
    reason: str = ""


@dataclass
class OrchestrationResult:
    reply: str
    profile: str
    session_id: str
    elapsed_seconds: float
    attempts: list[dict[str, Any]] = field(default_factory=list)
    fell_back: bool = False


class MultiAgentOrchestrator:
    """Coordinates multiple HeadlessAgentProvider backends with failover."""

    def __init__(
        self,
        *,
        registry: ProfileRegistry,
        default_profile: str,
        fallback_chain: list[str] | None = None,
        timeout_seconds: int = 120,
        working_dir: Path | None = None,
        usage_repo: UsageRepository | None = None,
        failure_threshold: int = 3,
        reset_timeout: float = 60.0,
    ) -> None:
        self.registry = registry
        self.default_profile = default_profile
        self.fallback_chain = fallback_chain or []
        self.timeout_seconds = timeout_seconds
        self.working_dir = working_dir
        self.usage_repo = usage_repo
        self._providers: dict[str, HeadlessAgentProvider] = {}
        self._breakers: dict[str, CircuitBreaker] = {}
        self._failure_threshold = failure_threshold
        self._reset_timeout = reset_timeout
        # Seed default provider
        self._get_provider(default_profile)

    def _get_provider(self, name: str) -> HeadlessAgentProvider:
        if name not in self._providers:
            profile = self.registry.get(name)
            self._providers[name] = HeadlessAgentProvider(
                profile, default_timeout=self.timeout_seconds, working_dir=self.working_dir
            )
        return self._providers[name]

    def _get_breaker(self, name: str) -> CircuitBreaker:
        if name not in self._breakers:
            self._breakers[name] = CircuitBreaker(
                name=name,
                failure_threshold=self._failure_threshold,
                reset_timeout_seconds=self._reset_timeout,
            )
        return self._breakers[name]

    def check_health(self, name: str) -> ProfileHealth:
        p = self.registry.get(name)
        argv0 = p.command[0]
        path = shutil.which(argv0) or (argv0 if Path(argv0).is_file() else None)
        # Profiles pointing to shell/python scripts should check interpreter
        if path is None and argv0 in ("bash", "sh", "python3", "python"):
            path = argv0
        breaker = self._get_breaker(name)
        installed = path is not None
        circuit_ok = breaker.state.value != "open"
        available = installed and circuit_ok and not p.deprecated
        reason = ""
        if not installed:
            reason = f"binary '{argv0}' not on PATH"
        elif not circuit_ok:
            reason = "circuit open (recent failures)"
        elif p.deprecated:
            reason = "profile marked deprecated"
        return ProfileHealth(
            name=name, binary=argv0, installed=installed,
            circuit_state=breaker.state.value, available=available, reason=reason,
        )

    def health_report(self) -> list[ProfileHealth]:
        return [self.check_health(n) for n in self.registry.names()]

    def chain_for(self, preferred: str | None = None) -> list[str]:
        preferred = preferred or self.default_profile
        chain = [preferred]
        for n in self.fallback_chain:
            if n not in chain:
                chain.append(n)
        # Also try default_profile before generic fallback if preferred was session override
        if self.default_profile not in chain:
            chain.insert(1, self.default_profile)
        return chain

    async def complete(
        self,
        prompt: str,
        *,
        preferred_profile: str | None = None,
        session_map: dict[str, str] | None = None,
        model: str = "",
        cancel_event: Any = None,
        allow_fallback: bool = True,
        context_for_new_backend: str = "",
    ) -> OrchestrationResult:
        """Run prompt against preferred backend, falling back on classified errors.

        ``session_map`` maps profile_name -> backend conversation id so each
        backend resumes ONLY its own conversations.
        """
        session_map = session_map if session_map is not None else {}
        chain = self.chain_for(preferred_profile)
        if not allow_fallback:
            chain = chain[:1]

        attempts: list[dict[str, Any]] = []
        last_error: Exception | None = None
        start_all = time.perf_counter()

        for idx, name in enumerate(chain):
            if idx > 0 and cancel_event is not None and cancel_event.is_set():
                break
            breaker = self._get_breaker(name)
            if not breaker.allow():
                attempts.append({"profile": name, "skipped": True, "reason": "circuit_open"})
                continue
            health = self.check_health(name)
            if not health.installed:
                attempts.append({"profile": name, "skipped": True, "reason": health.reason})
                last_error = AgentExecutableNotFoundError(health.reason)
                # Opening breaker manually for missing binary prevents repeated which() churn
                for _ in range(self._failure_threshold):
                    breaker.on_failure()
                continue

            provider = self._get_provider(name)
            own_session = session_map.get(name, "") if idx == 0 or name in session_map else ""
            # If falling back to a backend that never saw this chat, inject prior context
            effective_prompt = prompt
            if idx > 0 and not own_session and context_for_new_backend:
                effective_prompt = f"（跨模型降级上下文：{context_for_new_backend[:2000]}）\n\n{prompt}"

            t0 = time.perf_counter()
            try:
                res: AgentResult = await provider.complete(
                    effective_prompt,
                    session_id=own_session,
                    model=model,
                    cancel_event=cancel_event,
                )
                elapsed_ms = int((time.perf_counter() - t0) * 1000)
                breaker.on_success()
                session_map[name] = res.session_id
                attempts.append({"profile": name, "ok": True, "ms": elapsed_ms})
                self._record_usage(name, res, prompt, elapsed_ms, "ok")
                return OrchestrationResult(
                    reply=res.reply,
                    profile=name,
                    session_id=res.session_id,
                    elapsed_seconds=time.perf_counter() - start_all,
                    attempts=attempts,
                    fell_back=idx > 0,
                )
            except AgentExecutableNotFoundError as exc:
                breaker.on_failure()
                attempts.append({"profile": name, "ok": False, "reason": str(exc)[:200]})
                last_error = exc
            except AgentTimeoutError as exc:
                breaker.on_failure()
                attempts.append({"profile": name, "ok": False, "reason": "timeout"})
                last_error = exc
            except AgentError as exc:
                breaker.on_failure()
                attempts.append({"profile": name, "ok": False, "reason": str(exc)[:200]})
                last_error = exc

            self._record_usage(
                name, None, prompt,
                int((time.perf_counter() - t0) * 1000), "error",
            )

        raise AgentError(
            f"all agent backends failed for chain {chain}: {last_error}"
        ) from last_error

    def _record_usage(self, profile: str, res: AgentResult | None, prompt: str, ms: int, status: str) -> None:
        if self.usage_repo is None:
            return
        from im_gateway.agent.tokenizer import estimate_tokens

        pt = estimate_tokens(prompt)
        ct = estimate_tokens(res.reply) if res and status == "ok" else 0
        try:
            self.usage_repo.record(
                provider=profile,
                prompt_tokens=pt,
                completion_tokens=ct,
                duration_ms=ms,
                status=status,
            )
        except Exception as exc:
            logger.warning("usage_record_failed", extra={"error": str(exc)})

    async def complete_streaming(
        self,
        prompt: str,
        on_delta: Any,
        *,
        preferred_profile: str | None = None,
        session_map: dict[str, str] | None = None,
        model: str = "",
        cancel_event: Any = None,
        allow_fallback: bool = True,
        context_for_new_backend: str = "",
        on_profile_switch: Any = None,
    ) -> OrchestrationResult:
        """Stream a model reply with fallback-chain support.

        Fallback safety rule: a backend is only failed over to the next profile
        if it produced **zero** output characters before failing. Once partial
        text has already been streamed to the user, an error is raised directly
        (the caller can finalize the partial card with an interruption notice).
        """
        session_map = session_map if session_map is not None else {}
        chain = self.chain_for(preferred_profile)
        if not allow_fallback:
            chain = chain[:1]

        attempts: list[dict[str, Any]] = []
        last_error: Exception | None = None
        start_all = time.perf_counter()
        emitted_any = False

        async def _wrap_delta(d: str) -> None:
            nonlocal emitted_any
            if d:
                emitted_any = True
            await on_delta(d)

        for idx, name in enumerate(chain):
            if emitted_any:
                break
            if idx > 0 and cancel_event is not None and cancel_event.is_set():
                break
            breaker = self._get_breaker(name)
            if not breaker.allow():
                attempts.append({"profile": name, "skipped": True, "reason": "circuit_open"})
                continue
            health = self.check_health(name)
            if not health.installed:
                attempts.append({"profile": name, "skipped": True, "reason": health.reason})
                last_error = AgentExecutableNotFoundError(health.reason)
                for _ in range(self._failure_threshold):
                    breaker.on_failure()
                continue

            provider = self._get_provider(name)
            own_session = session_map.get(name, "") if idx == 0 or name in session_map else ""
            effective_prompt = prompt
            if idx > 0 and not own_session and context_for_new_backend:
                effective_prompt = f"（跨模型降级上下文：{context_for_new_backend[:2000]}）\n\n{prompt}"

            if idx > 0 and on_profile_switch is not None:
                try:
                    await on_profile_switch(name)
                except Exception:  # pragma: no cover - UI callback best effort
                    pass

            t0 = time.perf_counter()
            try:
                res: AgentResult = await provider.stream(
                    effective_prompt,
                    session_id=own_session,
                    model=model,
                    on_delta=_wrap_delta,
                    cancel_event=cancel_event,
                )
                elapsed_ms = int((time.perf_counter() - t0) * 1000)
                breaker.on_success()
                session_map[name] = res.session_id
                attempts.append({"profile": name, "ok": True, "ms": elapsed_ms, "streamed": True})
                self._record_usage(name, res, prompt, elapsed_ms, "ok")
                return OrchestrationResult(
                    reply=res.reply,
                    profile=name,
                    session_id=res.session_id,
                    elapsed_seconds=time.perf_counter() - start_all,
                    attempts=attempts,
                    fell_back=idx > 0,
                )
            except AgentTimeoutError as exc:
                breaker.on_failure()
                attempts.append({"profile": name, "ok": False, "reason": "timeout"})
                last_error = exc
            except AgentError as exc:
                breaker.on_failure()
                attempts.append({"profile": name, "ok": False, "reason": str(exc)[:200]})
                last_error = exc
            self._record_usage(
                name, None, prompt, int((time.perf_counter() - t0) * 1000), "error",
            )
            if emitted_any:
                break

        raise AgentError(
            f"all streaming agent backends failed for chain {chain}: {last_error}"
        ) from last_error
