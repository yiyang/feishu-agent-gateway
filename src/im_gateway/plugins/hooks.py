"""Async/sync hook bus with priorities, timeouts and failure isolation.

Lifecycle & pipeline hooks let plugins observe or transform traffic without
monkey-patching core modules (honoring the project's "never modify core" rule):

  pre_ingress         (payload: event) -> may veto by setting payload.cancel
  transform_event     (payload: event) -> modify text/metadata in place
  pre_agent_prompt    (payload: prompt dict {'text': ..., 'profile': ...})
  post_agent_reply    (payload: {'reply': str, 'user_text': str}) -> transform reply
  on_reply_ready      (payload: {'text': str, 'deliver': bool}) -> suppress delivery
  on_command          (payload: {'command': str, 'args': list[str]}) -> intercept
  on_startup / on_shutdown / on_schedule (periodic maintenance ticks)
"""

from __future__ import annotations

import asyncio
import inspect
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from im_gateway.observability.logging import get_logger

logger = get_logger("plugins.hooks")

VALID_HOOKS = (
    "pre_ingress",
    "transform_event",
    "pre_agent_prompt",
    "post_agent_reply",
    "on_reply_ready",
    "on_command",
    "on_startup",
    "on_shutdown",
    "on_schedule",
)

HookFn = Callable[[dict[str, Any]], Awaitable[dict[str, Any] | None] | dict[str, Any] | None]


@dataclass
class HookRegistration:
    plugin: str
    hook: str
    fn: HookFn
    priority: int = 100  # smaller runs first
    timeout_seconds: float = 5.0
    enabled: bool = True


@dataclass
class HookStats:
    calls: int = 0
    errors: int = 0
    timeouts: int = 0
    total_ms: float = 0.0
    consecutive_errors: int = 0
    disabled: bool = False


class HookBus:
    def __init__(self, *, max_consecutive_errors: int = 5, default_timeout: float = 5.0) -> None:
        self._regs: list[HookRegistration] = []
        self._stats: dict[tuple[str, str], HookStats] = {}
        self.max_consecutive_errors = max_consecutive_errors
        self.default_timeout = default_timeout

    def register(
        self,
        plugin: str,
        hook: str,
        fn: HookFn,
        *,
        priority: int = 100,
        timeout_seconds: float | None = None,
    ) -> None:
        if hook not in VALID_HOOKS:
            raise ValueError(f"unknown hook '{hook}' (valid: {', '.join(VALID_HOOKS)})")
        self._regs.append(HookRegistration(
            plugin=plugin, hook=hook, fn=fn, priority=priority,
            timeout_seconds=timeout_seconds or self.default_timeout,
        ))
        self._regs.sort(key=lambda r: r.priority)

    def unregister(self, plugin: str, hook: str | None = None) -> int:
        before = len(self._regs)
        self._regs = [r for r in self._regs if not (r.plugin == plugin and (hook is None or r.hook == hook))]
        return before - len(self._regs)

    def unregister_plugin(self, plugin: str) -> None:
        self.unregister(plugin, None)
        for key in [k for k in self._stats if k[0] == plugin]:
            del self._stats[key]

    async def run(self, hook: str, payload: dict[str, Any], *, stop_on_cancel: bool = False) -> dict[str, Any]:
        """Run hooks sequentially in priority order; return mutated payload."""
        if hook not in VALID_HOOKS:
            raise ValueError(f"unknown hook '{hook}'")
        current = dict(payload)
        regs = [r for r in self._regs if r.hook == hook and r.enabled]
        for r in regs:
            st = self._stats.get((r.plugin, hook))
            if st and st.disabled:
                continue
            t0 = time.perf_counter()
            try:
                res = await asyncio.wait_for(self._invoke(r.fn, current), timeout=r.timeout_seconds)
                if isinstance(res, dict):
                    current.update(res)
                if (r.plugin, hook) in self._stats:
                    self._stats[(r.plugin, hook)].consecutive_errors = 0
            except TimeoutError:
                self._record_error(r, timeout=True)
                logger.warning("hook_timeout", extra={"plugin": r.plugin, "hook": hook})
            except Exception as exc:
                self._record_error(r, timeout=False)
                logger.error("hook_failed", extra={"plugin": r.plugin, "hook": hook, "error": str(exc)})
            finally:
                st_obj = self._stats.setdefault((r.plugin, hook), HookStats())
                st_obj.calls += 1
                st_obj.total_ms += (time.perf_counter() - t0) * 1000.0

            if stop_on_cancel and current.get("cancel"):
                break
        return current

    async def _invoke(self, fn: HookFn, payload: dict[str, Any]) -> Any:
        # Offload plain sync hooks to a worker thread so ``asyncio.wait_for``
        # timeout genuinely bounds blocking synchronous code too.
        if inspect.iscoroutinefunction(fn) or inspect.iscoroutinefunction(getattr(fn, "__call__", None)):
            return await fn(payload)
        res = await asyncio.to_thread(fn, payload)
        if inspect.isawaitable(res):
            return await res
        return res

    def _record_error(self, r: HookRegistration, *, timeout: bool) -> None:
        st = self._stats.setdefault((r.plugin, r.hook), HookStats())
        st.errors += 1
        if timeout:
            st.timeouts += 1
        st.consecutive_errors += 1
        if st.consecutive_errors >= self.max_consecutive_errors:
            st.disabled = True
            logger.error("plugin_hook_auto_disabled", extra={"plugin": r.plugin, "hook": r.hook})

    def reenable(self, plugin: str, hook: str) -> None:
        st = self._stats.get((plugin, hook))
        if st:
            st.disabled = False
            st.consecutive_errors = 0

    def stats(self) -> list[dict[str, Any]]:
        out = []
        for (plugin, hook), st in sorted(self._stats.items()):
            out.append({
                "plugin": plugin, "hook": hook, "calls": st.calls,
                "errors": st.errors, "timeouts": st.timeouts,
                "avg_ms": round(st.total_ms / st.calls, 2) if st.calls else 0.0,
                "disabled": st.disabled,
            })
        return out
