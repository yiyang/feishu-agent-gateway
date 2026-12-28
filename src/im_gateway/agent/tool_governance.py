"""Agent tool-call governance: permission gates, risk policies, HITL approval,
idempotency deduplication, per-turn call budgets and indirect-injection defense.

Why a separate layer on top of ``ToolRegistry``:
  * ``ToolRegistry`` owns schema validation, timeout and execution mechanics.
  * ``ToolGovernor`` decides *whether* a call may run at all (permission scope,
    static risk policy, per-tool approval requirement, turn call budget),
    *how* risky side-effecting calls pause for human approval, and *whether*
    untrusted tool output (web pages, retrieved text) is safe to feed back to
    the model (indirect prompt-injection filtering + XML boundary escaping).

Concurrency note: ``ToolGovernor`` instances are shared across chats. All
mutable per-turn bookkeeping (call counter, dedup cache) lives in ``TurnToolState``
created fresh per tool loop via ``new_turn_state()`` — never on ``self``.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from im_gateway.agent.tools import (
    ToolExecutionContext,
    ToolRegistry,
    ToolResult,
    ToolSpec,
)
from im_gateway.observability.logging import get_logger

logger = get_logger("agent.tool_governance")

VALID_RISK_POLICIES = frozenset({"allow", "approve", "deny"})


def canonical_json(value: Any) -> str:
    """Deterministic JSON serialization for fingerprints and audit logs."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def tool_fingerprint(name: str, arguments: dict[str, Any]) -> str:
    """Stable SHA-256 fingerprint of (tool name, canonical arguments)."""
    payload = f"{name}:{canonical_json(arguments if isinstance(arguments, dict) else {})}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class ToolApprovalPending(RuntimeError):
    """Raised to pause the current agent turn while awaiting human approval.

    Not caught by ``ToolRegistry.execute`` because it is raised by the governor
    *outside* handler execution. ``AgentRuntime`` catches it and turns the turn
    into a ``handled_by='tool_approval_pending'`` reply with approval instructions.
    """

    def __init__(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        reason: str = "",
        request: dict[str, Any] | None = None,
        message: str = "",
    ) -> None:
        self.tool_name = tool_name
        self.arguments = arguments
        self.reason = reason
        self.request = request or {}
        self.message = message or self._default_message()
        super().__init__(f"tool approval pending: {tool_name} ({self.request.get('request_id', '')})")

    def _default_message(self) -> str:
        args_preview = canonical_json(self.arguments)[:300]
        rid = self.request.get("request_id", "")
        lines = [
            f"⏸️ 工具调用已暂停，等待人工审批：{self.tool_name}",
            f"- 风险说明：{self.reason or '需要审批的工具操作'}",
            f"- 调用参数：`{args_preview}`",
        ]
        if rid:
            lines += [
                f"- 审批单号：`{rid}`",
                f"- 快捷审批：回复 `/approve {rid[:8]}` 批准后将继续执行该工具；或 `/reject {rid[:8]}` 拒绝。",
            ]
        return "\n".join(lines)


@dataclass
class TurnToolState:
    """Per-turn mutable state (never shared across concurrent conversations)."""

    calls_made: int = 0
    dedup_hits: int = 0
    denied_count: int = 0
    cache: dict[str, ToolResult] = field(default_factory=dict)


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


async def _call_with_optional_ctx(fn: Any, args: tuple[Any, ...], context: ToolExecutionContext | None) -> Any:
    """Invoke ``fn`` with the trailing context if its signature accepts it."""
    try:
        sig = inspect.signature(fn)
        params = list(sig.parameters.values())
        if "context" in sig.parameters and sig.parameters["context"].kind is inspect.Parameter.KEYWORD_ONLY:
            return await _maybe_await(fn(*args, context=context))
        if any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in params) or len(
            [p for p in params if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)]
        ) > len(args):
            return await _maybe_await(fn(*args, context))
        return await _maybe_await(fn(*args))
    except (TypeError, ValueError):
        return await _maybe_await(fn(*args))


class ToolGovernor:
    """Policy enforcement point for gateway tool calls."""

    def __init__(
        self,
        *,
        granted_permissions: set[str] | Iterable[str] | None = None,
        permission_checker: Any = None,
        medium_policy: str = "allow",
        high_policy: str = "approve",
        risk_policies: dict[str, str] | None = None,
        require_approval_tools: Iterable[str] = (),
        max_total_calls: int = 8,
        deduplicate: bool = True,
        scan_outputs: bool = True,
        output_block_score: float = 2.5,
        threat_scanner: Any = None,
        approval_handler: Any = None,
        on_event: Any = None,
        max_cached_results: int = 32,
    ) -> None:
        policies = {"low": "allow", "medium": medium_policy, "high": high_policy}
        for k, v in (risk_policies or {}).items():
            policies[str(k)] = str(v)
        for k, v in list(policies.items()):
            if v not in VALID_RISK_POLICIES:
                logger.warning("tool_unknown_risk_policy_fail_closed", extra={"risk_level": k, "policy": v})
                policies[k] = "deny"
        self.risk_policies = policies
        self.granted_permissions = set(granted_permissions) if granted_permissions is not None else None
        self.permission_checker = permission_checker
        self.require_approval_tools = set(require_approval_tools or ())
        self.max_total_calls = max(1, int(max_total_calls))
        self.deduplicate = bool(deduplicate)
        self.scan_outputs = bool(scan_outputs)
        self.output_block_score = float(output_block_score)
        self.threat_scanner = threat_scanner
        self.approval_handler = approval_handler
        self.on_event = on_event
        self.max_cached_results = max(8, int(max_cached_results))

    # ---- Policy resolution ------------------------------------------------

    def new_turn_state(self) -> TurnToolState:
        return TurnToolState()

    def policy_for(self, spec: ToolSpec) -> str:
        base = self.risk_policies.get(spec.risk_level, "deny")
        if base == "deny":
            return "deny"
        if spec.name in self.require_approval_tools:
            return "approve"
        return base

    def describe_policy(self) -> dict[str, Any]:
        return {
            "granted_permissions": sorted(self.granted_permissions) if self.granted_permissions is not None else None,
            "risk_policies": dict(self.risk_policies),
            "require_approval_tools": sorted(self.require_approval_tools),
            "max_total_calls": self.max_total_calls,
            "deduplicate": self.deduplicate,
            "scan_outputs": self.scan_outputs,
            "output_block_score": self.output_block_score,
            "approval_handler_configured": self.approval_handler is not None,
        }

    async def _check_permission(
        self, spec: ToolSpec, context: ToolExecutionContext | None
    ) -> tuple[bool, str]:
        perm = spec.permission or "tool:use"
        if self.granted_permissions is not None:
            prefix = perm.split(":", 1)[0] + ":*"
            if not ({"*", perm, prefix} & self.granted_permissions):
                return False, f"缺少权限 '{perm}'，工具 '{spec.name}' 调用被拒绝"
        if self.permission_checker is not None:
            allowed = await _call_with_optional_ctx(self.permission_checker, (perm, spec.name), context)
            if not allowed:
                return False, f"权限检查未通过 '{perm}'（工具 '{spec.name}'）"
        return True, ""

    # ---- Approval ----------------------------------------------------------

    async def _request_approval(
        self, spec: ToolSpec, arguments: dict[str, Any], context: ToolExecutionContext | None
    ) -> tuple[bool, str]:
        """Returns ``(approved, reason)``. Raises ToolApprovalPending to pause turn.

        Fail-closed: if the tool requires approval but no ``approval_handler``
        is wired, the call is denied rather than silently executed.
        """
        if self.approval_handler is None:
            return False, "该工具需要人工审批，但当前未配置审批服务，已按安全策略拒绝执行"
        outcome = await _call_with_optional_ctx(
            self.approval_handler, (spec.name, arguments, f"{spec.risk_level} 风险工具 {spec.name}"), context
        )
        if isinstance(outcome, bool):
            return outcome, "" if outcome else "审批未通过"
        if isinstance(outcome, str):
            s = outcome.lower()
            if s in ("approve", "approved", "allow", "yes"):
                return True, ""
            if s in ("pending", "wait"):
                raise ToolApprovalPending(
                    tool_name=spec.name, arguments=arguments, reason=f"等待人工审批（{spec.name}）"
                )
            return False, f"审批未通过（{outcome}）"
        if isinstance(outcome, dict):
            decision = str(outcome.get("decision", "")).lower()
            reason = str(outcome.get("reason", ""))
            req = outcome.get("request") if isinstance(outcome.get("request"), dict) else None
            if decision in ("approve", "approved", "allow"):
                return True, reason
            if decision in ("pending", "wait"):
                raise ToolApprovalPending(
                    tool_name=spec.name,
                    arguments=arguments,
                    reason=reason or f"{spec.risk_level} 风险工具 {spec.name}",
                    request=req,
                    message=str(outcome.get("message") or ""),
                )
            return False, reason or "审批被拒绝"
        return False, "审批处理器返回了无法识别的结果，按安全策略拒绝执行"

    # ---- Output safety -------------------------------------------------------

    async def _scan_output(self, result: ToolResult) -> tuple[ToolResult, bool]:
        """Returns ``(possibly_sanitized_result, was_filtered)``."""
        if not (self.scan_outputs and self.threat_scanner and result.ok and result.content):
            return result, False
        scanner = self.threat_scanner
        inspect_fn = getattr(scanner, "inspect_inbound", None)
        if callable(inspect_fn):
            assessment = await _maybe_await(inspect_fn(result.content))
            # Tool outputs are untrusted third-party data: block even single
            # instruction-override/exfiltration signals (score >= threshold),
            # not just full gateway-level block_threshold (which is stricter).
            allowed = bool(getattr(assessment, "allowed", True)) and (
                float(getattr(assessment, "score", 0.0) or 0.0) < self.output_block_score
            )
            action = str(getattr(assessment, "action", "allow"))
            sanitized = str(getattr(assessment, "sanitized_text", "") or "")
            signals = [
                getattr(s, "rule", str(s)) for s in (getattr(assessment, "signals", None) or [])[:5]
            ]
        else:
            raw = await _maybe_await(scanner(result.content))
            if isinstance(raw, tuple):
                clean_text, blocked = raw[0], bool(raw[1])
            else:
                clean_text, blocked = str(raw or ""), False
            allowed = not blocked
            action = "block" if blocked else ("sanitize" if clean_text != result.content else "allow")
            sanitized = clean_text
            signals = []

        if not allowed or action == "block":
            return ToolResult(
                result.name,
                False,
                "",
                "工具返回内容触发安全策略（疑似间接提示词注入或恶意指令），已拦截，未提供给模型。",
                status="filtered",
                metadata={"security_filtered": True, "signals": signals},
            ), True
        if action == "sanitize" and sanitized and sanitized != result.content:
            meta = dict(result.metadata)
            meta["sanitized"] = True
            return ToolResult(result.name, True, sanitized, result.error, status=result.status, metadata=meta), False
        return result, False

    # ---- Main entry points -----------------------------------------------------

    async def execute_governed(
        self,
        registry: ToolRegistry,
        name: str,
        arguments: dict[str, Any],
        *,
        context: ToolExecutionContext | None = None,
        state: TurnToolState | None = None,
        bypass_approval: bool = False,
    ) -> ToolResult:
        spec = registry.get(name)
        if spec is None:
            return await registry.execute(name, arguments, context=context)
        st = state if state is not None else self.new_turn_state()
        started = time.perf_counter()

        # 1. Permission check ALWAYS runs first (cached results never bypass ACL)
        perm_ok, perm_msg = await self._check_permission(spec, context)
        if not perm_ok:
            st.denied_count += 1
            await self._emit("tool.permission_denied", {
                "tool": name, "permission": spec.permission, "reason": perm_msg,
            })
            return ToolResult(name, False, "", perm_msg, status="denied")

        # 2. Turn-level call budget
        if st.calls_made >= self.max_total_calls:
            return ToolResult(
                name, False, "",
                f"已达到本轮工具调用总次数上限（{self.max_total_calls} 次），请基于已有信息直接回答用户。",
                status="budget_exceeded",
            )

        # 3. Risk policy + approval gate
        policy = self.policy_for(spec)
        if policy == "deny":
            st.denied_count += 1
            await self._emit("tool.risk_denied", {"tool": name, "risk_level": spec.risk_level})
            return ToolResult(name, False, "", f"工具 '{name}'（{spec.risk_level} 风险）已被风险策略禁用", status="denied")

        fp = tool_fingerprint(name, arguments) if isinstance(arguments, dict) else ""
        if policy == "approve" and not bypass_approval:
            try:
                approved, reason = await self._request_approval(spec, arguments, context)
            except ToolApprovalPending:
                await self._emit("tool.approval_requested", {"tool": name, "fingerprint": fp[:16]})
                raise
            if not approved:
                st.denied_count += 1
                await self._emit("tool.approval_denied", {"tool": name, "reason": reason[:200]})
                return ToolResult(name, False, "", f"人工审批未通过：{reason or '已拒绝'}", status="denied")

        # 4. In-turn idempotency dedup: identical (tool, canonical args) reuses result
        if self.deduplicate and fp and fp in st.cache:
            cached = st.cache[fp]
            st.dedup_hits += 1
            meta = dict(cached.metadata)
            meta["deduplicated"] = True
            await self._emit("tool.deduplicated", {"tool": name, "fingerprint": fp[:16]})
            return ToolResult(cached.name, cached.ok, cached.content, cached.error, status=cached.status, metadata=meta)

        # 5. Execute via registry (schema validation + timeout + sync/async handler)
        st.calls_made += 1
        result = await registry.execute(name, arguments, context=context)
        result, was_filtered = await self._scan_output(result)
        if was_filtered:
            await self._emit("tool.output_filtered", {"tool": name, "status": result.status})

        # 6. Cache only clean successes (never cache transient timeouts/filtered output)
        if self.deduplicate and fp and result.ok and result.status == "ok" and len(st.cache) < self.max_cached_results:
            st.cache[fp] = result

        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        result.metadata.setdefault("elapsed_ms", elapsed_ms)
        await self._emit("tool.executed", {
            "tool": name, "ok": result.ok, "status": result.status, "elapsed_ms": elapsed_ms,
        })
        return result

    async def execute_preapproved(
        self,
        registry: ToolRegistry,
        name: str,
        arguments: dict[str, Any],
        *,
        expected_fingerprint: str = "",
        context: ToolExecutionContext | None = None,
    ) -> ToolResult:
        """Deterministically execute a tool grant from a verified approval token.

        ``expected_fingerprint`` binds the execution to the exact arguments that
        were approved, preventing argument tampering between approval & replay.
        Permission checks and output threat filtering STILL apply.
        """
        if expected_fingerprint:
            actual = tool_fingerprint(name, arguments)
            if actual != expected_fingerprint:
                await self._emit("tool.fingerprint_mismatch", {"tool": name})
                return ToolResult(
                    name, False, "", "预批准工具参数指纹与实际参数不一致，已拒绝执行（防篡改保护）",
                    status="denied",
                )
        return await self.execute_governed(
            registry, name, arguments, context=context,
            state=self.new_turn_state(), bypass_approval=True,
        )

    async def _emit(self, event_name: str, payload: dict[str, Any]) -> None:
        if self.on_event is None:
            return
        try:
            await _maybe_await(self.on_event(event_name, payload))
        except Exception as exc:  # noqa: BLE001 - observability must never break tool calls
            logger.warning("tool_governor_event_callback_failed", extra={"error": str(exc), "event": event_name})
