"""Agent runtime — session state machine over pluggable headless providers.

Integrates (all optional, backwards-compatible defaults):
  * Slash commands (/help /new /model /cancel /persona /memory /remind ...)
  * Explicit runtime state machine (agent.fsm)
  * Multi-layer context assembly, rolling compaction & long-term memory
  * Multi-backend fallback orchestrator with per-session profile override
  * Gateway-level tool loop (JSON Schema validated)
  * Budget guardrails and cancellation
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from dataclasses import dataclass
from typing import Any

from im_gateway.agent.context import ContextManager
from im_gateway.agent.cost import BudgetGuard
from im_gateway.agent.fsm import SessionStateMachine, TransitionEvent
from im_gateway.agent.memory import MemoryManager
from im_gateway.agent.orchestrator import MultiAgentOrchestrator
from im_gateway.agent.persona import PersonaRegistry
from im_gateway.agent.provider import AgentError, AgentResult, HeadlessAgentProvider
from im_gateway.agent.slash import SlashCommandEngine
from im_gateway.agent.tool_governance import ToolApprovalPending
from im_gateway.agent.tools import (
    ToolExecutionContext,
    ToolRegistry,
    current_tool_event_var,
    run_tool_loop,
)
from im_gateway.config.settings import Settings
from im_gateway.domain.enums import ChannelType, SessionState
from im_gateway.domain.events import EventEnvelope
from im_gateway.domain.messages import ChatMessage
from im_gateway.domain.sessions import Session, SessionContext
from im_gateway.observability.logging import get_logger
from im_gateway.observability.metrics import metrics
from im_gateway.observability.tracing import current_trace_id
from im_gateway.storage.base import Repository

logger = get_logger("agent.runtime")


@dataclass(frozen=True)
class TurnResult:
    reply: str
    session_id: str
    provider: str
    comment: str = ""
    elapsed_seconds: float = 0.0
    handled_by: str = "agent"
    fell_back: bool = False


class AgentRuntime:
    """Orchestrates sessions, persona injection and headless agent calls."""

    def __init__(
        self,
        *,
        provider: HeadlessAgentProvider,
        repo: Repository,
        settings: Settings,
        personas: PersonaRegistry | None = None,
        orchestrator: MultiAgentOrchestrator | None = None,
        context_manager: ContextManager | None = None,
        memory_manager: MemoryManager | None = None,
        tool_registry: ToolRegistry | None = None,
        slash_engine: SlashCommandEngine | None = None,
        budget_guard: BudgetGuard | None = None,
        state_machine: SessionStateMachine | None = None,
        reminder_repo: object | None = None,
        allowed_tools: set[str] | None = None,
        max_tool_rounds: int = 3,
        prompt_hook: Any = None,
        tool_governor: Any = None,
        kb_service: Any = None,
    ) -> None:
        self._provider = provider
        self._repo = repo
        self._settings = settings
        self._personas = personas or PersonaRegistry()
        self.orchestrator = orchestrator
        self.memory = memory_manager
        self.tools = tool_registry
        self.budget_guard = budget_guard
        self.fsm = state_machine or SessionStateMachine()
        self.context_manager = context_manager or ContextManager(
            personas=self._personas,
            memory_manager=memory_manager,
            max_tokens=settings.max_history_tokens,
        )
        self.allowed_tools = allowed_tools
        self.max_tool_rounds = max_tool_rounds
        self.tool_governor = tool_governor
        self.kb_service = kb_service
        self.prompt_hook = prompt_hook
        self._cancel_events: dict[str, asyncio.Event] = {}
        self._chat_locks: dict[str, asyncio.Lock] = {}

        self.slash = slash_engine or SlashCommandEngine(
            personas=self._personas,
            memory_manager=memory_manager,
            reminder_repo=reminder_repo,
            cancel_cb=self.cancel,
            profiles_fn=(lambda: orchestrator.registry.names()) if orchestrator else None,
            kb_service=kb_service,
        )

    def cancel(self, chat_id: str) -> bool:
        ev = self._cancel_events.get(chat_id)
        if ev:
            ev.set()
            return True
        return False

    def _get_or_create_session(self, channel: ChannelType, chat_id: str) -> Session:
        existing = self._repo.load_session(channel.value, chat_id)
        if existing:
            return existing
        return Session(
            session_id=uuid.uuid4().hex,
            channel=channel,
            chat_id=chat_id,
            state=SessionState.ACTIVE,
        )

    def _compose_prompt(self, session: Session, user_text: str) -> str:
        persona = self._personas.get(session.context.persona)
        prefix = persona.render(
            context=session.context.summary,
            memory=session.context.system_prompt,
        )
        return f"{prefix}\n\n用户：{user_text}"

    def _get_chat_lock(self, chat_id: str) -> asyncio.Lock:
        if chat_id not in self._chat_locks:
            self._chat_locks[chat_id] = asyncio.Lock()
        return self._chat_locks[chat_id]

    async def handle(
        self,
        event: EventEnvelope,
        *,
        stream_delta_cb: Any = None,
        preapproved_tools: list[dict[str, Any]] | None = None,
        extra_context: str = "",
    ) -> TurnResult:
        """Process one inbound message event end-to-end (serialized per chat)."""
        lock = self._get_chat_lock(f"{event.channel.value}:{event.chat_id}")
        ctx_token = current_tool_event_var.set(event)
        try:
            async with lock:
                return await self._handle_inner(
                    event, stream_delta_cb=stream_delta_cb, preapproved_tools=preapproved_tools,
                    extra_context=extra_context,
                )
        finally:
            current_tool_event_var.reset(ctx_token)

    async def _handle_inner(
        self,
        event: EventEnvelope,
        *,
        stream_delta_cb: Any = None,
        preapproved_tools: list[dict[str, Any]] | None = None,
        extra_context: str = "",
    ) -> TurnResult:
        started = time.perf_counter()
        metrics.counter("agent.turns").inc(event.channel.value)
        session = self._get_or_create_session(event.channel, event.chat_id)
        if session.state is SessionState.EXPIRED:
            session.state = SessionState.ACTIVE
            session.context = SessionContext(persona=session.context.persona)
            self.fsm.try_transition(session, TransitionEvent.WAKE)

        # 1. Slash command interception
        if self.slash is not None and self.slash.is_slash(event.text):
            reply = await self.slash.execute(event.text, event, session)
            self._repo.save_session(session)
            self._repo.append_audit(
                "command.slash", actor=event.sender_id,
                detail=f"cmd={event.text.split()[0]}",
                trace_id=current_trace_id() or event.trace_id,
            )
            return TurnResult(
                reply=reply,
                session_id=session.session_id,
                provider="builtin-slash",
                elapsed_seconds=time.perf_counter() - started,
                handled_by="slash",
            )

        # 2. Budget guard
        if self.budget_guard is not None:
            bc = self.budget_guard.check_user(event.sender_id)
            if not bc.allowed:
                return TurnResult(
                    reply=f"已触发预算保护：{bc.reason}",
                    session_id=session.session_id,
                    provider="budget-guard",
                    elapsed_seconds=time.perf_counter() - started,
                    handled_by="budget_guard",
                )

        # 3. Explicit memory capture from user disclosures (caption only, never document dumps)
        if self.memory is not None:
            try:
                mem_text = event.metadata.get("original_text") or event.text
                self.memory.extract_from_user_message(
                    mem_text, scope="user", subject_id=event.sender_id
                )
            except Exception as exc:
                logger.warning("memory_extract_failed", extra={"error": str(exc)})

        cancel = asyncio.Event()
        self._cancel_events[event.chat_id] = cancel
        self.fsm.try_transition(session, TransitionEvent.USER_MESSAGE)
        self.fsm.try_transition(session, TransitionEvent.GENERATION_STARTED)

        try:
            assembled = self.context_manager.assemble(
                session, event.text, extra_system=extra_context, subject_id=event.sender_id
            )
            prompt = assembled.prompt
            if self.prompt_hook is not None:
                try:
                    hooked_prompt = await self.prompt_hook(prompt, event)
                    if isinstance(hooked_prompt, str) and hooked_prompt.strip():
                        prompt = hooked_prompt
                except Exception as exc:
                    logger.warning("prompt_hook_failed", extra={"error": str(exc)})
            fallback_ctx = session.context.summary or self._recent_plain(session, 6)

            # 4. Complete via orchestrator (with fallback) or direct provider
            preferred_profile = session.context.variables.get("profile") or event.metadata.get("target_profile") or None
            session_map: dict[str, str] = {}
            raw_map = session.context.variables.get("session_map", "")
            if raw_map:
                try:
                    parsed_map = json.loads(raw_map)
                    if isinstance(parsed_map, dict):
                        session_map = {str(k): str(v) for k, v in parsed_map.items()}
                except json.JSONDecodeError:
                    pass
            if session.context.provider_conversation_id and preferred_profile:
                session_map.setdefault(preferred_profile, session.context.provider_conversation_id)
            elif session.context.provider_conversation_id and self.orchestrator is None:
                session_map[self._provider.profile.name] = session.context.provider_conversation_id

            extra_system = ""
            if self.tools is not None:
                extra_system = self.tools.to_prompt_block(self.allowed_tools)

            async def _call_once(text_prompt: str) -> str:
                full_prompt = text_prompt
                if extra_system:
                    full_prompt = f"{extra_system}\n\n{text_prompt}"
                if self.orchestrator is not None and stream_delta_cb is not None:
                    res = await self.orchestrator.complete_streaming(
                        full_prompt,
                        stream_delta_cb,
                        preferred_profile=preferred_profile,
                        session_map=session_map,
                        cancel_event=cancel,
                        context_for_new_backend=fallback_ctx,
                    )
                    self._last_provider_used = res.profile
                    self._last_fell_back = res.fell_back
                    return res.reply
                if self.orchestrator is not None:
                    res = await self.orchestrator.complete(
                        full_prompt,
                        preferred_profile=preferred_profile,
                        session_map=session_map,
                        cancel_event=cancel,
                        context_for_new_backend=fallback_ctx,
                    )
                    self._last_provider_used = res.profile
                    self._last_fell_back = res.fell_back
                    return res.reply
                if stream_delta_cb is not None:
                    result = await self._provider.stream(
                        full_prompt,
                        session_id=session_map.get(self._provider.profile.name, session.context.provider_conversation_id),
                        on_delta=stream_delta_cb,
                        cancel_event=cancel,
                    )
                else:
                    result: AgentResult = await self._provider.complete(
                        full_prompt,
                        session_id=session_map.get(self._provider.profile.name, session.context.provider_conversation_id),
                        cancel_event=cancel,
                    )
                session_map[self._provider.profile.name] = result.session_id
                self._last_provider_used = result.profile
                self._last_fell_back = False
                return result.reply

            self._last_provider_used = preferred_profile or self._provider.profile.name
            self._last_fell_back = False
            if self.tools is not None:
                stream_delta_cb = None
            with metrics.timed("agent.complete"):
                if self.tools is not None:
                    exec_ctx = ToolExecutionContext(
                        sender_id=event.sender_id,
                        chat_id=event.chat_id,
                        channel=event.channel.value,
                        event_id=event.event_id,
                    )
                    pre_results = None
                    if preapproved_tools and self.tool_governor is not None:
                        pre_results = []
                        for item in preapproved_tools[:4]:
                            if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                                continue
                            pres = await self.tool_governor.execute_preapproved(
                                self.tools,
                                item["name"],
                                item.get("arguments") if isinstance(item.get("arguments"), dict) else {},
                                expected_fingerprint=str(item.get("fingerprint", "")),
                                context=exec_ctx,
                            )
                            pre_results.append(pres)
                        metrics.counter("agent.tool_preapproved_executed").inc(by=len(pre_results))
                        self._repo.append_audit(
                            "agent.preapproved_tools_executed",
                            actor=event.sender_id,
                            detail=f"results={[(r.name, r.ok, r.status) for r in pre_results]}",
                            trace_id=current_trace_id() or event.trace_id,
                        )
                    try:
                        reply_text, _tool_results = await run_tool_loop(
                            initial_prompt=prompt,
                            tool_block=extra_system,
                            tools=self.tools,
                            complete_fn=_call_once,
                            max_rounds=self.max_tool_rounds,
                            allowed_tools=self.allowed_tools,
                            governor=self.tool_governor,
                            execution_context=exec_ctx,
                            initial_tool_results=pre_results,
                        )
                    except ToolApprovalPending as pending:
                        self.fsm.try_transition(session, TransitionEvent.TOOL_REQUESTED)
                        self.fsm.try_transition(session, TransitionEvent.GENERATION_FINISHED)
                        self._repo.save_session(session)
                        self._repo.append_audit(
                            "agent.tool_approval_pending",
                            actor=event.sender_id,
                            detail=f"tool={pending.tool_name} req={pending.request.get('request_id', '')[:12]}",
                            trace_id=current_trace_id() or event.trace_id,
                        )
                        metrics.counter("agent.tool_approval_pending").inc(pending.tool_name)
                        logger.info("tool_approval_pending", extra={
                            "tool": pending.tool_name, "chat": event.chat_id,
                            "request_id": pending.request.get("request_id", ""),
                        })
                        return TurnResult(
                            reply=pending.message,
                            session_id=session.session_id,
                            provider="tool-governance",
                            elapsed_seconds=time.perf_counter() - started,
                            handled_by="tool_approval_pending",
                        )
                else:
                    reply_text = await _call_once(prompt)

            if not reply_text.strip():
                reply_text = "（后端返回了空回复，请换个说法重试，或用 /status 检查模型状态。）"

            session.context.provider_conversation_id = session_map.get(
                self._last_provider_used, session.context.provider_conversation_id
            )
            session.context.variables["session_map"] = json.dumps(session_map, ensure_ascii=False)
            if assembled.plan.dropped_messages > 0:
                # Attach compact note for transparency/debugging
                session.context.variables["dropped_msgs"] = str(assembled.plan.dropped_messages)

            history_user_text = event.metadata.get("history_text") or event.text
            session.append(ChatMessage.from_text(event.message_id, "user", history_user_text))
            session.append(ChatMessage.from_text(uuid.uuid4().hex, "assistant", reply_text))
            session.touch()
            self.fsm.try_transition(session, TransitionEvent.GENERATION_FINISHED)
            self.context_manager.compact_if_needed(session)
            self._repo.save_session(session)
            self._repo.append_audit(
                "agent.turn",
                actor=event.sender_id,
                detail=f"profile={self._last_provider_used} chars={len(reply_text)} fallback={self._last_fell_back}",
                trace_id=current_trace_id() or event.trace_id,
            )
            return TurnResult(
                reply=reply_text,
                session_id=session.session_id,
                provider=self._last_provider_used,
                elapsed_seconds=time.perf_counter() - started,
                fell_back=self._last_fell_back,
            )
        except AgentError as exc:
            self.fsm.try_transition(session, TransitionEvent.ERROR_OCCURRED)
            self._repo.save_session(session)
            metrics.counter("agent.errors").inc(type(exc).__name__)
            logger.error("agent_turn_failed", extra={"error": str(exc), "chat": event.chat_id})
            raise
        finally:
            self._cancel_events.pop(event.chat_id, None)

    @staticmethod
    def _recent_plain(session: Session, turns: int) -> str:
        lines: list[str] = []
        for m in session.messages[-turns:]:
            role = "用户" if m.role == "user" else "助手"
            lines.append(f"{role}：{m.plain_text}")
        return "\n".join(lines)
