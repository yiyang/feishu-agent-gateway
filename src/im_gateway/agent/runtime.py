"""Agent runtime — session state machine over a pluggable headless provider."""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass

from im_gateway.agent.persona import PersonaRegistry
from im_gateway.agent.provider import AgentError, AgentResult, HeadlessAgentProvider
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


class AgentRuntime:
    """Orchestrates sessions, persona injection and headless agent calls."""

    def __init__(
        self,
        *,
        provider: HeadlessAgentProvider,
        repo: Repository,
        settings: Settings,
        personas: PersonaRegistry | None = None,
    ) -> None:
        self._provider = provider
        self._repo = repo
        self._settings = settings
        self._personas = personas or PersonaRegistry()
        self._cancel_events: dict[str, asyncio.Event] = {}

    def cancel(self, chat_id: str) -> None:
        ev = self._cancel_events.get(chat_id)
        if ev:
            ev.set()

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

    async def handle(self, event: EventEnvelope) -> TurnResult:
        """Process one inbound message event end-to-end."""
        started = time.perf_counter()
        metrics.counter("agent.turns").inc(event.channel.value)
        session = self._get_or_create_session(event.channel, event.chat_id)
        if session.state is SessionState.EXPIRED:
            session.state = SessionState.ACTIVE
            session.context = SessionContext(persona=session.context.persona)

        cancel = asyncio.Event()
        self._cancel_events[event.chat_id] = cancel
        try:
            prompt = self._compose_prompt(session, event.text)
            with metrics.timed("agent.complete"):
                result: AgentResult = await self._provider.complete(
                    prompt,
                    session_id=session.context.provider_conversation_id,
                    cancel_event=cancel,
                )
            session.context.provider_conversation_id = result.session_id
            session.append(ChatMessage.from_text(event.message_id, "user", event.text))
            session.append(ChatMessage.from_text(uuid.uuid4().hex, "assistant", result.reply))
            self._repo.save_session(session)
            self._repo.append_audit(
                "agent.turn",
                actor=event.sender_id,
                detail=f"profile={result.profile} chars={len(result.reply)}",
                trace_id=current_trace_id() or event.trace_id,
            )
            return TurnResult(
                reply=result.reply,
                session_id=result.session_id,
                provider=result.profile,
                elapsed_seconds=time.perf_counter() - started,
            )
        except AgentError as exc:
            session.state = SessionState.ERROR
            self._repo.save_session(session)
            metrics.counter("agent.errors").inc(type(exc).__name__)
            logger.error("agent_turn_failed", extra={"error": str(exc), "chat": event.chat_id})
            raise
        finally:
            self._cancel_events.pop(event.chat_id, None)
