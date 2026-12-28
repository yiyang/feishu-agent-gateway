"""Explicit session runtime state machine with guarded transitions.

The database ``Session.state`` enum stays small (active/idle/expired/error)
for storage compatibility; the richer runtime status is tracked here and
mirrored into ``session.context.variables['runtime_status']``.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Callable

from im_gateway.domain.enums import SessionState
from im_gateway.domain.sessions import Session


class RuntimeState(StrEnum):
    IDLE = "idle"
    ACTIVE = "active"
    GENERATING = "generating"
    CANCELLING = "cancelling"
    WAITING_TOOL = "waiting_tool"
    ERROR = "error"
    EXPIRED = "expired"


class TransitionEvent(StrEnum):
    USER_MESSAGE = "user_message"
    GENERATION_STARTED = "generation_started"
    GENERATION_FINISHED = "generation_finished"
    TOOL_REQUESTED = "tool_requested"
    TOOL_FINISHED = "tool_finished"
    CANCEL_REQUESTED = "cancel_requested"
    CANCEL_COMPLETE = "cancel_complete"
    ERROR_OCCURRED = "error_occurred"
    RESET = "reset"
    SESSION_IDLE = "session_idle"
    SESSION_EXPIRE = "session_expire"
    WAKE = "wake"


class InvalidTransitionError(RuntimeError):
    pass


# Allowed (state -> event -> next_state)
_TRANSITIONS: dict[RuntimeState, dict[TransitionEvent, RuntimeState]] = {
    RuntimeState.IDLE: {
        TransitionEvent.WAKE: RuntimeState.ACTIVE,
        TransitionEvent.USER_MESSAGE: RuntimeState.ACTIVE,
        TransitionEvent.SESSION_EXPIRE: RuntimeState.EXPIRED,
        TransitionEvent.RESET: RuntimeState.IDLE,
    },
    RuntimeState.ACTIVE: {
        TransitionEvent.USER_MESSAGE: RuntimeState.ACTIVE,
        TransitionEvent.GENERATION_STARTED: RuntimeState.GENERATING,
        TransitionEvent.SESSION_IDLE: RuntimeState.IDLE,
        TransitionEvent.SESSION_EXPIRE: RuntimeState.EXPIRED,
        TransitionEvent.ERROR_OCCURRED: RuntimeState.ERROR,
        TransitionEvent.RESET: RuntimeState.ACTIVE,
    },
    RuntimeState.GENERATING: {
        TransitionEvent.GENERATION_FINISHED: RuntimeState.ACTIVE,
        TransitionEvent.TOOL_REQUESTED: RuntimeState.WAITING_TOOL,
        TransitionEvent.CANCEL_REQUESTED: RuntimeState.CANCELLING,
        TransitionEvent.ERROR_OCCURRED: RuntimeState.ERROR,
    },
    RuntimeState.WAITING_TOOL: {
        TransitionEvent.TOOL_FINISHED: RuntimeState.GENERATING,
        # External HITL approval pauses the turn and returns session to ACTIVE;
        # the approved call later resumes via a single-use replay envelope.
        TransitionEvent.GENERATION_FINISHED: RuntimeState.ACTIVE,
        TransitionEvent.CANCEL_REQUESTED: RuntimeState.CANCELLING,
        TransitionEvent.ERROR_OCCURRED: RuntimeState.ERROR,
    },
    RuntimeState.CANCELLING: {
        TransitionEvent.CANCEL_COMPLETE: RuntimeState.ACTIVE,
        TransitionEvent.GENERATION_FINISHED: RuntimeState.ACTIVE,
        TransitionEvent.ERROR_OCCURRED: RuntimeState.ERROR,
        TransitionEvent.RESET: RuntimeState.ACTIVE,
    },
    RuntimeState.ERROR: {
        TransitionEvent.USER_MESSAGE: RuntimeState.ACTIVE,
        TransitionEvent.RESET: RuntimeState.ACTIVE,
        TransitionEvent.WAKE: RuntimeState.ACTIVE,
        TransitionEvent.SESSION_EXPIRE: RuntimeState.EXPIRED,
    },
    RuntimeState.EXPIRED: {
        TransitionEvent.WAKE: RuntimeState.ACTIVE,
        TransitionEvent.USER_MESSAGE: RuntimeState.ACTIVE,
        TransitionEvent.RESET: RuntimeState.ACTIVE,
    },
}


@dataclass(frozen=True)
class TransitionRecord:
    from_state: RuntimeState
    event: TransitionEvent
    to_state: RuntimeState


Guard = Callable[[Session, RuntimeState], bool]


class SessionStateMachine:
    def __init__(self) -> None:
        self._guards: dict[tuple[RuntimeState, TransitionEvent], list[Guard]] = {}
        self._history: dict[str, list[TransitionRecord]] = {}
        self.history_limit = 200

    def add_guard(self, state: RuntimeState, event: TransitionEvent, guard: Guard) -> None:
        self._guards.setdefault((state, event), []).append(guard)

    def current_state(self, session: Session) -> RuntimeState:
        raw = session.context.variables.get("runtime_status")
        if raw:
            try:
                return RuntimeState(raw)
            except ValueError:
                pass
        if session.state is SessionState.EXPIRED:
            return RuntimeState.EXPIRED
        if session.state is SessionState.ERROR:
            return RuntimeState.ERROR
        return RuntimeState.ACTIVE if session.state is SessionState.ACTIVE else RuntimeState.IDLE

    def can(self, session: Session, event: TransitionEvent) -> bool:
        state = self.current_state(session)
        if event not in _TRANSITIONS.get(state, {}):
            return False
        guards = self._guards.get((state, event), [])
        return all(g(session, state) for g in guards)

    def transition(self, session: Session, event: TransitionEvent) -> RuntimeState:
        state = self.current_state(session)
        if not self.can(session, event):
            raise InvalidTransitionError(
                f"cannot transition from '{state.value}' via '{event.value}' "
                f"(chat={session.chat_id})"
            )
        nxt = _TRANSITIONS[state][event]
        session.context.variables["runtime_status"] = nxt.value
        # Keep coarse SessionState consistent
        if nxt is RuntimeState.EXPIRED:
            session.state = SessionState.EXPIRED
        elif nxt is RuntimeState.ERROR:
            session.state = SessionState.ERROR
        elif session.state in (SessionState.EXPIRED, SessionState.ERROR):
            session.state = SessionState.ACTIVE
        session.touch()

        rec = TransitionRecord(state, event, nxt)
        h = self._history.setdefault(session.session_id, [])
        h.append(rec)
        if len(h) > self.history_limit:
            del h[: len(h) - self.history_limit]
        return nxt

    def try_transition(self, session: Session, event: TransitionEvent) -> bool:
        try:
            self.transition(session, event)
            return True
        except InvalidTransitionError:
            return False

    def history(self, session_id: str) -> list[TransitionRecord]:
        return list(self._history.get(session_id, []))

    @staticmethod
    def table() -> dict[str, dict[str, str]]:
        return {
            s.value: {e.value: ns.value for e, ns in events.items()}
            for s, events in _TRANSITIONS.items()
        }
