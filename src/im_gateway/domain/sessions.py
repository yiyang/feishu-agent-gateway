"""Conversation session entities."""

from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel, Field

from im_gateway.domain.enums import ChannelType, SessionState
from im_gateway.domain.messages import ChatMessage


class SessionContext(BaseModel):
    """Context attached to a session (provider conversation id, persona, etc.)."""

    provider_conversation_id: str = ""
    persona: str = "yangweisi"
    system_prompt: str = ""
    summary: str = ""
    variables: dict[str, str] = Field(default_factory=dict)


class Session(BaseModel):
    """A conversation lifecycle bound to a chat in a channel."""

    session_id: str
    channel: ChannelType
    chat_id: str
    state: SessionState = SessionState.ACTIVE
    context: SessionContext = Field(default_factory=SessionContext)
    messages: list[ChatMessage] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_active_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def touch(self) -> None:
        now = datetime.now(UTC)
        self.updated_at = now
        self.last_active_at = now

    def append(self, message: ChatMessage) -> None:
        self.messages.append(message)
        self.touch()
