"""Event and delivery envelopes."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from im_gateway.domain.enums import ChannelType, DeliveryStatus, EventPriority, MessageType


class EventEnvelope(BaseModel):
    """Normalized inbound event from any IM channel."""

    event_id: str
    channel: ChannelType
    event_type: str
    priority: EventPriority = EventPriority.NORMAL
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    chat_id: str
    sender_id: str
    sender_type: Literal["user", "app", "bot"] = "user"
    message_id: str = ""
    message_type: MessageType = MessageType.TEXT
    raw_content: dict[str, Any] = Field(default_factory=dict)
    text: str = ""
    trace_id: str = ""
    metadata: dict[str, str] = Field(default_factory=dict)

    @property
    def is_from_bot(self) -> bool:
        return self.sender_type in ("app", "bot")


class InboundEvent(BaseModel):
    """Alias kept for API stability in handlers."""

    envelope: EventEnvelope


class OutboundMessage(BaseModel):
    """Normalized message to send back to a channel."""

    message_id: str
    channel: ChannelType
    chat_id: str = ""
    target_id: str = ""
    content: str
    format: Literal["text", "markdown", "card"] = "markdown"
    status: DeliveryStatus = DeliveryStatus.PENDING
    attempts: int = 0
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    error: str | None = None
