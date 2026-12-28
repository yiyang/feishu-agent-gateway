"""Strongly-typed domain entities shared across gateway layers."""

from im_gateway.domain.enums import (
    ChannelType,
    DeliveryStatus,
    EventPriority,
    MessageType,
    SessionState,
)
from im_gateway.domain.events import EventEnvelope, InboundEvent, OutboundMessage
from im_gateway.domain.messages import ChatMessage, ContentPart, TextContent
from im_gateway.domain.sessions import Session, SessionContext

__all__ = [
    "ChannelType",
    "ChatMessage",
    "ContentPart",
    "DeliveryStatus",
    "EventEnvelope",
    "EventPriority",
    "InboundEvent",
    "MessageType",
    "OutboundMessage",
    "Session",
    "SessionContext",
    "SessionState",
    "TextContent",
]
