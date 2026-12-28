"""Domain enumerations."""

from __future__ import annotations

from enum import IntEnum, StrEnum


class ChannelType(StrEnum):
    FEISHU = "feishu"
    WECOM = "wecom"
    DINGTALK = "dingtalk"
    SLACK = "slack"


class MessageType(StrEnum):
    TEXT = "text"
    RICH_TEXT = "rich_text"
    AUDIO = "audio"
    FILE = "file"
    IMAGE = "image"
    STICKER = "sticker"
    INTERACTIVE = "interactive"


class DeliveryStatus(StrEnum):
    PENDING = "pending"
    SENT = "sent"
    FAILED = "failed"
    DEAD_LETTER = "dead_letter"


class SessionState(StrEnum):
    ACTIVE = "active"
    IDLE = "idle"
    EXPIRED = "expired"
    ERROR = "error"


class EventPriority(IntEnum):
    """Higher value = processed sooner."""

    LOW = 0
    NORMAL = 10
    HIGH = 20
    CRITICAL = 30
