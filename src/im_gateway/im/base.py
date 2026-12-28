"""Channel adapter contract — enables future WeCom / DingTalk / Slack adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from im_gateway.domain.enums import ChannelType
from im_gateway.domain.events import EventEnvelope, OutboundMessage


class ChannelAdapter(ABC):
    @property
    @abstractmethod
    def channel(self) -> ChannelType: ...

    @abstractmethod
    def verify_and_parse(self, headers: dict[str, str], body: bytes) -> EventEnvelope | None:
        """Verify request authenticity and normalize to an EventEnvelope, or None for challenge."""

    @abstractmethod
    async def send(self, message: OutboundMessage) -> bool:
        """Deliver an outbound message to the channel."""
