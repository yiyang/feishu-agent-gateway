"""Channel adapter registry and capability descriptors."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from im_gateway.domain.enums import ChannelType
from im_gateway.im.base import ChannelAdapter


@dataclass(frozen=True)
class ChannelCapabilities:
    channel: ChannelType
    supports_cards: bool = False
    supports_card_update: bool = False
    supports_reactions: bool = False
    supports_threads: bool = False
    supports_voice: bool = False
    supports_files: bool = False
    supports_markdown_post: bool = False
    max_message_chars: int = 4000


DEFAULT_CAPABILITIES: dict[ChannelType, ChannelCapabilities] = {
    ChannelType.FEISHU: ChannelCapabilities(
        channel=ChannelType.FEISHU,
        supports_cards=True,
        supports_card_update=True,
        supports_reactions=True,
        supports_threads=True,
        supports_voice=True,
        supports_files=True,
        supports_markdown_post=True,
        max_message_chars=3000,
    ),
    ChannelType.WECOM: ChannelCapabilities(
        channel=ChannelType.WECOM,
        supports_cards=True,
        max_message_chars=2048,
    ),
    ChannelType.DINGTALK: ChannelCapabilities(
        channel=ChannelType.DINGTALK,
        supports_cards=True,
        max_message_chars=20000,
    ),
    ChannelType.SLACK: ChannelCapabilities(
        channel=ChannelType.SLACK,
        supports_cards=True,
        supports_card_update=True,
        supports_reactions=True,
        supports_threads=True,
        max_message_chars=39000,
    ),
}


class AdapterRegistry:
    """Maps ChannelType -> adapter instance with capability introspection."""

    def __init__(self) -> None:
        self._adapters: dict[ChannelType, ChannelAdapter] = {}

    def register(self, adapter: ChannelAdapter) -> None:
        self._adapters[adapter.channel] = adapter

    def unregister(self, channel: ChannelType) -> None:
        self._adapters.pop(channel, None)

    def get(self, channel: ChannelType | str) -> ChannelAdapter | None:
        ch = ChannelType(channel) if isinstance(channel, str) else channel
        return self._adapters.get(ch)

    def require(self, channel: ChannelType | str) -> ChannelAdapter:
        ad = self.get(channel)
        if ad is None:
            raise KeyError(f"no adapter registered for channel {channel}")
        return ad

    def channels(self) -> list[ChannelType]:
        return sorted(self._adapters.keys(), key=lambda c: c.value)

    def capabilities(self, channel: ChannelType) -> ChannelCapabilities:
        return DEFAULT_CAPABILITIES[channel]

    def summary(self) -> list[dict[str, Any]]:
        out = []
        for ch in self.channels():
            cap = self.capabilities(ch)
            out.append({
                "channel": ch.value,
                "capabilities": {
                    k: getattr(cap, k) for k in (
                        "supports_cards", "supports_card_update", "supports_reactions",
                        "supports_threads", "supports_voice", "supports_files",
                        "supports_markdown_post", "max_message_chars",
                    )
                },
            })
        return out
