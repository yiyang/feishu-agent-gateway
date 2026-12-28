"""Normalize Feishu webhook payloads into channel-agnostic EventEnvelopes."""

from __future__ import annotations

import json
from typing import Any

from im_gateway.domain.enums import ChannelType, MessageType
from im_gateway.domain.events import EventEnvelope
from im_gateway.observability.tracing import new_trace_id


class FeishuEventParser:
    def parse(self, payload: dict[str, Any]) -> EventEnvelope | None:
        """Return None for url_verification or bot-originated messages."""
        etype = payload.get("type")
        if etype == "url_verification":
            return None
        header = payload.get("header", {})
        event_type = header.get("event_type", "")
        if event_type != "im.message.receive_v1":
            return None
        event = payload.get("event", {})
        sender = event.get("sender", {})
        if sender.get("sender_type") == "app":
            return None
        message = event.get("message", {})
        content = json.loads(message.get("content", "{}") or "{}")
        msg_type = message.get("message_type", "text")
        text = self._extract_text(msg_type, content)
        return EventEnvelope(
            event_id=header.get("event_id", ""),
            channel=ChannelType.FEISHU,
            event_type=event_type,
            chat_id=message.get("chat_id", ""),
            sender_id=sender.get("sender_id", {}).get("open_id", ""),
            sender_type="user",
            message_id=message.get("message_id", ""),
            message_type=MessageType._value2member_map_.get(msg_type, MessageType.TEXT),
            raw_content=content,
            text=text,
            trace_id=new_trace_id(),
        )

    @staticmethod
    def _extract_text(msg_type: str, content: dict[str, Any]) -> str:
        if msg_type == "text":
            return str(content.get("text", "")).strip()
        if msg_type == "rich_text":
            parts: list[str] = []
            for block in content.get("content", []):
                if isinstance(block, dict):
                    for span in block.get("elements", []):
                        if isinstance(span, dict) and span.get("tag") == "text":
                            parts.append(str(span.get("text", "")))
            return "".join(parts).strip()
        return ""
