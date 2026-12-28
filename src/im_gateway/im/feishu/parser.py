"""Normalize Feishu webhook payloads into channel-agnostic EventEnvelopes.

Handles real Feishu message types (``text``, ``post``, ``image``, ``audio``,
``file``, ``sticker``, ``interactive``), card action callbacks
(``card.action.trigger``), mention placeholder stripping, bot-originated loop
prevention and threaded reply metadata.
"""

from __future__ import annotations

import json
from typing import Any

from im_gateway.domain.enums import ChannelType, EventPriority, MessageType
from im_gateway.domain.events import EventEnvelope
from im_gateway.im.feishu.richtext import post_plain_text
from im_gateway.observability.tracing import new_trace_id

_MSG_TYPE_MAP: dict[str, MessageType] = {
    "text": MessageType.TEXT,
    "post": MessageType.RICH_TEXT,
    "rich_text": MessageType.RICH_TEXT,
    "image": MessageType.IMAGE,
    "audio": MessageType.AUDIO,
    "file": MessageType.FILE,
    "sticker": MessageType.STICKER,
    "interactive": MessageType.INTERACTIVE,
}


class FeishuEventParser:
    def parse(self, payload: dict[str, Any]) -> EventEnvelope | None:
        """Return None for url_verification, bot messages or unsupported events."""
        if payload.get("type") == "url_verification":
            return None
        header = payload.get("header", {}) or {}
        event_type = header.get("event_type", "")
        event = payload.get("event", {}) or {}
        if event_type == "im.message.receive_v1":
            return self._parse_message(event_type, header, event)
        if event_type == "card.action.trigger":
            return self._parse_card_action(event_type, header, event)
        return None

    def _parse_message(
        self, event_type: str, header: dict[str, Any], event: dict[str, Any]
    ) -> EventEnvelope | None:
        sender = event.get("sender", {}) or {}
        if sender.get("sender_type") in ("app", "bot"):
            return None
        message = event.get("message", {}) or {}
        raw_content_str = message.get("content", "{}") or "{}"
        try:
            content = (
                json.loads(raw_content_str)
                if isinstance(raw_content_str, str)
                else dict(raw_content_str)
            )
        except (json.JSONDecodeError, TypeError):
            content = {"text": str(raw_content_str)}

        msg_type = message.get("message_type", "text")
        mentions = message.get("mentions", []) or []
        text = self._extract_text(msg_type, content, mentions)

        open_id = (sender.get("sender_id", {}) or {}).get("open_id", "")
        # Replace Feishu @_user_1 mention placeholders with human-readable @name
        for m in mentions:
            key = m.get("key", "")
            name = m.get("name", "")
            if key and name and key in text:
                text = text.replace(key, f"@{name}")

        priority = EventPriority.NORMAL
        chat_type = message.get("chat_type", "")
        # Private messages get normal priority; group commands with slash prefix higher
        if text.startswith("/"):
            priority = EventPriority.HIGH

        event_id = header.get("event_id") or message.get("message_id", "")
        return EventEnvelope(
            event_id=event_id,
            channel=ChannelType.FEISHU,
            event_type=event_type,
            priority=priority,
            chat_id=message.get("chat_id", ""),
            sender_id=open_id,
            sender_type="user",
            message_id=message.get("message_id", ""),
            message_type=_MSG_TYPE_MAP.get(msg_type, MessageType.TEXT),
            raw_content=content,
            text=text.strip(),
            trace_id=new_trace_id(),
            metadata={
                "chat_type": chat_type,
                "root_id": message.get("root_id", ""),
                "parent_id": message.get("parent_id", ""),
                "thread_id": message.get("thread_id", ""),
                "tenant_key": header.get("tenant_key", ""),
                "mention_count": str(len(mentions)),
            },
        )

    def _parse_card_action(
        self, event_type: str, header: dict[str, Any], event: dict[str, Any]
    ) -> EventEnvelope | None:
        operator = event.get("operator", {}) or {}
        context = event.get("context", {}) or {}
        action = event.get("action", {}) or {}
        value = action.get("value", {}) or {}
        tag = action.get("tag", "button")
        text = str(value.get("action", value.get("cmd", ""))) if isinstance(value, dict) else str(value)
        if not text:
            text = action.get("option") or action.get("input_value") or f"card:{tag}"
        event_id = header.get("event_id") or f"card-{context.get('open_message_id', '')}-{action.get('token', new_trace_id())}"
        return EventEnvelope(
            event_id=str(event_id),
            channel=ChannelType.FEISHU,
            event_type=event_type,
            priority=EventPriority.HIGH,
            chat_id=context.get("open_chat_id", ""),
            sender_id=operator.get("open_id", ""),
            sender_type="user",
            message_id=context.get("open_message_id", ""),
            message_type=MessageType.INTERACTIVE,
            raw_content={"action": action},
            text=str(text).strip(),
            trace_id=new_trace_id(),
            metadata={"action_tag": tag, "card_action": "1"},
        )

    @staticmethod
    def _extract_text(
        msg_type: str, content: dict[str, Any], mentions: list[dict[str, Any]] | None = None
    ) -> str:
        if msg_type == "text":
            return str(content.get("text", "")).strip()
        if msg_type in ("post", "rich_text"):
            # Feishu post content is either a 2D list directly or wrapped per-locale.
            if "content" in content and isinstance(content.get("content"), list):
                post_body = content
            elif "post" in content or any(k in content for k in ("zh_cn", "en_us")):
                post_body = content
            else:
                post_body = {"zh_cn": content}
            if isinstance(post_body.get("content"), list) and post_body["content"]:
                # Direct 2D list -> wrap
                if isinstance(post_body["content"][0], list):
                    return post_plain_text({"zh_cn": post_body}, "zh_cn")
            return post_plain_text(post_body)
        if msg_type == "image":
            return f"[图片:{content.get('image_key', '')}]"
        if msg_type == "audio":
            return f"[语音:{content.get('file_key', '')}]"
        if msg_type == "file":
            name = content.get("file_name", "file")
            return f"[文件:{name}|{content.get('file_key', '')}]"
        if msg_type == "sticker":
            return f"[表情:{content.get('file_key', '')}]"
        if msg_type == "interactive":
            body = content.get("body", {})
            elements = (body.get("elements") if isinstance(body, dict) else None) or content.get("elements") or []
            texts: list[str] = []
            for el in elements or []:
                if isinstance(el, dict) and "content" in el:
                    texts.append(str(el["content"]))
            return " ".join(texts).strip()
        return ""
