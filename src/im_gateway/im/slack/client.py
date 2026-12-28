"""Slack Events API / Block Kit client with v0 HMAC signing."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

import httpx

from im_gateway.domain.enums import ChannelType, MessageType
from im_gateway.domain.events import EventEnvelope, OutboundMessage
from im_gateway.im.base import ChannelAdapter
from im_gateway.observability.logging import get_logger

logger = get_logger("im.slack")


def slack_signature(signing_secret: str, timestamp: str, body: bytes | str) -> str:
    raw = body.encode("utf-8") if isinstance(body, str) else body
    basestring = b"v0:" + timestamp.encode("ascii") + b":" + raw
    return "v0=" + hmac.new(signing_secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest()


def verify_slack_signature(
    signing_secret: str, timestamp: str, body: bytes | str, signature: str, *, tolerance: int = 300
) -> bool:
    if not timestamp or not signature:
        return False
    try:
        if abs(time.time() - int(timestamp)) > tolerance:
            return False
    except ValueError:
        return False
    expected = slack_signature(signing_secret, timestamp, body)
    return hmac.compare_digest(expected, signature)


class SlackClient(ChannelAdapter):
    BASE = "https://slack.com/api"

    def __init__(
        self,
        *,
        bot_token: str = "",
        signing_secret: str = "",
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.bot_token = bot_token
        self.signing_secret = signing_secret
        self._http = http_client
        self._challenges: list[str] = []

    @property
    def channel(self) -> ChannelType:
        return ChannelType.SLACK

    async def _client(self) -> httpx.AsyncClient:
        return self._http or httpx.AsyncClient(timeout=20)

    async def api_call(self, method: str, payload: dict[str, Any]) -> dict[str, Any]:
        client = await self._client()
        owns = self._http is None
        try:
            resp = await client.post(
                f"{self.BASE}/{method}",
                headers={"Authorization": f"Bearer {self.bot_token}"},
                json=payload,
            )
            data = resp.json()
            if not data.get("ok", False):
                err = data.get("error", "unknown_error")
                logger.error("slack_api_error", extra={"method": method, "error": err})
                raise RuntimeError(f"slack {method} error: {err}")
            return data
        finally:
            if owns:
                await client.aclose()

    async def post_markdown(self, channel_id: str, text: str, thread_ts: str = "") -> str:
        payload: dict[str, Any] = {
            "channel": channel_id,
            "text": text[:39000],
            "mrkdwn": True,
        }
        if thread_ts:
            payload["thread_ts"] = thread_ts
        data = await self.api_call("chat.postMessage", payload)
        return str(data.get("ts", ""))

    async def update_message(self, channel_id: str, ts: str, text: str) -> bool:
        try:
            await self.api_call("chat.update", {"channel": channel_id, "ts": ts, "text": text[:39000]})
            return True
        except RuntimeError:
            return False

    async def add_reaction(self, channel_id: str, ts: str, name: str = "thumbsup") -> bool:
        try:
            await self.api_call("reactions.add", {"channel": channel_id, "timestamp": ts, "name": name})
            return True
        except RuntimeError:
            return False

    async def post_card(self, channel_id: str, blocks: list[dict[str, Any]], fallback_text: str = "") -> str:
        data = await self.api_call(
            "chat.postMessage",
            {"channel": channel_id, "blocks": blocks, "text": fallback_text or "Notification"},
        )
        return str(data.get("ts", ""))

    async def send(self, message: OutboundMessage) -> bool:
        target = message.chat_id or message.target_id
        try:
            if message.format == "card":
                blocks = json.loads(message.content)
                if isinstance(blocks, dict):
                    blocks = blocks.get("blocks", [])
                await self.post_card(target, blocks, message.content[:100])
            else:
                await self.post_markdown(target, message.content)
            return True
        except RuntimeError as exc:
            logger.error("slack_send_failed", extra={"error": str(exc)})
            return False

    def verify_and_parse(self, headers: dict[str, str], body: bytes) -> EventEnvelope | None:
        if self.signing_secret:
            ts = headers.get("x-slack-request-timestamp", headers.get("X-Slack-Request-Timestamp", ""))
            sig = headers.get("x-slack-signature", headers.get("X-Slack-Signature", ""))
            if not verify_slack_signature(self.signing_secret, ts, body, sig):
                raise ValueError("invalid Slack signature")
        payload = json.loads(body.decode("utf-8") or "{}")
        if payload.get("type") == "url_verification":
            self._challenges.append(str(payload.get("challenge", "")))
            return None
        if payload.get("type") == "block_actions" or payload.get("type") == "interactive_message":
            return self._parse_action(payload)
        if payload.get("type") != "event_callback":
            return None

        event = payload.get("event", {}) or {}
        etype = event.get("type", "")
        if etype != "message":
            return None
        if event.get("bot_id") or event.get("subtype") in ("bot_message", "message_deleted", "message_changed"):
            return None

        text = str(event.get("text", ""))
        # Slack mentions look like <@U12345>; strip bot mention tokens lightly
        channel_id = event.get("channel", "")
        ts = event.get("ts", "")
        msg_type = MessageType.TEXT
        files = event.get("files") or []
        if files:
            mt_str = (files[0].get("mimetype") or "")
            msg_type = MessageType.IMAGE if mt_str.startswith("image") else MessageType.FILE
        event_id = payload.get("event_id") or f"slack-{channel_id}-{ts}"
        return EventEnvelope(
            event_id=event_id,
            channel=ChannelType.SLACK,
            event_type=etype,
            chat_id=channel_id,
            sender_id=event.get("user", ""),
            message_id=ts,
            message_type=msg_type,
            text=text.strip(),
            raw_content=event,
            metadata={
                "thread_ts": event.get("thread_ts", ""),
                "channel_type": event.get("channel_type", ""),
                "team_id": payload.get("team_id", ""),
            },
        )

    def _parse_action(self, payload: dict[str, Any]) -> EventEnvelope | None:
        user = payload.get("user", {}) or {}
        channel = payload.get("channel", {}) or {}
        actions = payload.get("actions") or []
        first = actions[0] if actions else {}
        text = str(first.get("value") or first.get("action_id") or "action")
        msg = payload.get("message", {}) or {}
        return EventEnvelope(
            event_id=f"slack-action-{msg.get('ts', time.time())}-{first.get('action_id', '')}",
            channel=ChannelType.SLACK,
            event_type="block_actions",
            chat_id=channel.get("id", msg.get("channel", "")),
            sender_id=user.get("id", ""),
            message_id=msg.get("ts", ""),
            message_type=MessageType.INTERACTIVE,
            text=text,
            raw_content=payload,
            metadata={"action_id": str(first.get("action_id", ""))},
        )
