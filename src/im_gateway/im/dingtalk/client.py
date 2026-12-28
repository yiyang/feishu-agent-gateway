"""DingTalk custom robot webhook signing, verification and message client."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import urllib.parse
from typing import Any

import httpx

from im_gateway.domain.enums import ChannelType, MessageType
from im_gateway.domain.events import EventEnvelope, OutboundMessage
from im_gateway.im.base import ChannelAdapter
from im_gateway.observability.logging import get_logger

logger = get_logger("im.dingtalk")


def sign_dingtalk(secret: str, timestamp: int | None = None) -> tuple[str, str]:
    ts = str(timestamp if timestamp is not None else int(time.time() * 1000))
    string_to_sign = f"{ts}\n{secret}"
    mac = hmac.new(secret.encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha256).digest()
    sign = urllib.parse.quote_plus(base64.b64encode(mac))
    return ts, sign


def verify_dingtalk(
    secret: str, timestamp: str, sign: str, *, tolerance_seconds: int = 3600
) -> bool:
    if not timestamp or not sign:
        return False
    try:
        ts_int = int(timestamp)
    except ValueError:
        return False
    now_ms = int(time.time() * 1000)
    if abs(now_ms - ts_int) > tolerance_seconds * 1000:
        return False
    # URL-decoding: headers often arrive already unquoted; normalize with unquote_plus
    candidate = sign if "%" not in sign else urllib.parse.unquote_plus(sign)
    expected_raw = hmac.new(
        secret.encode("utf-8"), f"{timestamp}\n{secret}".encode("utf-8"), hashlib.sha256
    ).digest()
    expected = base64.b64encode(expected_raw).decode("ascii")
    import hmac as _hmac

    return _hmac.compare_digest(candidate, expected) or _hmac.compare_digest(
        urllib.parse.quote_plus(expected), sign
    )


class DingTalkClient(ChannelAdapter):
    """DingTalk robot adapter.

    Incoming events come from an outgoing robot callback (signed with secret)
    and replies go to ``sessionWebhook`` included in the event payload (more
    reliable than static webhook + at), falling back to the static webhook URL.
    """

    def __init__(
        self,
        *,
        secret: str = "",
        webhook_url: str = "",
        app_key: str = "",
        app_secret: str = "",
        http_client: httpx.AsyncClient | None = None,
        require_sign: bool = True,
    ) -> None:
        self.secret = secret
        self.webhook_url = webhook_url
        self.app_key = app_key
        self.app_secret = app_secret
        self._http = http_client
        self._require_sign = require_sign
        self._session_webhooks: dict[str, str] = {}

    @property
    def channel(self) -> ChannelType:
        return ChannelType.DINGTALK

    async def _client(self) -> httpx.AsyncClient:
        return self._http or httpx.AsyncClient(timeout=20)

    async def _post_webhook(self, url: str, body: dict[str, Any]) -> bool:
        client = await self._client()
        owns = self._http is None
        try:
            resp = await client.post(url, json=body)
            data = resp.json()
            return data.get("errcode", 0) == 0
        except Exception as exc:
            logger.error("dingtalk_send_failed", extra={"error": str(exc)})
            return False
        finally:
            if owns:
                await client.aclose()

    async def send_markdown(
        self, target_id: str, title: str, markdown: str, *, at_user_ids: list[str] | None = None
    ) -> bool:
        url = self._session_webhooks.get(target_id) or self.webhook_url
        if not url:
            logger.error("dingtalk_no_webhook_url", extra={"target": target_id})
            return False
        body: dict[str, Any] = {
            "msgtype": "markdown",
            "markdown": {"title": title, "text": markdown},
        }
        if at_user_ids:
            body["at"] = {"atUserIds": at_user_ids, "isAtAll": False}
        is_session = url in self._session_webhooks.values()
        if not is_session and self.secret and "timestamp=" not in url:
            # Static webhook with secret: append timestamp & sign
            ts, sign = sign_dingtalk(self.secret)
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}timestamp={ts}&sign={sign}"
        return await self._post_webhook(url, body)

    async def send_action_card(
        self, target_id: str, title: str, text: str, buttons: list[tuple[str, str]]
    ) -> bool:
        url = self._session_webhooks.get(target_id) or self.webhook_url
        if not url:
            return False
        body = {
            "msgtype": "actionCard",
            "actionCard": {
                "title": title,
                "text": text,
                "btnOrientation": "0",
                "btns": [{"title": t, "actionURL": u} for t, u in buttons],
            },
        }
        return await self._post_webhook(url, body)

    async def send(self, message: OutboundMessage) -> bool:
        target = message.target_id or message.chat_id
        title = message.content.splitlines()[0][:40] if message.content else "回复"
        return await self.send_markdown(target, title, message.content)

    def verify_and_parse(self, headers: dict[str, str], body: bytes) -> EventEnvelope | None:
        if self.secret and self._require_sign:
            ts = headers.get("timestamp") or headers.get("x-dingtalk-timestamp", "")
            sign = headers.get("sign") or headers.get("x-dingtalk-sign", "")
            if not verify_dingtalk(self.secret, ts, sign):
                raise ValueError("invalid DingTalk signature or timestamp")
        payload = json.loads(body.decode("utf-8") or "{}")
        msgtype = payload.get("msgtype", "text")
        text_obj = payload.get("text", {}) or {}
        text = text_obj.get("content", "") if isinstance(text_obj, dict) else str(text_obj)
        sender_id = payload.get("senderStaffId") or payload.get("senderId", "")
        chat_id = payload.get("conversationId", sender_id)
        webhook = payload.get("sessionWebhook", "")
        if webhook:
            self._session_webhooks[chat_id] = webhook

        mt = {
            "text": MessageType.TEXT,
            "picture": MessageType.IMAGE,
            "voice": MessageType.AUDIO,
            "file": MessageType.FILE,
        }.get(msgtype, MessageType.TEXT)
        event_id = payload.get("msgId") or f"dt-{int(time.time() * 1000)}"
        return EventEnvelope(
            event_id=str(event_id),
            channel=ChannelType.DINGTALK,
            event_type=f"message.{msgtype}",
            chat_id=chat_id,
            sender_id=str(sender_id),
            message_id=str(event_id),
            message_type=mt,
            text=text.strip(),
            raw_content=payload,
            metadata={
                "conversation_type": payload.get("conversationType", ""),
                "session_webhook_expired": str(payload.get("sessionWebhookExpiredTime", "")),
                "is_admin": str(payload.get("isAdmin", False)),
            },
        )
