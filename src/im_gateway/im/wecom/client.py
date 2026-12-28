"""WeCom Open API client and ChannelAdapter implementation."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

from im_gateway.domain.enums import ChannelType, MessageType
from im_gateway.domain.events import EventEnvelope, OutboundMessage
from im_gateway.im.base import ChannelAdapter
from im_gateway.im.wecom.crypto import WeComCrypto, WeComCryptoError
from im_gateway.observability.logging import get_logger

logger = get_logger("im.wecom")


class WeComClient(ChannelAdapter):
    BASE = "https://qyapi.weixin.qq.com/cgi-bin"

    def __init__(
        self,
        *,
        corp_id: str,
        corp_secret: str,
        agent_id: int | str = 0,
        token: str = "",
        encoding_aes_key: str = "",
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.corp_id = corp_id
        self.corp_secret = corp_secret
        self.agent_id = int(agent_id)
        self.token = token
        self.encoding_aes_key = encoding_aes_key
        self._http = http_client
        self._access_token = ""
        self._expires_at = 0.0

    @property
    def channel(self) -> ChannelType:
        return ChannelType.WECOM

    def _crypto(self) -> WeComCrypto:
        if not self.token or not self.encoding_aes_key:
            raise WeComCryptoError("WeCom token/encoding_aes_key not configured")
        return WeComCrypto(self.token, self.encoding_aes_key, self.corp_id)

    async def _client(self) -> httpx.AsyncClient:
        return self._http or httpx.AsyncClient(timeout=20)

    async def get_access_token(self, *, force: bool = False) -> str:
        if not force and self._access_token and time.time() < self._expires_at - 120:
            return self._access_token
        client = await self._client()
        owns = self._http is None
        try:
            resp = await client.get(
                f"{self.BASE}/gettoken",
                params={"corpid": self.corp_id, "corpsecret": self.corp_secret},
            )
            data = resp.json()
            if data.get("errcode") != 0:
                raise RuntimeError(f"wecom gettoken failed: {data}")
            self._access_token = data["access_token"]
            self._expires_at = time.time() + int(data.get("expires_in", 7200))
            return self._access_token
        finally:
            if owns:
                await client.aclose()

    async def send_text_card(self, user_id: str, title: str, description: str, url: str) -> bool:
        return await self._send_message(user_id, "textcard", {
            "title": title, "description": description, "url": url, "btntxt": "查看详情"
        })

    async def _send_message(self, touser: str, msgtype: str, body: dict[str, Any]) -> bool:
        token = await self.get_access_token()
        client = await self._client()
        owns = self._http is None
        try:
            payload = {"touser": touser, "msgtype": msgtype, "agentid": self.agent_id, msgtype: body}
            resp = await client.post(
                f"{self.BASE}/message/send", params={"access_token": token}, json=payload
            )
            data = resp.json()
            return data.get("errcode") == 0
        except Exception as exc:
            logger.error("wecom_send_failed", extra={"error": str(exc)})
            return False
        finally:
            if owns:
                await client.aclose()

    async def send_markdown(self, target_id: str, markdown: str) -> bool:
        return await self._send_message(target_id, "markdown", {"content": markdown[:2048]})

    async def send(self, message: OutboundMessage) -> bool:
        target = message.target_id or message.chat_id
        if message.format == "card":
            card = json.loads(message.content)
            return await self.send_text_card(
                target,
                card.get("title", "通知"),
                card.get("description", message.content[:200]),
                card.get("url", "https://example.com"),
            )
        return await self.send_markdown(target, message.content)

    def verify_and_parse(self, headers: dict[str, str], body: bytes) -> EventEnvelope | None:
        """WeCom GET URL verification (echostr) or POST message callback.

        Note: URL verification needs query params; callers pass them via
        headers ``x-wecom-msg-signature``, ``x-wecom-timestamp``,
        ``x-wecom-nonce`` and ``x-wecom-echostr`` (or query params mapped to
        ``query:<name>``). Returns None for echostr verification with the
        decrypted challenge stored on the adapter for retrieval, or use
        ``handle_echostr`` explicitly.
        """
        crypto = self._crypto()
        sig = headers.get("msg_signature") or headers.get("x-wecom-msg-signature", "")
        ts = headers.get("timestamp") or headers.get("x-wecom-timestamp", "")
        nonce = headers.get("nonce") or headers.get("x-wecom-nonce", "")
        echostr = headers.get("query:echostr") or headers.get("x-wecom-echostr")
        if echostr:
            if not crypto.verify_signature(sig, ts, nonce, echostr):
                raise WeComCryptoError("echostr signature invalid")
            self.last_echostr = crypto.decrypt(echostr)
            return None

        if not crypto.verify_signature(sig, ts, nonce, _extract_encrypt(body)):
            raise WeComCryptoError("callback msg_signature mismatch")
        fields = crypto.decrypt_envelope(body)
        msg_type = fields.get("MsgType", "text")
        if msg_type == "event":
            return None
        text = fields.get("Content", "")
        media_key = ""
        if msg_type == "voice":
            text = fields.get("Recognition", "")
            media_key = fields.get("MediaId", "")
        elif msg_type in ("image", "video"):
            text = f"[{msg_type}:{fields.get('MediaId', '')}]"
            media_key = fields.get("MediaId", "")
        elif msg_type == "file":
            text = f"[文件:{media_key or fields.get('MediaId', '')}]"
            media_key = fields.get("MediaId", "")

        mt = {
            "text": MessageType.TEXT,
            "voice": MessageType.AUDIO,
            "image": MessageType.IMAGE,
            "file": MessageType.FILE,
        }.get(msg_type, MessageType.TEXT)
        msg_id = fields.get("MsgId") or fields.get("MsgID") or f"wecom-{int(time.time() * 1000)}"
        return EventEnvelope(
            event_id=str(msg_id),
            channel=ChannelType.WECOM,
            event_type=f"message.{msg_type}",
            chat_id=fields.get("FromUserName", ""),
            sender_id=fields.get("FromUserName", ""),
            message_id=str(msg_id),
            message_type=mt,
            text=text.strip(),
            raw_content=fields,
            metadata={"media_id": media_key, "agent_id": fields.get("AgentID", "")},
        )

    async def verify_echostr(self, signature: str, timestamp: str, nonce: str, echostr: str) -> str:
        crypto = self._crypto()
        if not crypto.verify_signature(signature, timestamp, nonce, echostr):
            raise WeComCryptoError("echostr signature invalid")
        return crypto.decrypt(echostr)


def _extract_encrypt(body: bytes) -> str:
    import xml.etree.ElementTree as ET

    root = ET.fromstring(body.decode("utf-8"))
    return root.findtext("Encrypt", default="")
