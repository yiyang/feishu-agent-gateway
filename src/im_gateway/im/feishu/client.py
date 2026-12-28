"""Feishu Open API client with token caching, retries and error classification."""

from __future__ import annotations

import asyncio
import time
from typing import Any

import httpx

from im_gateway.config.settings import Settings
from im_gateway.domain.enums import DeliveryStatus
from im_gateway.domain.events import OutboundMessage
from im_gateway.im.base import ChannelAdapter
from im_gateway.observability.logging import get_logger

logger = get_logger("im.feishu.client")


class FeishuClient(ChannelAdapter):
    @property
    def channel(self):  # type: ignore[no-untyped-def]
        from im_gateway.domain.enums import ChannelType

        return ChannelType.FEISHU

    def __init__(self, settings: Settings, *, http_client: httpx.AsyncClient | None = None) -> None:
        self._settings = settings
        self._base = settings.feishu_base_url.rstrip("/")
        self._http = http_client
        self._token: str = ""
        self._token_expires_at: float = 0.0
        self._max_retries = 3

    async def _client(self) -> httpx.AsyncClient:
        if self._http is not None:
            return self._http
        return httpx.AsyncClient(timeout=30)

    async def _owns_client(self) -> bool:
        return self._http is None

    async def get_tenant_access_token(self, *, force: bool = False) -> str:
        if not force and self._token and time.time() < self._token_expires_at - 60:
            return self._token
        client = await self._client()
        try:
            resp = await client.post(
                f"{self._base}/auth/v3/tenant_access_token/internal",
                json={
                    "app_id": self._settings.feishu_app_id,
                    "app_secret": self._settings.feishu_app_secret.get_secret_value(),
                },
            )
            resp.raise_for_status()
            data = resp.json()
            if data.get("code") != 0:
                raise RuntimeError(f"tenant_access_token failed: {data.get('msg')}")
            self._token = data["tenant_access_token"]
            self._token_expires_at = time.time() + int(data.get("expire", 7200))
            return self._token
        finally:
            if await self._owns_client():
                await client.aclose()

    async def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        token = await self.get_tenant_access_token()
        headers = kwargs.pop("headers", {})
        headers["Authorization"] = f"Bearer {token}"
        client = await self._client()
        try:
            for attempt in range(self._max_retries):
                resp = await client.request(method, f"{self._base}{path}", headers=headers, **kwargs)
                if resp.status_code in (429, 500, 502, 503, 504) and attempt < self._max_retries - 1:
                    await asyncio.sleep(0.5 * (2**attempt))
                    continue
                resp.raise_for_status()
                data = resp.json()
                if data.get("code") != 0:
                    raise RuntimeError(f"feishu api error {data.get('code')}: {data.get('msg')}")
                return data
            raise RuntimeError("feishu api retries exhausted")
        finally:
            if await self._owns_client():
                await client.aclose()

    async def send(self, message: OutboundMessage) -> bool:
        """Send a text or markdown message to a target open_id / chat_id."""
        receive_id = message.target_id or message.chat_id
        if not receive_id:
            raise ValueError("no target for outbound message")
        is_chat = receive_id.startswith("oc_")
        payload = {
            "receive_id_type": "chat_id" if is_chat else "open_id",
            "msg_type": "markdown" if message.format == "markdown" else "text",
            "content": _json_content(message.content, message.format),
        }
        try:
            await self._request("POST", "/im/v1/messages", params=payload)
            return True
        except Exception as exc:
            logger.error("feishu_send_failed", extra={"error": str(exc), "target": receive_id})
            return False

    async def download_resource(self, message_id: str, file_key: str, dest_path: str) -> str:
        data = await self._request(
            "GET", f"/im/v1/messages/{message_id}/resources/{file_key}", params={"type": "file"}
        )
        # Resource endpoint returns binary; handled separately via raw response.
        return str(data)

    def verify_and_parse(self, headers: dict[str, str], body: bytes):  # type: ignore[no-untyped-def]
        from im_gateway.im.feishu.crypto import FeishuCrypto, SignatureError
        from im_gateway.im.feishu.parser import FeishuEventParser

        crypto = FeishuCrypto(
            encrypt_key=self._settings.feishu_encrypt_key.get_secret_value(),
            verification_token=self._settings.feishu_verification_token.get_secret_value(),
            timestamp_tolerance=self._settings.webhook_tolerance_seconds,
        )
        body_str = body.decode("utf-8")
        if not crypto.verify_signature(
            timestamp=headers.get("X-Lark-Request-Timestamp", ""),
            nonce=headers.get("X-Lark-Request-Nonce", ""),
            body=body_str,
            signature=headers.get("X-Lark-Signature", ""),
        ):
            raise SignatureError("invalid webhook signature")
        import json

        payload = json.loads(body_str)
        if "encrypt" in payload:
            payload = crypto.decrypt(payload["encrypt"])
        return FeishuEventParser().parse(payload)


def _json_content(text: str, fmt: str) -> str:
    import json

    return json.dumps({"text": text} if fmt == "text" else {"content": text}, ensure_ascii=False)
