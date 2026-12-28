"""Full Feishu Open API client: messaging, cards, media, chats, reactions.

Features:
  * Cached tenant_access_token with single-flight refresh and automatic retry
    once on token-expired codes (99991663 / 99991664).
  * Typed error classification via ``im_gateway.im.feishu.errors``.
  * Binary-safe resource download/upload (images, files, audio opus).
  * Interactive card send/update via PATCH, message reply, reaction management,
    recall, pin/unpin, chat info and paginated member listing.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx

from im_gateway.config.settings import Settings
from im_gateway.domain.enums import ChannelType
from im_gateway.domain.events import EventEnvelope, OutboundMessage
from im_gateway.im.base import ChannelAdapter
from im_gateway.im.feishu.cards import CardBuilder
from im_gateway.im.feishu.chunking import split_markdown
from im_gateway.im.feishu.errors import (
    FeishuError,
    FeishuNotFoundError,
    FeishuRateLimitError,
    classify_code,
)
from im_gateway.im.feishu.richtext import markdown_to_post
from im_gateway.observability.logging import get_logger

logger = get_logger("im.feishu.client")


class FeishuClient(ChannelAdapter):
    MAX_MARKDOWN_CHARS = 3000

    def __init__(self, settings: Settings, *, http_client: httpx.AsyncClient | None = None) -> None:
        self._settings = settings
        self._base = settings.feishu_base_url.rstrip("/")
        self._http = http_client
        self._token: str = ""
        self._token_expires_at: float = 0.0
        self._max_retries = 3
        self._token_lock = asyncio.Lock()

    @property
    def channel(self) -> ChannelType:
        return ChannelType.FEISHU

    async def _client(self) -> httpx.AsyncClient:
        if self._http is not None:
            return self._http
        return httpx.AsyncClient(timeout=30)

    def _owns_client(self) -> bool:
        return self._http is None

    async def close(self) -> None:
        if self._http is not None:
            await self._http.aclose()

    async def get_tenant_access_token(self, *, force: bool = False) -> str:
        import time

        async with self._token_lock:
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
                    raise classify_code(int(data.get("code", -1)), str(data.get("msg", "")))
                self._token = data["tenant_access_token"]
                self._token_expires_at = time.time() + int(data.get("expire", 7200))
                return self._token
            finally:
                if self._owns_client():
                    await client.aclose()

    async def _raw_request(
        self,
        method: str,
        path: str,
        *,
        _auth_retried: bool = False,
        **kwargs: Any,
    ) -> httpx.Response:
        token = await self.get_tenant_access_token()
        headers = dict(kwargs.pop("headers", {}))
        headers["Authorization"] = f"Bearer {token}"
        client = await self._client()
        last_exc: Exception | None = None
        try:
            for attempt in range(self._max_retries):
                try:
                    resp = await client.request(
                        method, f"{self._base}{path}", headers=headers, **kwargs
                    )
                except (httpx.ConnectError, httpx.ReadTimeout, httpx.RemoteProtocolError) as exc:
                    last_exc = exc
                    if attempt < self._max_retries - 1:
                        await asyncio.sleep(0.4 * (2**attempt))
                        continue
                    raise FeishuError(f"network error calling {path}: {exc}", retryable=True) from exc

                if resp.status_code == 429:
                    retry_after = float(resp.headers.get("Retry-After", "1") or "1")
                    if attempt < self._max_retries - 1:
                        await asyncio.sleep(min(retry_after, 10.0))
                        continue
                    raise FeishuRateLimitError(
                        f"rate limited on {path}", retry_after=retry_after
                    )
                if resp.status_code >= 500 and attempt < self._max_retries - 1:
                    await asyncio.sleep(0.4 * (2**attempt))
                    continue

                ctype = resp.headers.get("content-type", "")
                if "application/json" in ctype:
                    data = resp.json()
                    code = int(data.get("code", 0))
                    if code in (99991663, 99991664) and not _auth_retried:
                        await self.get_tenant_access_token(force=True)
                        return await self._raw_request(
                            method, path, _auth_retried=True, **kwargs
                        )
                    if code != 0:
                        raise classify_code(code, str(data.get("msg", "")))
                elif resp.status_code >= 400:
                    resp.raise_for_status()
                return resp
            if last_exc:
                raise last_exc
            raise FeishuError(f"retries exhausted for {path}", retryable=True)
        finally:
            if self._owns_client():
                await client.aclose()

    async def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        resp = await self._raw_request(method, path, **kwargs)
        data = resp.json()
        return data.get("data", data)

    # ---- send / reply / update ------------------------------------------
    async def send(self, message: OutboundMessage) -> bool:
        """Deliver an OutboundMessage with automatic smart chunking for long text."""
        receive_id = message.target_id or message.chat_id
        if not receive_id:
            raise ValueError("no target for outbound message")
        try:
            msg_type, content = self._encode_content(message.content, message.format)
            receive_id_type = "chat_id" if receive_id.startswith("oc_") else "open_id"
            if message.format in ("text", "markdown"):
                text = message.content
                if message.format == "markdown":
                    chunks = split_markdown(text, max_chars=self.MAX_MARKDOWN_CHARS).chunks
                else:
                    from im_gateway.im.feishu.chunking import _hard_wrap_line
                    chunks = []
                    for para in text.split("\n"):
                        chunks.extend(_hard_wrap_line(para, 3800) or [""])
                for chunk in chunks:
                    payload = {
                        "receive_id": receive_id,
                        "msg_type": "text" if message.format == "text" else "post",
                        "content": json.dumps(
                            {"text": chunk} if message.format == "text" else markdown_to_post(chunk)["post"],
                            ensure_ascii=False,
                        ),
                    }
                    await self._request(
                        "POST",
                        "/im/v1/messages",
                        params={"receive_id_type": receive_id_type},
                        json=payload,
                    )
                return True

            payload = {
                "receive_id": receive_id,
                "msg_type": msg_type,
                "content": content,
            }
            await self._request(
                "POST",
                "/im/v1/messages",
                params={"receive_id_type": receive_id_type},
                json=payload,
            )
            return True
        except Exception as exc:
            logger.error("feishu_send_failed", extra={"error": str(exc), "target": receive_id})
            return False

    async def send_card(
        self, target_id: str, card: CardBuilder | dict[str, Any]
    ) -> str:
        """Send an interactive card and return its message_id."""
        card_dict = card.build() if isinstance(card, CardBuilder) else card
        receive_id_type = "chat_id" if target_id.startswith("oc_") else "open_id"
        data = await self._request(
            "POST",
            "/im/v1/messages",
            params={"receive_id_type": receive_id_type},
            json={
                "receive_id": target_id,
                "msg_type": "interactive",
                "content": json.dumps(card_dict, ensure_ascii=False),
            },
        )
        return str(data.get("message_id", ""))

    async def update_card(self, message_id: str, card: CardBuilder | dict[str, Any]) -> bool:
        """Update an existing card message in place (streaming output UX)."""
        card_dict = card.build() if isinstance(card, CardBuilder) else card
        try:
            await self._request(
                "PATCH",
                f"/im/v1/messages/{message_id}",
                json={"content": json.dumps(card_dict, ensure_ascii=False)},
            )
            return True
        except FeishuError as exc:
            logger.warning("feishu_card_update_failed", extra={"error": str(exc)})
            return False

    async def reply(
        self, message_id: str, content: str, *, format: str = "markdown"
    ) -> str:
        """Reply inside a message thread; returns new message_id."""
        msg_type, encoded = self._encode_content(content, format)
        data = await self._request(
            "POST",
            f"/im/v1/messages/{message_id}/reply",
            json={"msg_type": msg_type, "content": encoded},
        )
        return str(data.get("message_id", ""))

    async def recall(self, message_id: str) -> bool:
        try:
            await self._request("DELETE", f"/im/v1/messages/{message_id}")
            return True
        except FeishuNotFoundError:
            return False

    async def get_message(self, message_id: str) -> dict[str, Any]:
        return await self._request("GET", f"/im/v1/messages/{message_id}")

    # ---- reactions & pins -----------------------------------------------
    async def add_reaction(self, message_id: str, emoji_type: str = "THUMBSUP") -> str:
        data = await self._request(
            "POST",
            f"/im/v1/messages/{message_id}/reactions",
            json={"reaction_type": {"emoji_type": emoji_type}},
        )
        return str(data.get("reaction_id", ""))

    async def remove_reaction(self, message_id: str, reaction_id: str) -> bool:
        try:
            await self._request(
                "DELETE", f"/im/v1/messages/{message_id}/reactions/{reaction_id}"
            )
            return True
        except FeishuError:
            return False

    async def pin_message(self, message_id: str) -> bool:
        try:
            await self._request("POST", "/im/v1/pins", json={"message_id": message_id})
            return True
        except FeishuError:
            return False

    async def unpin_message(self, message_id: str) -> bool:
        try:
            await self._request("DELETE", f"/im/v1/pins/{message_id}")
            return True
        except FeishuError:
            return False

    # ---- chat & bot info -------------------------------------------------
    async def get_chat_info(self, chat_id: str) -> dict[str, Any]:
        return await self._request("GET", f"/im/v1/chats/{chat_id}")

    async def list_chat_members(
        self, chat_id: str, *, page_size: int = 50, max_pages: int = 10
    ) -> list[dict[str, Any]]:
        members: list[dict[str, Any]] = []
        token = ""
        for _ in range(max_pages):
            params: dict[str, Any] = {"page_size": page_size, "member_id_type": "open_id"}
            if token:
                params["page_token"] = token
            data = await self._request("GET", f"/im/v1/chats/{chat_id}/members", params=params)
            members.extend(data.get("items", []) or [])
            if not data.get("has_more"):
                break
            token = data.get("page_token", "")
            if not token:
                break
        return members

    async def get_bot_info(self) -> dict[str, Any]:
        return await self._request("GET", "/bot/v3/info")

    # ---- media upload / download ----------------------------------------
    async def download_resource_bytes(
        self, message_id: str, file_key: str, *, resource_type: str = "file"
    ) -> bytes:
        resp = await self._raw_request(
            "GET",
            f"/im/v1/messages/{message_id}/resources/{file_key}",
            params={"type": resource_type},
        )
        return resp.content

    async def download_resource(self, message_id: str, file_key: str, dest_path: str) -> str:
        """Download binary resource to disk and return the saved path."""
        data = await self.download_resource_bytes(message_id, file_key, resource_type="file")
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        return str(dest)

    async def upload_image(self, data: bytes, *, filename: str = "image.png") -> str:
        client = await self._client()
        token = await self.get_tenant_access_token()
        try:
            resp = await client.post(
                f"{self._base}/im/v1/images",
                headers={"Authorization": f"Bearer {token}"},
                data={"image_type": "message"},
                files={"image": (filename, data)},
            )
            body = resp.json()
            if body.get("code") != 0:
                raise classify_code(int(body.get("code", -1)), str(body.get("msg", "")))
            return str(body["data"]["image_key"])
        finally:
            if self._owns_client():
                await client.aclose()

    async def upload_file(
        self, data: bytes, *, filename: str = "file.txt", file_type: str = "stream"
    ) -> str:
        client = await self._client()
        token = await self.get_tenant_access_token()
        try:
            resp = await client.post(
                f"{self._base}/im/v1/files",
                headers={"Authorization": f"Bearer {token}"},
                data={"file_type": file_type, "file_name": filename},
                files={"file": (filename, data)},
            )
            body = resp.json()
            if body.get("code") != 0:
                raise classify_code(int(body.get("code", -1)), str(body.get("msg", "")))
            return str(body["data"]["file_key"])
        finally:
            if self._owns_client():
                await client.aclose()

    async def send_file(self, target_id: str, file_key: str, *, file_name: str = "") -> bool:
        receive_id_type = "chat_id" if target_id.startswith("oc_") else "open_id"
        try:
            await self._request(
                "POST",
                "/im/v1/messages",
                params={"receive_id_type": receive_id_type},
                json={
                    "receive_id": target_id,
                    "msg_type": "file",
                    "content": json.dumps({"file_key": file_key}),
                },
            )
            return True
        except FeishuError:
            return False

    async def send_audio(self, target_id: str, file_key: str) -> bool:
        receive_id_type = "chat_id" if target_id.startswith("oc_") else "open_id"
        try:
            await self._request(
                "POST",
                "/im/v1/messages",
                params={"receive_id_type": receive_id_type},
                json={
                    "receive_id": target_id,
                    "msg_type": "audio",
                    "content": json.dumps({"file_key": file_key}),
                },
            )
            return True
        except FeishuError:
            return False

    # ---- parsing & encoding ---------------------------------------------
    def verify_and_parse(self, headers: dict[str, str], body: bytes) -> EventEnvelope | None:
        from im_gateway.im.feishu.crypto import FeishuCrypto, SignatureError
        from im_gateway.im.feishu.parser import FeishuEventParser

        crypto = FeishuCrypto(
            encrypt_key=self._settings.feishu_encrypt_key.get_secret_value(),
            verification_token=self._settings.feishu_verification_token.get_secret_value(),
            timestamp_tolerance=self._settings.webhook_tolerance_seconds,
        )
        body_str = body.decode("utf-8")
        lower_headers = {str(k).lower(): str(v) for k, v in headers.items()}
        if self._settings.feishu_encrypt_key.get_secret_value():
            if not crypto.verify_signature(
                timestamp=lower_headers.get("x-lark-request-timestamp", ""),
                nonce=lower_headers.get("x-lark-request-nonce", ""),
                body=body_str,
                signature=lower_headers.get("x-lark-signature", ""),
            ):
                raise SignatureError("invalid webhook signature")
        else:
            token = self._settings.feishu_verification_token.get_secret_value()
            payload_check = json.loads(body_str or "{}")
            if token:
                hdr_token = (payload_check.get("header") or {}).get("token") or payload_check.get("token")
                if hdr_token != token:
                    raise SignatureError("verification token mismatch")

        payload = json.loads(body_str)
        if "encrypt" in payload:
            payload = crypto.decrypt(payload["encrypt"])

        token = self._settings.feishu_verification_token.get_secret_value()
        if token:
            hdr_token = (payload.get("header") or {}).get("token") or payload.get("token")
            if hdr_token and hdr_token != token:
                raise SignatureError("event token mismatch")
        return FeishuEventParser().parse(payload)

    @staticmethod
    def _encode_content(text: str, fmt: str) -> tuple[str, str]:
        if fmt == "card":
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError("card format requires JSON string content") from exc
            return "interactive", json.dumps(parsed, ensure_ascii=False)
        if fmt == "text":
            return "text", json.dumps({"text": text}, ensure_ascii=False)
        return "post", json.dumps(markdown_to_post(text)["post"], ensure_ascii=False)
