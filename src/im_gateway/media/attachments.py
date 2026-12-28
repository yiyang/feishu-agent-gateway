"""Inbound attachment discovery, cross-channel download, extraction & prompt assembly.

Turns opaque IM attachment placeholders (``[文件:xx|file_key]`` / ``[图片:...]``)
into:
  * durable content-addressed blobs on disk (:class:`MediaStorage`),
  * extracted text sidecars + bounded inline excerpts with prompt-injection
    screening (blocked attachment text is NEVER exposed via local path either),
  * local file paths multimodal headless CLI agents (claude-code / codex /
    gemini-cli) can read directly via their file tools,
  * optional OpenAI-compatible vision captions when configured,
  * compact history labels so subsequent turns don't carry the full document dump.
"""

from __future__ import annotations

import asyncio
import base64
import html
import inspect
import ipaddress
import json
import re
import socket
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import httpx

from im_gateway.domain.enums import ChannelType, MessageType
from im_gateway.domain.events import EventEnvelope
from im_gateway.media.documents import (
    DocumentExtractError,
    DocumentLimits,
    extract_document,
    window_text,
)
from im_gateway.media.image import parse_image_dimensions
from im_gateway.media.storage import MediaStorage, MediaStorageError, safe_filename
from im_gateway.observability.logging import get_logger

logger = get_logger("media.attachments")

DownloaderFn = Callable[["AttachmentRef"], Awaitable[bytes]]
ThreatScannerFn = Callable[[str], tuple[str, bool]]
"""``(text) -> (sanitized_text_or_empty, blocked)``."""

_PLACEHOLDER_RE = re.compile(r"^\s*\[(图片|文件):.*\]\s*$")


@dataclass
class AttachmentRef:
    """A single attachment pointer discovered on an inbound event."""

    key: str  # file_key / image_key / URL
    kind_hint: str  # "image" | "file"
    filename: str = ""
    message_id: str = ""
    resource_type: str = "file"  # Feishu API query param: "file" or "image"
    source: str = "feishu"  # feishu / slack / url
    url: str = ""
    mime_hint: str = ""


@dataclass
class AttachmentRecord:
    attachment_id: str
    ref_key: str
    file_name: str
    mime: str
    kind: str  # image / document / text / code / spreadsheet / presentation / pdf / binary
    size_bytes: int = 0
    sha256: str = ""
    storage_path: str = ""
    extracted_path: str = ""
    char_count: int = 0
    status: str = "ok"  # ok / partial / blocked / error
    error: str = ""
    inline_text: str = ""
    vision_caption: str = ""
    path_visible: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self, *, include_inline: bool = False) -> dict[str, Any]:
        d: dict[str, Any] = {
            "attachment_id": self.attachment_id,
            "file_name": self.file_name,
            "mime": self.mime,
            "kind": self.kind,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "storage_path": self.storage_path,
            "extracted_path": self.extracted_path,
            "char_count": self.char_count,
            "status": self.status,
            "error": self.error,
            "vision_caption": self.vision_caption,
            "metadata": self.metadata,
        }
        if include_inline:
            d["inline_text"] = self.inline_text
        return d


@dataclass
class AttachmentBundle:
    items: list[AttachmentRecord] = field(default_factory=list)
    omitted_refs: int = 0

    @property
    def total_count(self) -> int:
        return len(self.items)

    @property
    def success_count(self) -> int:
        return sum(1 for it in self.items if it.status in ("ok", "partial", "blocked"))

    @property
    def failed_count(self) -> int:
        return sum(1 for it in self.items if it.status == "error")

    def to_db_rows(self, event: EventEnvelope) -> list[dict[str, Any]]:
        from datetime import UTC, datetime

        now_iso = datetime.now(UTC).isoformat()
        rows: list[dict[str, Any]] = []
        for it in self.items:
            rows.append({
                "attachment_id": it.attachment_id,
                "event_id": event.event_id,
                "message_id": event.message_id or event.event_id,
                "channel": event.channel.value,
                "chat_id": event.chat_id,
                "sender_id": event.sender_id,
                "file_name": it.file_name,
                "mime": it.mime,
                "kind": it.kind,
                "size_bytes": it.size_bytes,
                "sha256": it.sha256,
                "storage_path": it.storage_path,
                "extracted_path": it.extracted_path,
                "char_count": it.char_count,
                "status": it.status,
                "error": it.error,
                "metadata_json": json.dumps(
                    {**it.metadata, "vision_caption": it.vision_caption, "path_visible": it.path_visible},
                    ensure_ascii=False,
                )[:8000],
                "created_at": now_iso,
            })
        return rows


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def _walk_post_nodes(obj: Any) -> list[dict[str, Any]]:
    """Collect Feishu post node dicts from any locale wrapper shape."""
    found: list[dict[str, Any]] = []
    if isinstance(obj, dict):
        if isinstance(obj.get("tag"), str):
            found.append(obj)
        # Recurse into post locale bodies / content lists, skip unrelated scalar dicts
        for k, v in obj.items():
            if k in ("post", "zh_cn", "en_us", "ja_jp", "zh_hk", "zh_tw") or k == "content" or isinstance(v, (dict, list)):
                if k in ("image_key", "file_key"):
                    continue
                found.extend(_walk_post_nodes(v))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_walk_post_nodes(item))
    return found


def extract_attachment_refs(event: EventEnvelope) -> list[AttachmentRef]:
    """Extract deduplicated attachment references from a normalized event."""
    refs: list[AttachmentRef] = []
    seen: set[tuple[str, str]] = set()
    raw = event.raw_content or {}
    mid = event.message_id or event.event_id

    def add(ref: AttachmentRef) -> None:
        dedup = (ref.key, ref.resource_type if ref.source == "feishu" else ref.source)
        if ref.key and dedup not in seen:
            seen.add(dedup)
            refs.append(ref)

    if event.channel is ChannelType.FEISHU:
        if event.message_type is MessageType.IMAGE and raw.get("image_key"):
            key = str(raw["image_key"])
            add(AttachmentRef(key=key, kind_hint="image", filename=f"image-{key[-8:]}.png", message_id=mid, resource_type="image"))
        elif event.message_type is MessageType.FILE and raw.get("file_key"):
            key = str(raw["file_key"])
            add(AttachmentRef(key=key, kind_hint="file", filename=str(raw.get("file_name") or f"file-{key[-6:]}"), message_id=mid, resource_type="file"))
        elif event.message_type is MessageType.RICH_TEXT:
            for node in _walk_post_nodes(raw):
                tag = node.get("tag")
                if tag == "img" and node.get("image_key"):
                    key = str(node["image_key"])
                    add(AttachmentRef(key=key, kind_hint="image", filename=f"image-{key[-8:]}.png", message_id=mid, resource_type="image"))
                elif tag in ("file", "media") and node.get("file_key"):
                    key = str(node["file_key"])
                    fname = str(node.get("file_name") or node.get("name") or f"file-{key[-6:]}")
                    add(AttachmentRef(key=key, kind_hint="file", filename=fname, message_id=mid, resource_type="file"))
        # Generic fallback (e.g. plugin-injected file_key on custom payload)
        if not refs and raw.get("image_key"):
            key = str(raw["image_key"])
            add(AttachmentRef(key=key, kind_hint="image", filename=f"image-{key[-8:]}.png", message_id=mid, resource_type="image"))
        return refs

    if event.channel is ChannelType.SLACK:
        files = raw.get("files") or []
        for f in files:
            if not isinstance(f, dict):
                continue
            url = str(f.get("url_private_download") or f.get("url_private") or "")
            if not url:
                continue
            mime_hint = str(f.get("mimetype") or "")
            is_img = mime_hint.startswith("image/") or f.get("mode") == "photo"
            fname = str(f.get("name") or f.get("title") or f.get("id") or "slack-file")
            add(AttachmentRef(key=str(f.get("id") or url), kind_hint="image" if is_img else "file", filename=fname, message_id=mid, source="slack", url=url, mime_hint=mime_hint))

    # Generic URL passthrough for custom channel adapters (opt-in URL in raw_content)
    if not refs and isinstance(raw.get("attachment_url"), str) and raw.get("attachment_url"):
        url = raw["attachment_url"]
        fname = str(raw.get("file_name") or url.rsplit("/", 1)[-1] or "attachment")
        add(AttachmentRef(key=url, kind_hint="file", filename=fname, message_id=mid, source="url", url=url))

    return refs


def is_placeholder_only_text(text: str, message_type: MessageType) -> bool:
    t = (text or "").strip()
    if not t:
        return True
    if message_type in (MessageType.FILE, MessageType.IMAGE) and _PLACEHOLDER_RE.match(t):
        return True
    return False


# ---------------------------------------------------------------------------
# Downloader (Feishu / Slack / generic URL with SSRF guard)
# ---------------------------------------------------------------------------

async def _assert_public_http_url(url: str) -> None:
    """Block private/loopback/link-local targets to prevent SSRF from forged URLs."""
    from urllib.parse import urlparse

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"不允许的附件 URL 协议：{parsed.scheme}")
    host = parsed.hostname
    if not host:
        raise ValueError("附件 URL 缺少主机名")

    def _resolve() -> list[str]:
        return [str(ai[4][0]) for ai in socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)]

    try:
        ips = await asyncio.to_thread(_resolve)
    except socket.gaierror as exc:
        raise ValueError(f"附件域名解析失败：{host}") from exc
    for ip_str in ips:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            raise ValueError(f"附件 URL 指向内网/受限地址（{ip_str}），已拦截 SSRF 风险")


def make_downloader(
    adapters: Any,
    *,
    max_bytes: int = 30 * 1024 * 1024,
    timeout_seconds: float = 45.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> DownloaderFn:
    """Build an async downloader resolving channel credentials from adapters."""

    async def _download(ref: AttachmentRef) -> bytes:
        if ref.source == "feishu":
            adapter = adapters.get(ChannelType.FEISHU)
            if adapter is None or not hasattr(adapter, "download_resource_bytes"):
                raise RuntimeError("飞书适配器未就绪或不支持资源下载")
            res = adapter.download_resource_bytes(ref.message_id, ref.key, resource_type=ref.resource_type)
            if inspect.isawaitable(res):
                res = await res
            if not isinstance(res, (bytes, bytearray)):
                raise RuntimeError("飞书资源接口返回了非二进制内容")
            data = bytes(res)
            if len(data) > max_bytes:
                raise RuntimeError(f"附件大小 {len(data)} 超过下载上限 {max_bytes}")
            return data

        if ref.source == "slack":
            adapter = adapters.get(ChannelType.SLACK)
            token = getattr(adapter, "bot_token", "") or ""
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            await _assert_public_http_url(ref.url)
            async with httpx.AsyncClient(transport=transport, timeout=timeout_seconds, follow_redirects=True) as client:
                async with client.stream("GET", ref.url, headers=headers) as resp:
                    if resp.status_code != 200:
                        raise RuntimeError(f"Slack 文件下载失败 HTTP {resp.status_code}")
                    ctype = resp.headers.get("content-type", "")
                    if "text/html" in ctype.lower():
                        raise RuntimeError("Slack 返回了 HTML 登录页（bot_token 缺失或无 files:read 权限）")
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in resp.aiter_bytes():
                        total += len(chunk)
                        if total > max_bytes:
                            raise RuntimeError(f"附件下载超过大小上限 {max_bytes}")
                        chunks.append(chunk)
                    return b"".join(chunks)

        # Generic URL with SSRF check on initial URL (no cross-host redirect leakage of auth)
        await _assert_public_http_url(ref.url)
        async with httpx.AsyncClient(transport=transport, timeout=timeout_seconds, follow_redirects=False) as client:
            async with client.stream("GET", ref.url) as resp:
                if 300 <= resp.status_code < 400:
                    raise RuntimeError("通用附件 URL 暂不支持重定向跳转，已拒绝以防 SSRF 绕过")
                if resp.status_code != 200:
                    raise RuntimeError(f"附件 URL 下载失败 HTTP {resp.status_code}")
                chunks = []
                total = 0
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        raise RuntimeError(f"附件下载超过大小上限 {max_bytes}")
                    chunks.append(chunk)
                return b"".join(chunks)

    return _download


# ---------------------------------------------------------------------------
# Optional OpenAI-compatible vision captioner
# ---------------------------------------------------------------------------

class VisionCaptioner:
    """Describe images through an OpenAI-compatible /chat/completions endpoint."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str = "",
        model: str = "gpt-4o-mini",
        timeout_seconds: float = 45.0,
        prompt: str = "请用中文简洁准确地描述这张图片的主要内容、文字信息和关键细节（200字以内）。",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout_seconds = timeout_seconds
        self.prompt = prompt
        self.transport = transport

    async def describe(self, image_bytes: bytes, mime: str = "image/png") -> str:
        b64 = base64.b64encode(image_bytes).decode("ascii")
        payload = {
            "model": self.model,
            "max_tokens": 400,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": self.prompt},
                        {"type": "image_url", "image_url": {"url": f"data:{mime or 'image/png'};base64,{b64}"}},
                    ],
                }
            ],
        }
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        async with httpx.AsyncClient(transport=self.transport, timeout=self.timeout_seconds) as client:
            resp = await client.post(f"{self.base_url}/chat/completions", json=payload, headers=headers)
            if resp.status_code != 200:
                raise RuntimeError(f"视觉模型接口返回 HTTP {resp.status_code}: {resp.text[:200]}")
            body = resp.json()
        choices = body.get("choices") or []
        if not choices:
            return ""
        msg = choices[0].get("message") or {}
        content = msg.get("content")
        if isinstance(content, str):
            return content.strip()
        if isinstance(content, list):
            return "".join(str(c.get("text", "")) for c in content if isinstance(c, dict)).strip()
        return ""


# ---------------------------------------------------------------------------
# Main processor
# ---------------------------------------------------------------------------

_KIND_LABELS = {
    "image": "image",
    "pdf": "pdf",
    "docx": "document",
    "xlsx": "spreadsheet",
    "pptx": "presentation",
    "csv": "spreadsheet",
    "code": "code",
    "json": "code",
    "html": "text",
    "text": "text",
}


class AttachmentProcessor:
    """Coordinates download -> CAS storage -> extraction -> sanitization -> prompt."""

    def __init__(
        self,
        *,
        storage: MediaStorage,
        limits: DocumentLimits | None = None,
        max_attachments_per_message: int = 6,
        total_inline_chars: int = 24_000,
        single_inline_chars: int = 12_000,
        image_max_dimension: int = 1568,
        enable_image_resize: bool = True,
        vision: VisionCaptioner | None = None,
        threat_scanner: ThreatScannerFn | None = None,
        on_security_event: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.storage = storage
        self.limits = limits or DocumentLimits()
        self.max_attachments_per_message = max(1, max_attachments_per_message)
        self.total_inline_chars = max(1000, total_inline_chars)
        self.single_inline_chars = max(500, single_inline_chars)
        self.image_max_dimension = max(256, image_max_dimension)
        self.enable_image_resize = enable_image_resize
        self.vision = vision
        self.threat_scanner = threat_scanner
        self.on_security_event = on_security_event

    async def _process_image(self, rec: AttachmentRecord, data: bytes, prompt: str) -> None:
        info = None
        try:
            info = parse_image_dimensions(data)
            rec.metadata["width"] = info.width
            rec.metadata["height"] = info.height
            rec.metadata["image_format"] = info.format
        except ValueError:
            rec.metadata["dimension_parse"] = "unknown"

        best_path = rec.storage_path
        best_mime = rec.mime or "image/png"
        # Downscale very large images so vision models / Read tools consume fewer tokens
        if (
            info is not None
            and self.enable_image_resize
            and (info.width > self.image_max_dimension or info.height > self.image_max_dimension)
        ):
            try:
                from PIL import Image

                im = Image.open(__import__("io").BytesIO(data))
                im.thumbnail((self.image_max_dimension, self.image_max_dimension))
                if im.mode not in ("RGB", "L"):
                    im = im.convert("RGB")
                buf = __import__("io").BytesIO()
                im.save(buf, format="JPEG", quality=88)
                scaled = self.storage.save(buf.getvalue(), suffix=".jpg")
                best_path = str(scaled.path)
                best_mime = "image/jpeg"
                rec.metadata["resized_to"] = f"{im.width}x{im.height}"
            except Exception as exc:
                logger.warning("image_resize_skipped", extra={"error": str(exc)})

        rec.metadata["agent_image_path"] = best_path
        rec.metadata["agent_image_mime"] = best_mime
        rec.kind = "image"
        rec.mime = rec.mime if rec.mime.startswith("image/") else best_mime

        if self.vision is not None:
            try:
                caption = await self.vision.describe(data, best_mime)
                rec.vision_caption = caption
            except Exception as exc:
                rec.metadata["vision_error"] = str(exc)[:200]

        dims = f"{rec.metadata['width']}x{rec.metadata['height']}" if "width" in rec.metadata else "尺寸未知"
        parts = [f"- 图片尺寸：{dims}，格式：{info.format if info else rec.mime}"]
        if "resized_to" in rec.metadata:
            parts.append(f"- 已为模型缩放副本：{rec.metadata['resized_to']}（原图仍在本地路径）")
        parts.append(f"- 本地图片路径（支持视觉/读图工具的模型请直接读取查看）：`{rec.metadata['agent_image_path']}`")
        if rec.vision_caption:
            parts.append(f"- 图片内容描述：{rec.vision_caption}")
        rec.inline_text = "\n".join(parts)

    async def process(
        self,
        event: EventEnvelope,
        downloader: DownloaderFn,
    ) -> AttachmentBundle:
        refs = extract_attachment_refs(event)
        bundle = AttachmentBundle()
        if not refs:
            return bundle

        bundle.omitted_refs = max(0, len(refs) - self.max_attachments_per_message)
        selected = refs[: self.max_attachments_per_message]
        for ref in selected:
            rec = AttachmentRecord(
                attachment_id=uuid.uuid4().hex,
                ref_key=ref.key,
                file_name=safe_filename(ref.filename or "attachment"),
                mime=ref.mime_hint or "",
                kind=ref.kind_hint,
            )
            try:
                data = await downloader(ref)
                if len(data) > self.limits.max_file_bytes:
                    raise DocumentExtractError(f"文件大小 {len(data)} 超过限制 {self.limits.max_file_bytes}")
                blob = self.storage.save(data)
                rec.sha256 = blob.sha256
                rec.size_bytes = blob.size_bytes
                rec.mime = blob.mime
                rec.storage_path = str(blob.path)
                rec.metadata["deduplicated_blob"] = blob.deduplicated

                is_image = ref.kind_hint == "image" or blob.mime.startswith("image/")
                if is_image:
                    await self._process_image(rec, data, event.text)
                    rec.status = "ok"
                else:
                    doc = extract_document(data, rec.file_name, mime=blob.mime, limits=self.limits)
                    rec.kind = _KIND_LABELS.get(doc.kind, "document")
                    rec.mime = doc.mime
                    rec.char_count = doc.char_count
                    rec.metadata.update(doc.metadata)
                    rec.metadata["doc_kind"] = doc.kind
                    if doc.encoding:
                        rec.metadata["encoding"] = doc.encoding
                    if doc.unit_label:
                        rec.metadata["unit_summary"] = f"{doc.unit_count} {doc.unit_label}"

                    extracted_text = doc.text
                    blocked = False
                    if self.threat_scanner is not None and extracted_text:
                        scanned_text, blocked = self.threat_scanner(extracted_text)
                        if blocked:
                            if self.on_security_event:
                                try:
                                    self.on_security_event("attachment.threat_blocked", {"file_name": rec.file_name, "sha256": rec.sha256[:16], "sender_id": event.sender_id})
                                except Exception:
                                    pass
                        else:
                            if scanned_text != extracted_text:
                                rec.metadata["threat_action"] = "sanitize"
                            extracted_text = scanned_text

                    if blocked:
                        # Never expose raw local path of prompt-injected document!
                        rec.status = "blocked"
                        rec.path_visible = False
                        rec.extracted_path = ""
                        rec.inline_text = (
                            "- ⚠️ 安全拦截：该附件正文包含疑似提示词注入/恶意指令模式，正文与本地路径均不提供给模型。"
                            "（管理员可在合规审计中查看记录；如需分析请让用户确认后通过受控工具离线检查）"
                        )
                    else:
                        rec.inline_text = ""  # filled by budget pass below
                        rec.metadata["_clean_text"] = extracted_text
                        rec.status = "partial" if doc.truncated else "ok"
                        # Persist clean extracted sidecar for full-content tool reads & admin preview
                        sidecar = self.storage.root / "_extracted" / f"{blob.sha256}.txt"
                        try:
                            sidecar.parent.mkdir(parents=True, exist_ok=True)
                            if not sidecar.exists():
                                sidecar.write_text(extracted_text, encoding="utf-8")
                            rec.extracted_path = str(sidecar)
                        except OSError as exc:
                            rec.metadata["sidecar_error"] = str(exc)[:120]
            except (DocumentExtractError, MediaStorageError) as exc:
                rec.status = "error"
                rec.error = str(exc)[:300]
            except Exception as exc:
                rec.status = "error"
                rec.error = f"下载或处理异常：{str(exc)[:200]}"
                logger.warning("attachment_process_failed", extra={"file_name": rec.file_name, "error": str(exc)})
            bundle.items.append(rec)

        # Fair-share inline character budget across non-image items; unused budget rolls forward.
        doc_items = [it for it in bundle.items if it.kind != "image" and it.status in ("ok", "partial")]
        remaining = self.total_inline_chars
        for idx, it in enumerate(doc_items):
            slots_left = len(doc_items) - idx
            budget = min(self.single_inline_chars, max(500, remaining // max(1, slots_left)))
            clean_text = it.metadata.pop("_clean_text", "")
            excerpt, _win_trunc = window_text(clean_text, budget)
            it.inline_text = excerpt
            remaining = max(0, remaining - len(excerpt))

        # Clean any leftover internal keys
        for it in bundle.items:
            it.metadata.pop("_clean_text", None)
        return bundle

    def render_context_markdown(self, bundle: AttachmentBundle) -> str:
        """Render prompt block with XML-escaped attributes (prevents tag breakout)."""
        blocks: list[str] = []
        for i, it in enumerate(bundle.items, 1):
            attrs = (
                f'index="{i}" name="{html.escape(it.file_name, quote=True)}" '
                f'mime="{html.escape(it.mime, quote=True)}" kind="{html.escape(it.kind, quote=True)}" '
                f'status="{html.escape(it.status, quote=True)}"'
            )
            if it.status == "error":
                body = f"- 附件处理失败：{html.escape(it.error or '未知错误')}"
            elif it.kind == "image" or it.status == "blocked":
                body = it.inline_text
            else:
                summary = it.metadata.get("unit_summary", "")
                size_kb = round(it.size_bytes / 1024, 1)
                lines = [f"- 文件大小：{size_kb} KB" + (f"，规模：{summary}" if summary else "")]
                if it.extracted_path and it.path_visible:
                    lines.append(f"- 完整提取文本文件：`{it.extracted_path}`（如需通读全文可用文件读取工具打开）")
                if it.path_visible:
                    lines.append(f"- 原始文件本地路径：`{it.storage_path}`")
                if it.metadata.get("encoding"):
                    lines.append(f"- 文本编码：{it.metadata['encoding']}")
                lines.append("\n<content>\n" + (it.inline_text or "（无可提取文本）") + "\n</content>")
                body = "\n".join(lines)
            blocks.append(f"<attachment {attrs}>\n{body}\n</attachment>")

        extra_note = ""
        if bundle.failed_count and bundle.failed_count == bundle.total_count:
            extra_note += "\n\n注意：所有附件均处理失败，请不要编造附件内容，应如实告知用户失败原因并建议重新发送或转为文字粘贴。"
        if bundle.omitted_refs:
            extra_note += f"\n\n[本条消息共携带 {bundle.total_count + bundle.omitted_refs} 个附件，因单条上限仅处理前 {self.max_attachments_per_message} 个，其余 {bundle.omitted_refs} 个未展开。]"
        return "\n\n用户随消息附带的文件/图片如下（可用于回答用户问题）：\n\n" + "\n\n".join(blocks) + extra_note

    def apply_to_event(self, event: EventEnvelope, bundle: AttachmentBundle) -> None:
        """Merge attachment context into ``event.text`` while keeping lean history metadata."""
        if not bundle.items:
            return
        original = event.text or ""
        event.metadata["original_text"] = original[:4000]
        placeholder = is_placeholder_only_text(original, event.message_type)
        caption = "请查看并分析用户发来的附件内容。" if placeholder else original
        history_label = "（用户发送了附件）" if placeholder else caption
        names = "、".join(it.file_name for it in bundle.items[:6])
        event.metadata["history_text"] = f"{history_label}\n[附带 {bundle.total_count} 个附件：{names}]"[:600]
        event.text = f"{caption}\n\n{self.render_context_markdown(bundle)}"
        event.metadata["attachment_processed"] = "1"
        event.metadata["attachment_ids"] = ",".join(it.attachment_id for it in bundle.items)
        event.metadata["attachment_count"] = str(bundle.total_count)
        agent_paths = [
            (it.metadata.get("agent_image_path") or it.storage_path)
            for it in bundle.items
            if it.path_visible and it.storage_path
        ]
        event.metadata["attachment_paths"] = json.dumps([p for p in agent_paths if p], ensure_ascii=False)
