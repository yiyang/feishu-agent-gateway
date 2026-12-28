"""Progressive Feishu interactive card session for streaming LLM output.

Combines :class:`Segmenter` (sentence-aware flush boundaries) and
:class:`ProgressiveCardUpdater` (edit throttling) with ``FeishuClient`` card
send/update APIs. Gracefully falls back to plain text segment delivery when
card creation or update is unsupported/failing.
"""

from __future__ import annotations

import time
import uuid
from typing import Any, Callable

from im_gateway.domain.enums import ChannelType
from im_gateway.domain.events import OutboundMessage
from im_gateway.im.feishu.chunking import split_markdown
from im_gateway.observability.logging import get_logger
from im_gateway.agent.streaming import ProgressiveCardUpdater

logger = get_logger("im.feishu.streaming_card")


def _build_markdown_card(text: str, *, title: str = "Agent 回复", status_line: str = "") -> dict[str, Any]:
    body_text = text.strip() or "（正在思考…）"
    if status_line:
        body_text = f"{body_text}\n\n---\n{status_line}"
    return {
        "schema": "2.0",
        "config": {"wide_screen_mode": True},
        "header": {
            "template": "blue",
            "title": {"tag": "plain_text", "content": title[:60]},
        },
        "elements": [{"tag": "div", "text": {"tag": "lark_md", "content": body_text}}],
    }


class StreamingCardSession:
    """Manages the lifecycle of one streaming card reply.

    Usage::

        sess = StreamingCardSession(feishu, chat_id, title="Claude Code")
        await sess.start()
        res = await orchestrator.complete_streaming(prompt, sess.on_delta)
        await sess.finish(res.reply, footer=f"model={res.profile}")
    """

    def __init__(
        self,
        feishu: Any,
        chat_id: str,
        *,
        target_id: str = "",
        title: str = "Agent 正在生成",
        min_interval_seconds: float = 1.2,
        min_chars: int = 30,
        max_chars: int = 600,
        card_max_chars: int = 18000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.feishu = feishu
        self.chat_id = chat_id
        self.target_id = target_id or chat_id
        self.title = title
        self.card_max_chars = card_max_chars
        self.updater = ProgressiveCardUpdater(min_interval_seconds=min_interval_seconds, clock=clock)
        self.min_chars = min_chars
        self.max_chars = max_chars
        self._seg_buf = ""
        self._pending_buf = ""
        self.message_id = ""
        self.card_available = True
        self.started = False
        self.finished = False
        self.displayed_text = ""
        self.edit_count = 0
        self.fallback_messages: list[str] = []

    async def start(self) -> bool:
        if self.started:
            return True
        self.started = True
        try:
            mid = await self.feishu.send_card(self.target_id, _build_markdown_card("", title=self.title))
            if mid:
                self.message_id = mid
                return True
        except Exception as exc:  # noqa: BLE001
            logger.warning("stream_card_start_failed", extra={"error": str(exc)})
        self.card_available = False
        return False

    def _segment(self, delta: str) -> list[str]:
        """Sentence-aware buffering on top of raw deltas."""
        self._seg_buf += delta
        out: list[str] = []
        while True:
            if len(self._seg_buf) >= self.max_chars:
                cut = self.max_chars
                for ch in ("\n", "。", "！", "？", "，", " ", ","):
                    pos = self._seg_buf.rfind(ch, 0, self.max_chars)
                    if pos >= self.max_chars // 2:
                        cut = pos + 1
                        break
                out.append(self._seg_buf[:cut])
                self._seg_buf = self._seg_buf[cut:]
                continue
            if len(self._seg_buf) >= self.min_chars:
                cut_idx = -1
                for i in range(self.min_chars - 1, len(self._seg_buf)):
                    if self._seg_buf[i] in "。！？!?；;\n":
                        cut_idx = i + 1
                        break
                if cut_idx > 0:
                    out.append(self._seg_buf[:cut_idx])
                    self._seg_buf = self._seg_buf[cut_idx:]
                    continue
            break
        return out

    async def on_delta(self, delta: str) -> None:
        if self.finished or not delta:
            return
        segments = self._segment(delta)
        for seg in segments:
            await self._push_segment(seg, final=False)

    async def _push_segment(self, seg: str, *, final: bool) -> None:
        if not seg:
            return
        async def _send(text: str) -> bool:
            if not self.card_available or not self.message_id:
                return False
            card_text = text if len(text) <= self.card_max_chars else text[: self.card_max_chars] + "\n…（超长部分将在完成后分段补发）"
            ok = await self.feishu.update_card(
                self.message_id,
                _build_markdown_card(card_text, title=self.title),
            )
            if ok:
                self.displayed_text = text
                self.edit_count += 1
            return ok

        try:
            sent = await self.updater.push(seg, _send)
            if not sent and self.card_available and self.message_id and self.updater.text != self.updater.last_sent_text:
                # Card edits failing repeatedly: check if initial push failed
                pass
        except Exception as exc:  # noqa: BLE001
            logger.warning("stream_card_push_failed", extra={"error": str(exc)})

    async def finish(self, final_text: str, *, footer: str = "") -> str:
        if self.finished:
            return final_text
        tail = self._seg_buf
        self._seg_buf = ""
        if tail:
            self.updater.text += tail
        full = (final_text or self.updater.text).strip() or self.updater.text
        self.finished = True
        self.updater.text = full
        status_line = f"_{footer}_" if footer else ""

        if self.card_available and self.message_id:
            ok = False
            try:
                card_text = full if len(full) <= self.card_max_chars else full[: self.card_max_chars] + "\n…（超长内容已分段补充）"
                good = await self.feishu.update_card(
                    self.message_id,
                    _build_markdown_card(card_text, title=f"{self.title} · 已完成", status_line=status_line),
                )
                if good:
                    self.displayed_text = full
                    ok = True
                    self.edit_count += 1
            except Exception as exc:  # noqa: BLE001
                logger.warning("stream_card_finish_failed", extra={"error": str(exc)})
            if ok:
                if len(full) > self.card_max_chars:
                    rest = full[self.card_max_chars:]
                    for part in split_markdown(rest, max_chars=3000).chunks:
                        await self._send_plain(part)
                return full

        # Plain-text fallback (card failed or unavailable): send clean Markdown segments
        self.card_available = False
        full_out = (full + (f"\n\n_{footer}_" if footer else "")).strip()
        chunks = split_markdown(full_out, max_chars=3000).chunks
        for part in chunks:
            await self._send_plain(part)
        return full

    async def fail(self, error_text: str, *, partial_text: str = "") -> None:
        if self.finished:
            return
        notice = (partial_text + f"\n\n⚠️ **生成中断**：{error_text[:300]}").strip()
        self.title = f"{self.title} · 已中断"
        await self.finish(notice, footer="如需重试可重新发送，或回复 /retry")

    async def _send_plain(self, text: str) -> bool:
        if not text.strip():
            return True
        try:
            ok = await self.feishu.send(OutboundMessage(
                message_id=f"stream-{uuid.uuid4().hex[:16]}",
                channel=ChannelType.FEISHU,
                chat_id=self.chat_id,
                target_id=self.target_id,
                content=text,
                format="markdown",
            ))
            if ok:
                self.fallback_messages.append(text)
            return ok
        except Exception as exc:  # noqa: BLE001
            logger.warning("stream_fallback_send_failed", extra={"error": str(exc)})
            return False
