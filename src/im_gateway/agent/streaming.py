"""Streaming output segmentation and progressive card updates.

Solves two IM realities:
  1. LLM deltas are token-sized; users hate seeing partial words/tokens. The
     segmenter flushes on sentence boundaries or max-buffer thresholds.
  2. IM APIs rate-limit message edits (Feishu ~1-5 edits/s safe). The throttle
     coalesces rapid deltas so the card updates smoothly without 429s.
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

_SENTENCE_SPLIT = re.compile(r"([。！？!?；;\n]+)")


class Segmenter:
    """Buffers streamed deltas and yields complete displayable segments."""

    def __init__(self, *, min_chars: int = 40, max_chars: int = 600, soft_boundary: bool = True) -> None:
        self.min_chars = min_chars
        self.max_chars = max_chars
        self.soft_boundary = soft_boundary
        self._buf = ""

    def feed(self, delta: str) -> list[str]:
        if not delta:
            return []
        self._buf += delta
        out: list[str] = []
        while True:
            if len(self._buf) >= self.max_chars:
                cut = self._find_cut(self.max_chars)
                out.append(self._buf[:cut])
                self._buf = self._buf[cut:]
                continue
            if len(self._buf) >= self.min_chars:
                cut = self._find_sentence_end(self.min_chars)
                if cut > 0:
                    out.append(self._buf[:cut])
                    self._buf = self._buf[cut:]
                    continue
            break
        return out

    def flush(self) -> str:
        tail, self._buf = self._buf, ""
        return tail

    def _find_sentence_end(self, start_at: int) -> int:
        for i in range(max(0, start_at - 1), min(len(self._buf), self.max_chars)):
            if self._buf[i] in "。！？!?；;\n":
                return i + 1
        return -1

    def _find_cut(self, limit: int) -> int:
        window = self._buf[:limit]
        if not self.soft_boundary:
            return limit
        # Prefer newline, then sentence end, then comma/space
        nl = window.rfind("\n")
        if nl >= limit // 2:
            return nl + 1
        for ch in ("。", "！", "？", "!", "?", "，", ",", " "):
            pos = window.rfind(ch)
            if pos >= limit // 2:
                return pos + 1
        return limit


class ProgressiveCardUpdater:
    """Coalesces stream segments and throttles card updates."""

    def __init__(
        self,
        *,
        min_interval_seconds: float = 1.2,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.min_interval = min_interval_seconds
        self.clock = clock
        self.text = ""
        self._last_update_ts = -1e9
        self.update_count = 0
        self.last_sent_text = ""

    async def push(self, segment: str, send_fn: Callable[[str], Awaitable[bool]]) -> bool:
        self.text += segment
        now = self.clock()
        if now - self._last_update_ts < self.min_interval:
            return False
        return await self._send_now(send_fn)

    async def finish(self, send_fn: Callable[[str], Awaitable[bool]], *, footer: str = "") -> bool:
        content = self.text + footer
        self.text = content
        ok = await send_fn(content)
        if ok:
            self.last_sent_text = content
            self.update_count += 1
            self._last_update_ts = self.clock()
        return ok

    async def _send_now(self, send_fn: Callable[[str], Awaitable[bool]]) -> bool:
        ok = await send_fn(self.text)
        if ok:
            self.last_sent_text = self.text
            self.update_count += 1
            self._last_update_ts = self.clock()
        return ok


@dataclass
class StreamRunResult:
    full_text: str
    elapsed_seconds: float
    chunks: int = 0
    timed_out: bool = False


async def run_command_streaming(
    argv: list[str],
    *,
    stdin_text: str | None = None,
    timeout: float = 120.0,
    on_chunk: Callable[[str], Awaitable[None]] | None = None,
    env: dict[str, str] | None = None,
    cwd: str | None = None,
) -> StreamRunResult:
    """Spawn a subprocess and read stdout incrementally, invoking on_chunk."""
    started = time.perf_counter()
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.PIPE if stdin_text is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
        cwd=cwd,
    )
    chunks = 0
    buf = bytearray()
    timed_out = False

    async def _reader() -> None:
        nonlocal chunks
        assert proc.stdout is not None
        while True:
            piece = await proc.stdout.read(256)
            if not piece:
                break
            buf.extend(piece)
            chunks += 1
            if on_chunk is not None:
                await on_chunk(piece.decode("utf-8", errors="replace"))

    async def _stdin_writer() -> None:
        assert proc.stdin is not None
        proc.stdin.write(stdin_text.encode("utf-8"))
        await proc.stdin.drain()
        proc.stdin.close()

    try:
        tasks = [asyncio.create_task(_reader())]
        if stdin_text is not None:
            tasks.append(asyncio.create_task(_stdin_writer()))
        await asyncio.wait_for(asyncio.gather(*tasks), timeout=timeout)
        await asyncio.wait_for(proc.wait(), timeout=10)
    except TimeoutError:
        timed_out = True
        if proc.returncode is None:
            proc.kill()
            await proc.wait()

    return StreamRunResult(
        full_text=bytes(buf).decode("utf-8", errors="replace"),
        elapsed_seconds=time.perf_counter() - started,
        chunks=chunks,
        timed_out=timed_out,
    )
