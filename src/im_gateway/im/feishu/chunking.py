"""Smart Markdown chunking for IM message length limits.

Hard-wrapping Markdown at N characters breaks code fences, tables and links.
This splitter packs lines into budgeted chunks, closing and reopening fenced
code blocks at chunk boundaries so every chunk renders as valid Markdown on its
own. Content is preserved losslessly (modulo boundary newlines) unless
``max_chunks`` truncates the tail.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_FENCE = re.compile(r"^(`{3,}|~{3,})(.*)$")


@dataclass(frozen=True)
class ChunkResult:
    chunks: list[str]
    original_chars: int
    truncated: bool = False


def _fence_token(line: str) -> str | None:
    m = _FENCE.match(line.strip())
    return m.group(1) if m else None


def _is_fence(line: str) -> bool:
    return _fence_token(line) is not None


def _fence_transition(current_fence: str | None, line: str) -> str | None:
    tok = _fence_token(line)
    if tok is None:
        return current_fence
    if current_fence is None:
        return line.strip()
    # Closing fence must use the same fence char and be at least as long as the open run
    cur_tok = _fence_token(current_fence) or "```"
    tail = line.strip()[len(tok):].strip()
    if tok[0] == cur_tok[0] and len(tok) >= len(cur_tok) and not tail:
        return None
    return current_fence


def _hard_wrap_line(line: str, budget: int) -> list[str]:
    out: list[str] = []
    while len(line) > budget:
        cut = budget
        space = max(line.rfind(" ", 0, budget), line.rfind("，", 0, budget))
        if space > budget // 2:
            cut = space + 1
        out.append(line[:cut])
        line = line[cut:]
    out.append(line)
    return out


def split_markdown(
    text: str,
    max_chars: int = 3000,
    *,
    continuation_header: str = "",
    max_chunks: int = 20,
) -> ChunkResult:
    """Split Markdown into chunks each <= ``max_chars`` without breaking code fences."""
    if max_chars < 80:
        raise ValueError("max_chars must be >= 80")
    if max_chunks < 1:
        raise ValueError("max_chunks must be >= 1")
    if not text:
        return ChunkResult(chunks=[""], original_chars=0)
    if len(text) <= max_chars:
        return ChunkResult(chunks=[text], original_chars=len(text))

    # Reserve room for closing/opening fences and optional continuation header
    header_reserve = len(continuation_header) + 16 if continuation_header else 0
    budget = max(40, max_chars - header_reserve - 40)
    marker = "```"

    expanded: list[str] = []
    for ln in text.split("\n"):
        expanded.extend(_hard_wrap_line(ln, budget))

    chunks: list[str] = []
    buf: list[str] = []
    buf_len = 0
    active_fence: str | None = None  # fence state AFTER consuming buf lines

    def _emit() -> None:
        nonlocal buf, buf_len
        body = "\n".join(buf).strip("\n")
        piece = body
        if continuation_header and chunks:
            piece = f"{continuation_header} ({len(chunks) + 1})\n\n" + piece
        if active_fence and body:
            piece = piece.rstrip("\n") + "\n" + marker
        if body:
            chunks.append(piece)
        buf = [active_fence] if active_fence else []
        buf_len = len(active_fence) if active_fence else 0

    for ln in expanded:
        added = len(ln) + (1 if buf else 0)
        if buf and buf_len + added > budget:
            # Avoid emitting a chunk that only contains an opening fence
            if not (len(buf) == 1 and active_fence and buf[0] == active_fence):
                _emit()
            else:
                # Recompute body budget check when buffer is just the fence line
                if buf_len + added > budget and len(ln) < budget - 2:
                    # Still fits if we treat fence line separately? No, just emit normally.
                    _emit()
        buf.append(ln)
        buf_len += len(ln) + (1 if len(buf) > 1 else 0)
        active_fence = _fence_transition(active_fence, ln)

    if buf and not (len(buf) == 1 and buf[0] == active_fence):
        _emit()
    elif not chunks:
        chunks.append(text[:max_chars])

    truncated = len(chunks) > max_chunks
    if truncated:
        chunks = chunks[:max_chunks]
        notice = "\n\n…（内容过长已截断）"
        last = chunks[-1]
        if len(last) + len(notice) <= max_chars:
            chunks[-1] = last + notice
        else:
            chunks[-1] = last[: max_chars - len(notice)].rstrip("\n") + notice

    # Final strict length guarantee
    safe = [c if len(c) <= max_chars else c[:max_chars] for c in chunks]
    return ChunkResult(chunks=safe, original_chars=len(text), truncated=truncated)
