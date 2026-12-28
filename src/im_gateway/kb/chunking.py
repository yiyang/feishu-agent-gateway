"""Structure-aware text chunking with exact source character offsets.

Chunking principles:
  * Markdown headings, Chinese numbered chapter/section headings and short
    decimal headings update a breadcrumb stack (``第一章 › 1.2 节``).
  * Fenced code blocks and Markdown pipe tables are kept whole whenever they fit
    within ``max_chars``. Long tables split by data row batches while recording
    ``table_header`` metadata (re-attached at retrieval display time without
    mutating the raw source slice).
  * Every emitted ``TextChunk.text`` satisfies the strict invariant
    ``source_text[start_char:end_char] == chunk.text`` — enabling exact source
    highlighting and verifiable citations.
  * Overlap windows snap to sentence or newline boundaries so retrieval hits
    never start or end mid-word when avoidable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from im_gateway.agent.tokenizer import estimate_tokens

_MD_HEADING_RE = re.compile(r"^(#{1,6})\s+(\S.*?)\s*#*$")
_CN_CHAPTER_RE = re.compile(r"^第[一二三四五六七八九十百千万零〇\d]+[章篇部]\s*\S*")
_CN_SECTION_RE = re.compile(r"^第[一二三四五六七八九十百千万零〇\d]+节\s*\S*")
_CN_NUM_RE = re.compile(r"^[一二三四五六七八九十]+、\S.*$")
_CN_SUB_RE = re.compile(r"^[（(][一二三四五六七八九十]+[）)]\s*\S.*$")
_DEC_NUM_RE = re.compile(r"^(\d+(?:\.\d+){0,4})[、.\s]\s*(\S.*)$")
_TABLE_SEP_RE = re.compile(r"^\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?\s*$")
_FENCE_RE = re.compile(r"^\s*(```|~~~)")
_SENT_ENDS = ("。", "！", "？", "!", "?", "；", ";", "\n")


@dataclass(frozen=True)
class ChunkConfig:
    max_chars: int = 700
    overlap: int = 100
    min_chunk_chars: int = 60

    def __post_init__(self) -> None:
        if self.max_chars < 50 or self.max_chars > 20_000:
            raise ValueError("chunk max_chars must be between 50 and 20000")
        if self.overlap < 0 or self.overlap >= self.max_chars:
            raise ValueError("chunk overlap must satisfy 0 <= overlap < max_chars")
        if self.min_chunk_chars < 0 or self.min_chunk_chars >= self.max_chars:
            raise ValueError("min_chunk_chars must be in [0, max_chars)")


@dataclass
class TextChunk:
    index: int
    text: str
    heading: str
    start_char: int
    end_char: int
    token_estimate: int
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class _Block:
    kind: str  # heading | text | code | table
    start: int
    end: int
    level: int = 0
    title: str = ""


def heading_level(line: str) -> int | None:
    s = line.strip()
    if not s or len(s) > 60:
        return None
    m = _MD_HEADING_RE.match(s)
    if m:
        return len(m.group(1))
    if _CN_CHAPTER_RE.match(s):
        return 1
    if _CN_SECTION_RE.match(s):
        return 2
    if len(s) <= 36 and (_CN_NUM_RE.match(s) or _CN_SUB_RE.match(s)):
        return 2 if _CN_NUM_RE.match(s) else 3
    m = _DEC_NUM_RE.match(s)
    if m and len(s) <= 36:
        # Avoid matching "1.5米的水深..." purely numeric decimal measurements
        rest = m.group(2)
        if rest and not rest[0].isdigit():
            return min(6, 2 + m.group(1).count("."))
    return None


def parse_blocks(text: str) -> list[_Block]:
    lines = text.splitlines(keepends=True)
    blocks: list[_Block] = []
    offsets: list[int] = []
    pos = 0
    for ln in lines:
        offsets.append(pos)
        pos += len(ln)
    if not lines and text:
        lines, offsets = [text], [0]

    i, n = 0, len(lines)
    cur_start: int | None = None
    cur_end: int = 0

    def flush_text() -> None:
        nonlocal cur_start
        if cur_start is not None and cur_end > cur_start:
            raw = text[cur_start:cur_end]
            if raw.strip():
                # Trim leading/trailing blank padding while keeping exact slice
                s_trim = cur_start + (len(raw) - len(raw.lstrip()))
                e_trim = cur_end - (len(raw) - len(raw.rstrip()))
                blocks.append(_Block("text", s_trim, e_trim))
        cur_start = None

    while i < n:
        ln = lines[i]
        stripped = ln.strip()
        line_s, line_e = offsets[i], offsets[i] + len(ln)
        if not stripped:
            flush_text()
            i += 1
            continue

        fence = _FENCE_RE.match(ln)
        if fence:
            flush_text()
            marker = fence.group(1)
            j = i + 1
            while j < n:
                if lines[j].strip().startswith(marker):
                    j += 1
                    break
                j += 1
            end_pos = offsets[j - 1] + len(lines[j - 1])
            blocks.append(_Block("code", line_s, end_pos))
            i = j
            continue

        if "|" in ln and i + 1 < n and _TABLE_SEP_RE.match(lines[i + 1].strip()):
            flush_text()
            j = i + 2
            while j < n and lines[j].strip().startswith("|"):
                j += 1
            end_pos = offsets[j - 1] + len(lines[j - 1])
            blocks.append(_Block("table", line_s, end_pos))
            i = j
            continue

        lvl = heading_level(ln)
        if lvl is not None:
            flush_text()
            clean = ln.strip().lstrip("#").strip()
            blocks.append(_Block("heading", line_s, line_e, level=lvl, title=clean))
            i += 1
            continue

        if cur_start is None:
            cur_start = line_s
        cur_end = line_e
        i += 1

    flush_text()
    return blocks


def _sentence_snap(text: str, start: int, end: int, hard_end: int) -> int:
    """Find a cut offset in (start, hard_end] closest to end without cutting mid-sentence."""
    lo = start + max(20, (hard_end - start) // 2)
    best = hard_end
    for idx in range(hard_end, lo, -1):
        ch = text[idx - 1]
        if ch in _SENT_ENDS:
            return idx
    # Try whitespace boundary
    for idx in range(hard_end, lo, -1):
        if text[idx - 1] in (" ", "\t"):
            return idx
    return best


def _overlap_offset(text: str, start: int, end: int, overlap: int) -> int:
    """Compute next window start for overlap: align forward to a boundary near end-overlap."""
    target = max(start, end - overlap)
    for idx in range(target, end):
        if text[idx] in _SENT_ENDS or text[idx] in (" ", "\n"):
            # Skip the delimiter itself (except newline which acts as separator)
            return idx + 1 if text[idx] != "\n" else idx + 1
    return target


def _split_large_span(
    text: str,
    start: int,
    end: int,
    cfg: ChunkConfig,
) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    pos = start
    while pos < end:
        remaining = end - pos
        if remaining <= cfg.max_chars:
            spans.append((pos, end))
            break
        target = pos + cfg.max_chars
        cut = _sentence_snap(text, pos, target, target)
        if cut <= pos:
            cut = target
        spans.append((pos, cut))
        nxt = cut if cfg.overlap == 0 else _overlap_offset(text, pos, cut, cfg.overlap)
        if nxt <= pos:
            nxt = cut
        pos = nxt
    return spans


def chunk_document(text: str, *, config: ChunkConfig | None = None) -> list[TextChunk]:
    """Split ``text`` into chunks preserving headings and exact char offsets."""
    cfg = config or ChunkConfig()
    cleaned = text.replace("\r\n", "\n").replace("\r", "\n")
    if not cleaned.strip():
        return []
    blocks = parse_blocks(cleaned)
    raw_items: list[tuple[int, int, str, dict[str, Any]]] = []  # (s, e, breadcrumb, meta)
    stack: list[tuple[int, str]] = []

    def breadcrumb() -> str:
        return " › ".join(t for _, t in stack)

    cur_s: int | None = None
    cur_e: int = 0
    cur_bc: str = ""

    def flush_cur() -> None:
        nonlocal cur_s, cur_e
        if cur_s is not None and cur_e > cur_s:
            piece = cleaned[cur_s:cur_e]
            if piece.strip():
                s_trim = cur_s + (len(piece) - len(piece.lstrip()))
                e_trim = cur_e - (len(piece) - len(piece.rstrip()))
                if e_trim > s_trim:
                    raw_items.append((s_trim, e_trim, cur_bc, {}))
        cur_s = None

    for blk in blocks:
        if blk.kind == "heading":
            flush_cur()
            while stack and stack[-1][0] >= blk.level:
                stack.pop()
            stack.append((blk.level, blk.title))
            continue

        bc = breadcrumb()
        if blk.kind in ("code", "table") and blk.end - blk.start > cfg.max_chars:
            flush_cur()
            if blk.kind == "table":
                tbl_lines = cleaned[blk.start:blk.end].splitlines(keepends=True)
                hdr_count = 2 if len(tbl_lines) >= 2 else 1
                table_header = "".join(tbl_lines[:hdr_count]).strip()
                row_pos = blk.start + sum(len(l) for l in tbl_lines[:hdr_count])
                row_spans: list[tuple[int, int]] = []
                r_s: int | None = None
                r_e: int = row_pos
                off = row_pos
                for ln in tbl_lines[hdr_count:]:
                    ln_end = off + len(ln)
                    if r_s is None:
                        r_s = off
                    if r_s is not None and ln_end - r_s > cfg.max_chars and ln_end > r_e:
                        row_spans.append((r_s, r_e))
                        r_s = off
                    r_e = ln_end
                    off = ln_end
                if r_s is not None and r_e > r_s:
                    row_spans.append((r_s, r_e))
                # Merge adjacent row spans with overlap of 0 rows (table header already identifies schema)
                merged: list[tuple[int, int]] = []
                for s0, e0 in row_spans:
                    if merged and e0 - merged[-1][0] <= cfg.max_chars:
                        merged[-1] = (merged[-1][0], e0)
                    else:
                        merged.append((s0, e0))
                for s0, e0 in merged:
                    if cleaned[s0:e0].strip():
                        raw_items.append((s0, e0, bc, {"table_header": table_header}))
            else:
                # Oversized code block: split by line windows within exact offsets
                for s0, e0 in _split_large_span(cleaned, blk.start, blk.end, cfg):
                    raw_items.append((s0, e0, bc, {"kind": "code"}))
            continue

        span_len = blk.end - blk.start
        if span_len > cfg.max_chars:
            flush_cur()
            for s0, e0 in _split_large_span(cleaned, blk.start, blk.end, cfg):
                raw_items.append((s0, e0, bc, {"kind": blk.kind}))
            continue

        if cur_s is None:
            cur_s, cur_e, cur_bc = blk.start, blk.end, bc
        elif bc != cur_bc:
            flush_cur()
            cur_s, cur_e, cur_bc = blk.start, blk.end, bc
        elif blk.end - cur_s <= cfg.max_chars:
            cur_e = blk.end
        else:
            old_s, old_e = cur_s, cur_e
            flush_cur()
            nxt_s = old_s if cfg.overlap == 0 else _overlap_offset(cleaned, old_s, old_e, cfg.overlap)
            if nxt_s >= blk.end or blk.end - nxt_s > cfg.max_chars:
                nxt_s = blk.start
            cur_s, cur_e, cur_bc = nxt_s, blk.end, bc

    flush_cur()

    # Fold tiny tail fragments into the preceding chunk when within 1.25x budget
    merged_items: list[tuple[int, int, str, dict[str, Any]]] = []
    for item in raw_items:
        s0, e0, bc, meta = item
        if (
            merged_items
            and len(cleaned[s0:e0]) < cfg.min_chunk_chars
            and merged_items[-1][2] == bc
            and not meta.get("table_header")
            and e0 - merged_items[-1][0] <= int(cfg.max_chars * 1.25)
        ):
            ps, _pe, pbc, pmeta = merged_items[-1]
            merged_items[-1] = (ps, e0, pbc, pmeta)
        else:
            merged_items.append(item)

    return [
        TextChunk(
            index=i,
            text=cleaned[s:e],
            heading=bc,
            start_char=s,
            end_char=e,
            token_estimate=estimate_tokens(cleaned[s:e]),
            metadata=dict(meta),
        )
        for i, (s, e, bc, meta) in enumerate(merged_items)
    ]
