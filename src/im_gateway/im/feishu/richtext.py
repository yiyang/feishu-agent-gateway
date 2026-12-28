"""Feishu post rich-text AST builder, parser and Markdown <-> Post converter.

Feishu's ``post`` message format is a nested list of tag nodes grouped by
locale (``zh_cn`` / ``en_us``). Converting Markdown into valid post nodes keeps
formatting, links, mentions and inline code readable on all Feishu clients.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Node:
    tag: str
    text: str = ""
    href: str = ""
    style: list[str] = field(default_factory=list)
    user_id: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"tag": self.tag}
        if self.tag in ("text", "a", "code"):
            d["text"] = self.text
        elif self.tag == "at":
            d["user_id"] = self.user_id
        if self.tag == "a":
            d["href"] = self.href
        if self.style:
            d["style"] = self.style
        d.update(self.extra)
        return d


def text(s: str, style: list[str] | None = None) -> Node:
    return Node("text", text=s, style=style or [])


def link(label: str, href: str) -> Node:
    return Node("a", text=label, href=href)


def at(user_id: str) -> Node:
    return Node("at", user_id=user_id)


def br() -> Node:
    return Node("br")


class PostBuilder:
    """Builds a locale-scoped Feishu ``post`` payload."""

    def __init__(self, locale: str = "zh_cn", title: str = "") -> None:
        if locale not in ("zh_cn", "en_us", "ja_jp", "zh_hk", "zh_tw"):
            raise ValueError(f"unsupported post locale: {locale}")
        self.locale = locale
        self.title = title
        self.lines: list[list[Node]] = []

    def paragraph(self, nodes: list[Node] | str) -> PostBuilder:
        if isinstance(nodes, str):
            nodes = [text(nodes)]
        self.lines.append(nodes)
        return self

    def raw_line(self, nodes: list[Node]) -> PostBuilder:
        self.lines.append(nodes)
        return self

    def build(self) -> dict[str, Any]:
        content = [[n.to_dict() for n in line] for line in self.lines]
        body: dict[str, Any] = {"content": content}
        if self.title:
            body["title"] = self.title
        return {"post": {self.locale: body}}

    def to_json(self) -> str:
        return json.dumps(self.build(), ensure_ascii=False)


def post_plain_text(post_content: dict[str, Any], locale: str | None = None) -> str:
    """Extract readable plain text from a Feishu post payload.

    Accepts ``{'post': {'zh_cn': ...}}``, ``{'zh_cn': ...}`` or inner ``{'content': ...}``.
    """
    body_wrap = post_content.get("post", post_content)
    if "content" in body_wrap and isinstance(body_wrap.get("content"), list):
        body = body_wrap
    else:
        loc = locale or next(iter(body_wrap.keys()), "zh_cn")
        body = body_wrap.get(loc) or next(iter(body_wrap.values()), {})
    parts: list[str] = []
    if body.get("title"):
        parts.append(body["title"])
    for line in body.get("content", []):
        line_parts: list[str] = []
        for node in line:
            tag = node.get("tag")
            if tag in ("text", "a", "code"):
                line_parts.append(node.get("text", ""))
            elif tag == "at":
                line_parts.append("@" + (node.get("user_id") or "user"))
            elif tag == "img":
                line_parts.append("[图片]")
            elif tag == "media":
                line_parts.append("[视频]")
        parts.append("".join(line_parts))
    return "\n".join(parts).strip()


_MD_LINK = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)")
_MD_BOLD = re.compile(r"\*\*([^*]+)\*\*")
_MD_ITALIC = re.compile(r"(?<!\*)\*([^*]+)\*(?!\*)")
_MD_CODE = re.compile(r"`([^`]+)`")
_MD_MENTION = re.compile(r"@\((ou_[A-Za-z0-9]+)\)")
_FEISHU_MENTION = re.compile(r"<at user_id=\"([^\"]+)\">.*?</at>")


def inline_markdown_to_nodes(line: str) -> list[Node]:
    """Convert inline Markdown (bold/italic/code/link/mention) to post nodes."""
    # Normalize Feishu <at user_id="ou_xxx">name</at> syntax into @(ou_xxx)
    line = _FEISHU_MENTION.sub(lambda m: f"@({m.group(1)})", line)
    tokens: list[tuple[int, int, Node]] = []
    occupied: list[tuple[int, int]] = []

    def overlaps(s: int, e: int) -> bool:
        return any(s < e2 and e > s2 for s2, e2 in occupied)

    for m in _MD_CODE.finditer(line):
        tokens.append((m.start(), m.end(), Node("text", text=m.group(1))))
        occupied.append((m.start(), m.end()))
    for m in _MD_LINK.finditer(line):
        if not overlaps(m.start(), m.end()):
            tokens.append((m.start(), m.end(), link(m.group(1), m.group(2))))
            occupied.append((m.start(), m.end()))
    for m in _MD_MENTION.finditer(line):
        if not overlaps(m.start(), m.end()):
            tokens.append((m.start(), m.end(), at(m.group(1))))
            occupied.append((m.start(), m.end()))
    for m in _MD_BOLD.finditer(line):
        if not overlaps(m.start(), m.end()):
            tokens.append((m.start(), m.end(), text(m.group(1), ["bold"])))
            occupied.append((m.start(), m.end()))
    for m in _MD_ITALIC.finditer(line):
        if not overlaps(m.start(), m.end()):
            tokens.append((m.start(), m.end(), text(m.group(1), ["italic"])))
            occupied.append((m.start(), m.end()))

    tokens.sort(key=lambda t: t[0])
    nodes: list[Node] = []
    pos = 0
    for s, e, node in tokens:
        if s > pos:
            nodes.append(text(line[pos:s]))
        nodes.append(node)
        pos = e
    if pos < len(line):
        nodes.append(text(line[pos:]))
    return nodes


def markdown_to_post(markdown_text: str, *, title: str = "", locale: str = "zh_cn") -> dict[str, Any]:
    """Convert a subset of Markdown (headings, lists, quotes, code blocks, links) to post."""
    b = PostBuilder(locale=locale, title=title)
    in_code = False
    code_buf: list[str] = []
    for raw in markdown_text.splitlines():
        line = raw.rstrip()
        if line.strip().startswith("```"):
            if in_code:
                b.paragraph([Node("text", text="\n".join(code_buf))])
                code_buf = []
                in_code = False
            else:
                in_code = True
                code_buf = []
            continue
        if in_code:
            code_buf.append(raw)
            continue
        if not line.strip():
            continue
        if line.startswith("#"):
            heading = line.lstrip("#").strip()
            b.paragraph([Node("text", text=heading, style=["bold"])])
        elif line.startswith(">"):
            b.paragraph(inline_markdown_to_nodes(line[1:].strip()))
        elif re.match(r"^[-*]\s+", line):
            b.paragraph(inline_markdown_to_nodes("• " + re.sub(r"^[-*]\s+", "", line)))
        else:
            b.paragraph(inline_markdown_to_nodes(line))
    if in_code and code_buf:
        b.paragraph([Node("text", text="\n".join(code_buf))])
    return b.build()


def markdown_to_post_safe(markdown_text: str, *, title: str = "") -> dict[str, Any]:
    """Clean helper returning Feishu post body (without outer 'post' wrapper)."""
    full = markdown_to_post(markdown_text, title=title)
    return full["post"]["zh_cn"]
