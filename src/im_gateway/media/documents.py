"""Safe text extraction for office documents, PDFs, text, code, CSV and HTML.

Security properties built in rather than bolted on:
  * OOXML (docx/xlsx/pptx) archives are checked for member count, aggregate
    uncompressed size, compression-ratio bombs, encryption flags and zip-slip
    member names BEFORE any member is decompressed.
  * Individual XML members are read through bounded streams (never trusting
    central-directory sizes blindly) and reject ``<!DOCTYPE`` / ``<!ENTITY``
    declarations to eliminate entity-expansion / XXE surface.
  * PDF extraction prefers ``pypdf`` (installed by default) with a bounded
    pure-Python Flate/text-operator fallback if pypdf is unavailable.
  * Encrypted office/PDF files raise :class:`EncryptedDocumentError` with an
    actionable message instead of returning garbage.
"""

from __future__ import annotations

import binascii
import csv
import io
import json
import posixpath
import re
import zipfile
import zlib
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from xml.etree import ElementTree as ET

from im_gateway.observability.logging import get_logger

logger = get_logger("media.documents")

NS_W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
NS_S = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
NS_R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
NS_PR = "http://schemas.openxmlformats.org/package/2006/relationships"
NS_A = "http://schemas.openxmlformats.org/drawingml/2006/main"

CODE_EXTENSIONS: dict[str, str] = {
    ".py": "python", ".pyi": "python", ".js": "javascript", ".mjs": "javascript",
    ".ts": "typescript", ".tsx": "tsx", ".jsx": "jsx", ".go": "go", ".rs": "rust",
    ".java": "java", ".kt": "kotlin", ".c": "c", ".h": "c", ".cpp": "cpp",
    ".cc": "cpp", ".hpp": "cpp", ".cs": "csharp", ".rb": "ruby", ".php": "php",
    ".sh": "bash", ".bash": "bash", ".zsh": "zsh", ".sql": "sql", ".yaml": "yaml",
    ".yml": "yaml", ".toml": "toml", ".ini": "ini", ".cfg": "ini", ".conf": "conf",
    ".xml": "xml", ".vue": "vue", ".html": "html", ".css": "css", ".scss": "scss",
    ".dockerfile": "dockerfile", ".makefile": "makefile", ".lua": "lua", ".r": "r",
}

TEXT_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".log", ".text", ".rst", ".adoc", ".srt", ".vtt",
} | set(CODE_EXTENSIONS)

HTML_EXTENSIONS = {".html", ".htm"}
CSV_EXTENSIONS = {".csv", ".tsv"}


class DocumentExtractError(RuntimeError):
    """Base error for document extraction failures."""


class UnsupportedDocumentError(DocumentExtractError):
    """Binary or otherwise unsupported payload that has no text representation."""


class UnsafeArchiveError(DocumentExtractError):
    """Archive exceeds safety limits (bomb, too many members, traversal, etc.)."""


class EncryptedDocumentError(DocumentExtractError):
    """Document is password-protected or encrypted."""


@dataclass(frozen=True)
class DocumentLimits:
    max_file_bytes: int = 50 * 1024 * 1024
    max_extract_chars: int = 500_000
    max_archive_members: int = 5_000
    max_uncompressed_bytes: int = 256 * 1024 * 1024
    max_compression_ratio: float = 120.0
    max_xml_bytes: int = 64 * 1024 * 1024
    max_xlsx_sheets: int = 50
    max_xlsx_rows_per_sheet: int = 5_000
    max_xlsx_cols: int = 200
    max_xlsx_cell_chars: int = 2_000
    max_docx_table_rows: int = 5_000
    max_pdf_pages: int = 200
    max_pptx_slides: int = 200
    max_csv_rows_preview: int = 0  # metadata only; extraction truncation governed by max_extract_chars


@dataclass
class ExtractedDocument:
    text: str
    kind: str  # pdf / docx / xlsx / pptx / text / code / html / csv / json
    mime: str
    char_count: int
    truncated: bool = False
    unit_count: int = 0  # pages / sheets / slides / rows / lines
    unit_label: str = ""  # pages / sheets / slides / rows / lines
    encoding: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


def window_text(text: str, max_chars: int, *, head_ratio: float = 0.7) -> tuple[str, bool]:
    """Return head+tail windowed text bounded by ``max_chars``.

    Keeping both the beginning (title/abstract/headers) and end (conclusions/
    latest log lines) of a document is far more useful than head-only cuts.
    """
    if max_chars <= 0 or len(text) <= max_chars:
        return text, False
    marker = "\n\n...[中间内容已省略，完整文本可通过本地提取文件读取]...\n\n"
    budget = max(0, max_chars - len(marker))
    if budget < 200:
        return text[:max_chars], True
    head = int(budget * head_ratio)
    tail = budget - head
    return text[:head] + marker + text[-tail:], True


# ---------------------------------------------------------------------------
# Safe OOXML zip helpers
# ---------------------------------------------------------------------------

def _open_checked_zip(data: bytes, limits: DocumentLimits) -> zipfile.ZipFile:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise DocumentExtractError("文件扩展名指示为 Office 文档，但不是有效的 ZIP/OOXML 包") from exc

    infos = zf.infolist()
    if len(infos) > limits.max_archive_members:
        zf.close()
        raise UnsafeArchiveError(f"压缩包内文件数量 {len(infos)} 超过上限 {limits.max_archive_members}")
    total_uncompressed = 0
    total_compressed = 0
    for info in infos:
        name = info.filename
        parts = name.replace("\\", "/").split("/")
        if name.startswith(("/", "\\")) or ".." in parts or re.match(r"^[A-Za-z]:", name):
            zf.close()
            raise UnsafeArchiveError(f"压缩包包含非法路径成员：{name[:80]}")
        if info.flag_bits & 0x1:
            zf.close()
            raise EncryptedDocumentError("Office 文档已加密（密码保护），请先解除密码后重新发送")
        total_uncompressed += max(0, info.file_size)
        if info.file_size > 0:
            total_compressed += max(1, info.compress_size)
    if total_uncompressed > limits.max_uncompressed_bytes:
        zf.close()
        raise UnsafeArchiveError(
            f"解压后体积 {total_uncompressed // (1024 * 1024)}MB 超过安全上限 "
            f"{limits.max_uncompressed_bytes // (1024 * 1024)}MB"
        )
    # Only apply ratio heuristic above 8MB uncompressed so tiny XMLs don't false-positive.
    if total_uncompressed >= 8 * 1024 * 1024:
        ratio = total_uncompressed / max(1, total_compressed)
        if ratio > limits.max_compression_ratio:
            zf.close()
            raise UnsafeArchiveError(f"压缩比 {ratio:.0f}:1 异常，疑似压缩炸弹，已拒绝解析")
    return zf


def _read_zip_member(zf: zipfile.ZipFile, member: str, limits: DocumentLimits) -> bytes:
    try:
        info = zf.getinfo(member)
    except KeyError as exc:
        raise DocumentExtractError(f"Office 文档缺少必要组成部分：{member}") from exc
    if info.file_size > limits.max_xml_bytes:
        raise UnsafeArchiveError(f"XML 部件 {member} 体积过大（{info.file_size} 字节）")
    with zf.open(info) as fh:
        raw = fh.read(limits.max_xml_bytes + 1)
    if len(raw) > limits.max_xml_bytes:
        raise UnsafeArchiveError(f"XML 部件 {member} 解压后超过字节上限")
    head = raw[:65536].upper()
    if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
        raise UnsafeArchiveError(f"XML 部件 {member} 含 DTD/ENTITY 声明（XXE 风险），已拒绝")
    return raw


def _xml_root(zf: zipfile.ZipFile, member: str, limits: DocumentLimits) -> ET.Element:
    raw = _read_zip_member(zf, member, limits)
    try:
        return ET.fromstring(raw)
    except ET.ParseError as exc:
        raise DocumentExtractError(f"XML 部件 {member} 格式损坏：{exc}") from exc


def _normalize_xlsx_target(target: str) -> str:
    t = target.replace("\\", "/").lstrip("/")
    if not t.startswith("xl/"):
        t = posixpath.normpath(posixpath.join("xl", t))
    else:
        t = posixpath.normpath(t)
    if t.startswith("..") or not t.startswith("xl/"):
        raise UnsafeArchiveError(f"非法的工作表相对路径：{target}")
    return t


# ---------------------------------------------------------------------------
# DOCX
# ---------------------------------------------------------------------------

_W_HEADING_MAP = {
    "heading1": "# ", "heading 1": "# ", "标题 1": "# ", "标题1": "# ", "title": "# ",
    "heading2": "## ", "heading 2": "## ", "标题 2": "## ", "标题2": "## ",
    "heading3": "### ", "heading 3": "### ", "标题 3": "### ", "标题3": "### ",
    "heading4": "#### ", "heading 4": "#### ", "标题 4": "#### ", "标题4": "#### ",
}


def _docx_paragraph_text(p: ET.Element) -> str:
    out: list[str] = []
    for el in p.iter():
        tag = el.tag
        if tag == f"{{{NS_W}}}t":
            out.append(el.text or "")
        elif tag == f"{{{NS_W}}}tab":
            out.append("\t")
        elif tag in (f"{{{NS_W}}}br", f"{{{NS_W}}}cr"):
            out.append("\n")
    return "".join(out)


def _extract_docx(zf: zipfile.ZipFile, limits: DocumentLimits) -> tuple[str, dict[str, Any]]:
    root = _xml_root(zf, "word/document.xml", limits)
    body = root.find(f"{{{NS_W}}}body")
    if body is None:
        raise DocumentExtractError("DOCX 文档缺少 w:body 主体内容")

    lines: list[str] = []
    table_count = 0
    for child in body:
        tag = child.tag
        if tag == f"{{{NS_W}}}p":
            text = _docx_paragraph_text(child).strip()
            if not text:
                continue
            pstyle_el = child.find(f"{{{NS_W}}}pPr/{{{NS_W}}}pStyle")
            style = (pstyle_el.get(f"{{{NS_W}}}val", "") if pstyle_el is not None else "") or ""
            prefix = _W_HEADING_MAP.get(style.lower(), _W_HEADING_MAP.get(style, ""))
            num_pr = child.find(f"{{{NS_W}}}pPr/{{{NS_W}}}numPr")
            if num_pr is not None and not prefix:
                prefix = "- "
            lines.append(prefix + text)
        elif tag == f"{{{NS_W}}}tbl":
            table_count += 1
            rows: list[str] = []
            for r_idx, tr in enumerate(child.findall(f"{{{NS_W}}}tr")):
                if r_idx >= limits.max_docx_table_rows:
                    rows.append(f"| ...（表格行数超过 {limits.max_docx_table_rows} 已截断）... |")
                    break
                cells: list[str] = []
                for tc in tr.findall(f"{{{NS_W}}}tc"):
                    parts = [
                        _docx_paragraph_text(p).strip()
                        for p in tc.findall(f".//{{{NS_W}}}p")
                    ]
                    cell = " / ".join(x for x in parts if x).replace("|", "/")
                    cells.append(cell)
                if cells:
                    rows.append("| " + " | ".join(cells) + " |")
                    if r_idx == 0:
                        rows.append("| " + " | ".join(["---"] * len(cells)) + " |")
            if rows:
                lines.append("\n".join(rows))
    text = "\n\n".join(lines)
    return text, {"tables": table_count, "paragraphs": len(lines)}


# ---------------------------------------------------------------------------
# XLSX
# ---------------------------------------------------------------------------

_CELL_REF_RE = re.compile(r"^([A-Z]+)")


def _col_index_from_ref(ref: str) -> int | None:
    m = _CELL_REF_RE.match(ref or "")
    if not m:
        return None
    col = 0
    for ch in m.group(1):
        col = col * 26 + (ord(ch) - 64)
    return col - 1


def _shared_strings(zf: zipfile.ZipFile, names: set[str], limits: DocumentLimits) -> list[str]:
    if "xl/sharedStrings.xml" not in names:
        return []
    root = _xml_root(zf, "xl/sharedStrings.xml", limits)
    strings: list[str] = []
    for si in root.findall(f"{{{NS_S}}}si"):
        txt = "".join(t.text or "" for t in si.iter(f"{{{NS_S}}}t"))
        strings.append(txt[: limits.max_xlsx_cell_chars])
    return strings


def _sheet_cell_value(c: ET.Element, shared: list[str], limits: DocumentLimits) -> str:
    ctype = c.get("t", "")
    v = c.find(f"{{{NS_S}}}v")
    v_text = (v.text or "") if v is not None else ""
    if ctype == "s":
        try:
            idx = int(v_text)
            if 0 <= idx < len(shared):
                return shared[idx]
        except ValueError:
            pass
        return ""
    if ctype == "inlineStr":
        return "".join(t.text or "" for t in c.iter(f"{{{NS_S}}}t"))[: limits.max_xlsx_cell_chars]
    if ctype == "b":
        return "TRUE" if v_text.strip() == "1" else "FALSE"
    if v_text:
        return v_text[: limits.max_xlsx_cell_chars]
    f = c.find(f"{{{NS_S}}}f")
    if f is not None and f.text:
        return ("=" + f.text)[: limits.max_xlsx_cell_chars]
    return ""


def _extract_xlsx(zf: zipfile.ZipFile, limits: DocumentLimits) -> tuple[str, dict[str, Any]]:
    names = {i.filename for i in zf.infolist() if not i.is_dir()}
    wb = _xml_root(zf, "xl/workbook.xml", limits)
    rels: dict[str, str] = {}
    if "xl/_rels/workbook.xml.rels" in names:
        rel_root = _xml_root(zf, "xl/_rels/workbook.xml.rels", limits)
        for rel in rel_root.findall(f"{{{NS_PR}}}Relationship"):
            rid = rel.get("Id", "")
            tgt = rel.get("Target", "")
            if rid and tgt and rel.get("TargetMode") != "External":
                try:
                    rels[rid] = _normalize_xlsx_target(tgt)
                except UnsafeArchiveError:
                    continue

    shared = _shared_strings(zf, names, limits)
    sheets_meta = wb.findall(f"{{{NS_S}}}sheets/{{{NS_S}}}sheet")
    if not sheets_meta:
        # Fallback: enumerate xl/worksheets/sheet*.xml directly
        fallback_files = sorted(n for n in names if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n))
        sheets_meta = []
        for i, path in enumerate(fallback_files, 1):
            sheets_meta.append(ET.Element(f"{{{NS_S}}}sheet", {"name": f"Sheet{i}"}))
            rels[f"fallback-{i}"] = path

    sections: list[str] = []
    sheet_summaries: list[dict[str, Any]] = []
    shown = 0
    for idx, sh in enumerate(sheets_meta):
        if shown >= limits.max_xlsx_sheets:
            sections.append(f"[其余 {len(sheets_meta) - shown} 个工作表因数量上限未展开]")
            break
        name = sh.get("name") or f"Sheet{idx + 1}"
        rid = sh.get(f"{{{NS_R}}}id") or f"fallback-{idx + 1}"
        target = rels.get(rid, "")
        if not target or target not in names:
            # Fallback by sheet order if rel missing
            alt = f"xl/worksheets/sheet{idx + 1}.xml"
            target = alt if alt in names else ""
        if not target:
            continue
        root = _xml_root(zf, target, limits)
        all_rows = root.findall(f"{{{NS_S}}}sheetData/{{{NS_S}}}row")
        total_rows = len(all_rows)
        tsv_lines: list[str] = []
        kept = 0
        for row in all_rows[: limits.max_xlsx_rows_per_sheet]:
            cells_out: dict[int, str] = {}
            next_col = 0
            max_col_seen = -1
            for c in row.findall(f"{{{NS_S}}}c"):
                col_idx = _col_index_from_ref(c.get("r", ""))
                if col_idx is None:
                    col_idx = next_col
                next_col = col_idx + 1
                if col_idx >= limits.max_xlsx_cols:
                    continue
                val = _sheet_cell_value(c, shared, limits).replace("\t", " ").replace("\r", " ").replace("\n", " ")
                cells_out[col_idx] = val
                if val:
                    max_col_seen = max(max_col_seen, col_idx)
            if max_col_seen < 0:
                continue
            tsv_lines.append("\t".join(cells_out.get(i, "") for i in range(max_col_seen + 1)))
            kept += 1
        truncated_note = ""
        if total_rows > limits.max_xlsx_rows_per_sheet:
            truncated_note = f"\n[该工作表共 {total_rows} 行，仅展开前 {limits.max_xlsx_rows_per_sheet} 行]"
        header = f"## 工作表: {name}（共 {total_rows} 行）"
        sections.append(header + ("\n" + "\n".join(tsv_lines) if tsv_lines else "\n（空表）") + truncated_note)
        sheet_summaries.append({"name": name, "rows": total_rows, "kept_rows": kept})
        shown += 1

    return "\n\n".join(sections), {
        "sheet_count": len(sheets_meta),
        "sheets_shown": shown,
        "sheets": sheet_summaries,
        "shared_strings": len(shared),
    }


# ---------------------------------------------------------------------------
# PPTX
# ---------------------------------------------------------------------------

_SLIDE_RE = re.compile(r"^ppt/slides/slide(\d+)\.xml$")


def _extract_pptx(zf: zipfile.ZipFile, limits: DocumentLimits) -> tuple[str, dict[str, Any]]:
    slide_paths = sorted(
        (n for n in (i.filename for i in zf.infolist()) if _SLIDE_RE.match(n)),
        key=lambda n: int(_SLIDE_RE.match(n).group(1)),  # type: ignore[union-attr]
    )
    sections: list[str] = []
    non_empty = 0
    for idx, path in enumerate(slide_paths[: limits.max_pptx_slides], 1):
        root = _xml_root(zf, path, limits)
        paras: list[str] = []
        for p in root.iter(f"{{{NS_A}}}p"):
            t = "".join(el.text or "" for el in p.iter(f"{{{NS_A}}}t")).strip()
            if t:
                paras.append(t)
        if paras:
            non_empty += 1
        body = "\n".join(paras) if paras else "（本页无可提取文本，可能为纯图片幻灯片）"
        sections.append(f"## 幻灯片 {idx}\n{body}")
    if len(slide_paths) > limits.max_pptx_slides:
        sections.append(f"[其余 {len(slide_paths) - limits.max_pptx_slides} 页幻灯片未展开]")
    return "\n\n".join(sections), {
        "slide_count": len(slide_paths),
        "non_empty_slides": non_empty,
    }


# ---------------------------------------------------------------------------
# PDF (pypdf primary + bounded pure-Python fallback)
# ---------------------------------------------------------------------------

_PDF_STREAM_RE = re.compile(rb"stream[\r\n]+(.*?)endstream", re.S)
_PDF_TEXT_BLOCK_RE = re.compile(r"BT(.*?)ET", re.S)
_PDF_LITERAL_RE = re.compile(r"\((?:\\.|[^()\\])*\)")
_PDF_HEX_RE = re.compile(r"<([0-9A-Fa-f\s]+)>")


def _pdf_unescape_literal(lit: str) -> str:
    body = lit[1:-1]
    out = bytearray()
    i = 0
    while i < len(body):
        ch = body[i]
        if ch != "\\":
            out.extend(ch.encode("latin-1", errors="ignore"))
            i += 1
            continue
        i += 1
        if i >= len(body):
            break
        nxt = body[i]
        mapping = {"n": 10, "r": 13, "t": 9, "b": 8, "f": 12, "(": 40, ")": 41, "\\": 92}
        if nxt in mapping:
            out.append(mapping[nxt])
            i += 1
        elif nxt in "\n\r":
            # Line continuation
            i += 1
        elif nxt in "01234567":
            oct_digits = nxt
            i += 1
            for _ in range(2):
                if i < len(body) and body[i] in "01234567":
                    oct_digits += body[i]
                    i += 1
                else:
                    break
            out.append(int(oct_digits, 8) & 0xFF)
        else:
            out.extend(nxt.encode("latin-1", errors="ignore"))
            i += 1
    raw = bytes(out)
    try:
        if raw.startswith((b"\xfe\xff", b"\xff\xfe")):
            return raw.decode("utf-16", errors="replace")
    except UnicodeDecodeError:
        pass
    return raw.decode("latin-1", errors="replace")


def _fallback_pdf_text(data: bytes, limits: DocumentLimits) -> str:
    """Best-effort extraction of simple PDF text streams without pypdf."""
    import base64

    def _inflate(raw: bytes) -> list[bytes]:
        out = [raw]
        candidates = [raw.strip()]
        stripped = raw.strip()
        if stripped.endswith(b"~>") or b"~" not in stripped[:64]:
            try:
                a85 = base64.a85decode(stripped, adobe=stripped.endswith(b"~>"), ignorechars=b" \t\r\n\v\f")
                candidates.append(a85)
            except (ValueError, binascii.Error):
                pass
        for cand in candidates:
            try:
                d = zlib.decompressobj()
                dec = d.decompress(cand, limits.max_xml_bytes + 1)
                out.append(dec[: limits.max_xml_bytes])
            except zlib.error:
                continue
        return out

    texts: list[str] = []
    raw_streams: list[bytes] = []
    budget_bytes = 0
    for m in _PDF_STREAM_RE.finditer(data):
        raw = m.group(1)
        if not raw.strip() or len(raw) > limits.max_xml_bytes:
            continue
        for decoded in _inflate(raw):
            raw_streams.append(decoded)
            budget_bytes += len(decoded)
        if budget_bytes > limits.max_uncompressed_bytes:
            break

    for blob in raw_streams:
        try:
            content = blob.decode("latin-1")
        except UnicodeDecodeError:
            continue
        for tb in _PDF_TEXT_BLOCK_RE.finditer(content):
            body = tb.group(1)
            parts: list[str] = []
            for lm in _PDF_LITERAL_RE.finditer(body):
                parts.append(_pdf_unescape_literal(lm.group(0)))
            if not parts:
                for hm in _PDF_HEX_RE.finditer(body):
                    hx = re.sub(r"\s+", "", hm.group(1))
                    if len(hx) % 2 == 1:
                        hx += "0"
                    try:
                        raw = bytes.fromhex(hx)
                        parts.append(raw.decode("utf-16-be" if raw.startswith(b"\xfe\xff") else "latin-1", errors="replace"))
                    except ValueError:
                        continue
            line = "".join(parts).strip()
            if line:
                texts.append(line)
        if sum(len(t) for t in texts) > limits.max_extract_chars:
            break
    return "\n".join(texts)


def _extract_pdf(data: bytes, limits: DocumentLimits) -> tuple[str, dict[str, Any], int]:
    """Return (text, metadata, page_count)."""
    try:
        from pypdf import PdfReader
    except ImportError:
        PdfReader = None  # type: ignore[assignment]

    if PdfReader is not None:
        try:
            reader = PdfReader(io.BytesIO(data))
        except Exception as exc:
            raise DocumentExtractError(f"PDF 文件损坏或无法解析：{exc}") from exc
        if reader.is_encrypted:
            unlocked = False
            try:
                unlocked = bool(reader.decrypt(""))
            except Exception:
                unlocked = False
            if not unlocked:
                raise EncryptedDocumentError("PDF 已加密（需要打开密码），请先解密后重新发送")
        pages = reader.pages
        total_pages = len(pages)
        chunks: list[str] = []
        empty_pages = 0
        for i in range(min(total_pages, limits.max_pdf_pages)):
            try:
                t = pages[i].extract_text() or ""
            except Exception as exc:
                logger.warning("pdf_page_extract_failed", extra={"page": i + 1, "error": str(exc)})
                t = ""
            t = t.strip()
            if not t:
                empty_pages += 1
            chunks.append(f"--- 第 {i + 1} 页 ---\n{t}" if t else f"--- 第 {i + 1} 页（无文本层，可能是扫描图片页）---")
        text = "\n\n".join(chunks)
        meta: dict[str, Any] = {"page_count": total_pages, "pages_extracted": min(total_pages, limits.max_pdf_pages), "empty_pages": empty_pages, "engine": "pypdf"}
        return text, meta, total_pages

    fallback = _fallback_pdf_text(data, limits)
    meta_fb: dict[str, Any] = {"engine": "pure-python-fallback"}
    return fallback, meta_fb, 0


# ---------------------------------------------------------------------------
# Text / HTML / CSV / JSON decoding
# ---------------------------------------------------------------------------

def decode_text_bytes(data: bytes) -> tuple[str, str]:
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig"), "utf-8-sig"
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return data.decode("utf-32"), "utf-32"
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16"), "utf-16"
    # Binary NUL guard (UTF-16 without BOM has NULs in ASCII positions; check utf-8 first)
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        pass
    sample = data[:8192]
    if b"\x00" in sample and sample.count(b"\x00") / max(1, len(sample)) > 0.05:
        raise UnsupportedDocumentError("文件为不支持的二进制格式（非文本编码）")
    try:
        return data.decode("gb18030"), "gb18030"
    except UnicodeDecodeError:
        pass
    return data.decode("utf-8", errors="replace"), "utf-8-replace"


_BLOCK_HTML_TAGS = {
    "p", "div", "br", "li", "ul", "ol", "h1", "h2", "h3", "h4", "h5", "h6",
    "tr", "table", "section", "article", "header", "footer", "blockquote", "pre",
}


class _HTMLTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in ("script", "style", "noscript", "svg", "template", "head"):
            self._skip_depth += 1
        elif tag in _BLOCK_HTML_TAGS:
            self._parts.append("\n- " if tag == "li" else "\n")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in ("script", "style", "noscript", "svg", "template", "head"):
            self._skip_depth = max(0, self._skip_depth - 1)
        elif tag in _BLOCK_HTML_TAGS:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data.strip():
            self._parts.append(re.sub(r"\s+", " ", data))

    def get_text(self) -> str:
        raw = "".join(self._parts)
        lines = [ln.strip() for ln in raw.splitlines()]
        compact: list[str] = []
        for ln in lines:
            if ln:
                compact.append(ln)
            elif compact and compact[-1] != "":
                compact.append("")
        return "\n".join(compact).strip()


def _extract_html(data: bytes) -> tuple[str, str]:
    decoded, enc = decode_text_bytes(data)
    parser = _HTMLTextExtractor()
    parser.feed(decoded)
    parser.close()
    return parser.get_text(), enc


def _csv_stats(text: str, delimiter: str) -> tuple[int, int, list[str]]:
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    rows = 0
    max_cols = 0
    header: list[str] = []
    for row in reader:
        if not row or all(not c.strip() for c in row):
            continue
        if rows == 0:
            header = [c.strip()[:60] for c in row[:30]]
        rows += 1
        max_cols = max(max_cols, len(row))
        if rows >= 100_000:
            break
    return rows, max_cols, header


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def extract_document(
    data: bytes,
    filename: str,
    *,
    mime: str = "",
    limits: DocumentLimits | None = None,
) -> ExtractedDocument:
    """Extract readable text and structured metadata from a document payload."""
    limits = limits or DocumentLimits()
    if not data:
        raise DocumentExtractError("收到空文件（0 字节）")
    if len(data) > limits.max_file_bytes:
        raise DocumentExtractError(f"文件大小 {len(data)} 字节超过上限 {limits.max_file_bytes} 字节")

    name = (filename or "file").strip()
    lower = name.lower()
    # Strip compression suffixes like report.pdf.gz? Do NOT decompress nested gzip silently.
    ext = ("." + lower.rsplit(".", 1)[1]) if "." in lower and len(lower.rsplit(".", 1)[1]) <= 12 else ""

    is_zip_magic = data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
    is_pdf_magic = data.startswith(b"%PDF-")
    detected_mime = mime or ""

    kind = "text"
    unit_label = ""
    unit_count = 0
    meta: dict[str, Any] = {}
    encoding = ""

    if is_zip_magic or ext in (".docx", ".xlsx", ".pptx"):
        # Peek at zip structure to identify OOXML family reliably even without extension.
        zf = _open_checked_zip(data, limits)
        try:
            names = {i.filename for i in zf.infolist() if not i.is_dir()}
            family = ""
            if "word/document.xml" in names or ext == ".docx":
                family = "docx"
            elif "xl/workbook.xml" in names or ext == ".xlsx":
                family = "xlsx"
            elif any(_SLIDE_RE.match(n) for n in names) or ext == ".pptx":
                family = "pptx"
            if not family:
                raise UnsupportedDocumentError("ZIP 压缩包内不是可识别的 Office 文档（不支持直接展开 zip/rar 压缩包）")
            if family == "docx":
                text, meta = _extract_docx(zf, limits)
                kind = "docx"
                unit_count = meta.get("paragraphs", 0)
                unit_label = "段落"
                mime_out = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            elif family == "xlsx":
                text, meta = _extract_xlsx(zf, limits)
                kind = "xlsx"
                unit_count = meta.get("sheet_count", 0)
                unit_label = "工作表"
                mime_out = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            else:
                text, meta = _extract_pptx(zf, limits)
                kind = "pptx"
                unit_count = meta.get("slide_count", 0)
                unit_label = "幻灯片"
                mime_out = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        finally:
            zf.close()
        detected_mime = detected_mime if detected_mime.startswith("application/vnd") else mime_out
    elif is_pdf_magic or ext == ".pdf" or mime == "application/pdf":
        text, meta, page_count = _extract_pdf(data, limits)
        kind = "pdf"
        unit_count = page_count or meta.get("pages_extracted", 0)
        unit_label = "页"
        detected_mime = "application/pdf"
        if not text.strip() or all("无文本层" in ln for ln in text.splitlines() if ln.startswith("---")):
            # Keep page markers out if there's no actual content and note scanned PDF
            non_marker = "\n".join(ln for ln in text.splitlines() if not ln.startswith("--- 第")).strip()
            if not non_marker:
                text = "（该 PDF 未提取到文本层，可能为纯扫描图片 PDF；可将关键页面截图发送以查看内容）"
                meta["scanned_only"] = True
    elif ext in HTML_EXTENSIONS or mime == "text/html":
        text, encoding = _extract_html(data)
        kind = "html"
        unit_count = len(text.splitlines())
        unit_label = "行"
        detected_mime = "text/html"
    elif ext in CSV_EXTENSIONS or mime in ("text/csv", "text/tab-separated-values"):
        text, encoding = decode_text_bytes(data)
        delim = "\t" if ext == ".tsv" or mime == "text/tab-separated-values" else ","
        rows, cols, header = _csv_stats(text, delim)
        kind = "csv"
        unit_count = rows
        unit_label = "行(含表头)"
        meta = {"columns": cols, "header": header, "delimiter": "tab" if delim == "\t" else "comma"}
        detected_mime = "text/csv" if delim == "," else "text/tab-separated-values"
    elif ext == ".json" or mime == "application/json":
        text, encoding = decode_text_bytes(data)
        kind = "json"
        try:
            parsed = json.loads(text)
            meta["json_type"] = type(parsed).__name__
            if isinstance(parsed, (dict, list)):
                meta["top_level_items"] = len(parsed)
        except json.JSONDecodeError:
            meta["json_valid"] = False
        unit_count = len(text.splitlines())
        unit_label = "行"
    elif ext in CODE_EXTENSIONS:
        text, encoding = decode_text_bytes(data)
        kind = "code"
        meta["language"] = CODE_EXTENSIONS[ext]
        unit_count = len(text.splitlines())
        unit_label = "行"
    elif ext in TEXT_EXTENSIONS or mime.startswith("text/") or not ext:
        text, encoding = decode_text_bytes(data)
        kind = "text"
        unit_count = len(text.splitlines())
        unit_label = "行"
    else:
        # Last resort: try decoding as text if it looks like text bytes (e.g. .dat logs)
        try:
            text, encoding = decode_text_bytes(data)
        except UnsupportedDocumentError as exc:
            raise UnsupportedDocumentError(f"暂不支持解析 .{ext.lstrip('.')} 类型文件（{name}）") from exc
        if len(text.strip()) < 4:
            raise UnsupportedDocumentError(f"文件内容无法识别为可读文本或支持的文档格式（{name}）")
        kind = "text"
        unit_count = len(text.splitlines())
        unit_label = "行"

    raw_char_count = len(text)
    final_text, truncated = window_text(text, limits.max_extract_chars)
    return ExtractedDocument(
        text=final_text,
        kind=kind,
        mime=detected_mime or mime or "application/octet-stream",
        char_count=raw_char_count,
        truncated=truncated,
        unit_count=unit_count,
        unit_label=unit_label,
        encoding=encoding,
        metadata=meta,
    )
