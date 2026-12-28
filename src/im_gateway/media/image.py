"""Pure-Python image header dimension parser and optional Pillow helpers."""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ImageInfo:
    width: int
    height: int
    format: str
    animated: bool = False


def parse_image_dimensions(data: bytes) -> ImageInfo:
    """Read width/height directly from PNG, GIF, JPEG or WebP headers (no PIL needed)."""
    if len(data) < 16:
        raise ValueError("image data too short")
    # PNG
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        if data[12:16] != b"IHDR":
            raise ValueError("PNG missing IHDR chunk")
        w, h = struct.unpack(">II", data[16:24])
        return ImageInfo(w, h, "PNG")
    # GIF
    if data[:6] in (b"GIF87a", b"GIF89a"):
        w, h = struct.unpack("<HH", data[6:10])
        return ImageInfo(w, h, "GIF", animated=data[:6] == b"GIF89a")
    # JPEG: scan markers for SOFn
    if data.startswith(b"\xff\xd8\xff"):
        pos = 2
        sof_markers = set(range(0xC0, 0xD0)) - {0xC4, 0xC8, 0xCC}
        while pos + 9 < len(data):
            if data[pos] != 0xFF:
                pos += 1
                continue
            marker = data[pos + 1]
            if marker == 0xFF:  # padding
                pos += 1
                continue
            if marker == 0xD8 or marker == 0xD9:
                pos += 2
                continue
            if pos + 4 > len(data):
                break
            seg_len = struct.unpack(">H", data[pos + 2 : pos + 4])[0]
            if marker in sof_markers:
                h, w = struct.unpack(">HH", data[pos + 5 : pos + 9])
                return ImageInfo(w, h, "JPEG")
            pos += 2 + seg_len
        raise ValueError("JPEG SOF marker not found")
    # WebP (VP8/VP8L/VP8X)
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP" and len(data) >= 30:
        chunk = data[12:16]
        if chunk == b"VP8X":
            w = int.from_bytes(data[24:27], "little") + 1
            h = int.from_bytes(data[27:30], "little") + 1
            return ImageInfo(w, h, "WEBP", animated=True)
        if chunk == b"VP8 ":
            w = struct.unpack("<H", data[26:28])[0] & 0x3FFF
            h = struct.unpack("<H", data[28:30])[0] & 0x3FFF
            return ImageInfo(w, h, "WEBP")
        if chunk == b"VP8L":
            bits = struct.unpack("<I", data[21:25])[0]
            w = (bits & 0x3FFF) + 1
            h = ((bits >> 14) & 0x3FFF) + 1
            return ImageInfo(w, h, "WEBP")
    raise ValueError("unsupported or unrecognized image format")


def make_thumbnail(data: bytes, *, max_size: tuple[int, int] = (512, 512), fmt: str = "JPEG") -> bytes:
    """Create a thumbnail using Pillow when available."""
    try:
        from PIL import Image
    except ImportError as exc:
        raise RuntimeError("Pillow is required for thumbnail resizing") from exc
    with Image.open(io.BytesIO(data)) as im:
        im.thumbnail(max_size)
        if fmt.upper() == "JPEG" and im.mode not in ("RGB", "L"):
            im = im.convert("RGB")
        buf = io.BytesIO()
        im.save(buf, format=fmt)
        return buf.getvalue()
