"""Content-addressed media storage with MIME sniffing, quotas and TTL cleanup."""

from __future__ import annotations

import hashlib
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path

# Magic-byte signatures: (prefix_bytes, mime, extension)
_SIGNATURES: list[tuple[bytes, str, str]] = [
    (b"\x89PNG\r\n\x1a\n", "image/png", ".png"),
    (b"\xff\xd8\xff", "image/jpeg", ".jpg"),
    (b"GIF87a", "image/gif", ".gif"),
    (b"GIF89a", "image/gif", ".gif"),
    (b"OggS", "audio/ogg", ".ogg"),
    (b"%PDF", "application/pdf", ".pdf"),
    (b"PK\x03\x04", "application/zip", ".zip"),
    (b"ID3", "audio/mpeg", ".mp3"),
    (b"\x1a\x45\xdf\xa3", "video/webm", ".webm"),
]


class MediaStorageError(RuntimeError):
    pass


def sniff_mime(data: bytes) -> tuple[str, str]:
    """Return (mime_type, extension) from content bytes."""
    for magic, mime, ext in _SIGNATURES:
        if data.startswith(magic):
            return mime, ext
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "audio/wav", ".wav"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp", ".webp"
    if data[4:8] == b"ftyp" and len(data) >= 12:
        return "video/mp4", ".mp4"
    # Heuristic text check
    try:
        data[:512].decode("utf-8")
        return "text/plain", ".txt"
    except UnicodeDecodeError:
        return "application/octet-stream", ".bin"


def safe_filename(name: str, *, default: str = "file") -> str:
    base = os.path.basename(name.replace("\\", "/"))
    base = re.sub(r"[^A-Za-z0-9一-鿿._-]", "_", base)
    if base in ("", ".", ".."):
        return default
    return base[:120]


@dataclass(frozen=True)
class StoredBlob:
    sha256: str
    path: Path
    size_bytes: int
    mime: str
    deduplicated: bool


class MediaStorage:
    """Content-addressed blob store with total byte quota and TTL sweeper."""

    def __init__(
        self,
        root: Path,
        *,
        max_total_bytes: int = 1024 * 1024 * 1024,
        max_single_file_bytes: int = 50 * 1024 * 1024,
        default_ttl_seconds: float = 24 * 3600,
    ) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.max_total_bytes = max_total_bytes
        self.max_single_file_bytes = max_single_file_bytes
        self.default_ttl_seconds = default_ttl_seconds

    def save(self, data: bytes, *, original_name: str = "", suffix: str = "") -> StoredBlob:
        if len(data) > self.max_single_file_bytes:
            raise MediaStorageError(f"file exceeds max size ({len(data)} > {self.max_single_file_bytes})")
        digest = hashlib.sha256(data).hexdigest()
        mime, detected_ext = sniff_mime(data)
        ext = suffix if suffix.startswith(".") else detected_ext
        subdir = self.root / digest[:2]
        subdir.mkdir(parents=True, exist_ok=True)
        path = subdir / f"{digest}{ext}"

        deduplicated = path.exists() and path.stat().st_size == len(data)
        if not deduplicated:
            # Check quota before writing new blob
            current = self.total_bytes()
            if current + len(data) > self.max_total_bytes:
                removed, _ = self.cleanup_expired(older_than_seconds=3600)
                current = self.total_bytes()
                if current + len(data) > self.max_total_bytes:
                    raise MediaStorageError("media storage quota exceeded even after TTL cleanup")
            tmp = path.with_suffix(path.suffix + ".tmp")
            tmp.write_bytes(data)
            tmp.replace(path)

        # Refresh atime/mtime on access so TTL LRU behaves like last-access
        now = time.time()
        os.utime(path, (now, now))
        return StoredBlob(sha256=digest, path=path, size_bytes=len(data), mime=mime, deduplicated=deduplicated)

    def save_stream(self, chunks: list[bytes], *, suffix: str = "") -> StoredBlob:
        return self.save(b"".join(chunks), suffix=suffix)

    def total_bytes(self) -> int:
        return sum(p.stat().st_size for p in self.root.rglob("*") if p.is_file())

    def list_blobs(self, limit: int = 100) -> list[dict]:
        files = [p for p in self.root.rglob("*") if p.is_file() and not p.name.endswith(".tmp")]
        files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        return [
            {"name": p.name, "size_bytes": p.stat().st_size, "mtime": p.stat().st_mtime}
            for p in files[:limit]
        ]

    def cleanup_expired(self, *, older_than_seconds: float | None = None) -> tuple[int, int]:
        cutoff = time.time() - (older_than_seconds if older_than_seconds is not None else self.default_ttl_seconds)
        removed_count = 0
        freed_bytes = 0
        for p in list(self.root.rglob("*")):
            if not p.is_file():
                continue
            try:
                st = p.stat()
                if st.st_mtime < cutoff:
                    freed_bytes += st.st_size
                    p.unlink()
                    removed_count += 1
            except OSError:
                continue
        # Prune empty subdirectories
        for d in list(self.root.iterdir()):
            if d.is_dir():
                try:
                    next(d.iterdir())
                except StopIteration:
                    d.rmdir()
        return removed_count, freed_bytes
