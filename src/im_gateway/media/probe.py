"""Media metadata probing via ffprobe JSON with pure-Python WAV fallback."""

from __future__ import annotations

import asyncio
import json
import shutil
import struct
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class MediaInfo:
    format_name: str
    duration_seconds: float
    size_bytes: int
    bitrate_bps: int = 0
    sample_rate: int = 0
    channels: int = 0
    codec: str = ""
    has_audio: bool = False
    has_video: bool = False


def probe_wav_pure(path: str | Path) -> MediaInfo:
    """Parse canonical RIFF/WAVE header without external tools."""
    p = Path(path)
    data = p.read_bytes()
    if len(data) < 44 or data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        raise ValueError("not a RIFF/WAVE file")
    pos = 12
    sample_rate, channels, codec = 0, 0, "pcm"
    bits_per_sample = 16
    data_size = 0
    while pos + 8 <= len(data):
        cid = data[pos : pos + 4]
        csize = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
        body = data[pos + 8 : pos + 8 + csize]
        if cid == b"fmt " and len(body) >= 16:
            audio_fmt, channels, sample_rate, _, block_align, bits_per_sample = struct.unpack(
                "<HHIIHH", body[:16]
            )
            codec = {1: "pcm_s16le", 3: "pcm_f32le"}.get(audio_fmt, f"fmt_{audio_fmt}")
        elif cid == b"data":
            data_size = csize
            break
        pos += 8 + csize + (csize & 1)
    duration = 0.0
    if sample_rate > 0 and channels > 0 and bits_per_sample > 0:
        byte_rate = sample_rate * channels * (bits_per_sample // 8)
        if byte_rate:
            duration = data_size / byte_rate
    return MediaInfo(
        format_name="wav",
        duration_seconds=round(duration, 3),
        size_bytes=len(data),
        bitrate_bps=int(sample_rate * channels * bits_per_sample),
        sample_rate=sample_rate,
        channels=channels,
        codec=codec,
        has_audio=True,
        has_video=False,
    )


async def probe_media(path: str | Path) -> MediaInfo:
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(str(path))
    if shutil.which("ffprobe") is None:
        if path.suffix.lower() == ".wav":
            return probe_wav_pure(path)
        raise RuntimeError("ffprobe not installed and non-WAV media")

    proc = await asyncio.create_subprocess_exec(
        "ffprobe", "-v", "error", "-show_format", "-show_streams", "-of", "json", str(path),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await asyncio.wait_for(proc.communicate(), timeout=20)
    if proc.returncode != 0:
        raise RuntimeError(f"ffprobe failed: {err.decode(errors='replace')[:200]}")
    data = json.loads(out.decode("utf-8"))
    fmt = data.get("format", {})
    streams = data.get("streams", [])
    audio_stream = next((s for s in streams if s.get("codec_type") == "audio"), {})
    has_audio = bool(audio_stream)
    has_video = any(s.get("codec_type") == "video" for s in streams)
    return MediaInfo(
        format_name=fmt.get("format_name", path.suffix.lstrip(".")),
        duration_seconds=float(fmt.get("duration", 0) or 0),
        size_bytes=int(fmt.get("size", path.stat().st_size) or path.stat().st_size),
        bitrate_bps=int(fmt.get("bitrate", 0) or 0),
        sample_rate=int(audio_stream.get("sample_rate", 0) or 0),
        channels=int(audio_stream.get("channels", 0) or 0),
        codec=audio_stream.get("codec_name", ""),
        has_audio=has_audio,
        has_video=has_video,
    )
