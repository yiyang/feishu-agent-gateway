"""FFmpeg transcoding profiles with loudness normalization and safety caps."""

from __future__ import annotations

import asyncio
import shutil
from dataclasses import dataclass
from pathlib import Path

from im_gateway.observability.logging import get_logger

logger = get_logger("media.transcode")


class TranscodeError(RuntimeError):
    pass


@dataclass(frozen=True)
class TranscodeProfile:
    name: str
    args: tuple[str, ...]
    ext: str
    sample_rate: int = 16000
    channels: int = 1


PROFILES: dict[str, TranscodeProfile] = {
    "asr_wav": TranscodeProfile("asr_wav", ("-vn", "-ac", "1", "-ar", "16000", "-c:a", "pcm_s16le"), "wav"),
    "opus": TranscodeProfile("opus", ("-vn", "-ac", "1", "-ar", "16000", "-c:a", "libopus", "-b:a", "24k"), "opus"),
    "ogg_opus": TranscodeProfile("ogg_opus", ("-vn", "-ac", "1", "-ar", "48000", "-c:a", "libopus", "-b:a", "32k"), "ogg"),
    "mp3": TranscodeProfile("mp3", ("-vn", "-ar", "44100", "-c:a", "libmp3lame", "-q:a", "4"), "mp3"),
    "loudnorm_wav": TranscodeProfile(
        "loudnorm_wav",
        ("-vn", "-ac", "1", "-ar", "16000", "-af", "loudnorm=I=-16:TP=-1.5:LRA=11", "-c:a", "pcm_s16le"),
        "wav",
    ),
}


class Transcoder:
    def __init__(self, *, ffmpeg_bin: str = "ffmpeg", timeout_seconds: float = 60.0) -> None:
        self.ffmpeg_bin = ffmpeg_bin
        self.timeout_seconds = timeout_seconds

    @property
    def available(self) -> bool:
        return shutil.which(self.ffmpeg_bin) is not None

    def assert_available(self) -> None:
        if not self.available:
            raise TranscodeError(f"{self.ffmpeg_bin} is not installed on PATH")

    async def run(
        self,
        src: Path,
        dst: Path | None = None,
        *,
        profile: str = "asr_wav",
        extra_args: list[str] | None = None,
        timeout: float | None = None,
    ) -> Path:
        self.assert_available()
        if profile not in PROFILES:
            raise ValueError(f"unknown transcode profile '{profile}' (have: {', '.join(PROFILES)})")
        prof = PROFILES[profile]
        src = Path(src)
        if not src.exists():
            raise TranscodeError(f"source media does not exist: {src}")
        out = Path(dst) if dst is not None else src.with_name(f"{src.stem}.{prof.ext}")
        out.parent.mkdir(parents=True, exist_ok=True)

        cmd = [self.ffmpeg_bin, "-hide_banner", "-loglevel", "error", "-y", "-i", str(src)]
        cmd.extend(prof.args)
        if extra_args:
            cmd.extend(extra_args)
        cmd.append(str(out))

        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        try:
            _, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=timeout or self.timeout_seconds
            )
        except TimeoutError as exc:
            proc.kill()
            await proc.wait()
            raise TranscodeError(f"ffmpeg timed out converting {src.name}") from exc

        if proc.returncode != 0:
            raise TranscodeError(f"ffmpeg failed ({proc.returncode}): {stderr.decode(errors='replace')[:300]}")
        if not out.exists() or out.stat().st_size == 0:
            raise TranscodeError("ffmpeg produced empty output file")
        logger.info("transcode_ok", extra={"src": src.name, "profile": profile, "bytes": out.stat().st_size})
        return out

    async def to_wav_16k(self, src: Path, dst: Path) -> Path:
        return await self.run(src, dst, profile="asr_wav")

    async def to_tts_opus(self, src: Path, dst: Path) -> Path:
        return await self.run(src, dst, profile="opus")

    async def thumbnail(self, video_path: Path, out_jpg: Path, *, at_seconds: float = 0.0) -> Path:
        self.assert_available()
        proc = await asyncio.create_subprocess_exec(
            self.ffmpeg_bin, "-y", "-ss", str(at_seconds), "-i", str(video_path),
            "-frames:v", "1", "-vf", "scale='min(640,iw)':-1", str(out_jpg),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE,
        )
        _, err = await asyncio.wait_for(proc.communicate(), timeout=30)
        if proc.returncode != 0:
            raise TranscodeError(f"thumbnail failed: {err.decode(errors='replace')[:200]}")
        return out_jpg
