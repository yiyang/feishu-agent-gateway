"""Audio normalization and speech-to-text with optional backends.

Whisper is an *optional* dependency: if unavailable the transcriber degrades
cleanly (never crashes startup), and a pluggable backend protocol lets users
swap in cloud ASR or another local engine.
"""

from __future__ import annotations

import asyncio
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from im_gateway.observability.logging import get_logger

logger = get_logger("media.audio")


class TranscribeError(RuntimeError):
    """Raised when audio cannot be normalized or transcribed."""


@dataclass(frozen=True)
class TranscriptionResult:
    text: str
    language: str
    backend: str
    duration_seconds: float = 0.0


class ASRBackend(Protocol):
    def transcribe(self, wav_path: Path, *, language: str) -> TranscriptionResult: ...


class WhisperBackend:
    def __init__(self, model_name: str = "base") -> None:
        try:
            import whisper  # type: ignore[import-not-found]
        except ImportError as exc:
            raise TranscribeError("openai-whisper is not installed") from exc
        self._model = whisper.load_model(model_name)

    def transcribe(self, wav_path: Path, *, language: str = "zh") -> TranscriptionResult:
        result = self._model.transcribe(str(wav_path), language=language)
        return TranscriptionResult(
            text=str(result.get("text", "")).strip(),
            language=language,
            backend="whisper",
        )


class AudioTranscriber:
    """Normalize arbitrary audio to 16kHz mono WAV via ffmpeg, then transcribe."""

    def __init__(self, backend: ASRBackend | None = None, *, language: str = "zh") -> None:
        self._backend = backend
        self._language = language

    @property
    def available(self) -> bool:
        return self._backend is not None and shutil.which("ffmpeg") is not None

    @classmethod
    def try_whisper(cls, model_name: str = "base", *, language: str = "zh") -> AudioTranscriber:
        try:
            backend: ASRBackend | None = WhisperBackend(model_name)
        except (TranscribeError, Exception) as exc:  # model download failures, etc.
            logger.warning("whisper_unavailable", extra={"error": str(exc)})
            backend = None
        return cls(backend, language=language)

    async def normalize(self, src: Path, dst: Path) -> Path:
        if shutil.which("ffmpeg") is None:
            raise TranscribeError("ffmpeg is not installed")
        proc = await asyncio.create_subprocess_exec(
            "ffmpeg", "-y", "-i", str(src), "-ar", "16000", "-ac", "1", str(dst),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await proc.communicate()
        if proc.returncode != 0:
            raise TranscribeError(f"ffmpeg failed: {stderr.decode(errors='replace')[:200]}")
        return dst

    async def transcribe_file(self, src: Path, *, language: str | None = None) -> TranscriptionResult:
        if self._backend is None:
            raise TranscribeError("no ASR backend configured")
        wav = src.with_suffix(".norm.wav")
        await self.normalize(src, wav)
        try:
            return await asyncio.to_thread(
                self._backend.transcribe, wav, language=language or self._language
            )
        finally:
            wav.unlink(missing_ok=True)
