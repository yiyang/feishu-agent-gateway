"""Speech-to-text providers: OpenAI-compatible HTTP ASR, local Whisper, fallback chain."""

from __future__ import annotations

import asyncio
import wave
from abc import ABC, abstractmethod
from array import array
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from im_gateway.media.audio import TranscriptionResult
from im_gateway.observability.logging import get_logger

logger = get_logger("media.asr")


class ASRError(RuntimeError):
    pass


class ASRProvider(ABC):
    @property
    @abstractmethod
    def name(self) -> str: ...

    @abstractmethod
    async def transcribe(self, wav_path: Path, *, language: str = "zh") -> TranscriptionResult: ...


class HTTPASRProvider(ASRProvider):
    """OpenAI-compatible ``POST /v1/audio/transcriptions`` multipart API.

    Works with OpenAI Whisper API, Groq Whisper, local faster-whisper-server,
    SenseVoice HTTP servers and Whisper.cpp server endpoints.
    """

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str = "",
        model: str = "whisper-1",
        timeout: float = 90.0,
        http_client: httpx.AsyncClient | None = None,
        provider_name: str = "http-asr",
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self._http = http_client
        self._name = provider_name

    @property
    def name(self) -> str:
        return self._name

    async def transcribe(self, wav_path: Path, *, language: str = "zh") -> TranscriptionResult:
        wav_path = Path(wav_path)
        headers = {}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        owns = self._http is None
        client = self._http or httpx.AsyncClient(timeout=self.timeout)
        try:
            with wav_path.open("rb") as fh:
                files = {"file": (wav_path.name, fh, "audio/wav")}
                data = {"model": self.model}
                if language:
                    data["language"] = language
                resp = await client.post(
                    f"{self.base_url}/v1/audio/transcriptions",
                    headers=headers, files=files, data=data,
                )
            if resp.status_code >= 400:
                raise ASRError(f"{self.name} HTTP {resp.status_code}: {resp.text[:200]}")
            body = resp.json()
            text = str(body.get("text", "")).strip()
            lang = str(body.get("language", language))
            return TranscriptionResult(text=text, language=lang, backend=self.name)
        except httpx.HTTPError as exc:
            raise ASRError(f"{self.name} network error: {exc}") from exc
        finally:
            if owns:
                await client.aclose()


class LocalWhisperProvider(ASRProvider):
    """Lazy-loaded openai-whisper model (never blocks startup)."""

    def __init__(self, model_size: str = "base") -> None:
        self.model_size = model_size
        self._model: Any = None
        self._load_error: str = ""

    @property
    def name(self) -> str:
        return f"whisper-{self.model_size}"

    def _ensure_model(self) -> Any:
        if self._model is not None:
            return self._model
        if self._load_error:
            raise ASRError(self._load_error)
        try:
            import whisper  # type: ignore[import-not-found]

            self._model = whisper.load_model(self.model_size)
            return self._model
        except Exception as exc:
            self._load_error = f"local whisper unavailable: {exc}"
            raise ASRError(self._load_error) from exc

    async def transcribe(self, wav_path: Path, *, language: str = "zh") -> TranscriptionResult:
        def _run() -> Any:
            m = self._ensure_model()
            return m.transcribe(str(wav_path), language=language or None)

        try:
            result = await asyncio.to_thread(_run)
        except ASRError:
            raise
        except Exception as exc:
            raise ASRError(f"local whisper transcription failed: {exc}") from exc
        return TranscriptionResult(
            text=str(result.get("text", "")).strip(),
            language=str(result.get("language", language)),
            backend=self.name,
        )


class MockASRProvider(ASRProvider):
    """Deterministic ASR for tests / offline echo mode."""

    def __init__(self, fixed_text: str = "测试语音内容") -> None:
        self.fixed_text = fixed_text

    @property
    def name(self) -> str:
        return "mock-asr"

    async def transcribe(self, wav_path: Path, *, language: str = "zh") -> TranscriptionResult:
        if not Path(wav_path).exists():
            raise ASRError("wav file missing")
        return TranscriptionResult(text=self.fixed_text, language=language, backend=self.name)


class FallbackASR(ASRProvider):
    """Tries ASR providers in order until one succeeds."""

    def __init__(self, providers: list[ASRProvider]) -> None:
        if not providers:
            raise ValueError("FallbackASR needs at least one provider")
        self.providers = providers

    @property
    def name(self) -> str:
        return "+".join(p.name for p in self.providers)

    async def transcribe(self, wav_path: Path, *, language: str = "zh") -> TranscriptionResult:
        errors: list[str] = []
        for p in self.providers:
            try:
                return await p.transcribe(wav_path, language=language)
            except Exception as exc:
                errors.append(f"{p.name}: {exc}")
                logger.warning("asr_fallback", extra={"provider": p.name, "error": str(exc)})
        raise ASRError("all ASR providers failed: " + "; ".join(errors))


def pcm_rms_energy(pcm_s16le: bytes) -> float:
    """Compute RMS amplitude (0..32767) of 16-bit little-endian PCM samples."""
    samples = array("h")
    samples.frombytes(pcm_s16le[: len(pcm_s16le) - (len(pcm_s16le) % 2)])
    if not samples:
        return 0.0
    return (sum(s * s for s in samples) / len(samples)) ** 0.5


def trim_silence_wav(
    wav_path: Path,
    dst_path: Path,
    *,
    threshold: float = 200.0,
    window_ms: int = 30,
    pad_ms: int = 150,
) -> Path:
    """Energy-based VAD: trim leading/trailing silence from 16-bit PCM WAV."""
    with wave.open(str(wav_path), "rb") as wf:
        rate = wf.getframerate()
        width = wf.getsampwidth()
        chans = wf.getnchannels()
        raw = wf.readframes(wf.getnframes())
    if width != 2 or chans != 1:
        # Non-mono 16-bit input: copy without VAD rather than corrupting bytes
        Path(dst_path).write_bytes(Path(wav_path).read_bytes())
        return Path(dst_path)

    window_bytes = max(2, int(rate * window_ms / 1000) * 2)
    total_windows = len(raw) // window_bytes
    voiced_indices = [
        i for i in range(total_windows)
        if pcm_rms_energy(raw[i * window_bytes : (i + 1) * window_bytes]) >= threshold
    ]
    if not voiced_indices:
        # Pure silence: keep 0.2s tiny buffer so downstream never crashes on 0-byte
        Path(dst_path).write_bytes(Path(wav_path).read_bytes())
        return Path(dst_path)

    pad_win = int(pad_ms / window_ms)
    start_win = max(0, voiced_indices[0] - pad_win)
    end_win = min(total_windows, voiced_indices[-1] + 1 + pad_win)
    trimmed = raw[start_win * window_bytes : end_win * window_bytes]

    with wave.open(str(dst_path), "wb") as wf:
        wf.setnchannels(chans)
        wf.setsampwidth(width)
        wf.setframerate(rate)
        wf.writeframes(trimmed)
    return Path(dst_path)
