"""Text-to-speech providers: HTTP OpenAI-compatible TTS, Piper/Espeak CLI and fallback."""

from __future__ import annotations

import asyncio
import shutil
from abc import ABC, abstractmethod
from pathlib import Path

import httpx

from im_gateway.observability.logging import get_logger

logger = get_logger("media.tts")


class TTSError(RuntimeError):
    pass


class TTSProvider(ABC):
    @property
    @abstractmethod
    def name(self) -> str: ...

    @abstractmethod
    async def synthesize(self, text: str, dst_path: Path, *, voice: str = "") -> Path: ...


class HTTPTTSProvider(TTSProvider):
    """OpenAI-compatible ``POST /v1/audio/speech`` endpoint."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str = "",
        model: str = "tts-1",
        default_voice: str = "alloy",
        response_format: str = "mp3",
        timeout: float = 90.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.default_voice = default_voice
        self.response_format = response_format
        self.timeout = timeout
        self._http = http_client

    @property
    def name(self) -> str:
        return "http-tts"

    async def synthesize(self, text: str, dst_path: Path, *, voice: str = "") -> Path:
        if not text.strip():
            raise TTSError("cannot synthesize empty text")
        headers = {}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        owns = self._http is None
        client = self._http or httpx.AsyncClient(timeout=self.timeout)
        try:
            resp = await client.post(
                f"{self.base_url}/v1/audio/speech",
                headers=headers,
                json={
                    "model": self.model,
                    "voice": voice or self.default_voice,
                    "input": text[:4096],
                    "response_format": self.response_format,
                },
            )
            if resp.status_code >= 400:
                raise TTSError(f"http-tts HTTP {resp.status_code}: {resp.text[:200]}")
            dst_path = Path(dst_path)
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            dst_path.write_bytes(resp.content)
            return dst_path
        except httpx.HTTPError as exc:
            raise TTSError(f"http-tts network error: {exc}") from exc
        finally:
            if owns:
                await client.aclose()


class PiperTTSProvider(TTSProvider):
    """Local neural Piper TTS CLI (piper binary + .onnx voice model)."""

    def __init__(self, *, model_path: str, piper_bin: str = "piper", config_path: str = "") -> None:
        self.model_path = model_path
        self.piper_bin = piper_bin
        self.config_path = config_path

    @property
    def name(self) -> str:
        return "piper"

    async def synthesize(self, text: str, dst_path: Path, *, voice: str = "") -> Path:
        if shutil.which(self.piper_bin) is None:
            raise TTSError("piper binary not found on PATH")
        dst_path = Path(dst_path)
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        cmd = [self.piper_bin, "--model", self.model_path, "--output_file", str(dst_path)]
        if self.config_path:
            cmd.extend(["--config", self.config_path])
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        _, err = await asyncio.wait_for(proc.communicate(text.encode("utf-8")), timeout=60)
        if proc.returncode != 0 or not dst_path.exists():
            raise TTSError(f"piper failed: {err.decode(errors='replace')[:200]}")
        return dst_path


class EspeakTTSProvider(TTSProvider):
    """Lightweight offline espeak/espeak-ng fallback voice."""

    def __init__(self, *, voice_lang: str = "zh", bin_name: str = "espeak") -> None:
        self.voice_lang = voice_lang
        self.bin_name = bin_name

    @property
    def name(self) -> str:
        return self.bin_name

    async def synthesize(self, text: str, dst_path: Path, *, voice: str = "") -> Path:
        if shutil.which(self.bin_name) is None:
            raise TTSError(f"{self.bin_name} not installed")
        dst_path = Path(dst_path)
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        cmd = [self.bin_name, "-v", voice or self.voice_lang, "-w", str(dst_path), text[:1000]]
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE
        )
        _, err = await asyncio.wait_for(proc.communicate(), timeout=30)
        if proc.returncode != 0 or not dst_path.exists():
            raise TTSError(f"{self.bin_name} failed: {err.decode(errors='replace')[:200]}")
        return dst_path


class FallbackTTS(TTSProvider):
    def __init__(self, providers: list[TTSProvider]) -> None:
        if not providers:
            raise ValueError("FallbackTTS requires at least one provider")
        self.providers = providers

    @property
    def name(self) -> str:
        return "+".join(p.name for p in self.providers)

    async def synthesize(self, text: str, dst_path: Path, *, voice: str = "") -> Path:
        errors = []
        for p in self.providers:
            try:
                return await p.synthesize(text, dst_path, voice=voice)
            except Exception as exc:
                errors.append(f"{p.name}: {exc}")
        raise TTSError("all TTS providers failed: " + "; ".join(errors))
