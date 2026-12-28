"""End-to-end voice pipeline: inbound audio -> ASR text, reply text -> TTS audio."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

from im_gateway.media.asr import ASRProvider, trim_silence_wav
from im_gateway.media.probe import probe_media
from im_gateway.media.storage import MediaStorage
from im_gateway.media.transcode import TranscodeError, Transcoder
from im_gateway.media.tts import TTSProvider
from im_gateway.observability.logging import get_logger

logger = get_logger("media.pipeline")


class VoicePipelineError(RuntimeError):
    pass


@dataclass(frozen=True)
class InboundVoiceResult:
    text: str
    language: str
    asr_backend: str
    duration_seconds: float
    stored_wav: Path


@dataclass(frozen=True)
class OutboundVoiceResult:
    audio_path: Path
    tts_backend: str
    format: str


class VoicePipeline:
    """Coordinates media storage, ffmpeg transcoding, VAD, ASR and TTS."""

    def __init__(
        self,
        *,
        storage: MediaStorage,
        transcoder: Transcoder | None = None,
        asr: ASRProvider | None = None,
        tts: TTSProvider | None = None,
        enable_vad: bool = True,
        max_voice_seconds: float = 120.0,
        tts_reply_max_chars: int = 800,
    ) -> None:
        self.storage = storage
        self.transcoder = transcoder or Transcoder()
        self.asr = asr
        self.tts = tts
        self.enable_vad = enable_vad
        self.max_voice_seconds = max_voice_seconds
        self.tts_reply_max_chars = tts_reply_max_chars

    async def transcribe_bytes(self, audio_bytes: bytes, *, language: str = "zh", suffix: str = "") -> InboundVoiceResult:
        if self.asr is None:
            raise VoicePipelineError("no ASR provider configured")
        if not audio_bytes:
            raise VoicePipelineError("received empty audio payload")

        stored = self.storage.save(audio_bytes, suffix=suffix)
        src_path = stored.path

        # Probe duration to protect against hour-long uploads
        try:
            info = await probe_media(src_path)
            if info.duration_seconds and info.duration_seconds > self.max_voice_seconds:
                raise VoicePipelineError(
                    f"语音时长 {info.duration_seconds:.1f}s 超过上限 {self.max_voice_seconds:.0f}s"
                )
            duration = info.duration_seconds
        except VoicePipelineError:
            raise
        except Exception:
            duration = 0.0

        work_dir = self.storage.root / "_work"
        work_dir.mkdir(parents=True, exist_ok=True)
        wav_path = work_dir / f"{stored.sha256[:16]}.wav"
        try:
            wav = await self.transcoder.to_wav_16k(src_path, wav_path)
            final_wav = wav
            if self.enable_vad:
                vad_path = wav.with_name(wav.stem + "_vad.wav")
                try:
                    final_wav = trim_silence_wav(wav, vad_path)
                except Exception as exc:
                    logger.warning("vad_skipped", extra={"error": str(exc)})

            result = await self.asr.transcribe(final_wav, language=language)
            if not result.text.strip():
                raise VoicePipelineError("未能识别出语音内容，请靠近麦克风重试。")
            # Persist normalized wav durably via storage (for debugging/retry)
            final_stored = self.storage.save(final_wav.read_bytes(), suffix=".wav")
            return InboundVoiceResult(
                text=result.text.strip(),
                language=result.language,
                asr_backend=result.backend,
                duration_seconds=duration,
                stored_wav=final_stored.path,
            )
        except VoicePipelineError:
            raise
        except TranscodeError as exc:
            raise VoicePipelineError(f"音频格式转换失败：{exc}") from exc
        except Exception as exc:
            raise VoicePipelineError(f"语音识别失败：{exc}") from exc
        finally:
            wav_path.unlink(missing_ok=True)

    async def synthesize_reply(
        self, reply_text: str, *, voice: str = "", out_format: str = "ogg"
    ) -> OutboundVoiceResult:
        if self.tts is None:
            raise VoicePipelineError("no TTS provider configured")
        text = reply_text.strip()
        if not text:
            raise VoicePipelineError("empty reply text for TTS")
        # Truncate very long replies for TTS (send full text separately)
        if len(text) > self.tts_reply_max_chars:
            cut = max(text.rfind("。", 0, self.tts_reply_max_chars), text.rfind("\n", 0, self.tts_reply_max_chars))
            text = text[: cut + 1 if cut > 0 else self.tts_reply_max_chars]

        work_dir = self.storage.root / "_work"
        work_dir.mkdir(parents=True, exist_ok=True)
        raw_ext = ".mp3" if "http" in self.tts.name else ".wav"
        raw_path = work_dir / f"tts-{abs(hash(text))}{raw_ext}"
        try:
            raw_path = await self.tts.synthesize(text, raw_path, voice=voice)
            # Convert to target format (ogg opus for Feishu audio, mp3 generic)
            target_ext = "ogg" if out_format in ("ogg", "opus") else out_format
            profile = "ogg_opus" if target_ext == "ogg" else ("opus" if target_ext == "opus" else "mp3")
            out_path = work_dir / f"{raw_path.stem}.{PROFILES_EXT[profile]}"
            if self.transcoder.available:
                out_path = await self.transcoder.run(raw_path, out_path, profile=profile)
            else:
                out_path = raw_path
            stored = self.storage.save(out_path.read_bytes(), suffix="." + PROFILES_EXT[profile])
            return OutboundVoiceResult(audio_path=stored.path, tts_backend=self.tts.name, format=PROFILES_EXT[profile])
        finally:
            # Clean intermediate uncompressed wav files
            if raw_path.exists() and raw_path.parent.name == "_work":
                raw_path.unlink(missing_ok=True)


PROFILES_EXT = {"ogg_opus": "ogg", "opus": "opus", "mp3": "mp3", "asr_wav": "wav"}
