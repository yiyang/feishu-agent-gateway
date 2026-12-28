from __future__ import annotations

import io
import math
import os
import time
import wave
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from PIL import Image

from im_gateway.domain.enums import ChannelType
from im_gateway.media.asr import (
    ASRError, ASRProvider, FallbackASR, HTTPASRProvider, MockASRProvider,
    pcm_rms_energy, trim_silence_wav,
)
from im_gateway.media.image import make_thumbnail, parse_image_dimensions
from im_gateway.media.pipeline import VoicePipeline, VoicePipelineError
from im_gateway.media.probe import probe_media, probe_wav_pure
from im_gateway.media.storage import MediaStorage, MediaStorageError, safe_filename, sniff_mime
from im_gateway.media.transcode import TranscodeError, Transcoder
from im_gateway.media.tts import FallbackTTS, HTTPTTSProvider, TTSProvider
from im_gateway.domain.events import OutboundMessage
from im_gateway.gateway.scheduler import BackgroundScheduler
from im_gateway.storage.repositories import ReminderRepository
from im_gateway.storage.sqlite import SQLiteRepository


def _sine_wav_bytes(duration: float = 0.3, rate: int = 16000, freq: int = 440) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(rate)
        import struct
        frames = b"".join(
            struct.pack("<h", int(12000 * math.sin(2 * math.pi * freq * i / rate)))
            for i in range(int(rate * duration))
        )
        wf.writeframes(frames)
    return buf.getvalue()


def test_wav_probe_and_vad_trim(tmp_path: Path) -> None:
    # 0.2s silence + 0.3s tone + 0.2s silence
    silence = b"\x00\x00" * int(16000 * 0.2)
    wav_full = io.BytesIO()
    with wave.open(wav_full, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(16000)
        tone = _sine_wav_bytes(0.3)
        # extract data chunk from tone wav (after header 44)
        wf.writeframes(silence + tone[44:] + silence)

    src = tmp_path / "full.wav"
    src.write_bytes(wav_full.getvalue())
    info = probe_wav_pure(src)
    assert info.sample_rate == 16000 and info.channels == 1
    assert 0.65 <= info.duration_seconds <= 0.75
    assert pcm_rms_energy(silence) == 0 and pcm_rms_energy(tone[44:]) > 1000

    dst = tmp_path / "vad.wav"
    trim_silence_wav(src, dst, threshold=200, pad_ms=40)
    vad_info = probe_wav_pure(dst)
    assert vad_info.duration_seconds < info.duration_seconds * 0.75
    assert vad_info.duration_seconds >= 0.25


@pytest.mark.asyncio
async def test_ffmpeg_transcode_real_audio(tmp_path: Path) -> None:
    tc = Transcoder()
    if not tc.available:
        pytest.skip("ffmpeg unavailable")
    # Generate an MP3 via ffmpeg from lavfi sine source
    mp3 = tmp_path / "tone.mp3"
    import asyncio
    proc = await asyncio.create_subprocess_exec(
        "ffmpeg", "-y", "-loglevel", "error", "-f", "lavfi", "-i", "sine=frequency=660:duration=0.5", str(mp3)
    )
    await proc.communicate()
    assert proc.returncode == 0 and mp3.exists()

    info = await probe_media(mp3)
    assert info.has_audio and info.duration_seconds > 0.4

    wav = await tc.to_wav_16k(mp3, tmp_path / "out.wav")
    w_info = probe_wav_pure(wav)
    assert w_info.sample_rate == 16000 and w_info.channels == 1
    assert 0.4 <= w_info.duration_seconds <= 0.65

    with pytest.raises(ValueError):
        await tc.run(mp3, tmp_path / "x.wav", profile="unknown-profile")


def test_media_storage_dedup_mime_quota_ttl(tmp_path: Path) -> None:
    st = MediaStorage(tmp_path / "blobs", max_single_file_bytes=1000, max_total_bytes=2000)
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 50
    mime, ext = sniff_mime(png)
    assert mime == "image/png" and ext == ".png"
    assert sniff_mime(b"%PDF-1.7\n...")[0] == "application/pdf"
    assert sniff_mime("普通中文文本".encode())[0] == "text/plain"

    b1 = st.save(png)
    b2 = st.save(png)
    assert b1.sha256 == b2.sha256 and b2.deduplicated
    assert st.total_bytes() == len(png)

    with pytest.raises(MediaStorageError):
        st.save(b"x" * 2000)  # over single-file limit

    assert safe_filename("../../etc/passwd") == "passwd"
    assert ".." not in safe_filename("..\\..\\evil.txt")

    # TTL cleanup removes backdated files
    os.utime(b1.path, (time.time() - 10_000, time.time() - 10_000))
    removed, freed = st.cleanup_expired(older_than_seconds=1000)
    assert removed >= 1 and freed >= len(png)


def test_image_dimension_parser_and_thumbnail() -> None:
    im = Image.new("RGB", (320, 200), color=(10, 120, 200))
    for fmt in ("PNG", "JPEG", "GIF", "WEBP"):
        buf = io.BytesIO()
        im.save(buf, format=fmt)
        data = buf.getvalue()
        info = parse_image_dimensions(data)
        assert info.width == 320 and info.height == 200 and info.format == fmt

    buf = io.BytesIO()
    im.save(buf, format="PNG")
    thumb = make_thumbnail(buf.getvalue(), max_size=(100, 100))
    t_info = parse_image_dimensions(thumb)
    assert t_info.width <= 100 and t_info.height <= 100


@pytest.mark.asyncio
async def test_asr_http_and_fallback_and_vad_pipeline(tmp_path: Path) -> None:
    def ok_handler(req: httpx.Request) -> httpx.Response:
        assert "/v1/audio/transcriptions" in str(req.url)
        return httpx.Response(200, json={"text": "云端识别的文字", "language": "zh"})

    http_asr = HTTPASRProvider(
        base_url="https://asr.example.com", api_key="sk-test",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)),
    )
    wav = tmp_path / "t.wav"
    wav.write_bytes(_sine_wav_bytes(0.1))
    res = await http_asr.transcribe(wav, language="zh")
    assert res.text == "云端识别的文字" and res.backend == "http-asr"

    # Fallback: primary raises ASRError, secondary Mock succeeds
    class BrokenASR(ASRProvider):
        name = "broken"

        async def transcribe(self, wav_path, *, language="zh"):
            raise ASRError("backend down")

    fb = FallbackASR([BrokenASR(), MockASRProvider("降级识别成功")])
    r2 = await fb.transcribe(wav)
    assert r2.text == "降级识别成功" and r2.backend == "mock-asr"

    # Full pipeline with ffmpeg transcode + mock ASR
    tc = Transcoder()
    if tc.available:
        vp = VoicePipeline(storage=MediaStorage(tmp_path / "store"), transcoder=tc, asr=fb, enable_vad=True)
        out = await vp.transcribe_bytes(_sine_wav_bytes(0.3), language="zh")
        assert out.text == "降级识别成功" and out.stored_wav.exists()


@pytest.mark.asyncio
async def test_tts_fallback_and_pipeline_synthesize(tmp_path: Path) -> None:
    def tts_handler(req: httpx.Request) -> httpx.Response:
        import json
        body = json.loads(req.content.decode())
        if body["model"] == "broken-tts":
            return httpx.Response(503, json={"error": "overloaded"})
        return httpx.Response(200, content=_sine_wav_bytes(0.2), headers={"content-type": "audio/wav"})

    http_client = httpx.AsyncClient(transport=httpx.MockTransport(tts_handler))
    bad = HTTPTTSProvider(base_url="https://tts.example.com", model="broken-tts", response_format="wav", http_client=http_client)
    good = HTTPTTSProvider(base_url="https://tts.example.com", model="good-tts", response_format="wav", http_client=http_client)

    class NamedTTS(HTTPTTSProvider):
        def __init__(self, tag, inner):
            super().__init__(base_url=inner.base_url, model=inner.model, response_format=inner.response_format, http_client=http_client)
            self._tag = tag
        @property
        def name(self): return self._tag

    fb = FallbackTTS([NamedTTS("tts-primary", bad), NamedTTS("tts-backup", good)])
    vp = VoicePipeline(
        storage=MediaStorage(tmp_path / "ttsstore"), tts=fb, enable_vad=False
    )
    # Without ffmpeg or with ffmpeg (transcoder handles both)
    out = await vp.synthesize_reply("这是一个语音回复测试。")
    assert out.audio_path.exists() and out.audio_path.stat().st_size > 0

    with pytest.raises(VoicePipelineError):
        await vp.synthesize_reply("   ")


@pytest.mark.asyncio
async def test_background_scheduler_delivers_reminders(tmp_path: Path) -> None:
    repo = SQLiteRepository(tmp_path / "sched.db")
    rr = ReminderRepository(repo)
    rr.create(
        reminder_id="r1", channel="feishu", chat_id="oc_1", target_id="oc_1",
        text="喝水时间到", run_at=datetime.now(UTC) - timedelta(seconds=5),
        repeat_seconds=3600, created_by="u1",
    )
    sent: list[OutboundMessage] = []

    async def send_override(msg: OutboundMessage) -> bool:
        sent.append(msg)
        return True

    sched = BackgroundScheduler(reminder_repo=rr, send_override=send_override)
    stats = await sched.tick_once()
    assert stats["reminders_fired"] == 1 and len(sent) == 1
    assert "喝水时间到" in sent[0].content
    # Repeat rescheduled 1h later so immediate second tick has nothing due
    stats2 = await sched.tick_once()
    assert stats2["reminders_fired"] == 0
    repo.close()
