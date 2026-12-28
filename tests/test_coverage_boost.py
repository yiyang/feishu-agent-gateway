"""Coverage & behavior tests for Feishu typed models, ingress pipeline and media modules."""

from __future__ import annotations

import asyncio
import io
import struct
import sys
import wave
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from PIL import Image

from im_gateway.domain.enums import ChannelType, MessageType
from im_gateway.domain.events import EventEnvelope
from im_gateway.gateway.ingress import IngressPipeline, metrics_inc
from im_gateway.gateway.ratelimit import HierarchicalRateLimiter, LimitRule
from im_gateway.gateway.rules import RuleEngine, RoutingRule
from im_gateway.im.feishu.models import (
    BotInfo,
    CallbackEnvelope,
    CardActionEvent,
    ChatInfo,
    MemberItem,
    MessageBody,
    PagedList,
    Sender,
    SenderId,
    TokenResponse,
    UploadResponse,
)
from im_gateway.im.registry import AdapterRegistry
from im_gateway.media.asr import (
    ASRError,
    FallbackASR,
    HTTPASRProvider,
    LocalWhisperProvider,
    MockASRProvider,
    pcm_rms_energy,
    trim_silence_wav,
)
from im_gateway.media.audio import AudioTranscriber, TranscribeError, WhisperBackend
from im_gateway.media.image import make_thumbnail, parse_image_dimensions
from im_gateway.media.tts import (
    EspeakTTSProvider,
    FallbackTTS,
    HTTPTTSProvider,
    PiperTTSProvider,
    TTSError,
)


# =====================================================================
# Feishu models
# =====================================================================

def test_feishu_models_fields_and_serialization():
    s = Sender(sender_type="user", sender_id=SenderId(open_id="ou_1", union_id="on_1"))
    assert s.sender_id.open_id == "ou_1"
    mb = MessageBody(
        message_id="om_1", chat_id="oc_1", chat_type="p2p", message_type="text",
        content='{"text":"hi"}', mentions=[{"key": "@_user_1", "name": "张三", "id": {"open_id": "ou_x"}}],
    )
    assert mb.mentions[0].name == "张三"
    assert MessageBody(chat_type="").chat_type == ""
    with pytest.raises(ValueError):
        MessageBody(chat_type="invalid_type")

    env = CallbackEnvelope.model_validate({"schema": "2.0", "header": {"event_id": "ev1", "event_type": "im.message.receive_v1"}, "event": {"x": 1}})
    assert env.schema_ == "2.0" and env.header.event_id == "ev1"
    assert env.model_dump(by_alias=True)["schema"] == "2.0"

    tok = TokenResponse(code=0, tenant_access_token="t-123", expire=3600)
    assert tok.msg == "ok" and tok.tenant_access_token == "t-123"
    up = UploadResponse(data={"file_key": "file_v2_1", "image_key": "img_1"})
    assert up.file_key == "file_v2_1" and up.image_key == "img_1"
    assert UploadResponse().file_key == ""
    assert BotInfo(open_id="ou_bot", app_name="bot").app_name == "bot"
    assert ChatInfo(chat_id="oc_1", name="测试群", member_total=42, external=True).member_total == 42
    assert MemberItem(member_id="ou_m").member_id_type == "open_id"
    card = CardActionEvent.model_validate({"operator": {"open_id": "ou_op"}, "context": {"open_message_id": "om_c", "open_chat_id": "oc_c"}, "action": {"value": {"k": "v"}}})
    assert card.operator.open_id == "ou_op" and card.context.open_message_id == "om_c" and card.action["value"]["k"] == "v"
    page = PagedList(items=[{"a": 1}], has_more=True, page_token="tok", total=10)
    assert page.has_more and page.page_token == "tok"


# =====================================================================
# Ingress pipeline
# =====================================================================

class _FakeAdapter:
    channel = ChannelType.SLACK

    def __init__(self, envelope=None, raises=None):
        self.envelope = envelope
        self.raises = raises
        self.last_echostr = ""

    def verify_and_parse(self, headers, body):
        if self.raises:
            raise self.raises
        return self.envelope


class _FakeAdapterWithChallenge(_FakeAdapter):
    def __init__(self):
        super().__init__(envelope=None)
        self._challenges = ["challenge-xyz"]


class _FakeWorkers:
    def __init__(self, accept=True):
        self.accept = accept
        self.submitted: list[tuple[EventEnvelope, str]] = []

    async def submit(self, event, *, handler="agent", max_attempts=None, dedup=True):
        self.submitted.append((event, handler))
        return self.accept


def _ev(idx: int = 1) -> EventEnvelope:
    return EventEnvelope(
        event_id=f"ing-ev-{idx}", channel=ChannelType.SLACK, event_type="app_mention",
        chat_id="C1", sender_id="U1", text=f"hello {idx}", message_type=MessageType.TEXT,
    )


async def test_ingress_pipeline_all_outcomes():
    reg = AdapterRegistry()
    workers = _FakeWorkers(accept=True)
    rules = RuleEngine([RoutingRule.from_dict({"name": "route-slack", "priority": 10, "when": {"field": "text", "op": "contains", "value": "hello"}, "profile": "codex"})])

    # Unknown channel
    pipe = IngressPipeline(registry=reg, workers=workers, rules=rules)
    res = await pipe.handle_webhook("slack", {}, b"{}")
    assert res.status == "error" and "unknown channel" in res.detail

    # Verification exception
    reg.register(_FakeAdapter(raises=RuntimeError("bad signature")))
    res = await pipe.handle_webhook("slack", {}, b"{}")
    assert res.status == "error" and "verification failed" in res.detail

    # Ignored event (returns None)
    reg.register(_FakeAdapter(envelope=None))
    assert (await pipe.handle_webhook("slack", {}, b"{}")).status == "ignored"

    # Challenge attribute and _challenges list
    a_ch = _FakeAdapter(envelope=None)
    a_ch.last_echostr = "echo-str-123"
    reg.register(a_ch)
    res = await pipe.handle_webhook("slack", {}, b"{}")
    assert res.status == "challenge" and res.challenge == "echo-str-123"
    reg.register(_FakeAdapterWithChallenge())
    res = await pipe.handle_webhook("slack", {}, b"{}")
    assert res.challenge == "challenge-xyz"

    # Rate limited
    limiter = HierarchicalRateLimiter(global_rule=LimitRule(name="g", limit=1, window_seconds=60.0, burst=1.0))
    reg.register(_FakeAdapter(envelope=_ev(1)))
    pipe_rl = IngressPipeline(registry=reg, workers=workers, rules=rules, rate_limiter=limiter)
    r1 = await pipe_rl.handle_webhook("slack", {}, b"{}")
    assert r1.status == "accepted" and r1.routed_handler == "agent"
    assert workers.submitted[0][0].metadata["target_profile"] == "codex"
    r2 = await pipe_rl.handle_webhook("slack", {}, b"{}")
    assert r2.status == "rate_limited" and r2.retry_after > 0

    # Duplicate from workers.submit
    reg.register(_FakeAdapter(envelope=_ev(3)))
    pipe_dup = IngressPipeline(registry=reg, workers=_FakeWorkers(accept=False), rules=rules)
    assert (await pipe_dup.handle_webhook("slack", {}, b"{}")).status == "duplicate"

    metrics_inc("gateway.rate_limited", "test_label")


# =====================================================================
# Media: ASR, TTS, AudioTranscriber, Image helpers
# =====================================================================

def _write_wav(path: Path, pcm: bytes, rate: int = 8000, chans: int = 1) -> Path:
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(chans)
        wf.setsampwidth(2)
        wf.setframerate(rate)
        wf.writeframes(pcm)
    return path


async def test_http_asr_success_and_failures(tmp_path):
    wav = _write_wav(tmp_path / "a.wav", b"\x00\x01" * 800)
    seen_headers = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen_headers.update(dict(req.headers))
        return httpx.Response(200, json={"text": "  识别结果  ", "language": "zh"})

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    asr = HTTPASRProvider(base_url="http://asr.local", api_key="sk-test", http_client=http, provider_name="groq")
    res = await asr.transcribe(wav, language="zh")
    assert res.text == "识别结果" and res.backend == "groq"
    assert seen_headers.get("authorization") == "Bearer sk-test"

    err_http = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(503, text="overloaded")))
    asr_err = HTTPASRProvider(base_url="http://asr.local", http_client=err_http)
    with pytest.raises(ASRError):
        await asr_err.transcribe(wav)

    # Owned client path (self-created httpx client) via monkeypatching httpx.AsyncClient is covered in fallback below
    net_err_http = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: (_ for _ in ()).throw(httpx.ConnectError("refused"))))
    asr_net = HTTPASRProvider(base_url="http://asr.local", http_client=net_err_http)
    with pytest.raises(ASRError) as ei:
        await asr_net.transcribe(wav)
    assert "network error" in str(ei.value)

    # Owned client cleanup branch (no http_client passed) with unreachable port -> network ASRError
    asr_own = HTTPASRProvider(base_url="http://127.0.0.1:1", timeout=0.5)
    with pytest.raises(ASRError):
        await asr_own.transcribe(wav)
    # Missing local file raises FileNotFoundError before HTTP call
    with pytest.raises(FileNotFoundError):
        await asr_own.transcribe(tmp_path / "missing.wav")


async def test_local_whisper_mock_fallback_and_vad(tmp_path):
    wav = _write_wav(tmp_path / "speech.wav", (b"\x00\x00" * 400) + (b"\x40\x1f" * 800) + (b"\x00\x00" * 400), rate=8000)

    # MockASRProvider
    mock_asr = MockASRProvider("固定文本")
    r = await mock_asr.transcribe(wav)
    assert r.text == "固定文本" and mock_asr.name == "mock-asr"
    with pytest.raises(ASRError):
        await mock_asr.transcribe(tmp_path / "nope.wav")

    # LocalWhisperProvider with fake whisper module injected
    fake_whisper = SimpleNamespace(load_model=lambda size: SimpleNamespace(transcribe=lambda p, language=None: {"text": f"whisper:{size}", "language": language or "zh"}))
    old = sys.modules.get("whisper")
    sys.modules["whisper"] = fake_whisper
    try:
        lw = LocalWhisperProvider("tiny")
        assert lw.name == "whisper-tiny"
        out = await lw.transcribe(wav)
        assert out.text == "whisper:tiny"
    finally:
        if old is None:
            sys.modules.pop("whisper", None)
        else:
            sys.modules["whisper"] = old

    # LocalWhisper unavailable path
    sys.modules["whisper"] = None  # triggers ImportError on import whisper
    try:
        lw_missing = LocalWhisperProvider("base")
        with pytest.raises(ASRError):
            await lw_missing.transcribe(wav)
        # cached load error
        with pytest.raises(ASRError):
            lw_missing._ensure_model()
    finally:
        sys.modules.pop("whisper", None)

    # FallbackASR success on second, total failure error
    with pytest.raises(ValueError):
        FallbackASR([])
    f_asr = FallbackASR([MockASRProvider("a")])
    assert f_asr.name == "mock-asr"

    async def _fail(*a, **kw):
        raise ASRError("down")

    failing2 = MockASRProvider()
    failing2.transcribe = _fail  # type: ignore[method-assign]
    f2 = FallbackASR([failing2, mock_asr])
    out2 = await f2.transcribe(wav)
    assert out2.text == "固定文本"
    f3 = FallbackASR([failing2])
    with pytest.raises(ASRError) as e3:
        await f3.transcribe(wav)
    assert "all ASR providers failed" in str(e3.value)

    # PCM energy & VAD trim
    assert pcm_rms_energy(b"") == 0.0
    assert pcm_rms_energy(b"\x01") == 0.0  # odd byte trimmed
    assert pcm_rms_energy(b"\x40\x1f\x40\x1f") > 7000
    trimmed = trim_silence_wav(wav, tmp_path / "trimmed.wav", threshold=500, window_ms=50, pad_ms=0)
    with wave.open(str(trimmed), "rb") as wf:
        assert wf.getnframes() == 800

    # Pure silence returns original
    sil_wav = _write_wav(tmp_path / "sil.wav", b"\x00\x00" * 1000)
    sil_out = trim_silence_wav(sil_wav, tmp_path / "sil_out.wav")
    assert Path(sil_out).stat().st_size == Path(sil_wav).stat().st_size

    # Stereo WAV bypasses VAD copy
    st_wav = _write_wav(tmp_path / "st.wav", b"\x00\x01" * 1000, chans=2)
    st_out = trim_silence_wav(st_wav, tmp_path / "st_out.wav")
    assert Path(st_out).read_bytes() == Path(st_wav).read_bytes()


async def test_http_tts_piper_espeak_and_fallback(tmp_path):
    http_ok = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=b"ID3-fake-mp3")))
    tts = HTTPTTSProvider(base_url="http://tts.local", api_key="k", http_client=http_ok)
    out = await tts.synthesize("你好世界", tmp_path / "sub/tts.mp3", voice="nova")
    assert out.read_bytes() == b"ID3-fake-mp3" and tts.name == "http-tts"
    with pytest.raises(TTSError):
        await tts.synthesize("   ", tmp_path / "empty.mp3")

    http_err = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(400, text="bad voice")))
    tts_err = HTTPTTSProvider(base_url="http://tts.local", http_client=http_err)
    with pytest.raises(TTSError):
        await tts_err.synthesize("hi", tmp_path / "err.mp3")

    # Network error branch
    http_net = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: (_ for _ in ()).throw(httpx.ReadError("reset"))))
    tts_net = HTTPTTSProvider(base_url="http://tts.local", http_client=http_net)
    with pytest.raises(TTSError):
        await tts_net.synthesize("hi", tmp_path / "net.mp3")

    # Owned client path with unreachable local port
    tts_own = HTTPTTSProvider(base_url="http://127.0.0.1:1", timeout=0.5)
    with pytest.raises(TTSError):
        await tts_own.synthesize("hi", tmp_path / "own.mp3")

    # Piper & Espeak missing binary error paths
    piper = PiperTTSProvider(model_path="/m.onnx", piper_bin="definitely-missing-piper-bin")
    assert piper.name == "piper"
    with pytest.raises(TTSError):
        await piper.synthesize("hi", tmp_path / "p.wav")
    es = EspeakTTSProvider(bin_name="definitely-missing-espeak-bin")
    assert es.name == "definitely-missing-espeak-bin"
    with pytest.raises(TTSError):
        await es.synthesize("hi", tmp_path / "e.wav")

    # FallbackTTS
    with pytest.raises(ValueError):
        FallbackTTS([])

    async def ok_tts(text, dst_path, *, voice=""):
        Path(dst_path).write_bytes(b"ok")
        return Path(dst_path)

    good = HTTPTTSProvider(base_url="http://tts.local", http_client=http_ok)
    good.synthesize = ok_tts  # type: ignore[method-assign]
    ft = FallbackTTS([piper, good])
    assert ft.name == "piper+http-tts"
    assert (await ft.synthesize("hello", tmp_path / "f.wav")).exists()

    async def bad_tts(text, dst_path, *, voice=""):
        raise TTSError("broken")

    bad = HTTPTTSProvider(base_url="http://tts.local")
    bad.synthesize = bad_tts  # type: ignore[method-assign]
    with pytest.raises(TTSError) as ei:
        await FallbackTTS([bad]).synthesize("hello", tmp_path / "bad.wav")
    assert "all TTS providers failed" in str(ei.value)


async def test_audio_transcriber_and_whisper_backend(tmp_path, monkeypatch):
    # Fake ASR backend protocol
    class DummyBackend:
        def transcribe(self, wav_path: Path, *, language: str):
            return SimpleNamespace(text=f"ok:{language}", language=language, backend="dummy")

    src = _write_wav(tmp_path / "src.wav", b"\x00\x01" * 1600)

    # ffmpeg present path: mock create_subprocess_exec
    class FakeProc:
        returncode = 0

        async def communicate(self):
            return b"", b""

    real_create = asyncio.create_subprocess_exec

    async def fake_exec(*args, **kwargs):
        # write dst wav so transcribe_file's unlink works
        dst = Path(args[args.index("-i") + 1]).with_suffix(".norm.wav")
        Path(dst).write_bytes(b"wav")
        return FakeProc()

    t = AudioTranscriber(DummyBackend(), language="zh")
    monkeypatch.setattr("im_gateway.media.audio.shutil.which", lambda name: "/usr/bin/ffmpeg")
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    assert t.available is True
    res = await t.transcribe_file(src)
    assert res.text == "ok:zh"

    # ffmpeg failure branch
    class BadProc:
        returncode = 1

        async def communicate(self):
            return b"", b"invalid input"

    async def bad_exec(*args, **kwargs):
        return BadProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", bad_exec)
    with pytest.raises(TranscribeError):
        await t.normalize(src, tmp_path / "dst.wav")
    monkeypatch.setattr(asyncio, "create_subprocess_exec", real_create)

    # No backend / no ffmpeg branches
    monkeypatch.setattr("im_gateway.media.audio.shutil.which", lambda name: None)
    with pytest.raises(TranscribeError):
        await AudioTranscriber(DummyBackend()).normalize(src, tmp_path / "d.wav")
    with pytest.raises(TranscribeError):
        await AudioTranscriber(None).transcribe_file(src)

    # WhisperBackend via fake whisper module
    fake_whisper = SimpleNamespace(load_model=lambda name: SimpleNamespace(transcribe=lambda p, language=None: {"text": " 你好 "}))
    monkeypatch.setitem(sys.modules, "whisper", fake_whisper)
    wb = WhisperBackend("tiny")
    wr = wb.transcribe(src, language="zh")
    assert wr.text == "你好" and wr.backend == "whisper"

    monkeypatch.setitem(sys.modules, "whisper", None)
    with pytest.raises(TranscribeError):
        WhisperBackend()

    # try_whisper graceful degradation
    monkeypatch.setitem(sys.modules, "whisper", None)
    t_fallback = AudioTranscriber.try_whisper("tiny")
    assert t_fallback.available is False


def test_image_header_parsing_and_thumbnail():
    # Create PNG via Pillow and check dimension parser + thumbnail
    buf = io.BytesIO()
    Image.new("RGBA", (120, 80), (255, 0, 0, 128)).save(buf, format="PNG")
    png_bytes = buf.getvalue()
    info = parse_image_dimensions(png_bytes)
    assert info.width == 120 and info.height == 80 and info.format == "PNG"
    thumb = make_thumbnail(png_bytes, max_size=(50, 50), fmt="JPEG")
    ti = parse_image_dimensions(thumb)
    assert ti.format == "JPEG" and ti.width <= 50

    # GIF89a animated flag
    gif_hdr = b"GIF89a" + struct.pack("<HH", 32, 16) + b"\x00" * 16
    gi = parse_image_dimensions(gif_hdr)
    assert gi.format == "GIF" and gi.width == 32 and gi.animated is True

    # JPEG via Pillow
    jbuf = io.BytesIO()
    Image.new("RGB", (64, 48), (10, 20, 30)).save(jbuf, format="JPEG")
    ji = parse_image_dimensions(jbuf.getvalue())
    assert ji.format == "JPEG" and (ji.width, ji.height) == (64, 48)

    # WebP VP8X synthetic header
    webp = (
        b"RIFF" + struct.pack("<I", 26) + b"WEBPVP8X" + struct.pack("<I", 10)
        + b"\x0a\x00\x00\x00" + (100 - 1).to_bytes(3, "little") + (50 - 1).to_bytes(3, "little")
    )
    wi = parse_image_dimensions(webp)
    assert wi.format == "WEBP" and wi.width == 100 and wi.animated is True

    with pytest.raises(ValueError):
        parse_image_dimensions(b"too short")
    with pytest.raises(ValueError):
        parse_image_dimensions(b"X" * 40)
