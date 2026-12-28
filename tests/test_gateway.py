"""Tests for Feishu crypto/parser, router, dispatcher and FastAPI app."""

from __future__ import annotations

import base64
import hashlib
import json
import time

import pytest
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from im_gateway.config.settings import Settings
from im_gateway.domain.enums import ChannelType, EventPriority, MessageType
from im_gateway.domain.events import EventEnvelope
from im_gateway.gateway.dispatcher import EventDispatcher
from im_gateway.gateway.router import Route, Router
from im_gateway.im.feishu.crypto import FeishuCrypto, SignatureError
from im_gateway.im.feishu.parser import FeishuEventParser
from im_gateway.storage.sqlite import SQLiteRepository


def _sign(body: str, *, timestamp: str, nonce: str, encrypt_key: str) -> str:
    return hashlib.sha256(f"{timestamp}{nonce}{encrypt_key}{body}".encode()).hexdigest()


def test_feishu_signature_valid_and_invalid() -> None:
    crypto = FeishuCrypto(encrypt_key="k", timestamp_tolerance=300)
    ts, nonce, body = str(int(time.time())), "n1", '{"a":1}'
    sig = _sign(body, timestamp=ts, nonce=nonce, encrypt_key="k")
    assert crypto.verify_signature(timestamp=ts, nonce=nonce, body=body, signature=sig)
    assert not crypto.verify_signature(timestamp=ts, nonce=nonce, body=body, signature="bad")
    assert not crypto.verify_signature(
        timestamp=str(int(time.time()) - 9999), nonce=nonce, body=body, signature=sig
    )


def test_feishu_decrypt_roundtrip() -> None:
    key = "test-encrypt-key"
    aes_key = hashlib.sha256(key.encode()).digest()
    plaintext = json.dumps({"type": "url_verification", "challenge": "c1"}).encode()
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    iv = b"0123456789abcdef"
    enc = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).encryptor()
    ct = enc.update(padded) + enc.finalize()
    blob = base64.b64encode(iv + ct).decode()

    crypto = FeishuCrypto(encrypt_key=key)
    assert crypto.decrypt(blob)["challenge"] == "c1"


def test_feishu_parser_normalizes_text_and_ignores_bot() -> None:
    parser = FeishuEventParser()
    payload = {
        "type": "event_callback",
        "header": {"event_id": "evt1", "event_type": "im.message.receive_v1"},
        "event": {
            "sender": {"sender_type": "user", "sender_id": {"open_id": "ou_1"}},
            "message": {
                "message_id": "m1", "chat_id": "oc_1", "message_type": "text",
                "content": json.dumps({"text": "  你好  "}),
            },
        },
    }
    env = parser.parse(payload)
    assert env is not None
    assert env.text == "你好"
    assert env.sender_id == "ou_1"
    assert env.channel is ChannelType.FEISHU
    assert env.message_type is MessageType.TEXT

    payload["event"]["sender"]["sender_type"] = "app"
    assert parser.parse(payload) is None
    assert parser.parse({"type": "url_verification", "challenge": "x"}) is None


def test_router_priority_and_patterns() -> None:
    router = Router()
    router.add(Route("help", "help", text_pattern=r"^/help", priority=10))
    router.add(Route("default", "agent"))
    ev = EventEnvelope(
        event_id="e", channel=ChannelType.FEISHU, event_type="im.message.receive_v1",
        chat_id="c", sender_id="u", text="/help",
    )
    r1 = router.resolve(ev)
    assert r1 is not None and r1.handler == "help"
    ev.text = "normal chat"
    r2 = router.resolve(ev)
    assert r2 is not None and r2.handler == "agent"


@pytest.mark.asyncio
async def test_dispatcher_dedup_and_dead_letter(repo: SQLiteRepository) -> None:
    calls: list[str] = []

    async def failing(event: EventEnvelope) -> None:
        calls.append(event.event_id)
        raise RuntimeError("boom")

    d = EventDispatcher(
        repo=repo, router=Router([Route("r", "bad")]), handlers={"bad": failing}, max_retries=1
    )
    d.start()
    try:
        ev = EventEnvelope(
            event_id="evt-dedup", channel=ChannelType.FEISHU,
            event_type="im.message.receive_v1", chat_id="c", sender_id="u", text="hi",
        )
        assert await d.submit(ev) is True
        assert await d.submit(ev) is False  # duplicate rejected
        for _ in range(50):
            if d.dead_letters:
                break
            await __import__("asyncio").sleep(0.02)
        assert len(d.dead_letters) == 1
        assert calls == ["evt-dedup"] * 2  # initial + 1 retry
    finally:
        await d.stop()


def test_app_factory_and_health(tmp_path: object) -> None:
    from pathlib import Path

    from fastapi.testclient import TestClient

    from im_gateway.app import build_app

    cfg = Settings(
        sqlite_path=Path(tmp_path) / "app.db",  # type: ignore[arg-type]
        agent_provider="custom-stdio",
        feishu_app_id="cli_test1234",
        feishu_app_secret="s",
    )
    application = build_app(cfg)
    with TestClient(application) as client:
        assert client.get("/").json()["agent_profile"] == "custom-stdio"
        assert "available" in client.get("/profiles").json()
        assert "counters" in client.get("/metrics").json()
