"""Tests for storage repository."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from im_gateway.domain.enums import ChannelType, DeliveryStatus, SessionState
from im_gateway.domain.events import OutboundMessage
from im_gateway.domain.messages import ChatMessage
from im_gateway.domain.sessions import Session, SessionContext
from im_gateway.storage.sqlite import SQLiteRepository


def test_event_dedup(repo: SQLiteRepository) -> None:
    assert repo.claim_event("evt-1") is True
    assert repo.claim_event("evt-1") is False
    assert repo.claim_event("evt-2") is True


def test_clean_expired_events(repo: SQLiteRepository) -> None:
    assert repo.claim_event("old") is True
    future = datetime.now(UTC) + timedelta(days=1)
    assert repo.clean_expired_events(future) == 1
    assert repo.claim_event("old") is True  # can be claimed again


def test_session_roundtrip(repo: SQLiteRepository) -> None:
    s = Session(
        session_id="s1",
        channel=ChannelType.FEISHU,
        chat_id="chat-1",
        state=SessionState.ACTIVE,
        context=SessionContext(provider_conversation_id="conv-9", persona="yangweisi"),
    )
    s.append(ChatMessage.from_text("m1", "user", "你好"))
    s.append(ChatMessage.from_text("m2", "assistant", "在下杨维斯"))
    repo.save_session(s)

    loaded = repo.load_session("feishu", "chat-1")
    assert loaded is not None
    assert loaded.session_id == "s1"
    assert loaded.context.provider_conversation_id == "conv-9"
    assert len(loaded.messages) == 2
    assert loaded.messages[0].plain_text == "你好"

    # upsert
    s.state = SessionState.IDLE
    repo.save_session(s)
    loaded2 = repo.load_session("feishu", "chat-1")
    assert loaded2 is not None and loaded2.state is SessionState.IDLE


def test_clean_idle_sessions(repo: SQLiteRepository) -> None:
    s = Session(session_id="s", channel=ChannelType.FEISHU, chat_id="c")
    repo.save_session(s)
    assert repo.clean_idle_sessions(datetime.now(UTC) + timedelta(hours=1)) == 1
    assert repo.load_session("feishu", "c") is None


def test_outbound_status(repo: SQLiteRepository) -> None:
    m = OutboundMessage(
        message_id="out-1", channel=ChannelType.FEISHU, target_id="ou_1", content="hi"
    )
    repo.save_outbound(m)
    repo.update_delivery_status("out-1", DeliveryStatus.SENT)
    repo.append_audit("msg.sent", actor="ou_1", detail="ok", trace_id="t1")
