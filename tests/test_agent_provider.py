"""Tests for the headless agent subprocess driver and runtime."""

from __future__ import annotations

import asyncio
import json
import sys

import pytest

from im_gateway.agent.profiles import AgentProfile, ProfileRegistry
from im_gateway.agent.provider import (
    AgentError,
    AgentExecutableNotFoundError,
    AgentTimeoutError,
    HeadlessAgentProvider,
)
from im_gateway.agent.runtime import AgentRuntime
from im_gateway.config.settings import Settings
from im_gateway.domain.enums import ChannelType, EventPriority, MessageType
from im_gateway.domain.events import EventEnvelope
from im_gateway.storage.sqlite import SQLiteRepository


def _python_profile(*, mode: str = "stdin", fmt: str = "text", extra_args: list[str] | None = None) -> AgentProfile:
    """Build a profile that runs an inline Python script as a fake agent."""
    script = r"""
import sys, json
mode = sys.argv[1]
fmt = sys.argv[2]
prompt = sys.stdin.read() if mode == 'stdin' else (sys.argv[3] if len(sys.argv) > 3 else '')
if 'TIMEOUT' in prompt:
    import time; time.sleep(5)
if 'FAIL' in prompt:
    sys.stderr.write('boom'); sys.exit(2)
if fmt == 'json':
    print(json.dumps({'result': 'echo:' + prompt[-20:], 'session_id': 'sess-1'}, ensure_ascii=False))
elif fmt == 'jsonl':
    print(json.dumps({'type': 'item.completed', 'item': {'text': 'echo:' + prompt[-20:]}}))
else:
    print('echo:' + prompt[-20:])
"""
    cmd = [sys.executable, "-c", script, mode, fmt]
    if extra_args:
        cmd.extend(extra_args)
    return AgentProfile(
        name="fake-agent",
        command=cmd,
        prompt_mode=mode,  # type: ignore[arg-type]
        output_format=fmt,  # type: ignore[arg-type]
        reply_key="result" if fmt == "json" else "",
        session_key="session_id" if fmt == "json" else "",
        reply_event="item.completed" if fmt == "jsonl" else "",
        reply_event_key="item.text" if fmt == "jsonl" else "",
    )


@pytest.mark.asyncio
async def test_provider_stdin_text() -> None:
    provider = HeadlessAgentProvider(_python_profile(mode="stdin", fmt="text"))
    res = await provider.complete("你好世界")
    assert res.reply.startswith("echo:")
    assert "你好世界" in res.reply


@pytest.mark.asyncio
async def test_provider_arg_json_with_session() -> None:
    # inline script reads prompt from argv[3]
    p = _python_profile(mode="arg", fmt="json", extra_args=["{prompt}"])
    provider = HeadlessAgentProvider(p)
    res = await provider.complete("测试内容")
    assert res.session_id == "sess-1"
    assert "测试内容" in res.reply


@pytest.mark.asyncio
async def test_provider_timeout() -> None:
    provider = HeadlessAgentProvider(_python_profile(), default_timeout=1)
    with pytest.raises(AgentTimeoutError):
        await provider.complete("TIMEOUT")


@pytest.mark.asyncio
async def test_provider_nonzero_exit() -> None:
    provider = HeadlessAgentProvider(_python_profile())
    with pytest.raises(AgentError, match="exited with code 2"):
        await provider.complete("FAIL")


@pytest.mark.asyncio
async def test_provider_missing_executable() -> None:
    p = AgentProfile(name="missing", command=["nonexistent-binary-xyz-999"])
    with pytest.raises(AgentExecutableNotFoundError):
        await HeadlessAgentProvider(p).complete("hi")


@pytest.mark.asyncio
async def test_runtime_end_to_end(repo: SQLiteRepository) -> None:
    provider = HeadlessAgentProvider(_python_profile())
    settings = Settings()
    rt = AgentRuntime(provider=provider, repo=repo, settings=settings)
    ev = EventEnvelope(
        event_id="e1",
        channel=ChannelType.FEISHU,
        event_type="im.message.receive_v1",
        priority=EventPriority.NORMAL,
        chat_id="chat-1",
        sender_id="ou_1",
        message_id="m1",
        message_type=MessageType.TEXT,
        text="你好",
    )
    result = await rt.handle(ev)
    assert result.reply.startswith("echo:")
    assert result.provider == "fake-agent"
    session = repo.load_session("feishu", "chat-1")
    assert session is not None and len(session.messages) == 2
