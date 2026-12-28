"""Tests for declarative headless agent profiles and output extraction."""

from __future__ import annotations

import json

import pytest

from im_gateway.agent.profiles import (
    AgentProfile,
    ProfileRegistry,
    builtin_profiles,
    extract_reply_and_session,
)


def test_builtin_profiles_cover_major_agents() -> None:
    profiles = builtin_profiles()
    for name in ("claude-code", "codex", "gemini-cli", "opencode", "aider", "iflow-legacy"):
        assert name in profiles


def test_iflow_marked_deprecated() -> None:
    p = builtin_profiles()["iflow-legacy"]
    assert p.deprecated
    assert "migrate" in p.deprecation_notice.lower()


def test_registry_loads_custom_yaml(tmp_path: object) -> None:
    from pathlib import Path

    path = Path(tmp_path) / "profiles.yaml"  # type: ignore[arg-type]
    path.write_text(
        """
profiles:
  - name: my-local-agent
    description: test
    command: ["my-agent", "--prompt", "{prompt}"]
    prompt_mode: arg
    output_format: json
    reply_key: output.text
    session_key: meta.sid
""",
        encoding="utf-8",
    )
    reg = ProfileRegistry(extra_file=path)
    p = reg.get("my-local-agent")
    assert p.command == ["my-agent", "--prompt", "{prompt}"]
    assert p.reply_key == "output.text"
    with pytest.raises(KeyError, match="unknown agent profile"):
        reg.get("does-not-exist")


def test_extract_claude_json() -> None:
    p = builtin_profiles()["claude-code"]
    stdout = json.dumps({"result": "你好，在下杨维斯", "session_id": "sess-42"})
    reply, sid = extract_reply_and_session(stdout, p)
    assert reply == "你好，在下杨维斯"
    assert sid == "sess-42"


def test_extract_codex_jsonl() -> None:
    p = builtin_profiles()["codex"]
    lines = [
        json.dumps({"type": "thread.started", "thread_id": "thr-1"}),
        json.dumps({"type": "item.completed", "item": {"text": "第一段"}}),
        json.dumps({"type": "item.completed", "item": {"text": "第二段"}}),
        json.dumps({"type": "turn.completed"}),
    ]
    reply, _ = extract_reply_and_session("\n".join(lines), p)
    assert "第一段" in reply and "第二段" in reply


def test_extract_nested_dotpath() -> None:
    p = AgentProfile(
        name="nested", command=["x"], output_format="json",
        reply_key="output.text", session_key="meta.sid",
    )
    reply, sid = extract_reply_and_session(
        json.dumps({"output": {"text": "ok"}, "meta": {"sid": "abc"}}), p
    )
    assert reply == "ok" and sid == "abc"


def test_extract_plain_text() -> None:
    p = builtin_profiles()["codex-plain"]
    assert extract_reply_and_session("  hello world  ", p) == ("hello world", "")
