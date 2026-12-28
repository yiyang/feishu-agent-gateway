"""Declarative headless-agent profiles.

iFlow CLI was retired. Rather than hard-coding another single vendor, the
gateway models every headless agent as a *declarative profile*: a command
template, how the prompt is delivered, how stdout is parsed, and how a
conversation id is resumed. Adding a new agent is a config change, not a code
change.
"""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator


class PromptMode(StrEnum):
    STDIN = "stdin"
    ARG = "arg"
    FILE = "file"


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"
    JSONL = "jsonl"


class AgentProfile(BaseModel):
    """Complete description of how to drive one headless agent CLI."""

    name: str = Field(min_length=1)
    description: str = ""
    command: list[str] = Field(min_length=1)
    prompt_mode: PromptMode = PromptMode.STDIN
    output_format: OutputFormat = OutputFormat.TEXT

    # Template placeholders available in command args: {prompt}, {prompt_file},
    # {session}, {model}, {cwd}. Used when prompt_mode=ARG/FILE or for flags.
    session_flag: str = ""  # e.g. "--resume {session}" ; empty => no resume
    model_flag: str = ""  # e.g. "--model {model}"

    # Extraction rules for structured output.
    reply_key: str = ""  # JSON: top-level key, dot-path supported
    reply_event: str = ""  # JSONL: event type to match (e.g. "result")
    reply_event_key: str = ""  # JSONL: key inside matched event
    session_key: str = ""  # JSON/JSONL: key holding conversation id

    env: dict[str, str] = Field(default_factory=dict)
    timeout_seconds: int | None = None
    deprecated: bool = False
    deprecation_notice: str = ""

    @field_validator("command")
    @classmethod
    def _nonempty_command(cls, value: list[str]) -> list[str]:
        if not value or not value[0].strip():
            raise ValueError("command must start with an executable")
        return value


def builtin_profiles() -> dict[str, AgentProfile]:
    """Built-in profiles for widely used headless coding agents."""
    raw: list[dict[str, Any]] = [
        {
            "name": "claude-code",
            "description": "Claude Code headless (--print, JSON output, --resume)",
            "command": ["claude", "-p", "--output-format", "json"],
            "prompt_mode": "stdin",
            "output_format": "json",
            "reply_key": "result",
            "session_key": "session_id",
            "session_flag": "--resume {session}",
        },
        {
            "name": "claude-code-plain",
            "description": "Claude Code headless, plain text output",
            "command": ["claude", "-p"],
            "prompt_mode": "stdin",
            "output_format": "text",
        },
        {
            "name": "codex",
            "description": "OpenAI Codex CLI exec mode (JSONL events)",
            "command": ["codex", "exec", "--json"],
            "prompt_mode": "arg",
            "output_format": "jsonl",
            "reply_event": "item.completed",
            "reply_event_key": "item.text",
            "session_flag": "resume {session}",
        },
        {
            "name": "codex-plain",
            "description": "OpenAI Codex CLI exec mode, plain text",
            "command": ["codex", "exec"],
            "prompt_mode": "arg",
            "output_format": "text",
        },
        {
            "name": "gemini-cli",
            "description": "Gemini CLI headless (--output-format json)",
            "command": ["gemini", "--output-format", "json"],
            "prompt_mode": "arg",
            "output_format": "json",
            "reply_key": "response",
        },
        {
            "name": "opencode",
            "description": "OpenCode run mode",
            "command": ["opencode", "run", "--format", "json"],
            "prompt_mode": "arg",
            "output_format": "json",
            "reply_key": "text",
        },
        {
            "name": "aider",
            "description": "Aider headless message mode",
            "command": ["aider", "--yes", "--no-auto-commits"],
            "prompt_mode": "arg",
            "command_suffix": ["--message", "{prompt}"],
            "output_format": "text",
        },
        {
            "name": "iflow-legacy",
            "description": "Legacy iFlow CLI (retired — kept only for migration)",
            "command": ["iflow", "-p"],
            "prompt_mode": "arg",
            "output_format": "text",
            "deprecated": True,
            "deprecation_notice": "iFlow has been shut down; migrate to an active profile.",
        },
        {
            "name": "custom-stdio",
            "description": "Generic stdin -> stdout text agent",
            "command": ["cat"],
            "prompt_mode": "stdin",
            "output_format": "text",
        },
    ]
    profiles: dict[str, AgentProfile] = {}
    for item in raw:
        # Move non-model fields into command template if present.
        suffix = item.pop("command_suffix", None)
        if suffix:
            item["command"] = list(item["command"]) + list(suffix)
        p = AgentProfile.model_validate(item)
        profiles[p.name] = p
    return profiles


class ProfileRegistry:
    """Loads built-in and user-supplied agent profiles."""

    def __init__(self, *, extra_file: Path | str | None = None) -> None:
        self._profiles = builtin_profiles()
        if extra_file is not None:
            self.load_file(Path(extra_file))

    def load_file(self, path: Path) -> None:
        if not path.exists():
            raise FileNotFoundError(f"agent profiles file not found: {path}")
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if isinstance(data, list):
            entries = data
        elif isinstance(data, dict):
            entries = data.get("profiles", [])
        else:
            raise ValueError("profiles file must be a list or a mapping with 'profiles'")
        for entry in entries:
            profile = AgentProfile.model_validate(entry)
            self._profiles[profile.name] = profile

    def get(self, name: str) -> AgentProfile:
        try:
            return self._profiles[name]
        except KeyError as exc:
            raise KeyError(
                f"unknown agent profile '{name}'; available: {', '.join(sorted(self._profiles))}"
            ) from exc

    def register(self, profile: AgentProfile) -> None:
        self._profiles[profile.name] = profile

    def names(self) -> list[str]:
        return sorted(self._profiles)

    def all(self) -> dict[str, AgentProfile]:
        return dict(self._profiles)


def _dig(obj: Any, dotted: str) -> Any:
    cur: Any = obj
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def extract_reply_and_session(stdout: str, profile: AgentProfile) -> tuple[str, str]:
    """Parse an agent's stdout into (reply_text, session_id)."""
    text = stdout.strip()
    if not text:
        return "", ""

    if profile.output_format is OutputFormat.TEXT:
        return text, ""

    if profile.output_format is OutputFormat.JSON:
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            # Some agents print a banner before the JSON blob; try last line.
            for line in reversed(text.splitlines()):
                try:
                    data = json.loads(line)
                    break
                except json.JSONDecodeError:
                    continue
            else:
                return text, ""
        reply = _dig(data, profile.reply_key) if profile.reply_key else None
        session = _dig(data, profile.session_key) if profile.session_key else None
        return (str(reply) if reply is not None else text), (str(session) if session else "")

    # JSONL / stream-json
    replies: list[str] = []
    session = ""
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            replies.append(line)
            continue
        if profile.session_key:
            sid = _dig(obj, profile.session_key)
            if sid:
                session = str(sid)
        if profile.reply_event and obj.get("type") == profile.reply_event:
            val = _dig(obj, profile.reply_event_key) if profile.reply_event_key else None
            if val is None:
                val = obj.get("text") or obj.get("result")
            if val:
                replies.append(str(val))
        elif not profile.reply_event and profile.reply_key:
            val = _dig(obj, profile.reply_key)
            if val:
                replies.append(str(val))
        elif not profile.reply_event and not profile.reply_key and isinstance(obj, dict):
            val = obj.get("text") or obj.get("result") or obj.get("response")
            if val:
                replies.append(str(val))
    return "\n".join(replies).strip(), session
