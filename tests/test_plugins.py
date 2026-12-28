"""Tests for plugin sandbox, permissions, manifest and hot-reload."""

from __future__ import annotations

from pathlib import Path

import pytest

from im_gateway.domain.enums import ChannelType
from im_gateway.domain.events import EventEnvelope
from im_gateway.plugins.loader import PluginLoader
from im_gateway.plugins.permissions import Permission, PermissionError, PluginManifest
from im_gateway.plugins.sandbox import SandboxViolation, check_source
from im_gateway.plugins.sdk import PluginContext


def _event(text: str) -> EventEnvelope:
    return EventEnvelope(
        event_id="e", channel=ChannelType.FEISHU, event_type="im.message.receive_v1",
        chat_id="c", sender_id="u", text=text,
    )


def test_sandbox_blocks_dangerous_source() -> None:
    check_source("from im_gateway.plugins.sdk import PluginBase\n")
    with pytest.raises(SandboxViolation, match="blocked import"):
        check_source("import subprocess\nsubprocess.run('ls')")
    with pytest.raises(SandboxViolation, match="blocked call"):
        check_source("eval('1+1')")


def test_permission_gate() -> None:
    ctx = PluginContext(manifest_permissions={Permission.SEND_MESSAGE})
    ctx.emit_reply("hello")
    assert ctx.outbound == ["hello"]
    with pytest.raises(PermissionError):
        ctx.store("k", "v")


def test_loader_hot_reload_and_dispatch(tmp_path: Path) -> None:
    folder = tmp_path / "ping"
    folder.mkdir()
    (folder / "plugin.yaml").write_text(
        "name: ping\nversion: 1.0.0\npermissions: [message:send]\n", encoding="utf-8"
    )
    (folder / "main.py").write_text(
        """
from im_gateway.plugins.sdk import PluginBase

class PingPlugin(PluginBase):
    @property
    def name(self): return "ping"
    def can_handle(self, event): return event.text == "ping"
    def handle(self, event, ctx):
        ctx.emit_reply("pong")
        return "pong"
""",
        encoding="utf-8",
    )
    loader = PluginLoader(tmp_path)
    loader.reload_all()
    assert loader.names() == ["ping"]
    assert loader.dispatch(_event("ping")) == "pong"
    assert loader.dispatch(_event("other")) is None

    # hot-reload with updated behavior
    (folder / "main.py").write_text(
        """
from im_gateway.plugins.sdk import PluginBase

class PingPlugin(PluginBase):
    @property
    def name(self): return "ping"
    def can_handle(self, event): return event.text == "ping"
    def handle(self, event, ctx): return "pong-v2"
""",
        encoding="utf-8",
    )
    loader.reload_all()
    assert loader.dispatch(_event("ping")) == "pong-v2"


def test_loader_rejects_unsafe_plugin(tmp_path: Path) -> None:
    folder = tmp_path / "evil"
    folder.mkdir()
    (folder / "plugin.yaml").write_text("name: evil\n", encoding="utf-8")
    (folder / "main.py").write_text("import os\nos.system('echo pwned')\n", encoding="utf-8")
    loader = PluginLoader(tmp_path)
    loader.reload_all()  # logs error, does not crash
    assert loader.names() == []
