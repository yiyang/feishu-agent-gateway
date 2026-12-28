"""Regression tests for AST hardening, restricted builtins and plugin timeouts."""

from __future__ import annotations

from pathlib import Path

import pytest

from im_gateway.domain.enums import ChannelType
from im_gateway.domain.events import EventEnvelope
from im_gateway.plugins.loader import PluginLoader
from im_gateway.plugins.sandbox import (
    PluginSandbox,
    SandboxTimeout,
    SandboxViolation,
    check_source,
)


def _event(text: str) -> EventEnvelope:
    return EventEnvelope(
        event_id="e", channel=ChannelType.FEISHU, event_type="im.message.receive_v1",
        chat_id="c", sender_id="u", text=text,
    )


def test_check_source_extended_rules() -> None:
    check_source("from im_gateway.plugins.sdk import PluginBase\nx = len('abc')\n")
    with pytest.raises(SandboxViolation, match="blocked import"):
        check_source("import urllib.request\n")
    with pytest.raises(SandboxViolation, match="blocked call"):
        check_source("eval('1+1')\n")
    with pytest.raises(SandboxViolation, match="magic attribute"):
        check_source("x = ().__class__.__base__\n")


def test_sandbox_execute_restricts_builtins_and_times_out() -> None:
    sandbox = PluginSandbox(default_timeout_sec=0.05)
    try:
        assert sandbox.execute(lambda x: x + 1, 41) == 42

        def use_eval():
            return eval("1+1")  # noqa: S307 - intentionally blocked by sandbox

        with pytest.raises(NameError):
            sandbox.execute(use_eval)

        def slow():
            total = 0
            for i in range(5_000_000):
                total += i
            return total

        with pytest.raises(SandboxTimeout):
            sandbox.execute(slow, timeout_sec=0.02)
    finally:
        sandbox.shutdown()


def test_loader_skips_timed_out_plugin(tmp_path: Path) -> None:
    slow_dir = tmp_path / "a_slow"
    slow_dir.mkdir()
    (slow_dir / "plugin.yaml").write_text("name: slow\n", encoding="utf-8")
    (slow_dir / "main.py").write_text(
        """
from im_gateway.plugins.sdk import PluginBase

class SlowPlugin(PluginBase):
    @property
    def name(self): return "slow"
    def can_handle(self, event): return event.text == "hello"
    def handle(self, event, ctx):
        total = 0
        for i in range(5_000_000):
            total += i
        return str(total)
""",
        encoding="utf-8",
    )
    fast_dir = tmp_path / "b_fast"
    fast_dir.mkdir()
    (fast_dir / "plugin.yaml").write_text("name: fast\n", encoding="utf-8")
    (fast_dir / "main.py").write_text(
        """
from im_gateway.plugins.sdk import PluginBase

class FastPlugin(PluginBase):
    @property
    def name(self): return "fast"
    def can_handle(self, event): return event.text == "hello"
    def handle(self, event, ctx): return "fast-reply"
""",
        encoding="utf-8",
    )
    loader = PluginLoader(tmp_path, PluginSandbox(default_timeout_sec=0.02))
    try:
        loader.reload_all()
        assert loader.dispatch(_event("hello")) == "fast-reply"
    finally:
        loader._sandbox.shutdown()
