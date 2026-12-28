from __future__ import annotations

import asyncio
import io
import zipfile
from pathlib import Path

import pytest
import yaml

from im_gateway.domain.enums import ChannelType
from im_gateway.domain.events import EventEnvelope
from im_gateway.plugins.builtin_catalog import install_builtin_plugins
from im_gateway.plugins.hooks import HookBus
from im_gateway.plugins.loader import PluginLoader
from im_gateway.plugins.market import PackageSecurityError, PluginPackageManager
from im_gateway.plugins.permissions import PluginManifest
from im_gateway.plugins.subprocess_host import SandboxedPluginLoader, SubprocessPluginError


def _ev(text: str, eid: str = "e1") -> EventEnvelope:
    return EventEnvelope(
        event_id=eid, channel=ChannelType.FEISHU, event_type="im.message.receive_v1",
        chat_id="c1", sender_id="u1", text=text,
    )


@pytest.mark.asyncio
async def test_hook_bus_priority_timeout_and_circuit() -> None:
    bus = HookBus(max_consecutive_errors=2, default_timeout=0.1)
    order = []

    async def h1(p):
        order.append("h1")
        p["text"] = p["text"] + "+h1"
        return p

    def h2(p):
        order.append("h2")
        p["text"] = p["text"] + "+h2"

    async def slow(p):
        await asyncio.sleep(2.0)
        p["text"] = "slow"

    bus.register("p", "transform_event", h2, priority=20)
    bus.register("p", "transform_event", h1, priority=10)
    bus.register("slow", "transform_event", slow, priority=30, timeout_seconds=0.05)
    out = await bus.run("transform_event", {"text": "base"})
    assert order[:2] == ["h1", "h2"] and out["text"] == "base+h1+h2"

    # Force auto-disable after 2 errors on a failing hook
    async def boom(p):
        raise RuntimeError("x")
    bus.register("bad", "post_agent_reply", boom)
    for _ in range(3):
        await bus.run("post_agent_reply", {})
    stats = {(s["plugin"], s["hook"]): s for s in bus.stats()}
    assert stats[("bad", "post_agent_reply")]["disabled"]
    bus.reenable("bad", "post_agent_reply")
    assert not stats[("bad", "post_agent_reply")]["errors"] == 0  # counters preserved


def test_inprocess_builtin_plugins_work(tmp_path: Path) -> None:
    root = tmp_path / "plugins"
    names = install_builtin_plugins(root, enable_disabled=True)
    assert len(names) == 8

    loader = PluginLoader(root)
    loader.reload_all()
    assert "classic-quotes" in loader.names()
    assert loader.dispatch(_ev("/quote")) and "《" in loader.dispatch(_ev("/quote"))
    assert "《泊秦淮》" in loader.dispatch(_ev("/quote 杜牧")) or "杜牧" in loader.dispatch(_ev("/quote 杜牧"))
    import hashlib
    assert hashlib.sha256(b"abc").hexdigest() in loader.dispatch(_ev("/hash sha256 abc"))
    assert loader.dispatch(_ev("/base64 中文")) == "5Lit5paH"
    assert loader.dispatch(_ev("/unbase64 5Lit5paH")) == "中文"
    assert "408" in loader.dispatch(_ev("/calc 12*34"))
    assert "金圣叹批" in loader.dispatch(_ev("/jinshentan 人工智能写文章"))
    assert "本地要点摘要" in loader.dispatch(_ev("/summary 第一句是开篇总论。第二句提到关键数据123。第三句补充细节。第四句总结展望。" * 2))
    # sensitive-guard enabled via flag blocks banned content
    assert "合规过滤" in loader.dispatch(_ev("代开发票联系"))


def test_subprocess_sandbox_isolates_timeout_and_crashes(tmp_path: Path) -> None:
    root = tmp_path / "sandbox_plugins"
    install_builtin_plugins(root, only=["health-echo", "text-toolbox"])

    # Create a poison plugin that hangs forever in handle
    poison = root / "poison"
    poison.mkdir()
    (poison / "plugin.yaml").write_text(
        yaml.safe_dump({
            "name": "poison", "version": "1.0.0",
            "resources": {"max_wall_seconds": 1.2, "max_cpu_seconds": 30, "max_memory_mb": 512, "max_open_files": 128},
        }),
        encoding="utf-8",
    )
    (poison / "main.py").write_text(
        """
from im_gateway.plugins.sdk import PluginBase
class PoisonPlugin(PluginBase):
    @property
    def name(self): return "poison"
    def can_handle(self, event): return event.text == "hang"
    def handle(self, event, ctx):
        while True:
            pass
""",
        encoding="utf-8",
    )

    sb = SandboxedPluginLoader(root)
    loaded = sb.load_all()
    assert "health-echo" in loaded and "poison" in loaded
    try:
        # Good plugin works in subprocess
        assert sb.dispatch(_ev("ping")).startswith("pong")
        import hashlib
        assert hashlib.sha256(b"abc").hexdigest() in sb.dispatch(_ev("/hash sha256 abc"))
        # Hang plugin times out inside subprocess; dispatcher catches & falls through
        assert sb.dispatch(_ev("hang")) is None
        # Direct client call surfaces SubprocessPluginError timeout
        with pytest.raises(SubprocessPluginError, match="timed out"):
            sb._clients["poison"].handle(_ev("hang").model_dump(mode="json"))
        # Still responsive after killing hung child
        assert sb.dispatch(_ev("ping")).startswith("pong")
        st = {s["name"]: s for s in sb.stats()}
        assert st["poison"]["timeouts"] >= 1

        # Disable/enable toggle works
        assert sb.set_enabled("health-echo", False)
        assert sb.dispatch(_ev("ping")) is None
        assert sb.set_enabled("health-echo", True)
        assert sb.reload_plugin("health-echo")
        assert sb.dispatch(_ev("ping")) is not None
    finally:
        sb.close_all()


def _make_plugin_dir(base: Path, name: str, version: str, body: str) -> Path:
    d = base / f"{name}-{version}"
    d.mkdir(parents=True)
    (d / "plugin.yaml").write_text(f"name: {name}\nversion: {version}\n", encoding="utf-8")
    (d / "main.py").write_text(body, encoding="utf-8")
    return d


def test_market_install_upgrade_rollback_and_zip_traversal_block(tmp_path: Path) -> None:
    store = PluginPackageManager(tmp_path / "store")
    src = _make_plugin_dir(tmp_path, "demo", "1.0.0", "X = 1\n")
    r1 = store.install_from_dir(src)
    assert r1["version"] == "1.0.0" and store.active_dir("demo").name == "1.0.0"

    src2 = _make_plugin_dir(tmp_path, "demo", "2.0.0", "X = 2\n")
    store.install_from_dir(src2)
    assert store.active_dir("demo").name == "2.0.0"
    rb = store.rollback("demo")
    assert rb["current"] == "1.0.0" and rb["previous"] == "2.0.0"
    assert store.uninstall("demo") and store.active_dir("demo") is None

    # Zip Slip traversal must be rejected
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../escape.py", "print('escape')")
        zf.writestr("plugin.yaml", "name: evil\nversion: 1.0.0\n")
    with pytest.raises(PackageSecurityError):
        store.install_from_archive(evil_zip)
    assert not (tmp_path / "escape.py").exists()

    # Symlink member in zip must be rejected
    sym_zip = tmp_path / "sym.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        zi = zipfile.ZipInfo("link.py")
        zi.external_attr = 0o120777 << 16  # symlink
        zf.writestr(zi, "/etc/passwd")
        zf.writestr("plugin.yaml", "name: sym\nversion: 1.0.0\n")
    with pytest.raises(PackageSecurityError):
        store.install_from_archive(sym_zip)

    # Valid zip wrapped in a folder installs fine
    wrap_zip = tmp_path / "wrap.zip"
    with zipfile.ZipFile(wrap_zip, "w") as zf:
        zf.writestr("pkg/plugin.yaml", "name: wrapok\nversion: 1.2.0\nentry: main.py\n")
        zf.writestr("pkg/main.py", "Y = 3\n")
    res = store.install_from_archive(wrap_zip)
    assert res["name"] == "wrapok" and (store.active_dir("wrapok") / "main.py").exists()
