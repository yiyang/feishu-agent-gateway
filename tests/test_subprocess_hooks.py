"""Domain 12c tests: subprocess plugin HookBus IPC bridge, lifecycle and config parity."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from im_gateway.admin.service import AdminContext, AdminService
from im_gateway.app import build_app
from im_gateway.config.settings import Settings
from im_gateway.domain.events import EventEnvelope
from im_gateway.plugins.hooks import HookBus
from im_gateway.plugins.loader import PluginLoader
from im_gateway.plugins.subprocess_host import SandboxedPluginLoader
from im_gateway.storage.sqlite import SQLiteRepository

_GOOD_RES = {"max_wall_seconds": 5.0, "max_cpu_seconds": 30, "max_memory_mb": 512, "max_open_files": 128}

_BASE_CLASS = """
from im_gateway.plugins.sdk import PluginBase

class _HookPlugin(PluginBase):
    @property
    def name(self):
        return "generic"

    def can_handle(self, event):
        return event.text.startswith("/direct")

    def handle(self, event, ctx):
        return "direct-reply:" + event.text
"""


@pytest.fixture
def spawned_loaders() -> list[SandboxedPluginLoader]:
    loaders: list[SandboxedPluginLoader] = []
    yield loaders
    for ld in loaders:
        try:
            ld.close_all()
        except Exception:
            pass


def _write_plugin(
    root: Path,
    name: str,
    body_code: str,
    *,
    hooks: list[str] | None = None,
    default_config: dict[str, Any] | None = None,
    resources: dict[str, Any] | None = None,
    enabled: bool = True,
) -> Path:
    folder = root / name
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "main.py").write_text(body_code, encoding="utf-8")
    manifest = {
        "name": name,
        "version": "1.2.3",
        "entry": "main.py",
        "permissions": ["message:read"],
        "hooks": hooks or [],
        "default_config": default_config or {},
        "resources": resources or dict(_GOOD_RES),
        "enabled": enabled,
    }
    (folder / "plugin.yaml").write_text(yaml.safe_dump(manifest, allow_unicode=True), encoding="utf-8")
    return folder


def _make_loader(root: Path, spawned: list[SandboxedPluginLoader], bus: HookBus | None = None, **kw) -> SandboxedPluginLoader:
    loader = SandboxedPluginLoader(root, hook_bus=bus, **kw)
    spawned.append(loader)
    loaded = loader.load_all()
    assert loaded, "expected at least one sandboxed plugin to load"
    return loader


# ---------------------------------------------------------------------------
# 1. Hook discovery strategies, priority ordering and async support
# ---------------------------------------------------------------------------

async def test_sandbox_hook_binding_lookup_strategies_and_priority(tmp_path: Path, spawned_loaders):
    root = tmp_path / "plugins"

    # Plugin 1: HOOK_HANDLERS dict for transform_event (priority 10) + method for pre_agent_prompt (priority 40)
    src1 = """
from im_gateway.plugins.sdk import PluginBase

HOOK_PRIORITIES = {"transform_event": 10, "pre_agent_prompt": 40}

async def _ho_transform(payload):
    return {"text": payload.get("text", "") + "|DICT-P10"}

class CustomPlugin(PluginBase):
    @property
    def name(self):
        return "p-dict"
    def can_handle(self, event):
        return False
    def handle(self, event, ctx):
        return None
    def pre_agent_prompt(self, payload):
        return {"text": payload.get("text", "") + "|METHOD-P40"}

HOOK_HANDLERS = {"transform_event": _ho_transform}
"""
    _write_plugin(root, "p-dict", src1, hooks=["transform_event", "pre_agent_prompt", "on_schedule"])

    # Plugin 2: module-level function handler for post_agent_reply (priority 150)
    src2 = """
from im_gateway.plugins.sdk import PluginBase

HOOK_PRIORITIES = {"post_agent_reply": 150}

def post_agent_reply(payload):
    return {"reply": payload.get("reply", "") + "|FUNC-P150"}

class SecondPlugin(PluginBase):
    @property
    def name(self):
        return "p-func"
    def can_handle(self, event):
        return False
    def handle(self, event, ctx):
        return None
"""
    _write_plugin(root, "p-func", src2, hooks=["post_agent_reply"])

    bus = HookBus()

    # Host/in-process hook at priority 100 (default)
    async def host_reply_hook(payload: dict) -> dict:
        return {"reply": payload.get("reply", "") + "|HOST-P100"}

    bus.register("host-plugin", "post_agent_reply", host_reply_hook, priority=100)

    loader = _make_loader(root, spawned_loaders, bus)
    # p-dict has 3 declared hooks but on_schedule has no handler -> 2 active bridges
    stats_by_name = {s["name"]: s for s in loader.stats()}
    assert stats_by_name["p-dict"]["hooks_bound"] == 2
    assert stats_by_name["p-func"]["hooks_bound"] == 1

    r1 = await bus.run("transform_event", {"text": "START"})
    assert r1["text"] == "START|DICT-P10"

    r2 = await bus.run("pre_agent_prompt", {"text": "P"})
    assert r2["text"] == "P|METHOD-P40"

    r3 = await bus.run("post_agent_reply", {"reply": "R"})
    # Priority order: host (100) runs before sandbox func (150)
    assert r3["reply"] == "R|HOST-P100|FUNC-P150"


async def test_sandbox_async_hook_with_prints_preserves_rpc_protocol(tmp_path: Path, spawned_loaders):
    root = tmp_path / "plugins"
    src = """
from im_gateway.plugins.sdk import PluginBase

print("plugin import-time print goes to stderr")

class AsyncHookPlugin(PluginBase):
    @property
    def name(self):
        return "async-hp"
    def can_handle(self, event):
        return False
    def handle(self, event, ctx):
        return None
    async def pre_agent_prompt(self, payload):
        print("hook noisy print line", payload.get("marker", ""))
        return {"text": payload.get("text", "") + "-ASYNC-OK"}
"""
    _write_plugin(root, "async-hp", src, hooks=["pre_agent_prompt"])
    bus = HookBus()
    _make_loader(root, spawned_loaders, bus)
    for i in range(5):
        out = await bus.run("pre_agent_prompt", {"text": f"call-{i}", "marker": str(i)})
        assert out["text"] == f"call-{i}-ASYNC-OK"


# ---------------------------------------------------------------------------
# 2. Fault isolation: exceptions, hangs, process recycling, circuit breaker
# ---------------------------------------------------------------------------

async def test_sandbox_hook_exception_does_not_break_pipeline(tmp_path: Path, spawned_loaders):
    root = tmp_path / "plugins"
    src = _BASE_CLASS + """
def _bad_hook(payload):
    raise ValueError("deliberate sandbox hook failure")

HOOK_HANDLERS = {"on_reply_ready": _bad_hook}
"""
    # _BASE_CLASS already defines _HookPlugin subclassing PluginBase — reuse it
    _write_plugin(root, "bad-hook", src, hooks=["on_reply_ready"])
    bus = HookBus()
    _make_loader(root, spawned_loaders, bus)
    out = await bus.run("on_reply_ready", {"text": "keep-me", "deliver": True})
    assert out == {"text": "keep-me", "deliver": True}
    st = [s for s in bus.stats() if s["plugin"] == "bad-hook"][0]
    assert st["calls"] == 1 and st["errors"] == 1 and st["disabled"] is False


async def test_sandbox_hung_hook_killed_and_child_respawns_cleanly(tmp_path: Path, spawned_loaders):
    root = tmp_path / "plugins"
    src = """
from im_gateway.plugins.sdk import PluginBase

class HangHookPlugin(PluginBase):
    @property
    def name(self):
        return "hang-hook"
    def can_handle(self, event):
        return event.text == "ping"
    def handle(self, event, ctx):
        return "pong-alive"
    def on_command(self, payload):
        import time
        time.sleep(30)
        return {"reply": "never-reached"}
"""
    _write_plugin(root, "hang-hook", src, hooks=["on_command"], resources={
        "max_wall_seconds": 3.0, "max_cpu_seconds": 60, "max_memory_mb": 512, "max_open_files": 128,
    })
    bus = HookBus()
    loader = _make_loader(root, spawned_loaders, bus, hook_timeout_seconds=1.2)

    client = loader._clients["hang-hook"]
    first_pid = client._proc.pid

    t0 = time.monotonic()
    out = await bus.run("on_command", {"command": "/hang", "text": "/hang"})
    elapsed = time.monotonic() - t0
    assert elapsed < 3.0, f"hang hook took {elapsed:.2f}s — isolation timeout failed"
    assert "reply" not in out
    assert client.stats.timeouts == 1
    assert client._proc is None  # killed & cleaned on RPC timeout

    # Next non-hook RPC transparently respawns a fresh healthy process
    assert loader.dispatch(EventEnvelope(
        event_id="e1", channel="feishu", event_type="t", chat_id="c1", sender_id="u1", text="ping"
    )) == "pong-alive"
    assert client._proc is not None and client._proc.pid != first_pid
    # Hooks still work after respawn because bridge resolves current client dynamically
    out2 = await bus.run("on_command", {"command": "/hang"})
    assert "reply" not in out2  # hook still hangs by design, safely timed out again without crashing loader


async def test_hookbus_circuit_breaker_auto_disables_failing_sandbox_hook(tmp_path: Path, spawned_loaders):
    root = tmp_path / "plugins"
    src = """
from im_gateway.plugins.sdk import PluginBase

def always_fail(payload):
    raise RuntimeError("persistent failure")

HOOK_HANDLERS = {"on_startup": always_fail}

class FailPlugin(PluginBase):
    @property
    def name(self):
        return "circuit-p"
    def can_handle(self, event):
        return False
    def handle(self, event, ctx):
        return None
"""
    _write_plugin(root, "circuit-p", src, hooks=["on_startup"])
    bus = HookBus(max_consecutive_errors=2)
    _make_loader(root, spawned_loaders, bus)

    for _ in range(3):
        await bus.run("on_startup", {"env": "test"})
    st = [s for s in bus.stats() if s["plugin"] == "circuit-p"][0]
    # 3rd run skipped by circuit breaker before invoking bridge
    assert st["calls"] == 2 and st["errors"] == 2 and st["disabled"] is True

    bus.reenable("circuit-p", "on_startup")
    await bus.run("on_startup", {"env": "test"})
    st2 = [s for s in bus.stats() if s["plugin"] == "circuit-p"][0]
    assert st2["disabled"] is False or st2["calls"] == 3


# ---------------------------------------------------------------------------
# 3. Lifecycle parity: disable/enable, reload, late HookBus attach, close
# ---------------------------------------------------------------------------

async def test_disable_unbinds_hooks_and_reload_preserves_disabled_state(tmp_path: Path, spawned_loaders):
    root = tmp_path / "plugins"
    # Method discovery fallback uses plugin method when module-level missing
    src2 = """
from im_gateway.plugins.sdk import PluginBase

class DirectP(PluginBase):
    @property
    def name(self):
        return "direct-p"
    def can_handle(self, event):
        return event.text.startswith("/direct")
    def handle(self, event, ctx):
        return "direct-reply:" + event.text
    def transform_event(self, payload):
        return {"text": payload.get("text", "") + "|MODIFIED"}

HOOK_HANDLERS = None
"""
    _write_plugin(root, "direct-p", src2, hooks=["transform_event"])

    bus = HookBus()
    loader = _make_loader(root, spawned_loaders, bus)

    ev = EventEnvelope(event_id="e1", channel="feishu", event_type="t", chat_id="c1", sender_id="u", text="/direct")
    assert loader.dispatch(ev) == "direct-reply:/direct"
    assert (await bus.run("transform_event", {"text": "x"}))["text"] == "x|MODIFIED"

    # Disable: both dispatch and hooks must stop immediately
    assert loader.set_enabled("direct-p", False) is True
    assert loader.dispatch(ev) is None
    assert (await bus.run("transform_event", {"text": "x"}))["text"] == "x"

    # Reload while disabled must NOT silently re-enable plugin
    assert loader.reload_plugin("direct-p") is True
    assert loader.stats()[0]["enabled"] is False
    assert (await bus.run("transform_event", {"text": "x"}))["text"] == "x"

    # Re-enable restores hooks without requiring respawn
    assert loader.set_enabled("direct-p", True) is True
    assert (await bus.run("transform_event", {"text": "y"}))["text"] == "y|MODIFIED"


async def test_late_hook_bus_binding_and_close_all_unbinds_and_reaps(tmp_path: Path, spawned_loaders):
    root = tmp_path / "plugins"
    src = """
from im_gateway.plugins.sdk import PluginBase

class Tagger(PluginBase):
    @property
    def name(self):
        return "tagger"
    def can_handle(self, event):
        return False
    def handle(self, event, ctx):
        return None
    def transform_event(self, payload):
        return {"text": payload.get("text", "") + "|T"}
"""
    _write_plugin(root, "tagger", src, hooks=["transform_event"])
    # Construct loader WITHOUT hook bus first
    loader = SandboxedPluginLoader(root)
    spawned_loaders.append(loader)
    assert loader.load_all() == ["tagger"]
    pid = loader._clients["tagger"]._proc.pid

    bus = HookBus()
    assert (await bus.run("transform_event", {"text": "a"}))["text"] == "a"
    loader.set_hook_bus(bus)
    assert (await bus.run("transform_event", {"text": "a"}))["text"] == "a|T"

    loader.close_all()
    assert (await bus.run("transform_event", {"text": "a"}))["text"] == "a"
    assert loader._clients == {}
    # Child process reaped (no zombie / no live process with that PID)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


async def test_sandbox_live_config_update_persists_across_reload(tmp_path: Path, spawned_loaders):
    root = tmp_path / "plugins"
    src = """
from im_gateway.plugins.sdk import PluginBase

class CfgPlugin(PluginBase):
    def __init__(self):
        self.tag = "unset"
    @property
    def name(self):
        return "cfg-p"
    def on_load(self, ctx):
        self.tag = ctx.config.get("tag", "default")
    def on_config_update(self, cfg):
        self.tag = cfg.get("tag", "default")
    def can_handle(self, event):
        return False
    def handle(self, event, ctx):
        return None
    def on_reply_ready(self, payload):
        return {"text": payload.get("text", "") + f"[tag={self.tag}]"}
"""
    _write_plugin(root, "cfg-p", src, hooks=["on_reply_ready"], default_config={"tag": "default"})
    bus = HookBus()
    loader = _make_loader(root, spawned_loaders, bus)

    assert (await bus.run("on_reply_ready", {"text": "hi"}))["text"] == "hi[tag=default]"
    pid_before = loader._clients["cfg-p"]._proc.pid

    assert loader.set_config("cfg-p", {"tag": "live1"}) is True
    # Same child process (live update, no restart)
    assert loader._clients["cfg-p"]._proc.pid == pid_before
    assert (await bus.run("on_reply_ready", {"text": "hi"}))["text"] == "hi[tag=live1]"

    # Reload spawns new process but retains config override (not manifest default)
    assert loader.reload_plugin("cfg-p") is True
    assert loader._clients["cfg-p"]._proc.pid != pid_before
    assert (await bus.run("on_reply_ready", {"text": "hi"}))["text"] == "hi[tag=live1]"


def test_inprocess_loader_config_injection_and_live_set_config(tmp_path: Path):
    root = tmp_path / "plugins"
    src = """
from im_gateway.plugins.sdk import PluginBase

class InP(PluginBase):
    @property
    def name(self):
        return "in-cfg"
    def on_load(self, ctx):
        self.prefix = ctx.config.get("prefix", "D0")
    def on_config_update(self, cfg):
        self.prefix = cfg.get("prefix", "D0")
    def can_handle(self, event):
        return True
    def handle(self, event, ctx):
        return self.prefix
"""
    _write_plugin(root, "in-cfg", src, default_config={"prefix": "D1"})
    loader = PluginLoader(root)
    loader.reload_all()
    ev = EventEnvelope(event_id="e", channel="feishu", event_type="t", chat_id="c", sender_id="u", text="hi")
    try:
        assert loader.dispatch(ev) == "D1"
        assert loader.set_config("in-cfg", {"prefix": "D9"}) is True
        assert loader.dispatch(ev) == "D9"
        assert loader.reload_plugin("in-cfg") is True
        assert loader.dispatch(ev) == "D9"
    finally:
        loader._sandbox.shutdown()


# ---------------------------------------------------------------------------
# 4. AdminService integration (sandbox & in-process) and full gateway e2e
# ---------------------------------------------------------------------------

async def test_admin_service_config_enable_reload_propagates_to_sandbox(tmp_path: Path, spawned_loaders):
    root = tmp_path / "plugins"
    src = """
from im_gateway.plugins.sdk import PluginBase

class AdminCfgP(PluginBase):
    def __init__(self):
        self.tag = "init"
    @property
    def name(self):
        return "adm-cfg"
    def on_load(self, ctx):
        self.tag = ctx.config.get("tag", "init")
    def on_config_update(self, cfg):
        self.tag = cfg.get("tag", "init")
    def can_handle(self, event):
        return False
    def handle(self, event, ctx):
        return None
    def transform_event(self, payload):
        return {"text": payload.get("text", "") + f"[{self.tag}]"}
"""
    _write_plugin(root, "adm-cfg", src, hooks=["transform_event"], default_config={"tag": "init"})
    bus = HookBus()
    loader = _make_loader(root, spawned_loaders, bus)

    repo = SQLiteRepository(tmp_path / "admin.db")
    try:
        ctx = AdminContext(
            settings=Settings(sqlite_path=tmp_path / "admin.db"),
            repo=repo, plugins_sandbox=loader, hook_bus=bus,
        )
        svc = AdminService(ctx)
        out = svc.update_plugin_config("adm-cfg", {"tag": "admin-updated"}, actor="tester")
        assert out["applied_live"] is True
        assert (await bus.run("transform_event", {"text": "t"}))["text"] == "t[admin-updated]"

        # Admin disable unbinds hooks; enable restores
        svc.set_plugin_enabled("adm-cfg", False, actor="tester")
        assert (await bus.run("transform_event", {"text": "t"}))["text"] == "t"
        svc.set_plugin_enabled("adm-cfg", True, actor="tester")
        assert (await bus.run("transform_event", {"text": "t"}))["text"] == "t[admin-updated]"

        listed = svc.list_plugins()
        sub = [p for p in listed if p["name"] == "adm-cfg"][0]
        assert sub["mode"] == "subprocess" and sub["stats"]["hooks_bound"] == 1

        # Admin reload-all via service keeps hook bus clean (no duplicate registrations)
        # and preserves live-updated config override in loader cache
        svc.reload_plugin(None, actor="tester")
        single = await bus.run("transform_event", {"text": "base"})
        assert single["text"] == "base[admin-updated]", single["text"]
    finally:
        repo.close()


def test_app_subprocess_mode_end_to_end_hooks_and_admin_disable(tmp_path: Path):
    working = tmp_path / "gw_work"
    proot = working / "plugins"
    src = """
from im_gateway.plugins.sdk import PluginBase

class SubGwPlugin(PluginBase):
    @property
    def name(self):
        return "subgw"
    def can_handle(self, event):
        return event.text.strip() == "/subdirect"
    def handle(self, event, ctx):
        return "SUB-DIRECT-ANSWER"
    def pre_agent_prompt(self, payload):
        return {"text": payload.get("text", "") + "\\nSUB-GATEWAY-HOOK-9917"}
"""
    _write_plugin(
        proot, "subgw", src,
        hooks=["pre_agent_prompt"],
        default_config={},
    )

    cfg = Settings(
        storage_backend="sqlite", sqlite_path=tmp_path / "gw.db",
        agent_working_dir=str(working), agent_provider="custom-stdio", agent_timeout_seconds=15,
        plugin_sandbox_mode="subprocess", enable_builtin_plugins=False,
        feishu_app_id="cli_subgw", feishu_app_secret="sec", admin_token="subgw-token",
        enable_streaming_cards=False,
    )
    application = build_app(cfg)
    H = {"Authorization": "Bearer subgw-token"}

    from im_gateway.domain.events import OutboundMessage
    from im_gateway.im.feishu.client import FeishuClient

    class _OffFeishu(FeishuClient):
        def __init__(self, s):
            super().__init__(s)
            self.sent: list[OutboundMessage] = []

        async def send(self, message: OutboundMessage) -> bool:
            self.sent.append(message)
            return True

    off = _OffFeishu(cfg)

    with TestClient(application) as client:
        application.state.gateway.adapters.register(off)
        # Subprocess plugin pre_agent_prompt hook must influence real agent prompt
        r = client.post("/webhook", json={
            "schema": "2.0",
            "header": {"event_id": "ev-sub-1", "event_type": "im.message.receive_v1", "token": ""},
            "event": {
                "sender": {"sender_type": "user", "sender_id": {"open_id": "ou_sub1"}},
                "message": {"message_id": "om-sub-1", "chat_id": "oc_sub1", "message_type": "text", "content": '{"text":"hello sandbox"}'},
            },
        })
        assert r.status_code == 200, r.text
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if any("SUB-GATEWAY-HOOK-9917" in m.content for m in off.sent):
                break
            time.sleep(0.1)
        else:
            raise AssertionError(f"subprocess pre_agent_prompt hook effect missing in replies: {[m.content for m in off.sent]}")

        # Plugins admin listing exposes subprocess hook count
        pl = client.get("/admin/api/v1/plugins", headers=H).json()
        items = pl if isinstance(pl, list) else (pl.get("items") or [])
        sub = next(p for p in items if p.get("name") == "subgw")
        assert sub.get("stats", {}).get("hooks_bound") == 1

        # Disable via Admin REST -> hook unbound immediately
        pr = client.post("/admin/api/v1/plugins/subgw/enabled", headers=H, json={"enabled": False})
        assert pr.status_code == 200, pr.text
        before_count = len(off.sent)
        r2 = client.post("/webhook", json={
            "schema": "2.0",
            "header": {"event_id": "ev-sub-2", "event_type": "im.message.receive_v1", "token": ""},
            "event": {
                "sender": {"sender_type": "user", "sender_id": {"open_id": "ou_sub1"}},
                "message": {"message_id": "om-sub-2", "chat_id": "oc_sub2", "message_type": "text", "content": '{"text":"second hello"}'},
            },
        })
        assert r2.status_code == 200
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if len(off.sent) > before_count:
                break
            time.sleep(0.1)
        last_reply = off.sent[-1].content
        assert "SUB-GATEWAY-HOOK-9917" not in last_reply, last_reply
