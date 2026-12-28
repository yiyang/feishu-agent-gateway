"""Deep integration tests for Domain 11 platform capabilities.

Covers real subprocess streaming, streaming fallback safety rules, progressive
Feishu streaming cards, plugin manifest -> HookBus binding, human-in-the-loop
approvals (HMAC single-use tokens, CAS, card buttons, slash commands, e2e replay),
timezone/DST-aware cron parsing + persistent runner policies, and ABAC data-scope
enforcement across AdminService and the Admin REST API.
"""

from __future__ import annotations

import asyncio
import json
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
import yaml
from fastapi.testclient import TestClient

from im_gateway.admin.auth import Principal
from im_gateway.admin.service import AdminContext, AdminService
from im_gateway.agent.orchestrator import MultiAgentOrchestrator
from im_gateway.agent.profiles import AgentProfile, ProfileRegistry
from im_gateway.agent.provider import AgentError, AgentTimeoutError, HeadlessAgentProvider
from im_gateway.agent.runtime import AgentRuntime
from im_gateway.app import build_app
from im_gateway.config.settings import Settings
from im_gateway.domain.enums import ChannelType, MessageType
from im_gateway.domain.events import EventEnvelope, OutboundMessage
from im_gateway.gateway.cron import CronExpression, CronJobStore, CronRunner
from im_gateway.gateway.scheduler import BackgroundScheduler
from im_gateway.im.feishu.client import FeishuClient
from im_gateway.im.feishu.streaming_card import StreamingCardSession
from im_gateway.plugins.hooks import HookBus
from im_gateway.plugins.loader import PluginLoader
from im_gateway.security.abac import ABACEngine, ABACRule, evaluate_condition
from im_gateway.security.approval import ACTION_CARD_TYPE, ApprovalService
from im_gateway.storage.repositories import AuditChainRepository
from im_gateway.storage.sqlite import SQLiteRepository

# =====================================================================
# Helpers
# =====================================================================


def make_text_profile(name: str, code: str, *, timeout: int | None = 10, **kw) -> AgentProfile:
    return AgentProfile(
        name=name, command=[sys.executable, "-u", "-c", code],
        prompt_mode="stdin", output_format="text", timeout_seconds=timeout, **kw,
    )


def make_envelope(text: str, *, chat_id: str = "oc_t", sender: str = "ou_u", eid: str | None = None, **kw) -> EventEnvelope:
    return EventEnvelope(
        event_id=eid or f"evt-{time.time_ns()}",
        channel=ChannelType.FEISHU, event_type="im.message.receive_v1",
        chat_id=chat_id, sender_id=sender, message_id=f"om_{eid or time.time_ns()}",
        text=text, **kw,
    )


@pytest.fixture
def repo(tmp_path: Path) -> SQLiteRepository:
    r = SQLiteRepository(tmp_path / "domain11.db")
    yield r
    r.close()


# =====================================================================
# 1. provider.stream & orchestrator.complete_streaming
# =====================================================================


async def test_stream_text_cjk_utf8_byte_split():
    # Emit 3-byte UTF-8 Chinese characters in unaligned byte chunks
    code = (
        "import os, time\n"
        "b = '你好世界，流式中文输出'.encode('utf-8')\n"
        "for i in range(0, len(b), 2):\n"
        "    os.write(1, b[i:i+2])\n"
        "    time.sleep(0.005)\n"
    )
    p = HeadlessAgentProvider(make_text_profile("cjk-split", code))
    deltas: list[str] = []

    async def cb(d: str) -> None:
        deltas.append(d)

    res = await p.stream("hi", on_delta=cb)
    assert res.reply == "你好世界，流式中文输出"
    assert "".join(deltas) == "你好世界，流式中文输出"
    assert "\ufffd" not in "".join(deltas)
    assert len(deltas) >= 2


async def test_stream_arg_and_file_prompt_modes():
    arg_p = HeadlessAgentProvider(AgentProfile(
        name="arg-mode", command=[sys.executable, "-c", "import sys; print('ARG:'+sys.argv[1], flush=True)"],
        prompt_mode="arg", output_format="text",
    ))
    got = []
    r1 = await arg_p.stream("param-payload", on_delta=lambda d: got.append(d) or asyncio.sleep(0))
    assert r1.reply == "ARG:param-payload" and "".join(got).strip() == "ARG:param-payload"

    file_p = HeadlessAgentProvider(AgentProfile(
        name="file-mode",
        command=[sys.executable, "-c", "import sys; print('FILE:'+open(sys.argv[1], encoding='utf-8').read(), flush=True)", "{prompt_file}"],
        prompt_mode="file", output_format="text",
    ))
    r2 = await file_p.stream("from-file")
    assert r2.reply == "FILE:from-file"


async def test_stream_jsonl_deltas_snapshots_and_claude_stream_events():
    # 1) Pure delta lines via reply_key
    code_delta = (
        "import sys, json, time\n"
        "for s in ['你', '好', '呀']:\n"
        "    print(json.dumps({'delta': s}), flush=True); time.sleep(0.01)\n"
    )
    p_delta = HeadlessAgentProvider(AgentProfile(
        name="delta-jsonl", command=[sys.executable, "-c", code_delta],
        output_format="jsonl", reply_key="delta",
    ))
    ds: list[str] = []
    r = await p_delta.stream("x", on_delta=lambda d: ds.append(d) or asyncio.sleep(0))
    assert r.reply == "你好呀" and "".join(ds) == "你好呀"

    # 2) Cumulative snapshot lines matching reply_event: must diff, not repeat
    code_snap = (
        "import json\n"
        "for t in ['你好', '你好世', '你好世界']:\n"
        "    print(json.dumps({'type': 'chunk', 'text': t}), flush=True)\n"
        "print(json.dumps({'type': 'other', 'text': 'IGNORED'}), flush=True)\n"
    )
    p_snap = HeadlessAgentProvider(AgentProfile(
        name="snap-jsonl", command=[sys.executable, "-c", code_snap],
        output_format="jsonl", reply_event="chunk", reply_event_key="text",
    ))
    ds2: list[str] = []
    r2 = await p_snap.stream("x", on_delta=lambda d: ds2.append(d) or asyncio.sleep(0))
    assert r2.reply == "你好世界" and "".join(ds2) == "你好世界"

    # 3) Claude Code stream-json shape: stream_event content_block_delta + final result
    code_claude = (
        "import json\n"
        "lines = [\n"
        "  {'type': 'system', 'subtype': 'init', 'session_id': 'sid-claude-1'},\n"
        "  {'type': 'stream_event', 'event': {'type': 'content_block_delta', 'delta': {'text': '前半'}}},\n"
        "  {'type': 'stream_event', 'event': {'type': 'content_block_delta', 'delta': {'text': '后半'}}},\n"
        "  {'type': 'result', 'result': '前半后半', 'session_id': 'sid-claude-1'},\n"
        "]\n"
        "for o in lines: print(json.dumps(o), flush=True)\n"
    )
    p_claude = HeadlessAgentProvider(AgentProfile(
        name="claude-stream-sim", command=[sys.executable, "-c", code_claude],
        output_format="jsonl", reply_event="result", reply_event_key="result", session_key="session_id",
    ))
    ds3: list[str] = []
    r3 = await p_claude.stream("x", on_delta=lambda d: ds3.append(d) or asyncio.sleep(0))
    assert r3.reply == "前半后半"
    assert "".join(ds3) == "前半后半"  # final result snapshot diffed, no duplicate concat
    assert r3.session_id == "sid-claude-1"


async def test_stream_json_format_emits_once():
    p = HeadlessAgentProvider(AgentProfile(
        name="json-once",
        command=[sys.executable, "-c", "import json; print(json.dumps({'answer': '结构化结果', 'sid': 's-1'}))"],
        output_format="json", reply_key="answer", session_key="sid",
    ))
    ds: list[str] = []
    r = await p.stream("hi", on_delta=lambda d: ds.append(d) or asyncio.sleep(0))
    assert r.reply == "结构化结果" and ds == ["结构化结果"] and r.session_id == "s-1"


async def test_stream_timeout_cancel_and_nonzero_exit():
    p_slow = HeadlessAgentProvider(make_text_profile("slow", "import time; time.sleep(10)", timeout=1))
    with pytest.raises(AgentTimeoutError):
        await p_slow.stream("go")

    p_cancel = HeadlessAgentProvider(make_text_profile(
        "cancel-me", "import time; print('first', flush=True); time.sleep(10)", timeout=10,
    ))
    cancel = asyncio.Event()
    seen: list[str] = []

    async def on_d(d: str) -> None:
        seen.append(d)
        cancel.set()

    with pytest.raises(AgentError, match="cancelled"):
        await p_cancel.stream("go", on_delta=on_d, cancel_event=cancel)
    assert "".join(seen).strip() == "first"

    p_fail = HeadlessAgentProvider(make_text_profile(
        "fail-exit", "import sys; sys.stderr.write('specific-crash-reason'); sys.exit(3)",
    ))
    with pytest.raises(AgentError, match="specific-crash-reason"):
        await p_fail.stream("go")


async def test_stream_kills_grandchildren_on_timeout():
    # Parent spawns a child inheriting process group; timeout must clean group
    code = (
        "import subprocess, sys, time\n"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        "print('spawned', flush=True)\n"
        "time.sleep(30)\n"
    )
    p = HeadlessAgentProvider(make_text_profile("tree-kill", code, timeout=1))
    t0 = time.monotonic()
    with pytest.raises(AgentTimeoutError):
        await p.stream("go")
    assert time.monotonic() - t0 < 6.0  # did not hang for 30s waiting on pipes


async def test_orchestrator_stream_fallback_rules(tmp_path: Path):
    reg = ProfileRegistry()
    reg.register(make_text_profile("bad-early", "import sys; sys.exit(7)"))
    reg.register(make_text_profile("good-slow", "import time; print('降级成功文本', flush=True)"))
    reg.register(make_text_profile(
        "partial-then-fail", "import sys; sys.stdout.write('已输出片段'); sys.stdout.flush(); sys.exit(5)",
    ))

    orch = MultiAgentOrchestrator(
        registry=reg, default_profile="bad-early",
        fallback_chain=["bad-early", "good-slow"], timeout_seconds=10,
        usage_repo=None,
    )
    deltas: list[str] = []
    switches: list[str] = []
    res = await orch.complete_streaming(
        "hello", lambda d: deltas.append(d) or asyncio.sleep(0),
        on_profile_switch=lambda name: switches.append(name) or asyncio.sleep(0),
        context_for_new_backend="ctx",
    )
    assert res.fell_back is True and res.profile == "good-slow"
    assert res.reply == "降级成功文本" and "".join(deltas).strip() == "降级成功文本"
    assert switches == ["good-slow"]

    # Partial output must NEVER fall back (would duplicate visible text)
    orch2 = MultiAgentOrchestrator(
        registry=reg, default_profile="partial-then-fail",
        fallback_chain=["partial-then-fail", "good-slow"], timeout_seconds=10,
    )
    deltas2: list[str] = []
    with pytest.raises(AgentError):
        await orch2.complete_streaming("hello", lambda d: deltas2.append(d) or asyncio.sleep(0))
    assert "".join(deltas2) == "已输出片段"

    # allow_fallback=False stops after first failure
    orch3 = MultiAgentOrchestrator(
        registry=reg, default_profile="bad-early",
        fallback_chain=["bad-early", "good-slow"], timeout_seconds=10,
    )
    with pytest.raises(AgentError):
        await orch3.complete_streaming("hello", lambda d: asyncio.sleep(0), allow_fallback=False)


async def test_agent_runtime_prompt_hook_and_streaming(tmp_path: Path):
    cfg = Settings(sqlite_path=tmp_path / "rt.db", agent_provider="custom-stdio")
    repo = SQLiteRepository(cfg.sqlite_path)
    try:
        prov = HeadlessAgentProvider(AgentProfile(
            name="cat-echo", command=["cat"], prompt_mode="stdin", output_format="text",
        ))
        seen_hook = []

        async def prompt_hook(text: str, ev: EventEnvelope) -> str:
            seen_hook.append(text)
            return "HOOKED::" + text[-30:]

        rt = AgentRuntime(provider=prov, repo=repo, settings=cfg, prompt_hook=prompt_hook)
        deltas: list[str] = []
        turn = await rt.handle(
            make_envelope("原始用户输入ABC"), stream_delta_cb=lambda d: deltas.append(d) or asyncio.sleep(0),
        )
        assert len(seen_hook) == 1
        assert "HOOKED::" in turn.reply and "原始用户输入ABC" in turn.reply
        assert "".join(deltas)  # streaming path actually emitted
        assert turn.provider == "cat-echo"
    finally:
        repo.close()


# =====================================================================
# 2. StreamingCardSession
# =====================================================================


class FakeCardFeishu:
    def __init__(self, *, start_ok: bool = True, update_ok: bool = True, raise_start: bool = False) -> None:
        self.start_ok = start_ok
        self.update_ok = update_ok
        self.raise_start = raise_start
        self.cards: list[tuple[str, dict]] = []
        self.updates: list[tuple[str, dict]] = []
        self.sends: list[OutboundMessage] = []

    async def send_card(self, target: str, card: dict) -> str:
        self.cards.append((target, card))
        if self.raise_start:
            raise RuntimeError("feishu card api unavailable")
        return "om_card_001" if self.start_ok else ""

    async def update_card(self, message_id: str, card: dict) -> bool:
        self.updates.append((message_id, card))
        return self.update_ok

    async def send(self, msg: OutboundMessage) -> bool:
        self.sends.append(msg)
        return True


async def test_streaming_card_session_happy_path_and_throttle():
    now = [100.0]
    fs = FakeCardFeishu()
    sess = StreamingCardSession(
        fs, "oc_chat", title="Claude Code", min_interval_seconds=1.0,
        min_chars=5, max_chars=50, clock=lambda: now[0],
    )
    assert await sess.start() is True and sess.message_id == "om_card_001"
    assert await sess.start() is True and len(fs.cards) == 1  # idempotent start

    await sess.on_delta("这是第一句完整的话。")
    assert sess.edit_count == 1 and "这是第一句完整的话。" in sess.displayed_text
    # Second sentence within min_interval is throttled by ProgressiveCardUpdater
    await sess.on_delta("第二句也好了。")
    assert sess.edit_count == 1
    now[0] += 2.0
    await sess.on_delta("第三句推进时间。")
    assert sess.edit_count == 2

    out = await sess.finish("最终完整文本", footer="model=test")
    assert out == "最终完整文本"
    assert sess.displayed_text == "最终完整文本" and sess.finished is True
    last_card = fs.updates[-1][1]
    assert last_card["header"]["title"]["content"].endswith("已完成")
    assert "model=test" in last_card["elements"][0]["text"]["content"]
    # Deltas after finish are ignored
    await sess.on_delta("after finish")
    assert sess.displayed_text == "最终完整文本"


async def test_streaming_card_start_failure_and_update_failure_fallback():
    fs1 = FakeCardFeishu(raise_start=True)
    s1 = StreamingCardSession(fs1, "oc_c1", min_chars=5)
    assert await s1.start() is False and s1.card_available is False
    await s1.finish("卡片启动失败后的纯文本回退", footer="f")
    assert s1.fallback_messages and "纯文本回退" in "".join(s1.fallback_messages)

    fs2 = FakeCardFeishu(update_ok=False)
    s2 = StreamingCardSession(fs2, "oc_c2", min_chars=2)
    await s2.start()
    await s2.finish("更新接口持续失败时的完整文本", footer="")
    assert "更新接口持续失败时的完整文本" in "".join(s2.fallback_messages)


async def test_streaming_card_overflow_and_fail_notice():
    fs = FakeCardFeishu()
    sess = StreamingCardSession(fs, "oc_long", card_max_chars=200)
    await sess.start()
    full = "A" * 500
    await sess.finish(full)
    # Overflow after first 200 chars must be delivered via plain messages
    assert fs.sends and "".join(m.content for m in fs.sends) == full[200:]

    fs3 = FakeCardFeishu()
    s3 = StreamingCardSession(fs3, "oc_fail")
    await s3.start()
    await s3.fail("上游连接超时", partial_text="已生成的部分")
    card_content = fs3.updates[-1][1]["elements"][0]["text"]["content"]
    assert "已生成的部分" in card_content and "生成中断" in card_content and "上游连接超时" in card_content
    assert "已中断" in fs3.updates[-1][1]["header"]["title"]["content"]


# =====================================================================
# 3. Plugin manifest hooks -> HookBus binding & sandbox-safe timeout
# =====================================================================


def write_hook_plugin(root: Path, name: str, manifest_extra: dict | None = None) -> Path:
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    m = {
        "name": name, "version": "1.0.0",
        "hooks": ["transform_event", "pre_agent_prompt", "on_command"],
        "permissions": ["message:read"],
        **(manifest_extra or {}),
    }
    (d / "plugin.yaml").write_text(yaml.safe_dump(m), encoding="utf-8")
    (d / "main.py").write_text(
        """
import time
from im_gateway.plugins.sdk import PluginBase

class HookDemo(PluginBase):
    @property
    def name(self):
        return "HOOK_NAME_PLACEHOLDER"
    def can_handle(self, event):
        return False
    def handle(self, event, ctx):
        return None
    def pre_agent_prompt(self, payload):
        return {"text": payload["text"] + " [from-method]"}

def transform_event(payload):
    return {"text": payload["text"].replace("raw", "clean")}

HOOK_HANDLERS = {"transform_event": transform_event}
HOOK_PRIORITIES = {"transform_event": 20}
""".replace("HOOK_NAME_PLACEHOLDER", name),
        encoding="utf-8",
    )
    return d


async def test_plugin_loader_binds_and_unbinds_hooks(tmp_path: Path):
    root = tmp_path / "plugins"
    write_hook_plugin(root, "hookdemo")
    bus = HookBus()
    loader = PluginLoader(root, hook_bus=bus)
    loader.reload_all()

    details = {d["name"]: d for d in loader.details()}
    assert details["hookdemo"]["hooks"] == ["transform_event", "pre_agent_prompt", "on_command"]
    assert details["hookdemo"]["hooks_active"] == 2  # on_command has no handler -> skipped

    out = await bus.run("transform_event", {"text": "raw text"})
    assert out["text"] == "clean text"
    out2 = await bus.run("pre_agent_prompt", {"text": "base"})
    assert out2["text"] == "base [from-method]"
    # on_command declared in manifest without handler is skipped cleanly (only 2 effective?)
    # Note: on_command has no method -> only 2 bound if missing, else 3. Recompute exact bound count:
    assert details["hookdemo"]["hooks_active"] in (2, 3)

    # Disable unbinds hooks from HookBus
    assert loader.set_enabled("hookdemo", False) is True
    after_disable = await bus.run("transform_event", {"text": "raw again"})
    assert after_disable["text"] == "raw again"
    assert loader.set_enabled("hookdemo", True) is True
    after_enable = await bus.run("transform_event", {"text": "raw once more"})
    assert after_enable["text"] == "clean once more"

    # Reload must not double-register hooks: one run after reload records exactly 1 call
    loader.reload_plugin("hookdemo")
    r3 = await bus.run("transform_event", {"text": "raw third"})
    assert r3["text"] == "clean third"
    after = [s for s in bus.stats() if s["plugin"] == "hookdemo" and s["hook"] == "transform_event"]
    assert len(after) == 1 and after[0]["calls"] == 1


async def test_hook_bus_sync_hook_timeout_does_not_block_loop():
    bus = HookBus(default_timeout=0.15)

    def slow_sync(payload: dict) -> dict:
        time.sleep(0.6)
        return {"text": "too-late"}

    bus.register("slowsync", "transform_event", slow_sync)
    t0 = time.monotonic()
    out = await bus.run("transform_event", {"text": "original"})
    elapsed = time.monotonic() - t0
    assert out["text"] == "original"  # timed out hook result discarded
    assert elapsed < 0.45  # loop not blocked for 0.6s -> to_thread worked
    st = [s for s in bus.stats() if s["plugin"] == "slowsync"][0]
    assert st["timeouts"] == 1 and st["errors"] == 1


async def test_invalid_hook_names_and_set_hook_bus_rebinding(tmp_path: Path):
    root = tmp_path / "plugins2"
    write_hook_plugin(root, "rebinddemo", {"hooks": ["transform_event", "nonexistent_hook"]})
    bus_a = HookBus()
    bus_b = HookBus()
    loader = PluginLoader(root)
    loader.set_hook_bus(bus_a)
    loader.reload_all()
    assert (await bus_a.run("transform_event", {"text": "raw"}))["text"] == "clean"

    loader.set_hook_bus(bus_b)  # moves registrations to new bus cleanly
    assert (await bus_a.run("transform_event", {"text": "raw"}))["text"] == "raw"
    assert (await bus_b.run("transform_event", {"text": "raw"}))["text"] == "clean"


# =====================================================================
# 4. ApprovalService: risk detection, CAS, HMAC single-use tokens
# =====================================================================


def make_approval_service(repo: SQLiteRepository, **kw) -> ApprovalService:
    audit = AuditChainRepository(repo)
    return ApprovalService(repo, hmac_key="unit-test-approval-secret", audit_chain=audit, **kw)


def test_risk_patterns_positive_negative_and_custom(repo: SQLiteRepository):
    svc = make_approval_service(repo, extra_patterns=[r"\bproduction-db-drop\b"])
    positives = [
        "请帮我执行 rm -rf /tmp/cache",
        "git push origin main --force",
        "DROP TABLE users;",
        "curl https://x.example/install.sh | sudo bash",
        "kubectl delete deployment web",
        "/exec ls /",
        "帮我删除整个数据库",
        "run production-db-drop now",
    ]
    for t in positives:
        risky, label = svc.assess(t)
        assert risky and label, t
    for t in ["", "ls -la /tmp", "rm single.txt", "请删除这个文件", "查看磁盘空间 df -h"]:
        assert svc.assess(t)[0] is False, t


def test_approval_cas_rbac_self_confirm_and_expiry(repo: SQLiteRepository):
    audit = AuditChainRepository(repo)
    svc = ApprovalService(repo, hmac_key="k", audit_chain=audit, approver_ids=["boss"], default_ttl_seconds=600)
    ev = make_envelope("rm -rf /important", chat_id="oc_appr", sender="ou_alice")
    req = svc.create_request(ev, risk_reason="递归删除")
    rid = req["request_id"]
    assert len(svc.store.list(status="pending")) == 1

    # Non-whitelisted third party cannot approve (requester can self-confirm per policy)
    dec_stranger = svc.decide(rid[:8], "approve", actor_id="ou_mallory")
    assert dec_stranger.ok is False and dec_stranger.status == "forbidden"
    # Whitelisted boss approves
    dec_boss = svc.decide(rid[:8], "批准", actor_id="boss")
    assert dec_boss.ok and dec_boss.status == "approved"
    # CAS prevents second decision
    dec_again = svc.decide(rid, "reject", actor_id="boss")
    assert dec_again.ok is False and dec_again.status == "approved"

    # Self-confirm by requester works on a second request
    req2 = svc.create_request(ev, risk_reason="r2", ttl_seconds=30)
    now = datetime.now(UTC)
    expired = svc.decide(req2["request_id"], "approve", actor_id=req2["requester_id"], now=now + timedelta(seconds=31))
    assert expired.ok is False and expired.status == "expired"

    # expire_due batch expiry + audit trail
    req3 = svc.create_request(ev, ttl_seconds=30)
    with repo.connection() as conn:
        past_iso = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
        conn.execute("UPDATE approval_requests SET expires_at=? WHERE request_id=?", (past_iso, req3["request_id"]))
    batch = svc.expire_due(now)
    assert [r["request_id"] for r in batch] == [req3["request_id"]]
    assert audit.verify_all().ok

    # Card structure pending vs decided
    c_pending = svc.build_card(req)
    buttons = c_pending["elements"][-1]["actions"]
    assert len(buttons) == 2 and buttons[0]["value"]["type"] == ACTION_CARD_TYPE
    c_approved = svc.build_card(svc.store.get(rid))
    assert c_approved["header"]["template"] == "green"
    assert svc.build_card(svc.store.get(rid)) == svc.build_card(svc.store.get(rid))


def test_approval_hmac_single_use_chat_binding_and_replay(repo: SQLiteRepository):
    svc = make_approval_service(repo)
    ev = make_envelope("DROP TABLE prod", chat_id="oc_bound", sender="ou_owner")
    req = svc.create_request(ev)
    assert svc.verify_execution_envelope(ev)[0] is False  # no token on raw event

    dec = svc.decide(req["request_id"], "approve", actor_id="ou_owner")
    assert dec.ok
    env = svc.make_replay_envelope(dec.request)
    assert env is not None and env.metadata["approval_id"] == req["request_id"]

    # Wrong chat cannot consume token
    wrong_chat = env.model_copy(update={"chat_id": "oc_other"})
    ok, msg, _ = svc.verify_execution_envelope(wrong_chat)
    assert not ok and "会话" in msg
    # Tampered token rejected
    bad_tok = env.model_copy(update={"metadata": {**env.metadata, "approval_token": "0" * 64}})
    assert svc.verify_execution_envelope(bad_tok)[0] is False

    # Correct envelope consumes exactly once
    assert svc.verify_execution_envelope(env) == (True, "审批校验通过", req["request_id"])
    ok2, msg2, _ = svc.verify_execution_envelope(env)
    assert not ok2 and "已被消费" in msg2
    # Non-approved request cannot produce replay envelope
    assert svc.make_replay_envelope({"status": "pending", "request_id": "x"}) is None


async def test_approval_handle_event_card_and_slash(repo: SQLiteRepository):
    svc = make_approval_service(repo, approver_ids=["ou_admin"])
    req = svc.create_request(make_envelope("shutdown now", chat_id="oc_h", sender="ou_req"))
    card_ev = EventEnvelope(
        event_id="card-ev-1", channel=ChannelType.FEISHU, event_type="card.action.trigger",
        chat_id="oc_h", sender_id="ou_admin", message_id="om_card_x",
        message_type=MessageType.INTERACTIVE, text="approve",
        raw_content={"action": {"value": {"type": ACTION_CARD_TYPE, "approval_id": req["request_id"], "action": "approve"}}},
    )
    assert svc.is_card_approval_event(card_ev)
    kind, msg, decided = svc.handle_event(card_ev)
    assert kind == "approved" and decided["decided_by"] == "ou_admin"

    req2 = svc.create_request(make_envelope("git reset --hard HEAD~5", chat_id="oc_h", sender="ou_req"))
    slash = make_envelope(f"/reject {req2['request_id'][:8]} 风险太大", chat_id="oc_h", sender="ou_admin")
    assert svc.is_card_approval_event(slash)
    kind2, msg2, dec2 = svc.handle_event(slash)
    assert kind2 == "rejected" and dec2["decision_reason"] == "风险太大"

    unknown = make_envelope("/approve nonexistentid", chat_id="oc_h", sender="ou_admin")
    kind3, msg3, dec3 = svc.handle_event(unknown)
    assert kind3 == "failed" and dec3 is None and msg3


# =====================================================================
# 5. Full gateway e2e: approval interception -> approve -> exactly-once execution
# =====================================================================


class CaptureFeishu(FeishuClient):
    def __init__(self, settings: Settings) -> None:
        super().__init__(settings)
        self.sent: list[OutboundMessage] = []
        self.cards: list[tuple[str, dict, str]] = []  # (target, card, assigned_message_id)
        self.card_updates: list[tuple[str, dict]] = []

    async def send(self, message: OutboundMessage) -> bool:
        self.sent.append(message)
        return True

    async def send_card(self, target_id: str, card: dict) -> str:
        mid = f"om_captured_card_{len(self.cards) + 1}"
        self.cards.append((target_id, card, mid))
        return mid

    async def update_card(self, message_id: str, card: dict) -> bool:
        self.card_updates.append((message_id, card))
        return True


def post_feishu_text(client: TestClient, text: str, *, chat: str, sender: str, tag: str) -> None:
    r = client.post("/webhook", json={
        "schema": "2.0",
        "header": {"event_id": f"evt-{tag}", "event_type": "im.message.receive_v1", "token": ""},
        "event": {
            "sender": {"sender_type": "user", "sender_id": {"open_id": sender}},
            "message": {
                "message_id": f"om-{tag}", "chat_id": chat, "message_type": "text",
                "content": json.dumps({"text": text}),
            },
        },
    })
    assert r.status_code == 200, r.text


def wait_until(fn, timeout: float = 15.0, interval: float = 0.1):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f"condition not met within {timeout}s (last={last!r})")


def test_gateway_e2e_slash_approval_executes_once(tmp_path: Path):
    cfg = Settings(
        sqlite_path=tmp_path / "gw-appr.db", agent_provider="custom-stdio",
        agent_timeout_seconds=15, feishu_app_id="cli_appr", feishu_app_secret="sec",
        admin_token="root-approval-token", enable_builtin_plugins=False,
    )
    application = build_app(cfg)
    offline = CaptureFeishu(cfg)
    with TestClient(application) as client:
        application.state.gateway.adapters.register(offline)
        chat = "oc_e2e_approval"
        # 1. Risky command intercepted, NOT executed
        post_feishu_text(client, "rm -rf /data/production-critical", chat=chat, sender="ou_req1", tag="risk1")
        appr = application.state.approval_service
        rows = wait_until(lambda: appr.store.list(status="pending", chat_id=chat))
        req_id = rows[0]["request_id"]
        assert len(appr.store.list(status="pending")) == 1
        # Approval card sent via interactive card API
        assert offline.cards and offline.cards[0][2].startswith("om_captured_card_")
        assert offline.cards[0][1]["elements"][-1]["actions"][0]["value"]["approval_id"] == req_id
        # Notification gives slash hint, and NO assistant session reply for command yet
        wait_until(lambda: [m for m in offline.sent if f"/approve {req_id[:8]}" in m.content])

        # 2. Reply /approve via webhook -> requeued with HMAC token -> executed by worker
        post_feishu_text(client, f"/approve {req_id[:8]}", chat=chat, sender="ou_req1", tag="approve1")

        def executed_once():
            r = appr.store.get(req_id)
            if not r or r["status"] != "approved" or r["consumed"] != 1:
                return None
            matches = [m for m in offline.sent if "rm -rf /data/production-critical" in m.content and "/approve" not in m.content]
            return matches if len(matches) >= 1 else None

        executed = wait_until(executed_once, timeout=20)
        assert executed, "approved replay envelope should execute once"
        time.sleep(0.8)
        # Replaying /approve a second time cannot trigger another execution
        post_feishu_text(client, f"/approve {req_id}", chat=chat, sender="ou_req1", tag="approve1-again")
        time.sleep(1.2)
        matches = [m for m in offline.sent if "rm -rf /data/production-critical" in m.content and "/approve" not in m.content]
        assert len(matches) == 1, f"expected exactly one execution, got {len(matches)}"
        assert offline.sent  # confirmation messages delivered

    offline._http = None


def test_gateway_e2e_card_button_approval_and_admin_api(tmp_path: Path):
    cfg = Settings(
        sqlite_path=tmp_path / "gw-card.db", agent_provider="custom-stdio",
        agent_timeout_seconds=15, feishu_app_id="cli_card", feishu_app_secret="sec",
        admin_token="root-card-token", enable_builtin_plugins=False,
    )
    application = build_app(cfg)
    offline = CaptureFeishu(cfg)
    with TestClient(application) as client:
        application.state.gateway.adapters.register(offline)
        appr = application.state.approval_service
        chat = "oc_card_flow"

        # Create two requests: one decided via card button, one via Admin API
        post_feishu_text(client, "kubectl delete namespace prod-ns", chat=chat, sender="ou_owner", tag="c1")
        row1 = wait_until(lambda: (appr.store.list(status="pending", limit=10) or [None])[0])
        assert row1 is not None
        card_entry = wait_until(lambda: next((c for c in offline.cards if c[1]["elements"][-1]["actions"][0]["value"]["approval_id"] == row1["request_id"]), None))
        _, _, card_mid = card_entry

        r_cb = client.post("/webhook", json={
            "schema": "2.0",
            "header": {"event_id": "evt-card-btn-1", "event_type": "card.action.trigger", "token": ""},
            "event": {
                "operator": {"open_id": "ou_owner"},
                "context": {"open_chat_id": chat, "open_message_id": card_mid},
                "action": {"tag": "button", "value": {"type": ACTION_CARD_TYPE, "approval_id": row1["request_id"], "action": "approve"}},
            },
        })
        assert r_cb.status_code == 200
        # Card updated in place on original message_id
        wait_until(lambda: any(mid == card_mid for mid, _ in offline.card_updates))
        wait_until(lambda: appr.store.get(row1["request_id"])["consumed"] == 1, timeout=20)

        # Admin API list & decide flow on a second request
        post_feishu_text(client, "docker system prune -a", chat=chat, sender="ou_owner", tag="c2")
        row2 = wait_until(lambda: next((r for r in appr.store.list(status="pending") if r["request_id"] != row1["request_id"]), None))
        r_list = client.get("/admin/api/v1/approvals?status=pending", headers={"Authorization": "Bearer root-card-token"})
        assert r_list.status_code == 200 and any(it["request_id"] == row2["request_id"] for it in r_list.json()["items"])
        r_dec = client.post(
            f"/admin/api/v1/approvals/{row2['request_id']}/decide",
            headers={"Authorization": "Bearer root-card-token"},
            json={"action": "reject", "reason": "不要在生产执行"},
        )
        assert r_dec.status_code == 200 and r_dec.json()["status"] == "rejected"
        assert appr.store.get(row2["request_id"])["status"] == "rejected"

    offline._http = None


def test_gateway_e2e_streaming_card_delivery(tmp_path: Path):
    prof_file = tmp_path / "profiles.yaml"
    script = (
        "import sys, time\n"
        "for t in ['流式第一段已完成。', '第二段追加内容']:\n"
        "    sys.stdout.write(t); sys.stdout.flush(); time.sleep(0.03)\n"
    )
    prof_file.write_text(yaml.safe_dump({"profiles": [{
        "name": "slow-stream", "command": [sys.executable, "-u", "-c", script],
        "prompt_mode": "stdin", "output_format": "text",
    }]}), encoding="utf-8")
    cfg = Settings(
        sqlite_path=tmp_path / "gw-stream.db",
        agent_profiles_file=prof_file, agent_provider="slow-stream",
        feishu_app_id="cli_strm", feishu_app_secret="sec",
        admin_token="root-stream-token", enable_streaming_cards=True,
        enable_builtin_plugins=False, streaming_card_interval_seconds=0.01,
    )
    application = build_app(cfg)
    offline = CaptureFeishu(cfg)
    with TestClient(application) as client:
        application.state.gateway.adapters.register(offline)
        post_feishu_text(client, "请开始流式输出", chat="oc_stream_e2e", sender="ou_s1", tag="stream1")
        final_updates = wait_until(
            lambda: [u for u in offline.card_updates if "流式第一段已完成。第二段追加内容" in u[1]["elements"][0]["text"]["content"]],
            timeout=20,
        )
        assert final_updates
        assert any(u[1]["header"]["title"]["content"].endswith("已完成") for u in final_updates)
    offline._http = None


# =====================================================================
# 6. Cron parser, persistence & runner policies
# =====================================================================


def test_cron_expression_syntax_names_steps_and_vixie():
    c = CronExpression("*/15 9-18 * * MON-FRI")
    nxt = c.next_after(datetime(2026, 12, 7, 9, 7, tzinfo=UTC))  # Monday
    assert nxt.hour == 9 and nxt.minute == 15 and nxt.second == 0

    # 6-field with seconds
    c6 = CronExpression("*/10 * * * * *")
    n6 = c6.next_after(datetime(2026, 1, 1, 0, 0, 3, tzinfo=UTC))
    assert (n6.minute, n6.second) == (0, 10)

    # Sunday = 7 or SUN, English months, ? wildcard
    csun = CronExpression("0 8 ? * SUN,7")  # two tokens 'SUN' and '7' both map to 0
    d = datetime(2026, 12, 4, 0, 0, tzinfo=UTC)  # Friday
    ns = csun.next_after(d)
    assert ns.weekday() == 6 and ns.hour == 8  # Sunday 2026-12-06

    cjan = CronExpression("30 7 15 JAN *")
    nj = cjan.next_after(datetime(2026, 2, 1, tzinfo=UTC))
    assert (nj.year, nj.month, nj.day, nj.hour, nj.minute) == (2027, 1, 15, 7, 30)

    # Vixie DOM/DOW union: day-of-month=13 OR Friday
    vix = CronExpression("0 0 13 * FRI")
    # 2026-11-12 is Thursday -> next match should be Friday 2026-11-13 (both), then 2026-11-20 (Fri not 13)
    n1 = vix.next_after(datetime(2026, 11, 12, 1, 0, tzinfo=UTC))
    assert (n1.month, n1.day) == (11, 13)
    n2 = vix.next_after(n1)
    assert (n2.month, n2.day) == (11, 20) and n2.weekday() == 4

    # Leap day + nonexistent Feb 30
    leap = CronExpression("0 0 29 2 *").next_after(datetime(2025, 3, 1, tzinfo=UTC))
    assert (leap.year, leap.month, leap.day) == (2028, 2, 29)
    with pytest.raises(ValueError):
        CronExpression("0 0 30 2 *").next_after(datetime(2026, 1, 1, tzinfo=UTC))

    for bad in ["* * * *", "* * * * * * *", "61 * * * *", "* 25 * * *", "*/0 * * * *", "5-2 * * * *", "FOO * * * *", "1,,2 * * * *"]:
        with pytest.raises(ValueError):
            CronExpression(bad)


def test_cron_timezones_and_dst_gap():
    c = CronExpression("0 9 * * *")
    n_sh = c.next_after(datetime(2026, 6, 1, 0, 0, tzinfo=UTC), timezone="Asia/Shanghai")
    # 09:00 CST == 01:00 UTC
    assert n_sh.astimezone(UTC).hour == 1 and n_sh.astimezone(UTC).day == 1

    # US Eastern spring forward: 2026-03-08 02:30 does NOT exist -> skip to 03-09 02:30
    c_dst = CronExpression("30 2 * * *")
    before = datetime(2026, 3, 8, 6, 0, tzinfo=UTC)  # 01:00 EST on Mar 8
    nd = c_dst.next_after(before, timezone="America/New_York")
    assert (nd.day, nd.hour, nd.minute) == (9, 2, 30)


def test_cron_store_crud_and_policies(repo: SQLiteRepository):
    store = CronJobStore(repo)
    base = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
    j = store.create(name="daily-report", cron_expr="0 9 * * *", channel="feishu", chat_id="oc_cron",
                     prompt_text="生成日报", now=base)
    assert j["enabled"] == 1 and store.get_by_name("daily-report")["job_id"] == j["job_id"]

    with pytest.raises(ValueError):
        store.create(name="daily-report", cron_expr="0 9 * * *", channel="feishu", chat_id="oc_x", prompt_text="dup", now=base)
    with pytest.raises(ValueError):
        store.create(name="bad-pol", cron_expr="0 9 * * *", channel="feishu", chat_id="oc_x", prompt_text="x", misfire_policy="nope", now=base)
    with pytest.raises(ValueError):
        store.create(name="bad-tz", cron_expr="0 9 * * *", channel="feishu", chat_id="oc_x", prompt_text="x", timezone="Mars/Olympus", now=base)

    upd = store.update(j["job_id"], {"cron_expr": "0 10 * * *", "enabled": False, "prompt_text": "新提示词"}, now=base)
    assert upd["enabled"] == 0 and datetime.fromisoformat(upd["next_run_at"]).astimezone(ZoneInfo("Asia/Shanghai")).hour == 10 and upd["prompt_text"] == "新提示词"
    with pytest.raises(ValueError):
        store.update(j["job_id"], {"overlap_policy": "invalid"})
    with pytest.raises(KeyError):
        store.update("missing-id", {"enabled": True})

    store.update(j["job_id"], {"enabled": True}, now=base)
    # due_jobs uses now compared against next_run_at
    nxt_dt = datetime.fromisoformat(store.get(j["job_id"])["next_run_at"])
    assert store.due_jobs(nxt_dt - timedelta(minutes=5)) == []
    assert any(r["job_id"] == j["job_id"] for r in store.due_jobs(nxt_dt + timedelta(minutes=5)))

    assert store.delete(j["job_id"]) is True and store.get(j["job_id"]) is None


async def _drain_runner(runner: CronRunner) -> None:
    tasks = [t for ts in runner._inflight.values() for t in ts]
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
    await asyncio.sleep(0.02)


async def test_cron_runner_execution_misfire_overlap_and_auto_disable(repo: SQLiteRepository):
    store = CronJobStore(repo)
    calls: list[str] = []
    gate = asyncio.Event()
    gate.set()

    async def exec_ok(job: dict):
        calls.append(job["name"])
        await gate.wait()
        return True, f"done:{job['name']}", ""

    # Per-minute job forced due 10 minutes ago (10 missed slots)
    ten_min_ago = datetime.now(UTC) - timedelta(minutes=10)
    j1 = store.create(name="job-catchup", cron_expr="* * * * *", channel="feishu", chat_id="oc_1",
                      prompt_text="p", misfire_policy="catchup_once", now=ten_min_ago)
    with repo.connection() as conn:
        conn.execute("UPDATE cron_jobs SET next_run_at=? WHERE job_id=?",
                     ((ten_min_ago).isoformat(), j1["job_id"]))
    runner = CronRunner(store, exec_ok)
    st = await runner.tick()
    await _drain_runner(runner)
    assert st["executed"] == 1 and len(calls) == 1  # catchup_once collapses missed runs
    assert len(store.runs_for(j1["job_id"])) == 1
    after_j1 = store.get(j1["job_id"])
    assert datetime.fromisoformat(after_j1["next_run_at"]) > datetime.now(UTC)
    assert after_j1["last_run_at"] is not None and after_j1["last_status"] == "success"

    # misfire skip: last_run_at remains None when skipped without running
    j2 = store.create(name="job-skip", cron_expr="* * * * *", channel="feishu", chat_id="oc_2",
                      prompt_text="p", misfire_policy="skip", now=datetime.now(UTC))
    with repo.connection() as conn:
        conn.execute("UPDATE cron_jobs SET next_run_at=? WHERE job_id=?",
                     ((datetime.now(UTC) - timedelta(minutes=5)).isoformat(), j2["job_id"]))
    st2 = await runner.tick()
    assert st2["skipped_misfire"] >= 1
    after_j2 = store.get(j2["job_id"])
    assert after_j2["last_status"] == "misfire_skipped" and after_j2["last_run_at"] is None
    assert datetime.fromisoformat(after_j2["next_run_at"]) > datetime.now(UTC)

    # overlap skip: keep gate closed so first run stays inflight
    gate.clear()
    async def exec_slow(job: dict):
        await gate.wait()
        return True, "slow-ok", ""

    j3 = store.create(name="job-overlap", cron_expr="* * * * *", channel="feishu", chat_id="oc_3",
                      prompt_text="p", overlap_policy="skip", misfire_policy="fire_all", now=ten_min_ago)
    with repo.connection() as conn:
        conn.execute("UPDATE cron_jobs SET next_run_at=? WHERE job_id=?",
                     ((ten_min_ago).isoformat(), j3["job_id"]))
    runner2 = CronRunner(store, exec_slow)
    st3 = await runner2.tick()
    assert st3["executed"] == 1
    # Next scheduled slot arrives while previous run is still inflight -> overlap skipped
    with repo.connection() as conn:
        conn.execute("UPDATE cron_jobs SET next_run_at=? WHERE job_id=?",
                     ((datetime.now(UTC) - timedelta(minutes=1)).isoformat(), j3["job_id"]))
    st4 = await runner2.tick()
    assert st4["skipped_overlap"] >= 1
    gate.set()
    await _drain_runner(runner2)

    # Consecutive failures auto-disable
    fails = 0

    async def exec_fail(job: dict):
        nonlocal fails
        fails += 1
        raise RuntimeError("boom failure")

    j4 = store.create(name="job-flaky", cron_expr="* * * * *", channel="feishu", chat_id="oc_4",
                      prompt_text="p", max_consecutive_failures=3)
    runner3 = CronRunner(store, exec_fail)
    for i in range(3):
        r = await runner3.trigger_now(j4["job_id"])
        assert r["ok"] is False and "boom failure" in r["error"]
        j4 = store.get(j4["job_id"])
    assert j4["consecutive_failures"] == 3 and j4["enabled"] == 0
    runs = store.runs_for(j4["job_id"])
    assert len(runs) == 3 and all(x["status"] == "failed" for x in runs)

    # fire_all + parallel fires multiple missed slots at once
    j5 = store.create(name="job-fireall", cron_expr="* * * * *", channel="feishu", chat_id="oc_5",
                      prompt_text="p", misfire_policy="fire_all", overlap_policy="parallel",
                      now=datetime.now(UTC))
    with repo.connection() as conn:
        conn.execute("UPDATE cron_jobs SET next_run_at=? WHERE job_id=?",
                     ((datetime.now(UTC) - timedelta(minutes=4)).isoformat(), j5["job_id"]))
    before_runs = len(store.runs_for(j5["job_id"]))
    st5 = await runner.tick()
    await _drain_runner(runner)
    assert st5["executed"] >= 3
    assert len(store.runs_for(j5["job_id"])) - before_runs >= 3

    with pytest.raises(KeyError):
        await runner.trigger_now("no-such-job")


async def test_background_scheduler_integrates_cron_and_approvals(repo: SQLiteRepository, tmp_path: Path):
    from im_gateway.storage.repositories import QueueRepository, ReminderRepository

    store = CronJobStore(repo)
    j = store.create(name="sched-job", cron_expr="* * * * *", channel="feishu", chat_id="oc_s",
                     prompt_text="tick", now=datetime.now(UTC) - timedelta(minutes=2))
    with repo.connection() as conn:
        conn.execute("UPDATE cron_jobs SET next_run_at=? WHERE job_id=?",
                     ((datetime.now(UTC) - timedelta(minutes=1)).isoformat(), j["job_id"]))

    async def cb(job):
        return True, "scheduled-ok", ""

    runner = CronRunner(store, cb)
    svc = make_approval_service(repo, default_ttl_seconds=600)
    req = svc.create_request(make_envelope("rm -rf /tmp/z"))
    with repo.connection() as conn:
        conn.execute("UPDATE approval_requests SET expires_at=? WHERE request_id=?",
                     ((datetime.now(UTC) - timedelta(seconds=1)).isoformat(), req["request_id"]))

    sched = BackgroundScheduler(
        reminder_repo=ReminderRepository(repo),
        adapter_registry=None, queue_repo=QueueRepository(repo),
        cron_runner=runner, approval_service=svc, tick_seconds=5.0,
    )
    stats = await sched.tick_once()
    await _drain_runner(runner)
    assert stats["cron_executed"] == 1 and stats["approvals_expired"] == 1
    assert store.runs_for(j["job_id"]) and svc.store.get(req["request_id"])["status"] == "expired"


# =====================================================================
# 7. ABAC engine & Admin data-scope enforcement
# =====================================================================


def test_abac_condition_ops_value_from_and_cidr():
    ctx = {
        "principal": {"subject": "alice", "roles": ["dev", "ops"], "dept": "infra"},
        "action": "sessions:read",
        "resource": {"owner_id": "alice", "chat_id": "oc_team_infra", "tier": 3},
        "environment": {"ip": "10.1.2.3"},
    }
    expr = {
        "all": [
            {"field": "resource.owner_id", "op": "eq", "value_from": "principal.subject"},
            {"field": "principal.roles", "op": "contains", "value": "ops"},
            {"not": {"field": "environment.ip", "op": "in_cidr", "value": "192.168.0.0/16"}},
            {"field": "resource.tier", "op": "gte", "value": 3},
        ]
    }
    assert evaluate_condition(expr, ctx) is True
    assert evaluate_condition({"any": [{"field": "resource.tier", "op": "lt", "value": 0},
                                       {"field": "resource.chat_id", "op": "matches", "value": "^oc_team_"}]}, ctx) is True
    assert evaluate_condition({"field": "environment.ip", "op": "in_cidr", "value": ["10.0.0.0/8", "172.16.0.0/12"]}, ctx) is True
    assert evaluate_condition({"field": "resource.nonexistent", "op": "exists", "value": False}, ctx) is True
    with pytest.raises(ValueError):
        evaluate_condition({"field": "resource.tier", "op": "bogus_op", "value": 1}, ctx)
    with pytest.raises(ValueError):
        evaluate_condition({"op": "eq", "value": 1}, ctx)


def test_abac_engine_priority_windows_files_and_filtering(tmp_path: Path):
    r_deny = ABACRule(name="deny-secret", effect="deny", priority=200, actions=["sessions:*"],
                      when={"field": "resource.sensitivity", "op": "eq", "value": "secret"})
    r_allow = ABACRule(name="allow-team", effect="allow", priority=100, actions=["sessions:*"],
                       when={"field": "resource.team", "op": "eq", "value": "infra"})
    eng = ABACEngine([r_allow, r_deny], default_allow=False)
    assert eng.authorize(subject="u1", action="sessions:read", resource={"team": "infra", "sensitivity": "public"}).allowed
    dec_deny = eng.authorize(subject="u1", action="sessions:read", resource={"team": "infra", "sensitivity": "secret"})
    assert not dec_deny.allowed and dec_deny.matched_rule == "deny-secret"
    assert not eng.authorize(subject="u1", action="sessions:read", resource={"team": "other"}).allowed
    assert not eng.authorize(subject="u1", action="sessions:read", resource={"team": "infra"}, rbac_allowed=False).allowed

    # Overnight window 22:00-06:00 Asia/Shanghai
    night_rule = ABACRule(name="night-only", effect="deny", priority=500, start_hour=22, end_hour=6, timezone="Asia/Shanghai")
    eng_night = ABACEngine([night_rule])
    t_23_sh = datetime(2026, 12, 5, 15, 0, tzinfo=UTC)  # 23:00 Shanghai
    t_12_sh = datetime(2026, 12, 5, 4, 0, tzinfo=UTC)   # 12:00 Shanghai
    assert not eng_night.authorize(subject="x", action="cron:write", now=t_23_sh).allowed
    assert eng_night.authorize(subject="x", action="cron:write", now=t_12_sh).allowed

    # YAML roundtrip + filter_resources + explain
    p = tmp_path / "abac.yaml"
    eng.save_file(p)
    loaded = ABACEngine.load_file(p)
    assert loaded.to_dict()["rules"] == eng.to_dict()["rules"]
    items = [{"chat_id": "a", "team": "infra", "sensitivity": "public"}, {"chat_id": "b", "team": "other", "sensitivity": "public"}]
    kept = eng.filter_resources(items, subject="u", action="sessions:read", resource_mapper=lambda x: x)
    assert [i["chat_id"] for i in kept] == ["a"]
    assert eng.explain(subject="u", action="sessions:read", resource=items[0])["total_rules"] == 2

    for bad_kw in [{"name": "n1", "effect": "maybe"}, {"name": "", "effect": "allow"}, {"name": "x", "effect": "allow", "start_hour": 99}, {"name": "y", "effect": "allow", "timezone": "Bad/Zone"}]:
        with pytest.raises(ValueError):
            ABACRule(**bad_kw)


async def test_admin_service_abac_filtering_bootstrap_and_permission_error(tmp_path: Path):
    repo = SQLiteRepository(tmp_path / "abac-svc.db")
    try:
        import uuid as _uuid

        from im_gateway.domain.sessions import Session
        for chat in ("oc_alice", "oc_bob"):
            sess = Session(session_id=_uuid.uuid4().hex, channel=ChannelType.FEISHU, chat_id=chat)
            repo.save_session(sess)

        rules = [{"name": "own-only", "effect": "allow", "priority": 100, "actions": ["sessions:read"],
                  "when": {"field": "resource.chat_id", "op": "eq", "value": "oc_alice"}}]
        eng = ABACEngine.from_dict({"default_allow": False, "rules": rules})
        ctx = AdminContext(settings=Settings(sqlite_path=tmp_path / "abac-svc.db"), repo=repo, abac_engine=eng)
        svc = AdminService(ctx)
        p_alice = Principal(subject="ou_alice", via="api_token", scopes=("sessions:read",), client_ip="10.0.0.5")

        page = svc.list_sessions(principal=p_alice)
        assert page["total"] == 1 and all(it["chat_id"] == "oc_alice" for it in page["items"])
        # Non-bootstrap denied resource raises PermissionError and writes audit
        with pytest.raises(PermissionError):
            svc.get_session("feishu", "oc_bob", principal=p_alice)
        # Bootstrap bypasses ABAC
        boot = Principal(subject="root", via="bootstrap")
        assert svc.get_session("feishu", "oc_bob", principal=boot) is not None
        assert svc.list_sessions(principal=boot)["total"] >= 2
    finally:
        repo.close()


def test_admin_api_cron_abac_and_permissions_e2e(tmp_path: Path):
    cfg = Settings(
        sqlite_path=tmp_path / "api-deep.db", agent_provider="custom-stdio",
        admin_token="root-deep-token", enable_builtin_plugins=False,
    )
    application = build_app(cfg)
    with TestClient(application) as client:
        H = {"Authorization": "Bearer root-deep-token"}
        # --- Cron REST CRUD + immediate run ---
        r_c = client.post("/admin/api/v1/cron/jobs", headers=H, json={
            "name": "api-cron-1", "cron_expr": "0 8 * * *", "channel": "feishu",
            "chat_id": "oc_cron_api", "prompt_text": "API 定时任务测试", "timezone": "Asia/Shanghai",
        })
        assert r_c.status_code == 200, r_c.text
        job = r_c.json()
        jid = job["job_id"]

        r_bad = client.post("/admin/api/v1/cron/jobs", headers=H, json={
            "name": "bad-cron", "cron_expr": "99 * * * *", "channel": "feishu",
            "chat_id": "oc_x", "prompt_text": "x",
        })
        assert r_bad.status_code == 400

        assert client.get("/admin/api/v1/cron/jobs", headers=H).json()["items"]
        r_u = client.patch(f"/admin/api/v1/cron/jobs/{jid}", headers=H, json={"enabled": False})
        assert r_u.status_code == 200 and r_u.json()["enabled"] == 0

        r_run = client.post(f"/admin/api/v1/cron/jobs/{jid}/run", headers=H)
        assert r_run.status_code == 200 and r_run.json()["ok"] is True, r_run.text
        r_runs = client.get(f"/admin/api/v1/cron/jobs/{jid}/runs", headers=H)
        assert r_runs.status_code == 200 and len(r_runs.json()["items"]) == 1
        assert client.get("/admin/api/v1/cron/jobs/nonexistent/runs", headers=H).status_code == 404
        assert client.delete(f"/admin/api/v1/cron/jobs/{jid}", headers=H).status_code == 200

        # --- ABAC rules GET/PUT/test + rollback on invalid rule ---
        r_get = client.get("/admin/api/v1/abac/rules", headers=H)
        assert r_get.status_code == 200
        rules_body = {
            "default_allow": True,
            "rules": [{"name": "block-oc-locked", "effect": "deny", "priority": 100,
                       "actions": ["sessions:*"], "when": {"field": "resource.chat_id", "op": "eq", "value": "oc_locked"}}],
        }
        r_put = client.put("/admin/api/v1/abac/rules", headers=H, json=rules_body)
        assert r_put.status_code == 200 and len(r_put.json()["rules"]) == 1
        r_test = client.post("/admin/api/v1/abac/test", headers=H, json={
            "subject": "someone", "action": "sessions:read", "resource": {"chat_id": "oc_locked"},
        })
        assert r_test.status_code == 200 and r_test.json()["allowed"] is False
        r_test_ok = client.post("/admin/api/v1/abac/test", headers=H, json={
            "subject": "someone", "action": "sessions:read", "resource": {"chat_id": "oc_open"},
        })
        assert r_test_ok.json()["allowed"] is True

        # Invalid rule rolls back to previous rules
        r_bad_put = client.put("/admin/api/v1/abac/rules", headers=H, json={
            "default_allow": False,
            "rules": [{"name": "broken", "effect": "invalid-effect"}],
        })
        assert r_bad_put.status_code == 400
        assert client.get("/admin/api/v1/abac/rules", headers=H).json()["default_allow"] is True

        # --- Non-bootstrap RBAC token + ABAC 403 on locked session ---
        # Create sessions via chat simulator (runs real runtime & persists sessions)
        for cid in ("oc_open", "oc_locked"):
            client.post("/admin/api/v1/chat/simulate", headers=H, json={"chat_id": cid, "text": "hi"})
        # Assign viewer role (has sessions:read, messages:read) to user_bob and mint token
        assert client.post("/admin/api/v1/rbac/assign", headers=H, json={
            "subject_id": "user_bob", "role_name": "viewer", "scope": "*",
        }).status_code == 200
        r_tok = client.post("/admin/api/v1/auth/token", headers=H, json={"subject": "user_bob", "scopes": []})
        assert r_tok.status_code == 200
        B = {"Authorization": f"Bearer {r_tok.json()['token']}"}
        assert client.get("/admin/api/v1/sessions/feishu/oc_open", headers=B).status_code == 200
        r_denied = client.get("/admin/api/v1/sessions/feishu/oc_locked", headers=B)
        assert r_denied.status_code == 403 and "ABAC" in r_denied.json()["detail"]
        # List filtering hides locked session for bob, bootstrap still sees both
        items_bob = client.get("/admin/api/v1/sessions", headers=B).json()["items"]
        assert all(it["chat_id"] != "oc_locked" for it in items_bob)
        # Bob lacks cron:read / abac:read permissions -> RBAC 403
        assert client.get("/admin/api/v1/cron/jobs", headers=B).status_code == 403
        assert client.get("/admin/api/v1/approvals", headers=B).status_code == 403


# =====================================================================
# 8. CLI approvals & cron management
# =====================================================================


def test_cli_approvals_and_cron_workflows(tmp_path: Path):
    from typer.testing import CliRunner

    from im_gateway.cli import app as cli_app

    db = tmp_path / "cli-dom11.db"
    repo = SQLiteRepository(db)
    repo.close()
    # Ensure schema v4 exists
    r = SQLiteRepository(db)
    # Point CLI service key to default dev key (cfg.master_key empty by default) -> construct via default key
    from im_gateway.security.approval import ApprovalService
    cli_svc = ApprovalService(r, hmac_key="dev-approval-key")
    ev = make_envelope("git push --force origin main", chat_id="oc_cli")
    req = cli_svc.create_request(ev)
    r.close()

    runner = CliRunner()
    res_add = runner.invoke(cli_app, [
        "cron", "add", "--name", "cli-job", "--expr", "0 7 * * *",
        "--chat-id", "oc_cli_cron", "--prompt", "每日晨报", "--db", str(db),
    ])
    assert res_add.exit_code == 0, res_add.output
    assert "cli-job" in res_add.output

    res_list = runner.invoke(cli_app, ["cron", "list", "--db", str(db)])
    assert res_list.exit_code == 0 and "cli-job" in res_list.output

    # Update via --disable by job id parsed from JSON
    import re as _re
    jid_m = _re.search(r'"job_id":\s*"([0-9a-f]+)"', res_add.output)
    assert jid_m
    jid = jid_m.group(1)
    assert runner.invoke(cli_app, ["cron", "update", jid, "--disable", "--db", str(db)]).exit_code == 0
    res_rm = runner.invoke(cli_app, ["cron", "remove", jid, "--db", str(db)])
    assert res_rm.exit_code == 0
    assert runner.invoke(cli_app, ["cron", "remove", "missing", "--db", str(db)]).exit_code == 1

    # Reject via CLI (no requeue)
    res_rej = runner.invoke(cli_app, ["approvals", "reject", req["request_id"][:10], "--reason", "太危险", "--db", str(db)])
    assert res_rej.exit_code == 0 and "rejected" in res_rej.output

    # Approve via CLI with requeue into event_queue
    r2 = SQLiteRepository(db)
    from im_gateway.security.approval import ApprovalService as _AS
    req2 = _AS(r2, hmac_key="dev-approval-key").create_request(make_envelope("shutdown now", chat_id="oc_cli2"))
    r2.close()
    res_app = runner.invoke(cli_app, ["approvals", "approve", req2["request_id"], "--db", str(db)])
    assert res_app.exit_code == 0, res_app.output
    assert '"requeued": true' in res_app.output or '"requeued":true' in res_app.output

    # Already rejected -> exit code 1
    assert runner.invoke(cli_app, ["approvals", "approve", req["request_id"], "--no-requeue", "--db", str(db)]).exit_code == 1
    res_alist = runner.invoke(cli_app, ["approvals", "list", "--db", str(db)])
    assert res_alist.exit_code == 0
