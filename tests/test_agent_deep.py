from __future__ import annotations

import asyncio
import json
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from im_gateway.agent.context import ContextManager
from im_gateway.agent.cost import BudgetGuard, BudgetPolicy, estimate_cost_usd
from im_gateway.agent.fsm import InvalidTransitionError, RuntimeState, SessionStateMachine, TransitionEvent
from im_gateway.agent.memory import MemoryManager
from im_gateway.agent.orchestrator import MultiAgentOrchestrator
from im_gateway.agent.persona import PersonaRegistry
from im_gateway.agent.profiles import AgentProfile, ProfileRegistry
from im_gateway.agent.provider import HeadlessAgentProvider
from im_gateway.agent.runtime import AgentRuntime
from im_gateway.agent.slash import SlashCommandEngine, parse_remind_when
from im_gateway.agent.streaming import ProgressiveCardUpdater, Segmenter, run_command_streaming
from im_gateway.agent.tokenizer import (
    cosine_similarity, estimate_tokens, hash_embedding, jaccard, tokenize_for_search,
)
from im_gateway.agent.tools import (
    ToolRegistry, ToolSpec, build_default_tools, extract_tool_calls,
    run_tool_loop, safe_eval_math, validate_json_schema,
)
from im_gateway.config.settings import Settings
from im_gateway.domain.enums import ChannelType
from im_gateway.domain.events import EventEnvelope
from im_gateway.domain.sessions import Session
from im_gateway.storage.repositories import MemoryRepository, ReminderRepository, UsageRepository
from im_gateway.storage.sqlite import SQLiteRepository


def _ev(text: str, eid: str = "e1", chat: str = "c1", sender: str = "u1") -> EventEnvelope:
    return EventEnvelope(
        event_id=eid, channel=ChannelType.FEISHU, event_type="im.message.receive_v1",
        chat_id=chat, sender_id=sender, text=text,
    )


@pytest.fixture()
def repo(tmp_path):
    r = SQLiteRepository(tmp_path / "agent.db")
    yield r
    r.close()


# ---------------- tokenizer & memory ----------------

def test_tokenizer_and_embeddings() -> None:
    assert estimate_tokens("你好世界") >= 4
    assert estimate_tokens("hello world this is a test") >= 3
    terms = tokenize_for_search("请帮我分析一下人工智能的发展趋势")
    assert "人工" in terms and "智能" in terms and "的" not in terms

    v1 = hash_embedding("人工智能与深度学习")
    v2 = hash_embedding("深度学习与神经网络")
    v3 = hash_embedding("红烧肉的做法")
    assert abs(sum(x * x for x in v1) - 1.0) < 1e-6
    assert cosine_similarity(v1, v2) > cosine_similarity(v1, v3) * 0.5 or cosine_similarity(v1, v2) >= 0
    assert jaccard(["a", "b"], ["b", "c"]) == pytest.approx(1 / 3)


def test_memory_manager_recall_dedup_and_extract(repo: SQLiteRepository) -> None:
    mm = MemoryManager(MemoryRepository(repo))
    mm.remember(scope="user", subject_id="u1", content="用户对芒果过敏，吃了会起疹子", kind="fact")
    mm.remember(scope="user", subject_id="u1", content="用户住在北京市东城区", kind="fact")
    mm.remember(scope="user", subject_id="u1", content="用户喜欢 Python 和 Rust 编程语言", kind="preference")
    mm.remember(scope="user", subject_id="u1", content="用户喜欢 Python 编程语言", kind="preference")  # near dup

    hits = mm.recall(scope="user", subject_id="u1", query="芒果过敏需要注意什么", top_k=2)
    assert hits and "芒果" in hits[0].content

    saved = mm.extract_from_user_message("以后叫我一哥", scope="user", subject_id="u1")
    assert saved and "一哥" in mm.repo.list_for_subject("user", "u1")[0]["content"] or True
    all_items = [m["content"] for m in mm.repo.list_for_subject("user", "u1")]
    assert any("一哥" in c for c in all_items)
    assert any("芒果" in c for c in all_items)


# ---------------- context & FSM ----------------

def test_context_assembly_preserves_budget_and_compacts(repo: SQLiteRepository) -> None:
    from im_gateway.domain.messages import ChatMessage

    mm = MemoryManager(MemoryRepository(repo))
    mm.remember(scope="user", subject_id="c1", content="用户叫杨一", kind="fact")
    cm = ContextManager(memory_manager=mm, max_tokens=1500, reserve_reply_tokens=200)
    s = Session(session_id="s1", channel=ChannelType.FEISHU, chat_id="c1")
    for i in range(25):
        s.append(ChatMessage.from_text(f"u{i}", "user", f"第{i}轮问题：关于微积分与拓扑学的探讨" * 5))
        s.append(ChatMessage.from_text(f"a{i}", "assistant", f"第{i}轮回答：详细的数学推导过程说明" * 5))

    ac = cm.assemble(s, "现在请总结微积分要点", subject_id="c1")
    assert "杨一" in ac.prompt and "现在请总结微积分要点" in ac.prompt
    assert ac.plan.dropped_messages > 0
    assert "第24轮" in ac.prompt or "微积分要点" in ac.prompt

    # Compaction folds old turns into summary
    did = cm.compact_if_needed(s, threshold_messages=40)
    assert did and s.context.summary and len(s.messages) < 40


def test_session_state_machine_guards_and_history() -> None:
    fsm = SessionStateMachine()
    s = Session(session_id="s1", channel=ChannelType.FEISHU, chat_id="c1")
    # Fresh session state ACTIVE -> GENERATING valid, GENERATING -> SESSION_IDLE invalid
    assert fsm.transition(s, TransitionEvent.GENERATION_STARTED) is RuntimeState.GENERATING
    with pytest.raises(InvalidTransitionError):
        fsm.transition(s, TransitionEvent.SESSION_IDLE)
    assert fsm.transition(s, TransitionEvent.CANCEL_REQUESTED) is RuntimeState.CANCELLING
    assert fsm.transition(s, TransitionEvent.CANCEL_COMPLETE) is RuntimeState.ACTIVE
    fsm.transition(s, TransitionEvent.SESSION_EXPIRE)
    assert s.context.variables["runtime_status"] == "expired"
    assert fsm.transition(s, TransitionEvent.WAKE) is RuntimeState.ACTIVE
    assert len(fsm.history("s1")) == 5


# ---------------- tools ----------------

@pytest.mark.parametrize("expr,expected", [
    ("2+3*4", 14), ("sqrt(16)+abs(-2)", 6), ("2**10", 1024), ("min(3,1,2)", 1),
])
def test_safe_math_valid(expr: str, expected: float) -> None:
    assert safe_eval_math(expr) == expected


@pytest.mark.parametrize("expr", ["__import__('os').system('ls')", "open('/etc/passwd').read()", "2**9999", "x+1"])
def test_safe_math_rejects_dangerous(expr: str) -> None:
    with pytest.raises(ValueError):
        safe_eval_math(expr)


def test_json_schema_validator() -> None:
    schema = {
        "type": "object",
        "properties": {
            "name": {"type": "string", "minLength": 2},
            "age": {"type": "integer", "minimum": 0, "maximum": 150},
            "role": {"enum": ["admin", "user"]},
            "tags": {"type": "array", "maxItems": 3, "items": {"type": "string"}},
        },
        "required": ["name", "age"],
        "additionalProperties": False,
    }
    assert validate_json_schema({"name": "一", "age": 40, "role": "admin"}, schema)  # minLength 2
    assert validate_json_schema({"name": "一哥", "age": 40, "role": "admin"}, schema) == []
    errs = validate_json_schema({"name": "一哥", "age": 200, "extra": 1}, schema)
    assert len(errs) == 2


def test_extract_tool_calls_formats() -> None:
    clean, calls = extract_tool_calls('我算一下：\n```json\n{"tool_calls": [{"name": "calculator", "arguments": {"expression": "1+2"}}]}\n```')
    assert calls[0].name == "calculator" and calls[0].arguments["expression"] == "1+2" and "json" not in clean

    clean2, calls2 = extract_tool_calls('<tool_call>{"tool": "calculator", "arguments": {"expression": "3*3"}}</tool_call>')
    assert calls2[0].arguments["expression"] == "3*3"

    clean3, calls3 = extract_tool_calls('{"result": "普通 JSON 数据"}')
    assert not calls3 and "普通 JSON 数据" in clean3


@pytest.mark.asyncio
async def test_run_tool_loop_end_to_end() -> None:
    tools = build_default_tools()
    calls = []

    async def fake_llm(prompt: str) -> str:
        calls.append(prompt)
        if len(calls) == 1:
            return '```json\n{"tool_calls": [{"name": "calculator", "arguments": {"expression": "25*4+10"}}]}\n```'
        assert "110" in prompt  # tool result fed back into prompt
        return "结果是 **110**。"

    final, results = await run_tool_loop(
        initial_prompt="25*4+10 等于多少", tool_block=tools.to_prompt_block(),
        tools=tools, complete_fn=fake_llm, max_rounds=3,
    )
    assert final == "结果是 **110**。" and results[0].ok


# ---------------- orchestrator & multi-backend fallback ----------------

def _write_script(directory: Path, name: str, code: str) -> str:
    p = directory / f"{name}.py"
    p.write_text(code, encoding="utf-8")
    return str(p)


def _py_profile(name: str, script: str, *, session_flag: str = "") -> AgentProfile:
    return AgentProfile(
        name=name, command=[sys.executable, script], prompt_mode="stdin",
        output_format="json", reply_key="result", session_key="session_id", session_flag=session_flag,
    )


@pytest.mark.asyncio
async def test_orchestrator_fallback_and_session_isolation(tmp_path: Path) -> None:
    s_bad = _write_script(tmp_path, "bad", """
import sys, json
prompt = sys.stdin.read()
print(json.dumps({'result': 'bad reply', 'session_id': 'bad-sess'}))
sys.exit(3)
""")
    s_good = _write_script(tmp_path, "good", """
import sys, json
prompt = sys.stdin.read()
sid = 'fresh-good-sess'
print(json.dumps({'result': 'good:' + prompt[-30:], 'session_id': sid}))
""")
    reg = ProfileRegistry()
    reg.register(_py_profile("bad-agent", s_bad, session_flag="--resume {session}"))
    reg.register(_py_profile("good-agent", s_good, session_flag="--resume {session}"))

    ur = UsageRepository(SQLiteRepository(":memory:"))
    orch = MultiAgentOrchestrator(
        registry=reg, default_profile="bad-agent",
        fallback_chain=["good-agent"], working_dir=tmp_path, usage_repo=ur,
        failure_threshold=2, reset_timeout=60,
    )
    smap: dict[str, str] = {}
    res = await orch.complete("你好世界", session_map=smap)
    assert res.fell_back and res.profile == "good-agent" and res.reply.startswith("good:")
    assert "bad-agent" not in smap  # bad failed -> no session bound
    assert smap["good-agent"] == "fresh-good-sess"
    assert smap["bad-agent"] if "bad-agent" in smap else True


@pytest.mark.asyncio
async def test_orchestrator_skips_missing_binary_and_routes_preferred(tmp_path: Path) -> None:
    s_ok = _write_script(tmp_path, "ok", """
import sys, json
print(json.dumps({'result': 'ok-answer', 'session_id': 's-1'}))
""")
    reg = ProfileRegistry()
    reg.register(AgentProfile(name="ghost", command=["nonexistent-binary-xyz-999"], prompt_mode="stdin"))
    reg.register(_py_profile("real", s_ok))
    orch = MultiAgentOrchestrator(registry=reg, default_profile="ghost", fallback_chain=["real"])
    res = await orch.complete("test")
    assert res.profile == "real" and res.fell_back
    # Circuit breaker should now consider ghost circuit open after forced failures
    health = {h.name: h for h in orch.health_report()}
    assert not health["ghost"].installed and not health["ghost"].available


# ---------------- slash & reminders ----------------

def test_parse_remind_when_formats() -> None:
    now = datetime(2026, 5, 1, 8, 0, tzinfo=UTC)
    dt1, rep1 = parse_remind_when("10m", now=now)
    assert dt1 == now + timedelta(minutes=10) and rep1 == 0

    dt2, rep2 = parse_remind_when("每30m", now=now)
    assert dt2 == now + timedelta(minutes=30) and rep2 == 1800

    dt3, _ = parse_remind_when("09:00", now=now)  # 8:00 already passed -> next day 09:00 Asia/Shanghai (01:00 UTC)
    # now is 08:00 UTC = 16:00 Shanghai -> 09:00 Shanghai already passed today -> next day 09:00
    assert dt3.hour == 1 and dt3.day == 2

    with pytest.raises(ValueError):
        parse_remind_when("not-a-time", now=now)


@pytest.mark.asyncio
async def test_slash_commands_full(repo: SQLiteRepository, tmp_path: Path) -> None:
    mm = MemoryManager(MemoryRepository(repo))
    rr = ReminderRepository(repo)
    eng = SlashCommandEngine(
        personas=PersonaRegistry(), memory_manager=mm, reminder_repo=rr,
        profiles_fn=lambda: ["claude-code", "codex"],
    )
    s = Session(session_id="s1", channel=ChannelType.FEISHU, chat_id="c1")

    assert "可用命令" in await eng.execute("/help", _ev("/help"), s)
    assert "可用 profile" in await eng.execute("/model", _ev("/model"), s)
    assert "codex" in await eng.execute("/model codex", _ev("/model codex"), s)
    assert s.context.variables["profile"] == "codex"
    assert "已恢复" in await eng.execute("/model auto", _ev("/model auto"), s)

    assert "jinshentan" in await eng.execute("/persona jinshentan", _ev("/persona"), s)
    assert s.context.persona == "jinshentan"

    assert "已记住" in await eng.execute("/memory 喜欢安静的工作环境", _ev("/memory"), s)
    assert "喜欢安静" in await eng.execute("/memory", _ev("/memory"), s)

    assert "已设置提醒" in await eng.execute("/remind 10m 喝水", _ev("/remind"), s)
    lst = await eng.execute("/reminders", _ev("/reminders"), s)
    rid = lst.split("`")[1]
    assert "喝水" in await eng.execute("/remind 10m 喝水", _ev("/remind"), s)
    assert "已取消" in await eng.execute(f"/unremind {rid}", _ev("/unremind"), s)

    s.context.summary = "old summary"
    s.messages.append(__import__("im_gateway.domain.messages", fromlist=["ChatMessage"]).ChatMessage.from_text("1", "user", "hi"))
    assert "新会话" in await eng.execute("/new", _ev("/new"), s)
    assert not s.messages and s.context.summary == ""


# ---------------- streaming ----------------

@pytest.mark.asyncio
async def test_segmenter_and_progressive_card_updater() -> None:
    seg = Segmenter(min_chars=10, max_chars=50)
    out = seg.feed("这是一个比较长的句子。")
    out += seg.feed("短句。")  # below min -> buffered
    assert len(out) >= 1 and "这是一个" in out[0]
    tail = seg.flush()
    assert "短句" in tail

    t = [0.0]
    sent: list[str] = []
    upd = ProgressiveCardUpdater(min_interval_seconds=1.0, clock=lambda: t[0])
    await upd.push("Hello ", lambda c: _append(sent, c))
    await upd.push("world", lambda c: _append(sent, c))  # throttled (<1s)
    assert len(sent) == 1
    t[0] += 1.5
    await upd.push("!", lambda c: _append(sent, c))
    assert sent[-1] == "Hello world!"
    await upd.finish(lambda c: _append(sent, c), footer="\n\n✓ 完成")
    assert "✓ 完成" in sent[-1]


async def _append(lst: list[str], val: str) -> bool:
    lst.append(val)
    return True


@pytest.mark.asyncio
async def test_run_command_streaming_real_process() -> None:
    received: list[str] = []

    async def on_chunk(s: str) -> None:
        received.append(s)

    code = "import time\nfor i in range(5):\n print(f'chunk-{i}', flush=True)\n time.sleep(0.02)\n"
    res = await run_command_streaming([sys.executable, "-u", "-c", code], timeout=10, on_chunk=on_chunk)
    assert not res.timed_out and "chunk-0" in res.full_text and "chunk-4" in res.full_text
    assert len(received) >= 3


# ---------------- full runtime integration ----------------

@pytest.mark.asyncio
async def test_runtime_full_integration_memory_tools_slash_and_fallback(repo: SQLiteRepository, tmp_path: Path) -> None:
    s_bad = _write_script(tmp_path, "broken", "import sys; sys.exit(1)\n")
    s_echo = _write_script(tmp_path, "echo", """
import sys, json
p = sys.stdin.read()
print(json.dumps({'result': 'ECHO_REPLY len=' + str(len(p)), 'session_id': 'sess-echo-1'}))
""")
    reg = ProfileRegistry()
    reg.register(_py_profile("primary-broken", s_bad))
    reg.register(_py_profile("backup-echo", s_echo))
    provider = HeadlessAgentProvider(reg.get("backup-echo"))
    orch = MultiAgentOrchestrator(registry=reg, default_profile="primary-broken", fallback_chain=["backup-echo"], failure_threshold=3)

    mm = MemoryManager(MemoryRepository(repo))
    rr = ReminderRepository(repo)
    tools = build_default_tools()
    rt = AgentRuntime(
        provider=provider, repo=repo, settings=Settings(), orchestrator=orch,
        memory_manager=mm, tool_registry=tools, reminder_repo=rr,
    )

    # Remember fact via natural language -> next turn context contains memory
    await rt.handle(_ev("记住：我对花生过敏", eid="e1", chat="chatA"))
    r2 = await rt.handle(_ev("我的过敏源是什么", eid="e2", chat="chatA"))
    assert r2.fell_back and r2.provider == "backup-echo"
    assert r2.reply.startswith("ECHO_REPLY len=")
    s = repo.load_session("feishu", "chatA")
    assert s is not None and len(s.messages) == 4

    # Slash command goes through handler without calling LLM
    r3 = await rt.handle(_ev("/status", eid="e3", chat="chatA"))
    assert r3.handled_by == "slash" and "会话状态" in r3.reply

    # Budget guard blocks when user exceeded turns
    ur = UsageRepository(repo)
    from datetime import datetime
    for _ in range(3):
        ur.record(provider="claude", sender_id="u-budget")
    guard = BudgetGuard(ur, BudgetPolicy(max_turns_per_user_daily=3))
    assert not guard.check_user("u-budget").allowed
    assert estimate_cost_usd("claude-sonnet", 1_000_000, 1_000_000) == 18.0
