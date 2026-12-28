from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime, timedelta

import pytest

from im_gateway.domain.enums import ChannelType
from im_gateway.domain.events import EventEnvelope
from im_gateway.gateway.bloom import BloomFilter, SlidingBloomDedup
from im_gateway.gateway.circuit import CircuitBreaker, CircuitOpenError, CircuitState
from im_gateway.gateway.ratelimit import HierarchicalRateLimiter, LimitRule, SlidingWindowLog, TokenBucket
from im_gateway.gateway.replay import ReplayService
from im_gateway.gateway.rules import Condition, RoutingRule, RuleEngine
from im_gateway.gateway.worker import PersistentWorkerPool
from im_gateway.storage.repositories import (
    ArchiveRepository,
    DeadLetterRepository,
    QueueRepository,
)
from im_gateway.storage.sqlite import SQLiteRepository


def _ev(eid: str, chat: str = "oc_1", text: str = "hi", sender: str = "ou_1") -> EventEnvelope:
    return EventEnvelope(
        event_id=eid, channel=ChannelType.FEISHU, event_type="im.message.receive_v1",
        chat_id=chat, sender_id=sender, text=text,
    )


@pytest.fixture()
def repo(tmp_path):
    r = SQLiteRepository(tmp_path / "gw.db", pool_size=4)
    yield r
    r.close()


def test_queue_dedup_priority_and_per_chat_serial(repo: SQLiteRepository) -> None:
    q = QueueRepository(repo)
    assert q.enqueue(_ev("e1", "oc_a"), priority=1)
    assert q.enqueue(_ev("e2", "oc_a"), priority=20)  # higher priority in same chat
    assert q.enqueue(_ev("e3", "oc_b"), priority=10)
    assert not q.enqueue(_ev("e1", "oc_a"))  # duplicate event_id

    claimed = q.claim(worker_id="w1", batch_size=10, per_chat_serial=True)
    chats = [(c["channel"], c["chat_id"]) for c in claimed]
    assert len(chats) == len(set(chats)), "per_chat_serial must prevent same-chat concurrent claims"
    # Highest priority among different chats is e2 (20)
    assert claimed[0]["event_id"] == "e2"

    # Both distinct chats claimed in first batch: e2 (prio 20, oc_a) and e3 (prio 10, oc_b)
    assert {c["event_id"] for c in claimed} == {"e2", "e3"}
    q.ack(int(claimed[0]["id"]))  # ack e2 on oc_a frees chat oc_a
    next_batch = q.claim(worker_id="w2", batch_size=10, per_chat_serial=True)
    assert [c["event_id"] for c in next_batch] == ["e1"]


def test_queue_lease_crash_recovery_and_dlq(repo: SQLiteRepository) -> None:
    q = QueueRepository(repo)
    q.enqueue(_ev("poison"), max_attempts=2)
    c1 = q.claim(worker_id="w-crash", lease_seconds=0.01, batch_size=1)
    assert len(c1) == 1 and c1[0]["attempts"] == 1

    # Simulate crash: worker never acks, lease expires
    with repo.connection() as conn:
        conn.execute("UPDATE event_queue SET lease_until=?", ("2020-01-01T00:00:00+00:00",))
    assert q.recover_expired_leases() == 1

    # Retry 2nd attempt fails -> release_to_pending returns False (exhausted)
    c2 = q.claim(worker_id="w2", batch_size=1)
    assert c2[0]["attempts"] == 2
    assert not q.release_to_pending(c2[0]["id"], retry_delay_seconds=0)
    assert q.move_to_dlq(c2[0]["id"], "boom")
    dlq = DeadLetterRepository(repo)
    assert dlq.count() == 1 and dlq.list()[0]["last_error"] == "boom"


def test_token_bucket_and_sliding_window_fake_clock() -> None:
    t = [1000.0]
    tb = TokenBucket(3, refill_rate=1.0, clock=lambda: t[0])
    assert tb.try_acquire(3)[0]
    ok, retry_after, _ = tb.try_acquire(1)
    assert not ok and retry_after == pytest.approx(1.0)
    t[0] += 2.0  # 2 seconds -> 2 tokens refilled
    assert tb.try_acquire(2)[0]

    sw = SlidingWindowLog(2, 10.0, clock=lambda: t[0])
    assert sw.try_acquire()[0] and sw.try_acquire()[0]
    assert not sw.try_acquire()[0]
    t[0] += 11
    assert sw.try_acquire()[0]


def test_hierarchical_rate_limiter_scopes() -> None:
    rl = HierarchicalRateLimiter(
        user_rule=LimitRule("user", limit=2, window_seconds=60),
        chat_rule=LimitRule("chat", limit=100, window_seconds=60),
    )
    e1 = _ev("1", sender="u1", chat="c1")
    e2 = _ev("2", sender="u1", chat="c2")  # different chat, same user
    e3 = _ev("3", sender="u1", chat="c3")
    assert rl.check(e1).allowed
    assert rl.check(e2).allowed
    blocked = rl.check(e3)
    assert not blocked.allowed and blocked.scope == "user" and blocked.retry_after_seconds > 0
    # Different user unaffected
    assert rl.check(_ev("4", sender="u2")).allowed


def test_rule_engine_conditions_and_sticky_canary() -> None:
    engine = RuleEngine([
        RoutingRule("cmd", Condition(field="text", op="startswith", value="/"), handler="command", priority=50),
        RoutingRule("vip", Condition(field="sender_id", op="in", value=["u_vip"]), handler="premium", priority=40),
        RoutingRule("canary_a", Condition(field="text", op="contains", value="code"), target_profile="p_a", priority=10, weight=50),
        RoutingRule("canary_b", Condition(field="text", op="contains", value="code"), target_profile="p_b", priority=10, weight=50),
        RoutingRule("shadow", Condition(field="meta.tag", op="eq", value="x"), shadow=True, handler="shadow_h", priority=99),
    ])
    assert engine.resolve(_ev("1", text="/help")).handler == "command"
    assert engine.resolve(_ev("2", text="hi", sender="u_vip")).handler == "premium"
    canary1 = engine.resolve(_ev("3", text="write code", sender="user-sticky"))
    canary2 = engine.resolve(_ev("4", text="write code again", sender="user-sticky"))
    assert canary1.target_profile == canary2.target_profile and canary1.target_profile in ("p_a", "p_b")

    s = engine.resolve(_ev("5", text="normal"))
    assert s.is_default and s.handler == "agent"

    # Compound conditions
    cond = Condition.from_dict({"all": [{"field": "channel", "op": "eq", "value": "feishu"}, {"not": {"field": "text", "op": "eq", "value": "skip"}}]})
    assert cond.evaluate(_ev("6", text="go"))
    assert not cond.evaluate(_ev("7", text="skip"))


@pytest.mark.asyncio
async def test_circuit_breaker_state_transitions() -> None:
    t = [100.0]
    cb = CircuitBreaker("test", failure_threshold=2, success_threshold=1, reset_timeout_seconds=10, clock=lambda: t[0])
    assert cb.allow()
    cb.on_failure()
    assert cb.state is CircuitState.CLOSED
    cb.on_failure()
    assert cb.state is CircuitState.OPEN and not cb.allow()
    t[0] += 11
    assert cb.allow() and cb.state is CircuitState.HALF_OPEN
    cb.on_success()
    assert cb.state is CircuitState.CLOSED


@pytest.mark.asyncio
async def test_circuit_breaker_call_async() -> None:
    cb = CircuitBreaker("cb2", failure_threshold=1)
    async def boom():
        raise ValueError("x")
    with pytest.raises(ValueError):
        await cb.call(boom)
    with pytest.raises(CircuitOpenError):
        await cb.call(boom)


def test_bloom_filter_and_rotation() -> None:
    b = BloomFilter(capacity=1000, false_positive_rate=0.01)
    for i in range(500):
        assert i not in b  # empty filter -> zero false positives
        b.add(i)
    assert all(str(i) in b for i in range(500))

    s = SlidingBloomDedup(capacity=100)
    assert s.check_and_record("k1")
    assert not s.check_and_record("k1")
    s.rotate()  # still in previous buffer
    assert not s.check_and_record("k1")


@pytest.mark.asyncio
async def test_persistent_worker_pool_end_to_end_with_dlq_and_order(repo: SQLiteRepository) -> None:
    q = QueueRepository(repo)
    dlq = DeadLetterRepository(repo)
    arch = ArchiveRepository(repo)
    processed: list[str] = []
    attempts: dict[str, int] = {}

    async def handler(event: EventEnvelope) -> None:
        attempts[event.event_id] = attempts.get(event.event_id, 0) + 1
        await asyncio.sleep(0.02)
        if event.text == "poison":
            raise ValueError("always fails")
        if event.text == "flaky" and attempts[event.event_id] == 1:
            raise ValueError("transient")
        processed.append(f"{event.event_id}:{event.text}")

    pool = PersistentWorkerPool(
        queue_repo=q,
        handlers={"agent": handler},
        archive_repo=arch,
        worker_count=3,
        per_chat_serial=True,
        poll_interval=0.02,
        backoff_base_seconds=0.01,
    )
    # Deterministic max_attempts=2 for poison
    await pool.start()
    try:
        for i in range(6):
            await pool.submit(_ev(f"ok{i}", text=f"msg{i}"), max_attempts=2)
        await pool.submit(_ev("flaky1", text="flaky"), max_attempts=2)
        await pool.submit(_ev("bad1", text="poison"), max_attempts=2)

        deadline = time.time() + 5.0
        while time.time() < deadline:
            stats = pool.stats()
            if stats.get("dead_letters", 0) >= 1 and len(processed) == 7 and attempts.get("flaky1", 0) >= 2:
                break
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.1)
    finally:
        await pool.stop(drain_timeout=2.0)

    assert len(processed) == 7
    assert "flaky1:flaky" in processed and attempts["flaky1"] == 2
    assert dlq.count() == 1 and dlq.list()[0]["event_id"] == "bad1"
    # Same-chat order: ok0..ok5 submitted in order to same chat oc_1
    ok_indices = [p.split(":")[0] for p in processed if p.startswith("ok")]
    assert ok_indices == [f"ok{i}" for i in range(6)]

    # Archive recorded all processed inbound messages
    assert arch.count() >= 7


@pytest.mark.asyncio
async def test_replay_service_dlq_and_archive(repo: SQLiteRepository) -> None:
    q = QueueRepository(repo)
    dlq = DeadLetterRepository(repo)
    arch = ArchiveRepository(repo)
    dlq.add(_ev("dlq1"), handler="agent", last_error="err", attempts=3)
    arch.record(message_id="m1", channel="feishu", chat_id="oc_1", sender_id="u1", direction="inbound", content="hello")

    svc = ReplayService(repo=repo, dlq_repo=dlq, queue_repo=q, archive_repo=arch)
    dry = svc.replay_dlq(dry_run=True)
    assert dry["dry_run"] and dry["matched"] == 1 and q.stats()["pending"] == 0

    real = svc.replay_dlq(dry_run=False, actor="admin")
    assert real["requeued"] == 1 and q.stats()["pending"] == 1
    assert dlq.list()[0]["replayed"] == 1

    # Bypass dedup explicitly because event_id was already claimed on first enqueue
    rep = svc.replay_archive(chat_id="oc_1", dry_run=False)
    assert rep["enqueued"] == 1
    job = svc.get_job(rep["job_id"])
    assert job and job["status"] == "done"
