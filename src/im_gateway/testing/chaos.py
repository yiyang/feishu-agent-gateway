"""Fault-injection transport and queue/worker chaos recovery scenarios.

The :class:`ChaosTransport` wraps any ``httpx`` transport and deterministically
injects connection errors, timeouts, 429/5xx responses, bad JSON bodies, and
latency spikes according to a seeded RNG (reproducible in CI).

The :func:`run_queue_recovery_scenarios` suite drives the real
:class:`PersistentWorkerPool` and SQLite queue against transient failures,
poison-message DLQ + replay, and crashed-worker lease recovery.
"""

from __future__ import annotations

import asyncio
import json
import random
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from im_gateway.domain.enums import ChannelType, MessageType
from im_gateway.domain.events import EventEnvelope
from im_gateway.gateway.replay import ReplayService
from im_gateway.gateway.worker import PersistentWorkerPool
from im_gateway.storage.repositories import (
    ArchiveRepository,
    DeadLetterRepository,
    QueueRepository,
)
from im_gateway.storage.sqlite import SQLiteRepository


@dataclass
class ChaosConfig:
    error_rate: float = 0.0          # raises ConnectError
    timeout_rate: float = 0.0        # raises ReadTimeout
    http_error_rate: float = 0.0     # returns 429 or 5xx JSON
    bad_json_rate: float = 0.0       # returns 200 with malformed body
    http_error_codes: tuple[int, ...] = (429, 500, 502, 503)
    latency_ms: float = 0.0          # fixed extra latency
    jitter_ms: float = 0.0           # uniform [0, jitter_ms] extra latency
    seed: int = 42


class ChaosTransport(httpx.AsyncBaseTransport, httpx.BaseTransport):
    """Deterministic chaos wrapper around an underlying httpx transport."""

    def __init__(self, wrapped: httpx.AsyncBaseTransport | httpx.BaseTransport | None = None, config: ChaosConfig | None = None) -> None:
        self.wrapped = wrapped or httpx.AsyncHTTPTransport()
        self.config = config or ChaosConfig()
        self._rng = random.Random(self.config.seed)
        self._lock = asyncio.Lock()
        self._killed = False
        self.stats = {
            "requests": 0, "connect_errors": 0, "timeouts": 0,
            "http_errors": 0, "bad_json": 0, "killed_rejections": 0,
        }

    def kill(self) -> None:
        """Simulate complete upstream outage (connection refused)."""
        self._killed = True

    def heal(self) -> None:
        self._killed = False

    @property
    def killed(self) -> bool:
        return self._killed

    def _draw(self) -> tuple[str | None, int, float]:
        cfg = self.config
        u = self._rng.random()
        delay_ms = cfg.latency_ms + (self._rng.uniform(0, cfg.jitter_ms) if cfg.jitter_ms > 0 else 0.0)
        if self._killed:
            self.stats["killed_rejections"] += 1
            return "killed", 503, delay_ms
        if u < cfg.error_rate:
            self.stats["connect_errors"] += 1
            return "connect_error", 503, delay_ms
        u -= cfg.error_rate
        if u < cfg.timeout_rate:
            self.stats["timeouts"] += 1
            return "timeout", 504, delay_ms
        u -= cfg.timeout_rate
        if u < cfg.http_error_rate:
            self.stats["http_errors"] += 1
            code = self._rng.choice(cfg.http_error_codes)
            return "http_error", code, delay_ms
        u -= cfg.http_error_rate
        if u < cfg.bad_json_rate:
            self.stats["bad_json"] += 1
            return "bad_json", 200, delay_ms
        return None, 0, delay_ms

    def _outcome_to_response(self, action: str | None, code: int) -> httpx.Response | None:
        if action is None:
            return None
        if action in ("connect_error", "killed"):
            raise httpx.ConnectError("chaos: simulated connection failure")
        if action == "timeout":
            raise httpx.ReadTimeout("chaos: simulated read timeout")
        if action == "http_error":
            return httpx.Response(code, json={"error": "chaos_injected", "code": code, "retryable": code == 429 or code >= 500})
        if action == "bad_json":
            return httpx.Response(200, content=b'{"code": 0, "broken": ', headers={"content-type": "application/json"})
        return None

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        async with self._lock:
            self.stats["requests"] += 1
            action, code, delay_ms = self._draw()
        if delay_ms > 0:
            await asyncio.sleep(delay_ms / 1000.0)
        resp = self._outcome_to_response(action, code)
        if resp is not None:
            return resp
        inner = self.wrapped
        assert isinstance(inner, httpx.AsyncBaseTransport)
        return await inner.handle_async_request(request)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.stats["requests"] += 1
        action, code, delay_ms = self._draw()
        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)
        resp = self._outcome_to_response(action, code)
        if resp is not None:
            return resp
        inner = self.wrapped
        assert isinstance(inner, httpx.BaseTransport)
        return inner.handle_request(request)

    async def aclose(self) -> None:
        if isinstance(self.wrapped, httpx.AsyncBaseTransport):
            await self.wrapped.aclose()


@dataclass
class ScenarioAssertion:
    name: str
    ok: bool
    detail: str = ""


@dataclass
class ChaosScenarioResult:
    name: str
    passed: bool
    duration_seconds: float
    assertions: list[ScenarioAssertion] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "passed": self.passed,
            "duration_seconds": round(self.duration_seconds, 3),
            "assertions": [{"name": a.name, "ok": a.ok, "detail": a.detail} for a in self.assertions],
            "metrics": self.metrics,
        }


def _make_event(idx: int, *, chat_id: str | None = None, event_id: str | None = None) -> EventEnvelope:
    return EventEnvelope(
        event_id=event_id or f"chaos-ev-{idx:05d}",
        channel=ChannelType.FEISHU,
        event_type="im.message.receive_v1",
        chat_id=chat_id or f"oc_chaos_{idx % 6}",
        sender_id="ou_chaos",
        message_id=f"om_chaos_{idx:05d}",
        message_type=MessageType.TEXT,
        text=f"chaos payload {idx}",
    )


async def _wait_until(predicate, timeout: float = 8.0, interval: float = 0.05) -> bool:
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        if predicate():
            return True
        await asyncio.sleep(interval)
    return bool(predicate())


async def run_queue_recovery_scenarios(work_dir: str | Path) -> list[ChaosScenarioResult]:
    """Execute end-to-end queue resilience scenarios against real SQLite storage."""
    work = Path(work_dir)
    work.mkdir(parents=True, exist_ok=True)
    results: list[ChaosScenarioResult] = []

    # ------------------------------------------------------------------
    # Scenario 1: transient model/upstream failures -> retry -> all succeed
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    s1 = ChaosScenarioResult(name="transient_failures_recover_without_loss", passed=True, duration_seconds=0)
    db1 = work / "chaos_transient.db"
    repo1 = SQLiteRepository(db1)
    q1 = QueueRepository(repo1)
    attempts_by_event: dict[str, int] = {}
    delivered: list[str] = []

    async def flaky_handler(ev: EventEnvelope) -> None:
        n = attempts_by_event.get(ev.event_id, 0) + 1
        attempts_by_event[ev.event_id] = n
        if n <= 2:
            raise RuntimeError(f"upstream 503 transient (attempt {n})")
        delivered.append(ev.event_id)

    pool1 = PersistentWorkerPool(
        queue_repo=q1, handlers={"agent": flaky_handler}, worker_count=4,
        poll_interval=0.02, backoff_base_seconds=0.01,
    )
    for i in range(30):
        q1.enqueue(_make_event(i), max_attempts=4)
    await pool1.start()
    drained = await _wait_until(lambda: len(delivered) == 30 and q1.stats()["processing"] == 0)
    await pool1.stop(drain_timeout=3.0)
    s1.assertions = [
        ScenarioAssertion("all_30_events_eventually_delivered", len(delivered) == 30, f"delivered={len(delivered)}"),
        ScenarioAssertion("each_event_delivered_exactly_once_after_retries", len(set(delivered)) == 30, f"unique={len(set(delivered))}"),
        ScenarioAssertion("zero_dead_letters", q1.stats()["dead_letters"] == 0, str(q1.stats())),
        ScenarioAssertion("queue_fully_drained", drained and q1.stats()["pending"] == 0, str(q1.stats())),
        ScenarioAssertion("transient_errors_actually_exercised_retries", sum(attempts_by_event.values()) > 30, f"total_attempts={sum(attempts_by_event.values())}"),
    ]
    s1.metrics = {"total_handler_attempts": sum(attempts_by_event.values()), "queue_stats": q1.stats()}
    s1.passed = all(a.ok for a in s1.assertions)
    s1.duration_seconds = time.perf_counter() - t0
    results.append(s1)
    repo1.close()

    # ------------------------------------------------------------------
    # Scenario 2: poison messages exhaust retries -> DLQ -> replay after heal
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    s2 = ChaosScenarioResult(name="poison_messages_dlq_and_replay_after_heal", passed=True, duration_seconds=0)
    db2 = work / "chaos_poison.db"
    repo2 = SQLiteRepository(db2)
    q2 = QueueRepository(repo2)
    dlq2 = DeadLetterRepository(repo2)
    arc2 = ArchiveRepository(repo2)
    replay2 = ReplayService(repo=repo2, dlq_repo=dlq2, queue_repo=q2, archive_repo=arc2)
    upstream_poisoned = {"active": True}
    healed_delivered: list[str] = []

    async def poisonable_handler(ev: EventEnvelope) -> None:
        if upstream_poisoned["active"]:
            raise RuntimeError("upstream model endpoint 502 bad gateway")
        healed_delivered.append(ev.event_id)

    pool2 = PersistentWorkerPool(
        queue_repo=q2, handlers={"agent": poisonable_handler}, worker_count=3,
        poll_interval=0.02, backoff_base_seconds=0.01,
    )
    for i in range(8):
        q2.enqueue(_make_event(i, chat_id=f"oc_poison_{i}"), max_attempts=2)
    await pool2.start()
    await _wait_until(lambda: dlq2.count() == 8, timeout=8.0)
    poison_dlq_count = dlq2.count()
    queue_empty_after_dlq = q2.stats()["pending"] == 0 and q2.stats()["processing"] == 0

    # Simulate operator fixing upstream then replaying DLQ
    upstream_poisoned["active"] = False
    dry = replay2.replay_dlq(limit=100, dry_run=True)
    rep = replay2.replay_dlq(limit=100, actor="chaos-test")
    replayed_ok = await _wait_until(lambda: len(healed_delivered) == 8 and q2.stats()["pending"] == 0)
    await pool2.stop(drain_timeout=3.0)

    s2.assertions = [
        ScenarioAssertion("all_8_poison_events_reached_dlq", poison_dlq_count == 8, f"dlq={poison_dlq_count}"),
        ScenarioAssertion("dlq_removal_clears_active_queue", queue_empty_after_dlq, str(q2.stats())),
        ScenarioAssertion("dry_run_replay_does_not_mutate_queue", dry["matched"] == 8 and q2.stats()["pending"] == 0, str(dry)),
        ScenarioAssertion("real_replay_requeues_all_8", rep["requeued"] == 8, str(rep["requeued"])),
        ScenarioAssertion("all_replayed_events_processed_after_heal", replayed_ok and len(set(healed_delivered)) == 8, f"healed={len(healed_delivered)}"),
        ScenarioAssertion("dlq_empty_after_replay", dlq2.count(unreplayed_only=True) == 0, f"unreplayed={dlq2.count(unreplayed_only=True)}"),
    ]
    s2.metrics = {"dlq_before_replay": poison_dlq_count, "replayed": rep["requeued"]}
    s2.passed = all(a.ok for a in s2.assertions)
    s2.duration_seconds = time.perf_counter() - t0
    results.append(s2)
    repo2.close()

    # ------------------------------------------------------------------
    # Scenario 3: worker crash leaves expired leases -> recovered and consumed
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    s3 = ChaosScenarioResult(name="crashed_worker_lease_recovery", passed=True, duration_seconds=0)
    db3 = work / "chaos_lease.db"
    repo3 = SQLiteRepository(db3)
    q3 = QueueRepository(repo3)
    for i in range(10):
        q3.enqueue(_make_event(i, chat_id=f"oc_lease_{i}"), max_attempts=3)
    # Simulate a worker that claimed all 10 and crashed before acking
    crashed_claim = q3.claim(worker_id="crashed-worker", batch_size=20, lease_seconds=120)
    for row in crashed_claim:
        with repo3.connection() as conn:
            past = "2000-01-01T00:00:00+00:00"
            conn.execute("UPDATE event_queue SET lease_until=? WHERE id=?", (past, row["id"]))

    recovered = q3.recover_expired_leases()
    after_recover_stats = q3.stats()

    got: list[str] = []

    async def stable_handler(ev: EventEnvelope) -> None:
        got.append(ev.event_id)

    pool3 = PersistentWorkerPool(
        queue_repo=q3, handlers={"agent": stable_handler}, worker_count=2,
        poll_interval=0.02, backoff_base_seconds=0.01,
    )
    await pool3.start()
    ok3 = await _wait_until(lambda: len(got) == 10 and q3.stats()["pending"] == 0)
    await pool3.stop(drain_timeout=3.0)
    s3.assertions = [
        ScenarioAssertion("crashed_worker_claimed_10_items", len(crashed_claim) == 10, f"claimed={len(crashed_claim)}"),
        ScenarioAssertion("recover_expired_leases_reclaims_all_10", recovered == 10, f"recovered={recovered}"),
        ScenarioAssertion("all_reclaimed_back_to_pending", after_recover_stats["pending"] == 10, str(after_recover_stats)),
        ScenarioAssertion("new_worker_processes_recovered_items", ok3 and len(set(got)) == 10, f"processed={len(got)}"),
    ]
    s3.metrics = {"recovered_leases": recovered, "processed": len(got)}
    s3.passed = all(a.ok for a in s3.assertions)
    s3.duration_seconds = time.perf_counter() - t0
    results.append(s3)
    repo3.close()

    # ------------------------------------------------------------------
    # Scenario 4: deterministic ChaosTransport outage + heal over HTTP
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    s4 = ChaosScenarioResult(name="http_chaos_transport_outage_and_heal", passed=True, duration_seconds=0)
    inner_hits: list[int] = []

    def upstream(req: httpx.Request) -> httpx.Response:
        inner_hits.append(1)
        return httpx.Response(200, json={"code": 0, "ok": True})

    transport = ChaosTransport(httpx.MockTransport(upstream), ChaosConfig(seed=7, http_error_rate=0.5))
    async with httpx.AsyncClient(transport=transport) as client:
        first_run: list[str] = []
        for _ in range(40):
            try:
                r = await client.post("https://upstream.test/send", content=json.dumps({"x": 1}))
                first_run.append(f"http:{r.status_code}")
            except httpx.HTTPError as exc:
                first_run.append(type(exc).__name__)

        # Determinism: identical seed must produce identical fault sequence
        transport2 = ChaosTransport(httpx.MockTransport(upstream), ChaosConfig(seed=7, http_error_rate=0.5))
        async with httpx.AsyncClient(transport=transport2) as client2:
            second_run: list[str] = []
            for _ in range(40):
                try:
                    r = await client2.post("https://upstream.test/send", content=json.dumps({"x": 1}))
                    second_run.append(f"http:{r.status_code}")
                except httpx.HTTPError as exc:
                    second_run.append(type(exc).__name__)

        transport.kill()
        killed_codes: list[int] = []
        for _ in range(5):
            try:
                r = await client.post("https://upstream.test/send")
                killed_codes.append(r.status_code)
            except httpx.ConnectError:
                killed_codes.append(-1)
        transport.heal()
        transport.config.http_error_rate = 0.0  # upstream error condition removed on heal
        healed_ok = 0
        for _ in range(20):
            r = await client.post("https://upstream.test/send")
            if r.status_code == 200:
                healed_ok += 1

    s4.assertions = [
        ScenarioAssertion("faults_were_injected", transport.stats["http_errors"] > 0, str(transport.stats)),
        ScenarioAssertion("seeded_rng_reproduces_identical_sequence", first_run == second_run, f"{len(first_run)} outcomes"),
        ScenarioAssertion(
            "kill_blocks_all_upstream_traffic",
            all(c in (-1, 503) for c in killed_codes) and transport.stats["killed_rejections"] == 5,
            f"killed={killed_codes}, rejections={transport.stats['killed_rejections']}",
        ),
        ScenarioAssertion("heal_restores_full_connectivity", healed_ok == 20, f"healed={healed_ok}/20"),
    ]
    s4.metrics = dict(transport.stats)
    s4.passed = all(a.ok for a in s4.assertions)
    s4.duration_seconds = time.perf_counter() - t0
    results.append(s4)
    return results
