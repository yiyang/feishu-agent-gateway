"""Tests for im_gateway.testing (contracts, loadgen, chaos, benchmarks)."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from fastapi import FastAPI

from im_gateway.testing.benchmark import BenchmarkSuite, build_default_suite, render_benchmark_markdown
from im_gateway.testing.chaos import ChaosConfig, ChaosTransport, run_queue_recovery_scenarios
from im_gateway.testing.contract import run_adapter_contract_suite, run_profile_contract_suite
from im_gateway.testing.loadgen import LoadGenerator, percentile


def test_contract_suites_all_pass():
    adapter_report = asyncio.run(run_adapter_contract_suite())
    assert adapter_report.ok, adapter_report.to_dict()
    assert adapter_report.passed >= 10

    profile_report = run_profile_contract_suite(live_stdio=True)
    assert profile_report.ok, profile_report.to_dict()
    assert profile_report.passed >= 10


def test_percentile_edge_cases():
    assert percentile([], 95) == 0.0
    assert percentile([5.0], 50) == 5.0
    vals = [1.0, 2.0, 3.0, 4.0]
    assert percentile(vals, 50) == pytest.approx(2.5)
    assert percentile(vals, 100) == 4.0


async def test_load_generator_asgi_fixed_requests_and_rps():
    app = FastAPI()

    @app.post("/webhook")
    async def hook(payload: dict):
        if payload.get("bad"):
            from fastapi.responses import JSONResponse

            return JSONResponse({"error": "boom"}, status_code=500)
        return {"ok": True}

    async with LoadGenerator(app, concurrency=8) as gen:
        rep = await gen.run(
            method="POST", path="/webhook",
            payload_factory=lambda i: {"i": i, "bad": i % 10 == 0},
            requests=100, rps=200, name="asgi-mixed",
        )
    assert rep.total_requests == 100
    assert rep.failed == 10 and rep.succeeded == 90
    assert rep.latency_ms["p95"] >= rep.latency_ms["p50"] >= 0
    assert rep.rps > 50
    assert "asgi-mixed" in rep.to_markdown()
    assert rep.to_dict()["status_counts"]["500"] == 10


async def test_load_generator_external_client_and_exceptions():
    transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"pong": True}))
    client = httpx.AsyncClient(transport=transport, base_url="http://mock.local")
    gen = LoadGenerator(client, concurrency=4)

    async def scenario(c: httpx.AsyncClient, idx: int):
        if idx == 2:
            raise RuntimeError("synthetic failure")
        return await c.get("/ping")

    rep = await gen.run_scenario(scenario, requests=20)
    assert rep.total_requests == 20 and rep.failed == 1
    assert rep.succeeded == 19
    await client.aclose()


async def test_load_generator_scenario_exceptions_and_duration():
    transport = httpx.MockTransport(lambda req: httpx.Response(204))
    client = httpx.AsyncClient(transport=transport, base_url="http://mock.local")
    async with LoadGenerator(client, concurrency=5) as gen:
        async def scenario(c: httpx.AsyncClient, idx: int):
            if idx % 5 == 0:
                raise RuntimeError("scenario boom")
            return await c.get("/ok")

        rep = await gen.run_scenario(scenario, duration_seconds=0.2, rps=80, name="dur-test")
        assert rep.total_requests > 5
        assert rep.failed > 0
        assert rep.status_counts["204"] >= 1
    await client.aclose()


def test_chaos_transport_sync_and_async_faults():
    def ok_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"code": 0})

    # Sync transport path
    inner_sync = httpx.MockTransport(ok_handler)
    ct_sync = ChaosTransport(inner_sync, ChaosConfig(seed=3, http_error_rate=1.0, latency_ms=1.0))
    with httpx.Client(transport=ct_sync, base_url="https://x.test") as c:
        r = c.get("/send")
        assert r.status_code in (429, 500, 502, 503)

    async def _async_checks():
        # Connect error & timeout & bad json
        ct_err = ChaosTransport(httpx.MockTransport(ok_handler), ChaosConfig(error_rate=1.0, seed=1))
        async with httpx.AsyncClient(transport=ct_err) as c:
            with pytest.raises(httpx.ConnectError):
                await c.get("https://x.test/a")
        ct_to = ChaosTransport(httpx.MockTransport(ok_handler), ChaosConfig(timeout_rate=1.0, seed=1))
        async with httpx.AsyncClient(transport=ct_to) as c:
            with pytest.raises(httpx.ReadTimeout):
                await c.get("https://x.test/a")
        ct_bad = ChaosTransport(httpx.MockTransport(ok_handler), ChaosConfig(bad_json_rate=1.0, seed=1))
        async with httpx.AsyncClient(transport=ct_bad) as c:
            r = await c.get("https://x.test/a")
            assert r.status_code == 200
            with pytest.raises(ValueError):
                r.json()
        ct_none = ChaosTransport(None, ChaosConfig(jitter_ms=0.5))
        assert ct_none.wrapped is not None

    asyncio.run(_async_checks())


async def test_queue_recovery_scenarios_all_pass(tmp_path):
    results = await run_queue_recovery_scenarios(tmp_path)
    assert len(results) == 4
    for r in results:
        assert r.passed, r.to_dict()


def test_benchmark_suite_sync_and_async():
    suite = BenchmarkSuite(scale=1.0)
    counter = {"n": 0}

    def sync_op():
        counter["n"] += 1
        return counter["n"] * 2

    async def async_op():
        await asyncio.sleep(0)
        return "ok"

    suite.register("sync.sample", sync_op, iterations=30, warmup=5)
    suite.register("async.sample", async_op, category="async", iterations=10, warmup=2, is_async=True)
    results = suite.run()
    assert len(results) == 2
    assert results[0].ops_per_sec > 1000
    assert "ops/sec" in render_benchmark_markdown(results)


def test_builtin_benchmark_suite_small_scale(tmp_path):
    suite = build_default_suite(work_dir=tmp_path, scale=0.02)
    results = suite.run()
    assert len(results) >= 10
    for r in results:
        assert r.ops_per_sec > 0 and r.iterations > 0
