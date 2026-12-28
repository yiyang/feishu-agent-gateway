"""Tests for Prometheus export, W3C/OTLP tracing, health checks and alerting."""

from __future__ import annotations

import asyncio
import json
import time

import httpx
import pytest

from im_gateway.observability.alerts import (
    AlertManager,
    AlertRule,
    default_alert_rules,
    generate_operations_report,
    render_report_markdown,
)
from im_gateway.observability.health import HealthCheck, HealthService
from im_gateway.observability.metrics import MetricsRegistry
from im_gateway.observability.otel import (
    SpanData,
    Tracer,
    extract_trace_context,
    parse_traceparent,
    waterfall,
)
from im_gateway.observability.prom import render_prometheus
from im_gateway.storage.repositories import (
    AlertRepository,
    ArchiveRepository,
    AuditChainRepository,
    DeadLetterRepository,
    QueueRepository,
    TraceRepository,
    UsageRepository,
)


def test_prometheus_render_and_histogram_buckets() -> None:
    reg = MetricsRegistry()
    reg.counter("gateway.requests").inc("feishu", by=5)
    reg.counter("gateway.requests").inc('weird"label\n', by=2)
    reg.histogram("gateway.handle_seconds").observe(0.03)
    reg.histogram("gateway.handle_seconds").observe(0.7)
    reg.gauge("queue.pending", 12.0)
    text = render_prometheus(reg)
    assert "# TYPE imgw_gateway_requests_total counter" in text
    assert 'imgw_gateway_requests_total{label="feishu"} 5' in text
    assert '\\"weird\\"' in text or 'weird\\"label\\n' in text
    assert 'imgw_gateway_handle_seconds_bucket{le="0.05"} 1' in text
    assert 'imgw_gateway_handle_seconds_bucket{le="+Inf"} 2' in text
    assert "imgw_gateway_handle_seconds_count 2" in text
    assert "imgw_queue_pending 12.0" in text


def test_w3c_traceparent_and_otel_spans_with_repo_and_otlp(repo) -> None:
    tp = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    assert tp is not None and tp.trace_id.startswith("4bf9") and tp.sampled
    assert parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01") is None
    assert parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01") is None
    assert parse_traceparent("garbage") is None

    tid, parent_sid, header = extract_trace_context({"traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"})
    assert tid == "4bf92f3577b34da6a3ce929d0e0e4736" and parent_sid == "00f067aa0ba902b7"
    assert header.startswith("00-4bf9")

    trepo = TraceRepository(repo)
    posted: list[dict] = []

    def otlp_handler(request: httpx.Request) -> httpx.Response:
        posted.append(json.loads(request.content.decode()))
        return httpx.Response(200, json={})

    client = httpx.Client(transport=httpx.MockTransport(otlp_handler))
    tracer = Tracer(
        trace_repo=trepo, otlp_endpoint="http://collector:4318",
        batch_size=10, http_client=client,
    )
    with tracer.span("http.webhook", kind="server", attributes={"channel": "feishu"}, trace_id=tid, parent_span_id=parent_sid) as root:
        root_id = root.span_id
        with tracer.span("agent.complete", kind="client") as child:
            assert child.parent_span_id == root_id
            time.sleep(0.001)
            child.attributes["tokens"] = 123

    try:
        with tracer.span("will.fail"):
            raise ValueError("kaboom")
    except ValueError:
        pass

    n = tracer.flush()
    assert n == 3
    spans = trepo.get_trace(tid)
    assert len(spans) == 2
    wf = waterfall(spans)
    assert wf["span_count"] == 2 and len(wf["root_spans"]) == 1
    child_item = [s for s in wf["spans"] if s["name"] == "agent.complete"][0]
    assert child_item["parent_span_id"] == root_id and child_item["offset_ms"] >= 0

    # Force flush error span too
    tracer.flush()
    assert len(posted) >= 1
    otlp_spans = posted[0]["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert any(s["name"] == "http.webhook" for s in otlp_spans)
    assert posted[0]["resourceSpans"][0]["resource"]["attributes"][0]["value"]["stringValue"] == "im-gateway"


def test_otlp_failure_is_non_fatal() -> None:
    def fail_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="unavailable")

    client = httpx.Client(transport=httpx.MockTransport(fail_handler))
    tracer = Tracer(otlp_endpoint="http://collector:4318", http_client=client)
    with tracer.span("a"):
        pass
    assert tracer.flush() == 1
    assert tracer.export_errors == 1  # recorded, not raised
    tracer.close()


def test_health_service_critical_and_degraded_and_timeout() -> None:
    hs = HealthService(cache_ttl_seconds=0)
    hs.register(HealthCheck("ok_db", lambda: {"ok": True, "latency_target_ms": 1}, critical=True))
    hs.register(HealthCheck("optional_missing", lambda: False, critical=False))
    code, body = hs.readiness(force=True)
    assert code == 200 and body["status"] == "degraded"
    assert body["noncritical_failures"] == ["optional_missing"]

    hs.register(HealthCheck("db_down", lambda: (_ for _ in ()).throw(RuntimeError("conn refused")), critical=True))
    code2, body2 = hs.readiness(force=True)
    assert code2 == 503 and body2["status"] == "unhealthy"
    assert "db_down" in body2["critical_failures"]

    # Slow check beyond timeout fails cleanly without hanging test runner
    hs_slow = HealthService(cache_ttl_seconds=0)
    hs_slow.register(HealthCheck("slow", lambda: time.sleep(0.5) or True, critical=True, timeout_seconds=0.05))
    t0 = time.monotonic()
    code3, body3 = hs_slow.readiness(force=True)
    assert time.monotonic() - t0 < 0.4
    assert code3 == 503 and "slow" in body3["critical_failures"]
    hs_slow.close()
    hs.close()


def test_health_builtin_probes(repo) -> None:
    hs = HealthService(cache_ttl_seconds=0)
    from im_gateway.storage.repositories import DeadLetterRepository, QueueRepository

    hs.register(HealthCheck("sqlite", hs.sqlite_probe(repo), critical=True))
    hs.register(HealthCheck("queue", hs.queue_probe(QueueRepository(repo), dlq_repo=DeadLetterRepository(repo)), critical=True))
    hs.register(HealthCheck("disk", hs.disk_probe(repo.db_path, min_free_mb=1), critical=True))
    code, body = hs.readiness(force=True)
    assert code == 200 and body["status"] == "healthy"
    hs.close()


@pytest.mark.asyncio
async def test_alert_manager_hysteresis_cooldown_and_resolve(repo) -> None:
    arepo = AlertRepository(repo)
    t = [1000.0]
    received: list[dict] = []

    async def notifier(ev: dict) -> None:
        received.append(ev)

    mgr = AlertManager(
        alert_repo=arepo,
        rules=[AlertRule(name="q_high", metric="q", comparator="gt", threshold=100, severity="critical", for_seconds=30, cooldown_seconds=120)],
        notifiers=[notifier],
        clock=lambda: t[0],
    )
    # Breach starts pending, not firing yet
    assert await mgr.evaluate({"q": 150}) == []
    assert mgr.states["q_high"].status == "pending"
    # 20s later still pending
    t[0] += 20
    assert await mgr.evaluate({"q": 160}) == []
    # 31s later -> firing + notifier called + persisted
    t[0] += 12
    fired = await mgr.evaluate({"q": 200})
    assert len(fired) == 1 and fired[0]["status"] == "firing"
    assert arepo.firing_count() == 1
    assert len(received) == 1

    # Before cooldown -> suppressed
    t[0] += 30
    assert await mgr.evaluate({"q": 250}) == []
    # After cooldown -> repeat notification without creating duplicate active alert row
    t[0] += 100
    rep = await mgr.evaluate({"q": 260})
    assert len(rep) == 1 and rep[0]["event_type"] == "alert.repeat"
    assert arepo.firing_count() == 1

    # Recovery resolves in DB and notifies
    resolved = await mgr.evaluate({"q": 10})
    assert len(resolved) == 1 and resolved[0]["status"] == "resolved"
    assert arepo.firing_count() == 0
    assert len(received) == 3


def test_operations_report_and_default_rules(repo) -> None:
    qr = QueueRepository(repo)
    dlq = DeadLetterRepository(repo)
    ar = ArchiveRepository(repo)
    ar.record(message_id="m1", channel="feishu", chat_id="c1", sender_id="u1", direction="inbound", content="hi")
    ur = UsageRepository(repo)
    ur.record(provider="claude-code", model="sonnet", prompt_tokens=100, completion_tokens=50, cost_usd=0.01)
    rep = generate_operations_report(
        usage_repo=ur, queue_repo=qr, dlq_repo=dlq, archive_repo=ar,
        alert_repo=AlertRepository(repo), audit_chain=AuditChainRepository(repo),
    )
    assert rep["archive_total_messages"] == 1
    assert rep["audit_chain"]["ok"] is True
    md = render_report_markdown(rep)
    assert "IM Agent Gateway 运维报告" in md and "累计归档消息 | 1" in md
    assert len(default_alert_rules()) >= 5
