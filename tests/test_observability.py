"""Tests for logging redaction, tracing and metrics."""

from __future__ import annotations

import json
import logging

from im_gateway.observability.logging import JsonFormatter
from im_gateway.observability.metrics import MetricsRegistry
from im_gateway.observability.tracing import TraceContext, current_trace_id, trace_span


def test_json_formatter_redacts_secrets() -> None:
    fmt = JsonFormatter()
    rec = logging.LogRecord(
        name="im_gateway.test", level=logging.INFO, pathname=__file__, lineno=1,
        msg="got token", args=(), exc_info=None,
    )
    rec.feishu_app_secret = "super-secret-value-1234567890"  # type: ignore[attr-defined]
    payload = json.loads(fmt.format(rec))
    assert payload["message"] == "got token"
    assert payload["extra"]["feishu_app_secret"] == "***REDACTED***"


def test_trace_context_and_span() -> None:
    assert current_trace_id() == ""
    with TraceContext("abc123") as ctx:
        assert ctx.trace_id == "abc123"
        assert current_trace_id() == "abc123"
        with trace_span("child") as tid:
            assert tid == "abc123"
    assert current_trace_id() == ""


def test_metrics_registry() -> None:
    m = MetricsRegistry()
    c = m.counter("events")
    c.inc("feishu", by=3)
    assert c.get("feishu") == 3
    with m.timed("handle"):
        pass
    assert m.timer("handle").count == 1
    m.gauge("queue_depth", 7)
    snap = m.snapshot()
    assert snap["counters"]["events"]["feishu"] == 3
    assert snap["gauges"]["queue_depth"] == 7
