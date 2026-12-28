"""W3C Trace Context propagation and OpenTelemetry-compatible span export.

Supports:
  * Parsing/formatting ``traceparent`` headers (version ``00`` and tolerant of
    future versions with extra fields as allowed by the W3C spec).
  * Context-local active span tracking (works across asyncio tasks via contextvars).
  * In-process span recorder that persists to ``TraceRepository`` and optionally
    exports batches in OTLP/HTTP JSON format to ``/v1/traces``.
  * Exporter failures are isolated so tracing never breaks request handling.
"""

from __future__ import annotations

import contextvars
import json
import re
import secrets
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Iterator

import httpx

from im_gateway.observability.logging import get_logger

logger = get_logger("observability.otel")

_TRACEPARENT_RE = re.compile(r"^([0-9a-fA-F]{2})-([0-9a-fA-F]{32})-([0-9a-fA-F]{16})-([0-9a-fA-F]{2})(?:-.*)?$")
_ZERO_TRACE = "0" * 32
_ZERO_SPAN = "0" * 16

_current_trace: contextvars.ContextVar[str] = contextvars.ContextVar("otel_trace_id", default="")
_current_span: contextvars.ContextVar[str] = contextvars.ContextVar("otel_span_id", default="")
_span_attrs_local: contextvars.ContextVar[dict[str, Any]] = contextvars.ContextVar("otel_span_attrs", default={})


def new_trace_id() -> str:
    return secrets.token_hex(16)


def new_span_id() -> str:
    return secrets.token_hex(8)


@dataclass(frozen=True)
class TraceParent:
    trace_id: str
    parent_span_id: str
    trace_flags: int = 1
    version: str = "00"

    @property
    def sampled(self) -> bool:
        return bool(self.trace_flags & 0x01)

    def format(self) -> str:
        return f"{self.version}-{self.trace_id}-{self.parent_span_id}-{self.trace_flags:02x}"


def parse_traceparent(header: str | None) -> TraceParent | None:
    if not header:
        return None
    m = _TRACEPARENT_RE.match(header.strip())
    if not m:
        return None
    ver, trace_id, span_id, flags = m.group(1).lower(), m.group(2).lower(), m.group(3).lower(), m.group(4)
    if ver == "ff" or trace_id == _ZERO_TRACE or span_id == _ZERO_SPAN:
        return None
    return TraceParent(trace_id=trace_id, parent_span_id=span_id, trace_flags=int(flags, 16), version=ver)


def extract_trace_context(headers: dict[str, str]) -> tuple[str, str, str]:
    """Return ``(trace_id, remote_parent_span_id, traceparent_header)`` from HTTP headers."""
    lower = {k.lower(): v for k, v in headers.items()}
    tp = parse_traceparent(lower.get("traceparent"))
    if tp is not None:
        return tp.trace_id, tp.parent_span_id, tp.format()
    # Fallback to legacy X-Trace-ID header if valid hex/nonempty.
    legacy = (lower.get("x-trace-id") or "").strip().lower()
    if legacy and re.fullmatch(r"[0-9a-f]{16,32}", legacy):
        tid = legacy.rjust(32, "0")[:32]
        return tid, "", f"00-{tid}-{new_span_id()}-01"
    tid = new_trace_id()
    return tid, "", f"00-{tid}-{new_span_id()}-01"


@dataclass
class SpanData:
    trace_id: str
    span_id: str
    name: str
    start_ns: int
    parent_span_id: str = ""
    end_ns: int = 0
    service: str = "im-gateway"
    kind: str = "internal"
    status: str = "ok"
    status_message: str = ""
    attributes: dict[str, Any] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)

    def end(self, *, status: str = "ok", message: str = "") -> None:
        if self.end_ns:
            return
        self.end_ns = time.time_ns()
        self.status = status
        self.status_message = message

    def duration_ms(self) -> float:
        end = self.end_ns or time.time_ns()
        return max(0.0, (end - self.start_ns) / 1e6)

    def to_repo_row(self) -> dict[str, Any]:
        attrs = dict(self.attributes)
        if self.status_message:
            attrs["status.message"] = self.status_message
        if self.kind:
            attrs["span.kind"] = self.kind
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "name": self.name,
            "service": self.service,
            "start_ns": self.start_ns,
            "end_ns": self.end_ns or time.time_ns(),
            "status": self.status,
            "attrs": attrs,
        }

    def to_otlp(self) -> dict[str, Any]:
        kind_map = {"internal": 1, "server": 2, "client": 3, "producer": 4, "consumer": 5}
        return {
            "traceId": self.trace_id,
            "spanId": self.span_id,
            "parentSpanId": self.parent_span_id,
            "name": self.name,
            "kind": kind_map.get(self.kind, 1),
            "startTimeUnixNano": str(self.start_ns),
            "endTimeUnixNano": str(self.end_ns or time.time_ns()),
            "attributes": [_otlp_attr(k, v) for k, v in self.attributes.items()],
            "status": {"code": 2 if self.status == "error" else 1, "message": self.status_message},
        }


def _otlp_attr(key: str, value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        v: dict[str, Any] = {"boolValue": value}
    elif isinstance(value, int):
        v = {"intValue": str(value)}
    elif isinstance(value, float):
        v = {"doubleValue": value}
    else:
        v = {"stringValue": str(value)[:2048]}
    return {"key": key, "value": v}


class Tracer:
    """Batching span tracer with optional OTLP/HTTP exporter."""

    def __init__(
        self,
        *,
        service_name: str = "im-gateway",
        environment: str = "development",
        service_version: str = "1.0.0",
        trace_repo: Any = None,
        otlp_endpoint: str = "",
        batch_size: int = 64,
        max_queue: int = 4096,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.service_name = service_name
        self.environment = environment
        self.service_version = service_version
        self.trace_repo = trace_repo
        self.otlp_endpoint = otlp_endpoint.rstrip("/") if otlp_endpoint else ""
        self.batch_size = max(1, batch_size)
        self.max_queue = max(64, max_queue)
        self._http = http_client or httpx.Client(timeout=5.0)
        self._owns_http = http_client is None
        self._pending: list[SpanData] = []
        self._lock = threading.Lock()
        self.exported_spans = 0
        self.export_errors = 0
        self.dropped_spans = 0

    @contextmanager
    def span(
        self,
        name: str,
        *,
        kind: str = "internal",
        attributes: dict[str, Any] | None = None,
        trace_id: str = "",
        parent_span_id: str | None = None,
    ) -> Iterator[SpanData]:
        active_trace = _current_trace.get()
        active_parent = _current_span.get()
        tid = trace_id or active_trace or new_trace_id()
        pid = parent_span_id if parent_span_id is not None else active_parent
        sp = SpanData(
            trace_id=tid,
            span_id=new_span_id(),
            parent_span_id=pid,
            name=name,
            start_ns=time.time_ns(),
            service=self.service_name,
            kind=kind,
            attributes=dict(attributes or {}),
        )
        tok_t = _current_trace.set(tid)
        tok_s = _current_span.set(sp.span_id)
        try:
            yield sp
            if not sp.end_ns:
                sp.end(status=sp.status)
        except Exception as exc:
            sp.end(status="error", message=str(exc)[:300])
            sp.attributes["error.type"] = type(exc).__name__
            self.record(sp)
            raise
        else:
            self.record(sp)
        finally:
            _current_trace.reset(tok_t)
            _current_span.reset(tok_s)

    def record(self, span: SpanData) -> None:
        if not span.end_ns:
            span.end(status=span.status)
        with self._lock:
            if len(self._pending) >= self.max_queue:
                self.dropped_spans += 1
            else:
                self._pending.append(span)
            should_flush = len(self._pending) >= self.batch_size
        if should_flush:
            self.flush()

    def current_ids(self) -> tuple[str, str]:
        return _current_trace.get(), _current_span.get()

    def traceparent_header(self) -> str:
        tid, sid = self.current_ids()
        return f"00-{tid or new_trace_id()}-{sid or new_span_id()}-01"

    def flush(self) -> int:
        with self._lock:
            batch, self._pending = self._pending, []
        if not batch:
            return 0
        exported = 0
        if self.trace_repo is not None:
            try:
                rows = [s.to_repo_row() for s in batch]
                self.trace_repo.save_spans(rows)
                exported += len(batch)
            except Exception as exc:
                self.export_errors += 1
                logger.warning("trace_repo_save_failed", extra={"error": str(exc)})
        if self.otlp_endpoint:
            self._export_otlp(batch)
        self.exported_spans += len(batch)
        return exported or len(batch)

    def _export_otlp(self, batch: list[SpanData]) -> None:
        url = self.otlp_endpoint if self.otlp_endpoint.endswith("/v1/traces") else f"{self.otlp_endpoint}/v1/traces"
        payload = {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            _otlp_attr("service.name", self.service_name),
                            _otlp_attr("service.version", self.service_version),
                            _otlp_attr("deployment.environment", self.environment),
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "im_gateway.tracer", "version": self.service_version},
                            "spans": [s.to_otlp() for s in batch],
                        }
                    ],
                }
            ]
        }
        try:
            resp = self._http.post(url, json=payload)
            resp.raise_for_status()
        except Exception as exc:
            self.export_errors += 1
            logger.warning("otlp_export_failed", extra={"error": str(exc)})

    def close(self) -> None:
        self.flush()
        if self._owns_http:
            self._http.close()


def waterfall(spans: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a trace waterfall view (ordered by start_ns, relative offsets in ms)."""
    if not spans:
        return {"trace_id": "", "duration_ms": 0.0, "root_spans": [], "spans": [], "span_count": 0}
    ordered = sorted(spans, key=lambda s: (int(s.get("start_ns", 0)), -int(s.get("end_ns", 0))))
    t0 = int(ordered[0]["start_ns"])
    max_end = max(int(s.get("end_ns", t0)) for s in ordered)
    items = []
    for s in ordered:
        st = int(s.get("start_ns", t0))
        en = max(st, int(s.get("end_ns", st)))
        attrs = s.get("attrs", {})
        if isinstance(attrs, str):
            try:
                attrs = json.loads(attrs)
            except json.JSONDecodeError:
                attrs = {}
        items.append({
            "span_id": s["span_id"],
            "parent_span_id": s.get("parent_span_id", ""),
            "name": s["name"],
            "service": s.get("service", "im-gateway"),
            "offset_ms": round((st - t0) / 1e6, 3),
            "duration_ms": round((en - st) / 1e6, 3),
            "status": s.get("status", "ok"),
            "attributes": attrs if isinstance(attrs, dict) else {},
        })
    roots = [x["span_id"] for x in items if not x["parent_span_id"] or x["parent_span_id"] not in {i["span_id"] for i in items}]
    return {
        "trace_id": ordered[0]["trace_id"],
        "duration_ms": round((max_end - t0) / 1e6, 3),
        "root_spans": roots,
        "spans": items,
        "span_count": len(items),
    }
