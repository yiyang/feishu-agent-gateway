"""Lightweight trace context propagation (W3C-ish trace id)."""

from __future__ import annotations

import contextvars
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager

_trace_id: contextvars.ContextVar[str] = contextvars.ContextVar("trace_id", default="")
_span_stack: contextvars.ContextVar[tuple[str, ...]] = contextvars.ContextVar(
    "span_stack", default=()
)


def new_trace_id() -> str:
    return uuid.uuid4().hex


def current_trace_id() -> str:
    return _trace_id.get()


def set_trace_id(trace_id: str) -> contextvars.Token[str]:
    return _trace_id.set(trace_id)


def reset_trace_id(token: contextvars.Token[str]) -> None:
    _trace_id.reset(token)


@contextmanager
def trace_span(name: str, *, trace_id: str | None = None) -> Iterator[str]:
    """Enter a named span; logs a structured timing line on exit."""
    from im_gateway.observability.logging import get_logger

    log = get_logger("im_gateway.trace")
    tid = trace_id or current_trace_id() or new_trace_id()
    tok = set_trace_id(tid)
    stack = _span_stack.get()
    span_tok = _span_stack.set(stack + (name,))
    start = time.perf_counter()
    try:
        log.debug("span_start", extra={"span": name, "trace_id": tid, "depth": len(stack)})
        yield tid
    except Exception as exc:
        log.warning(
            "span_error",
            extra={"span": name, "trace_id": tid, "error": type(exc).__name__},
        )
        raise
    finally:
        elapsed_ms = (time.perf_counter() - start) * 1000
        log.info("span_end", extra={"span": name, "trace_id": tid, "elapsed_ms": round(elapsed_ms, 2)})
        _span_stack.reset(span_tok)
        reset_trace_id(tok)


class TraceContext:
    """Helper for scopes that need explicit trace id management."""

    def __init__(self, trace_id: str | None = None) -> None:
        self.trace_id = trace_id or new_trace_id()
        self._token: contextvars.Token[str] | None = None

    def __enter__(self) -> TraceContext:
        self._token = set_trace_id(self.trace_id)
        return self

    def __exit__(self, *_: object) -> None:
        if self._token is not None:
            reset_trace_id(self._token)
