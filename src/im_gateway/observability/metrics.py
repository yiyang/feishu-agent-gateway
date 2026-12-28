"""In-process metrics registry (counters, timers, gauges)."""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Iterator


@dataclass
class Timer:
    _samples: list[float] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def observe(self, seconds: float) -> None:
        with self._lock:
            self._samples.append(seconds)

    @property
    def count(self) -> int:
        with self._lock:
            return len(self._samples)

    def summary(self) -> dict[str, float]:
        with self._lock:
            s = sorted(self._samples)
        if not s:
            return {"count": 0, "min": 0.0, "p50": 0.0, "p95": 0.0, "max": 0.0}
        return {
            "count": len(s),
            "min": round(s[0], 4),
            "p50": round(s[len(s) // 2], 4),
            "p95": round(s[min(len(s) - 1, int(len(s) * 0.95))], 4),
            "max": round(s[-1], 4),
        }


@dataclass
class Counter:
    _values: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def inc(self, label: str = "", by: int = 1) -> None:
        with self._lock:
            self._values[label] += by

    def get(self, label: str = "") -> int:
        with self._lock:
            return self._values[label]

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(self._values)


class MetricsRegistry:
    def __init__(self) -> None:
        self._counters: dict[str, Counter] = {}
        self._timers: dict[str, Timer] = {}
        self._gauges: dict[str, float] = {}
        self._lock = threading.Lock()

    def counter(self, name: str) -> Counter:
        with self._lock:
            return self._counters.setdefault(name, Counter())

    def timer(self, name: str) -> Timer:
        with self._lock:
            return self._timers.setdefault(name, Timer())

    def gauge(self, name: str, value: float) -> None:
        with self._lock:
            self._gauges[name] = value

    @contextmanager
    def timed(self, name: str) -> Iterator[None]:
        start = time.perf_counter()
        try:
            yield
        finally:
            self.timer(name).observe(time.perf_counter() - start)

    def snapshot(self) -> dict[str, object]:
        return {
            "counters": {k: v.snapshot() for k, v in self._counters.items()},
            "timers": {k: v.summary() for k, v in self._timers.items()},
            "gauges": dict(self._gauges),
        }


metrics = MetricsRegistry()
