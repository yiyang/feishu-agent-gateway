"""In-process metrics registry (counters, timers, gauges)."""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Iterator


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


DEFAULT_LATENCY_BUCKETS = (0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)


class Histogram:
    """Cumulative-bucket histogram for Prometheus + quantile summaries."""

    def __init__(self, buckets: tuple[float, ...] = DEFAULT_LATENCY_BUCKETS) -> None:
        self.buckets = tuple(sorted(buckets))
        self._counts = [0] * (len(self.buckets) + 1)
        self._total = 0
        self._sum = 0.0
        self._lock = threading.Lock()

    def observe(self, value: float) -> None:
        with self._lock:
            self._total += 1
            self._sum += float(value)
            for i, b in enumerate(self.buckets):
                if value <= b:
                    self._counts[i] += 1
                    return
            self._counts[-1] += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            cum = 0
            bucket_counts: dict[str, int] = {}
            for b, c in zip(self.buckets, self._counts[:-1]):
                cum += c
                bucket_counts[str(b)] = cum
            return {
                "count": self._total,
                "sum": round(self._sum, 6),
                "buckets": {**bucket_counts, "+Inf": self._total},
            }


class MetricsRegistry:
    def __init__(self) -> None:
        self._counters: dict[str, Counter] = {}
        self._timers: dict[str, Timer] = {}
        self._histograms: dict[str, Histogram] = {}
        self._gauges: dict[str, float] = {}
        self._gauges_meta: dict[str, tuple[str, str]] = {}
        self._lock = threading.Lock()

    def counter(self, name: str) -> Counter:
        with self._lock:
            return self._counters.setdefault(name, Counter())

    def timer(self, name: str) -> Timer:
        with self._lock:
            return self._timers.setdefault(name, Timer())

    def histogram(self, name: str, buckets: tuple[float, ...] | None = None) -> Histogram:
        with self._lock:
            if name not in self._histograms:
                self._histograms[name] = Histogram(buckets or DEFAULT_LATENCY_BUCKETS)
            return self._histograms[name]

    def gauge(self, name: str, value: float, *, help_text: str = "") -> None:
        with self._lock:
            self._gauges[name] = value
            if help_text or name not in self._gauges_meta:
                self._gauges_meta[name] = (help_text, "gauge")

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
            "histograms": {k: v.snapshot() for k, v in self._histograms.items()},
            "gauges": dict(self._gauges),
        }


metrics = MetricsRegistry()
