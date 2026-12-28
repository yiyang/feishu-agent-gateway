"""Liveness & readiness health checks with critical/non-critical tiers and caching."""

from __future__ import annotations

import inspect
import os
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

HealthFn = Callable[[], "HealthCheckResult | dict[str, Any] | bool | Awaitable[Any]"]


@dataclass(frozen=True)
class HealthCheckResult:
    name: str
    ok: bool
    critical: bool = True
    latency_ms: float = 0.0
    detail: dict[str, Any] = field(default_factory=dict)
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "ok": self.ok,
            "critical": self.critical,
            "status": "pass" if self.ok else ("fail" if self.critical else "warn"),
            "latency_ms": round(self.latency_ms, 2),
            "detail": self.detail,
            "error": self.error,
        }


@dataclass
class HealthCheck:
    name: str
    fn: HealthFn
    critical: bool = True
    timeout_seconds: float = 3.0


class HealthService:
    """Aggregates component checks into liveness and readiness verdicts.

    * Liveness only checks that the process/event loop can respond (never marks
      the pod dead because an LLM backend CLI is temporarily missing).
    * Readiness runs all checks in a bounded thread pool with per-check timeouts;
      failures in critical checks yield ``unhealthy`` (HTTP 503), while failures
      in non-critical checks yield ``degraded`` (HTTP 200 unless configured strict).
    """

    def __init__(self, *, cache_ttl_seconds: float = 2.0) -> None:
        self.cache_ttl = max(0.0, cache_ttl_seconds)
        self._checks: dict[str, HealthCheck] = {}
        self._cache: tuple[float, dict[str, Any]] | None = None
        self._lock = threading.Lock()
        self._executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="health-probe")

    def register(self, check: HealthCheck) -> None:
        with self._lock:
            self._checks[check.name] = check
            self._cache = None

    def unregister(self, name: str) -> None:
        with self._lock:
            self._checks.pop(name, None)
            self._cache = None

    def names(self) -> list[str]:
        return sorted(self._checks)

    def liveness(self) -> dict[str, Any]:
        return {"status": "alive", "ok": True, "timestamp": time.time()}

    def readiness(self, *, force: bool = False, strict_degraded: bool = False) -> tuple[int, dict[str, Any]]:
        now = time.monotonic()
        if not force and self.cache_ttl > 0:
            with self._lock:
                if self._cache and now - self._cache[0] < self.cache_ttl:
                    return int(self._cache[1]["http_status"]), self._cache[1]

        with self._lock:
            checks = list(self._checks.values())

        futures = [(c, self._executor.submit(self._run_one, c)) for c in checks]
        results: list[HealthCheckResult] = []
        for c, fut in futures:
            try:
                results.append(fut.result(timeout=c.timeout_seconds))
            except Exception as exc:
                results.append(HealthCheckResult(
                    name=c.name, ok=False, critical=c.critical, error=f"health check error/timeout: {exc}"[:200]
                ))

        critical_failed = [r.name for r in results if r.critical and not r.ok]
        noncritical_failed = [r.name for r in results if not r.critical and not r.ok]
        if critical_failed:
            status = "unhealthy"
        elif noncritical_failed:
            status = "degraded"
        else:
            status = "healthy"
        http_status = 503 if (critical_failed or (strict_degraded and noncritical_failed)) else 200
        payload = {
            "status": status,
            "ok": http_status == 200,
            "http_status": http_status,
            "critical_failures": critical_failed,
            "noncritical_failures": noncritical_failed,
            "checks": [r.to_dict() for r in sorted(results, key=lambda x: x.name)],
            "timestamp": time.time(),
        }
        with self._lock:
            self._cache = (now, payload)
        return http_status, payload

    @staticmethod
    def _run_one(check: HealthCheck) -> HealthCheckResult:
        start = time.perf_counter()
        try:
            raw = check.fn()
            if inspect.isawaitable(raw):
                import asyncio

                raw = asyncio.run(raw)
            if isinstance(raw, HealthCheckResult):
                raw.latency_ms = (time.perf_counter() - start) * 1000
                raw.critical = check.critical
                return raw
            if isinstance(raw, bool):
                return HealthCheckResult(
                    name=check.name, ok=raw, critical=check.critical,
                    latency_ms=(time.perf_counter() - start) * 1000,
                )
            if isinstance(raw, dict):
                ok = bool(raw.get("ok", True))
                detail = {k: v for k, v in raw.items() if k != "ok"}
                err = str(detail.pop("error", "")) if not ok and "error" in detail else ""
                return HealthCheckResult(
                    name=check.name, ok=ok, critical=check.critical,
                    latency_ms=(time.perf_counter() - start) * 1000,
                    detail=detail, error=err,
                )
            raise RuntimeError(f"unsupported health check return type: {type(raw)!r}")
        except Exception as exc:
            return HealthCheckResult(
                name=check.name, ok=False, critical=check.critical,
                latency_ms=(time.perf_counter() - start) * 1000,
                error=str(exc)[:300],
            )

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)

    # ---- Built-in check factories ------------------------------------

    @staticmethod
    def sqlite_probe(repo: Any) -> HealthFn:
        def _check() -> dict[str, Any]:
            with repo.connection() as conn:
                conn.execute("SELECT 1 FROM schema_meta LIMIT 1").fetchone()
                conn.execute("PRAGMA quick_check(1)").fetchone()
            return {"ok": True, "backend": "sqlite"}
        return _check

    @staticmethod
    def queue_probe(queue_repo: Any, *, max_pending: int = 10000, max_dlq_unreplayed: int = 500, dlq_repo: Any = None) -> HealthFn:
        def _check() -> dict[str, Any]:
            stats = queue_repo.stats()
            pending = int(stats.get("pending", 0)) + int(stats.get("processing", 0))
            dlq_count = dlq_repo.count(unreplayed_only=True) if dlq_repo is not None else int(stats.get("dead_letters", 0))
            ok = pending <= max_pending and dlq_count <= max_dlq_unreplayed
            return {
                "ok": ok, "pending_and_processing": pending, "max_pending": max_pending,
                "dlq_unreplayed": dlq_count, "max_dlq": max_dlq_unreplayed,
            }
        return _check

    @staticmethod
    def disk_probe(path: str | Path, *, min_free_mb: int = 100) -> HealthFn:
        target = Path(path)

        def _check() -> dict[str, Any]:
            probe = target if target.exists() else Path.cwd()
            usage = shutil.disk_usage(str(probe))
            free_mb = usage.free / (1024 * 1024)
            return {"ok": free_mb >= min_free_mb, "free_mb": round(free_mb, 1), "min_free_mb": min_free_mb, "path": str(probe)}
        return _check

    @staticmethod
    def agents_probe(orchestrator: Any, *, require_default: bool = True) -> HealthFn:
        def _check() -> dict[str, Any]:
            reports = orchestrator.health_report()
            items = [r.__dict__ if hasattr(r, "__dict__") else dict(r) for r in reports]
            default = getattr(orchestrator, "default_profile", "")
            default_ok = any(x.get("name") == default and x.get("available") for x in items)
            any_ok = any(x.get("available") for x in items)
            ok = default_ok if require_default else any_ok
            return {"ok": ok, "default_profile": default, "default_available": default_ok, "any_available": any_ok, "profiles": items}
        return _check

    @staticmethod
    def memory_probe(*, max_rss_mb: int = 2048) -> HealthFn:
        def _check() -> dict[str, Any]:
            rss_mb = 0.0
            try:
                with open(f"/proc/{os.getpid()}/status", encoding="utf-8") as f:
                    for line in f:
                        if line.startswith("VmRSS:"):
                            rss_mb = int(line.split()[1]) / 1024.0
                            break
            except OSError:
                return {"ok": True, "rss_mb": None, "note": "procfs unavailable"}
            return {"ok": rss_mb <= max_rss_mb, "rss_mb": round(rss_mb, 1), "max_rss_mb": max_rss_mb}
        return _check
