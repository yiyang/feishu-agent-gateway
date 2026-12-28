"""Async load generator supporting live HTTP URLs and in-process ASGI apps.

Can be used from pytest, CI smoke benchmarks, or the ``im-gateway loadtest`` CLI.
Supports bounded concurrency, fixed-rate (RPS) pacing, custom payload factories,
and detailed latency percentile reporting.
"""

from __future__ import annotations

import asyncio
import math
import time
from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx


def percentile(values: list[float], pct: float) -> float:
    """Compute percentile (0..100) using linear interpolation."""
    if not values:
        return 0.0
    data = sorted(values)
    if len(data) == 1:
        return data[0]
    rank = (pct / 100.0) * (len(data) - 1)
    lo = int(math.floor(rank))
    hi = min(lo + 1, len(data) - 1)
    frac = rank - lo
    return data[lo] + (data[hi] - data[lo]) * frac


@dataclass
class LoadReport:
    name: str
    total_requests: int
    succeeded: int
    failed: int
    duration_seconds: float
    rps: float
    status_counts: dict[str, int]
    latency_ms: dict[str, float]
    error_samples: list[str] = field(default_factory=list)
    started_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "total_requests": self.total_requests,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "duration_seconds": round(self.duration_seconds, 4),
            "rps": round(self.rps, 2),
            "status_counts": dict(self.status_counts),
            "latency_ms": {k: round(v, 3) for k, v in self.latency_ms.items()},
            "error_samples": list(self.error_samples[:10]),
            "started_at": self.started_at,
        }

    def to_markdown(self) -> str:
        lat = self.latency_ms
        lines = [
            f"# 压测报告：{self.name}",
            "",
            f"- 请求总数：{self.total_requests}（成功 {self.succeeded} / 失败 {self.failed}）",
            f"- 总耗时：{self.duration_seconds:.3f}s，实测吞吐：**{self.rps:.1f} req/s**",
            f"- 状态码分布：`{dict(sorted(self.status_counts.items()))}`",
            "",
            "| 指标 | min | mean | p50 | p90 | p95 | p99 | max |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
            "| 延迟 (ms) | {min:.2f} | {mean:.2f} | {p50:.2f} | {p90:.2f} | {p95:.2f} | {p99:.2f} | {max:.2f} |".format(**lat),
        ]
        if self.error_samples:
            lines += ["", "## 错误样本", ""] + [f"- `{e}`" for e in self.error_samples[:5]]
        return "\n".join(lines)


PayloadFactory = Callable[[int], dict[str, Any] | bytes | str]
ScenarioFn = Callable[[httpx.AsyncClient, int], Awaitable[httpx.Response | Any]]


class LoadGenerator:
    """Bounded-concurrency async HTTP load generator.

    ``target`` can be:
    - a base URL string (e.g. ``http://127.0.0.1:8080``)
    - a FastAPI/Starlette ASGI application (tested in-process via ASGITransport)
    - an existing ``httpx.AsyncClient`` instance (caller retains ownership)
    """

    def __init__(
        self,
        target: str | Any | httpx.AsyncClient,
        *,
        concurrency: int = 20,
        timeout: float = 30.0,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.concurrency = max(1, int(concurrency))
        self.timeout = float(timeout)
        self.headers = dict(headers or {})
        self._external_client = isinstance(target, httpx.AsyncClient)
        self._client: httpx.AsyncClient | None = None
        if self._external_client:
            self._client = target
        elif isinstance(target, str):
            self._base_url = target.rstrip("/")
            self._transport: httpx.AsyncBaseTransport | None = None
        else:
            self._base_url = "http://asgi.testserver"
            self._transport = httpx.ASGITransport(app=target)  # type: ignore[arg-type]

    async def __aenter__(self) -> LoadGenerator:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self._base_url, headers=self.headers,
                timeout=self.timeout, transport=self._transport,
            )
        return self

    async def __aexit__(self, *exc: Any) -> None:
        if self._client is not None and not self._external_client:
            await self._client.aclose()
            self._client = None

    def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=getattr(self, "_base_url", "http://localhost"),
                headers=self.headers, timeout=self.timeout,
                transport=getattr(self, "_transport", None),
            )
        return self._client

    async def close(self) -> None:
        if self._client is not None and not self._external_client:
            await self._client.aclose()
            self._client = None

    async def run(
        self,
        *,
        method: str = "POST",
        path: str = "/webhook",
        json_body: dict[str, Any] | None = None,
        payload_factory: PayloadFactory | None = None,
        requests: int = 200,
        duration_seconds: float | None = None,
        rps: float | None = None,
        name: str = "http-load",
        expected_status: tuple[int, ...] = (200, 202, 204),
    ) -> LoadReport:
        """Run fixed request-count or fixed-duration load against an HTTP endpoint."""
        method_upper = method.upper()

        async def _scenario(client: httpx.AsyncClient, idx: int) -> httpx.Response:
            body = payload_factory(idx) if payload_factory else json_body
            kwargs: dict[str, Any] = {}
            if body is not None:
                if isinstance(body, dict):
                    kwargs["json"] = body
                else:
                    kwargs["content"] = body
            return await client.request(method_upper, path, **kwargs)

        return await self.run_scenario(
            _scenario, requests=requests, duration_seconds=duration_seconds,
            rps=rps, name=name, expected_status=expected_status,
        )

    async def run_scenario(
        self,
        scenario: ScenarioFn,
        *,
        requests: int = 200,
        duration_seconds: float | None = None,
        rps: float | None = None,
        name: str = "custom-scenario",
        expected_status: tuple[int, ...] = (200, 202, 204),
    ) -> LoadReport:
        client = self._ensure_client()
        sem = asyncio.Semaphore(self.concurrency)
        latencies: list[float] = []
        statuses: Counter[str] = Counter()
        errors: list[str] = []
        success_count = 0
        fail_count = 0
        lock = asyncio.Lock()
        started_wall = datetime.now(UTC).isoformat()

        t_start = time.perf_counter()
        interval = (1.0 / rps) if (rps and rps > 0) else None
        stop_deadline = (t_start + duration_seconds) if duration_seconds else None
        next_slot = t_start
        index = 0

        async def _one(idx: int) -> None:
            nonlocal success_count, fail_count
            async with sem:
                t0 = time.perf_counter()
                status_code: int | None = None
                err = ""
                try:
                    resp = await scenario(client, idx)
                    if isinstance(resp, httpx.Response):
                        status_code = resp.status_code
                        if status_code not in expected_status:
                            err = f"unexpected HTTP {status_code}: {resp.text[:120]}"
                    elif isinstance(resp, Exception):
                        err = f"{type(resp).__name__}: {resp}"
                    # Non-Response non-Exception return values from custom scenarios
                    # are treated as success (e.g. custom assertion inside scenario).
                except Exception as exc:  # noqa: BLE001 - load tool must record all failures
                    err = f"{type(exc).__name__}: {exc}"
                dt_ms = (time.perf_counter() - t0) * 1000.0
                async with lock:
                    latencies.append(dt_ms)
                    if err:
                        fail_count += 1
                        statuses[str(status_code) if status_code is not None else "EXC"] += 1
                        if len(errors) < 50:
                            errors.append(err)
                    else:
                        success_count += 1
                        statuses[str(status_code) if status_code is not None else "OK"] += 1

        pending: set[asyncio.Task[None]] = set()
        while True:
            if duration_seconds is None and index >= requests:
                break
            now = time.perf_counter()
            if stop_deadline is not None and now >= stop_deadline:
                break
            if interval is not None:
                scheduled = next_slot + interval * index
                if scheduled > now:
                    await asyncio.sleep(scheduled - now)
                next_slot = t_start

            pending.add(asyncio.create_task(_one(index)))
            index += 1
            # Prevent unbounded task backlog when workers are slower than arrival rate.
            if len(pending) >= self.concurrency * 8:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                for _ in done:
                    pass

        if pending:
            await asyncio.gather(*pending)

        elapsed = max(1e-6, time.perf_counter() - t_start)
        total = success_count + fail_count
        mean_ms = sum(latencies) / len(latencies) if latencies else 0.0
        report = LoadReport(
            name=name,
            total_requests=total,
            succeeded=success_count,
            failed=fail_count,
            duration_seconds=elapsed,
            rps=total / elapsed,
            status_counts=dict(statuses),
            latency_ms={
                "min": min(latencies) if latencies else 0.0,
                "mean": mean_ms,
                "p50": percentile(latencies, 50),
                "p90": percentile(latencies, 90),
                "p95": percentile(latencies, 95),
                "p99": percentile(latencies, 99),
                "max": max(latencies) if latencies else 0.0,
            },
            error_samples=errors,
            started_at=started_wall,
        )
        return report
