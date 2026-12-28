"""Timezone-aware cron parser and persistent cron job scheduler.

Supported syntax (standard POSIX cron + optional leading seconds field):
  * 5 fields: ``minute hour day-of-month month day-of-week``
  * 6 fields: ``second minute hour day-of-month month day-of-week``
  * Tokens: ``*``, ``*/n``, ``a``, ``a-b``, ``a-b/n``, comma lists ``a,b-c``
  * Names: ``JAN``..``DEC`` (months), ``SUN``..``SAT`` (weekdays; both 0 and 7 mean Sunday)
  * ``?`` is accepted as ``*`` in day-of-month / day-of-week

DOM/DOW semantics follow Vixie cron: if BOTH are restricted (not ``*``), a date
matches when EITHER field matches; otherwise both must match.

Misfire policies for jobs missed while the gateway was offline:
  * ``catchup_once`` (default): run once immediately, then advance to next future slot
  * ``skip``: skip missed runs and advance to next future slot
  * ``fire_all``: run all missed slots up to ``max_catchup_runs`` to avoid runaway storms
"""

from __future__ import annotations

import asyncio
import calendar
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def _tz(tz_name: str) -> ZoneInfo:
    try:
        return ZoneInfo(tz_name)
    except ZoneInfoNotFoundError as exc:
        raise ValueError(f"未知时区: {tz_name!r}") from exc

from im_gateway.observability.logging import get_logger

logger = get_logger("gateway.cron")

_MONTH_NAMES = {
    "JAN": 1, "FEB": 2, "MAR": 3, "APR": 4, "MAY": 5, "JUN": 6,
    "JUL": 7, "AUG": 8, "SEP": 9, "OCT": 10, "NOV": 11, "DEC": 12,
}
_DOW_NAMES = {"SUN": 0, "MON": 1, "TUE": 2, "WED": 3, "THU": 4, "FRI": 5, "SAT": 6}


def _parse_field(spec: str, lo: int, hi: int, names: dict[str, int] | None = None, wrap_max: int | None = None) -> tuple[set[int], bool]:
    """Return (allowed_values_set, is_wildcard)."""
    s = spec.strip().upper()
    is_wild = s in ("*", "?") or (s.startswith("*/") and s[2:].isdigit())
    values: set[int] = set()

    def _val(token: str) -> int:
        t = token.strip()
        if names and t in names:
            return names[t]
        if not t.isdigit():
            raise ValueError(f"非法 cron 字段值: {token!r}")
        v = int(t)
        if wrap_max is not None and v == wrap_max + 1:
            v = 0
        if not (lo <= v <= hi):
            raise ValueError(f"cron 值 {v} 超出范围 [{lo}, {hi}]")
        return v

    for part in s.split(","):
        if not part:
            raise ValueError(f"空的 cron 子项: {spec!r}")
        step = 1
        body = part
        if "/" in part:
            body, step_s = part.split("/", 1)
            if not step_s.isdigit() or int(step_s) <= 0:
                raise ValueError(f"cron 步长必须为正整数: {part!r}")
            step = int(step_s)
        if body in ("*", "?"):
            start, end = lo, hi
        elif "-" in body:
            a, b = body.split("-", 1)
            start, end = _val(a), _val(b)
            if start > end:
                raise ValueError(f"cron 范围起点大于终点: {part!r}")
        else:
            start = end = _val(body)
        for v in range(start, end + 1, step):
            values.add(v)
    if not values:
        raise ValueError(f"cron 字段无有效值: {spec!r}")
    return values, is_wild


class CronExpression:
    """Parsed cron expression with efficient next-occurrence search."""

    def __init__(self, expr: str) -> None:
        parts = (expr or "").strip().split()
        if len(parts) == 5:
            self.has_seconds = False
            sec_spec, min_spec, hr_spec, dom_spec, mon_spec, dow_spec = "0", *parts
        elif len(parts) == 6:
            self.has_seconds = True
            sec_spec, min_spec, hr_spec, dom_spec, mon_spec, dow_spec = parts
        else:
            raise ValueError(f"cron 表达式需为 5 或 6 个字段，收到 {len(parts)} 个: {expr!r}")

        self.expr = " ".join(parts)
        self.seconds, _ = _parse_field(sec_spec, 0, 59)
        self.minutes, self.min_wild = _parse_field(min_spec, 0, 59)
        self.hours, self.hour_wild = _parse_field(hr_spec, 0, 23)
        self.dom, self.dom_wild = _parse_field(dom_spec, 1, 31)
        self.months, self.month_wild = _parse_field(mon_spec, 1, 12, _MONTH_NAMES)
        self.dow, self.dow_wild = _parse_field(dow_spec, 0, 6, _DOW_NAMES, wrap_max=6)

    def _day_matches(self, d: datetime) -> bool:
        if d.month not in self.months:
            return False
        dom_ok = d.day in self.dom
        # Python weekday(): Mon=0..Sun=6 -> cron: (weekday+1)%7 -> Sun=0, Mon=1
        cron_dow = (d.weekday() + 1) % 7
        dow_ok = cron_dow in self.dow
        if not self.dom_wild and not self.dow_wild:
            return dom_ok or dow_ok
        if not self.dom_wild:
            return dom_ok
        if not self.dow_wild:
            return dow_ok
        return True

    def _roundtrip_local(self, dt: datetime, tz: ZoneInfo) -> datetime | None:
        """Return valid local datetime (rejecting nonexistent DST gaps)."""
        # Convert to UTC and back to normalize fold offsets, then compare wall clock
        utc_dt = dt.astimezone(UTC)
        back = utc_dt.astimezone(tz)
        if (back.year, back.month, back.day, back.hour, back.minute, back.second) != (
            dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
        ):
            return None  # nonexistent wall time during spring-forward
        return back

    def next_after(self, after: datetime, *, timezone: str = "UTC") -> datetime:
        """Return the next matching aware datetime (in tz) strictly after ``after``."""
        tz = _tz(timezone)
        base_utc = after.astimezone(UTC)
        # Start search at next whole second (or next minute if no seconds field)
        cur_local = base_utc.astimezone(tz)
        if self.has_seconds:
            cur_local = (cur_local + timedelta(seconds=1)).replace(microsecond=0)
        else:
            cur_local = (cur_local.replace(second=0, microsecond=0) + timedelta(minutes=1))

        # Calendar-safe forward search: iterate day by day (bounded to 8 years),
        # and within matching days jump hour/minute/second sets directly.
        y, m, day = cur_local.year, cur_local.month, cur_local.day
        end_year = y + 8
        first_day = True
        while y < end_year:
            if m not in self.months:
                m += 1
                day = 1
                first_day = False
                if m > 12:
                    m = 1
                    y += 1
                continue
            days_in_month = calendar.monthrange(y, m)[1]
            while day <= days_in_month:
                cand_date = datetime(y, m, day, tzinfo=tz)
                if self._day_matches(cand_date):
                    h_start = cur_local.hour if (first_day and (y, m, day) == (cur_local.year, cur_local.month, cur_local.day)) else 0
                    for h in sorted(h for h in self.hours if h >= h_start):
                        min_start = cur_local.minute if (first_day and h == cur_local.hour and (y, m, day) == (cur_local.year, cur_local.month, cur_local.day)) else 0
                        for minute in sorted(mm for mm in self.minutes if mm >= min_start):
                            sec_start = cur_local.second if (first_day and h == cur_local.hour and minute == cur_local.minute and (y, m, day) == (cur_local.year, cur_local.month, cur_local.day)) else 0
                            for sec in sorted(s for s in self.seconds if s >= sec_start):
                                cand = datetime(y, m, day, h, minute, sec, tzinfo=tz)
                                norm = self._roundtrip_local(cand, tz)
                                if norm is not None and norm.astimezone(UTC) > base_utc:
                                    return norm
                first_day = False
                day += 1
            m += 1
            day = 1
            if m > 12:
                m = 1
                y += 1
        raise ValueError(f"8 年内无匹配触发时间: {self.expr!r}")


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


def _parse_iso(s: str) -> datetime:
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=UTC)


class CronJobStore:
    """SQLite persistence for cron jobs and their run history."""

    VALID_MISFIRE = {"catchup_once", "skip", "fire_all"}
    VALID_OVERLAP = {"skip", "parallel"}

    def __init__(self, repo: Any) -> None:
        self.repo = repo

    def create(
        self,
        *,
        name: str,
        cron_expr: str,
        channel: str,
        chat_id: str,
        prompt_text: str,
        timezone: str = "Asia/Shanghai",
        sender_id: str = "cron",
        profile: str = "",
        misfire_policy: str = "catchup_once",
        overlap_policy: str = "skip",
        enabled: bool = True,
        max_consecutive_failures: int = 5,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        name = (name or "").strip()
        if not name:
            raise ValueError("cron job name 不能为空")
        if misfire_policy not in self.VALID_MISFIRE:
            raise ValueError(f"misfire_policy 必须为 {self.VALID_MISFIRE} 之一")
        if overlap_policy not in self.VALID_OVERLAP:
            raise ValueError(f"overlap_policy 必须为 {self.VALID_OVERLAP} 之一")
        _tz(timezone)  # validate tz
        cron = CronExpression(cron_expr)
        now_dt = now or datetime.now(UTC)
        next_run = cron.next_after(now_dt, timezone=timezone)
        job_id = uuid.uuid4().hex
        with self.repo.connection() as conn:
            try:
                conn.execute(
                    """INSERT INTO cron_jobs(
                        job_id, name, cron_expr, timezone, channel, chat_id, sender_id,
                        prompt_text, profile, enabled, misfire_policy, overlap_policy,
                        max_consecutive_failures, next_run_at, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        job_id, name, cron.expr, timezone, channel, chat_id, sender_id,
                        prompt_text, profile, int(enabled), misfire_policy, overlap_policy,
                        max(1, int(max_consecutive_failures)), _iso(next_run), _iso(now_dt), _iso(now_dt),
                    ),
                )
            except Exception as exc:
                if "UNIQUE" in str(exc).upper():
                    raise ValueError(f"cron 任务名已存在: {name}") from exc
                raise
        return self.get(job_id)  # type: ignore[return-value]

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self.repo.connection() as conn:
            r = conn.execute("SELECT * FROM cron_jobs WHERE job_id=?", (job_id,)).fetchone()
        return dict(r) if r else None

    def get_by_name(self, name: str) -> dict[str, Any] | None:
        with self.repo.connection() as conn:
            r = conn.execute("SELECT * FROM cron_jobs WHERE name=?", (name,)).fetchone()
        return dict(r) if r else None

    def list(self, *, enabled_only: bool = False, limit: int = 200) -> list[dict[str, Any]]:
        where = "WHERE enabled=1" if enabled_only else ""
        with self.repo.connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM cron_jobs {where} ORDER BY name ASC LIMIT ?",
                (min(max(limit, 1), 1000),),
            ).fetchall()
        return [dict(r) for r in rows]

    def update(self, job_id: str, patch: dict[str, Any], *, now: datetime | None = None) -> dict[str, Any]:
        allowed = {
            "name", "cron_expr", "timezone", "prompt_text", "profile", "enabled",
            "misfire_policy", "overlap_policy", "chat_id", "channel", "max_consecutive_failures",
        }
        clean = {k: v for k, v in patch.items() if k in allowed and v is not None}
        if "cron_expr" in clean or "timezone" in clean:
            cur = self.get(job_id)
            if cur is None:
                raise KeyError(f"未知 cron 任务: {job_id}")
            tz = clean.get("timezone", cur["timezone"])
            expr = clean.get("cron_expr", cur["cron_expr"])
            _tz(tz)
            clean["next_run_at"] = _iso(CronExpression(expr).next_after(now or datetime.now(UTC), timezone=tz))
        if "misfire_policy" in clean and clean["misfire_policy"] not in self.VALID_MISFIRE:
            raise ValueError("非法 misfire_policy")
        if "overlap_policy" in clean and clean["overlap_policy"] not in self.VALID_OVERLAP:
            raise ValueError("非法 overlap_policy")
        if "enabled" in clean:
            clean["enabled"] = int(bool(clean["enabled"]))
        if clean:
            sets = ", ".join(f"{k}=?" for k in clean)
            vals = list(clean.values()) + [_iso(now or datetime.now(UTC)), job_id]
            with self.repo.connection() as conn:
                conn.execute(f"UPDATE cron_jobs SET {sets}, updated_at=? WHERE job_id=?", vals)
        updated = self.get(job_id)
        if updated is None:
            raise KeyError(f"未知 cron 任务: {job_id}")
        return updated

    def delete(self, job_id: str) -> bool:
        with self.repo.connection() as conn:
            cur = conn.execute("DELETE FROM cron_jobs WHERE job_id=?", (job_id,))
            conn.execute("DELETE FROM cron_job_runs WHERE job_id=?", (job_id,))
            return cur.rowcount == 1

    def due_jobs(self, now: datetime) -> list[dict[str, Any]]:
        now_iso = _iso(now)
        with self.repo.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM cron_jobs WHERE enabled=1 AND next_run_at<=? ORDER BY next_run_at ASC LIMIT 100",
                (now_iso,),
            ).fetchall()
        return [dict(r) for r in rows]

    def set_next_run(self, job_id: str, next_run: datetime | None, *, last_status: str | None = None, bump_failure: bool | None = None, disable: bool = False) -> None:
        # ``last_run_at`` reflects an actual execution only; pre-advancing the
        # schedule or skipping a misfire must not overwrite it.
        last_run_iso = _iso(datetime.now(UTC)) if bump_failure is not None else None
        next_iso = _iso(next_run) if next_run else _iso(datetime.max.replace(tzinfo=UTC))
        with self.repo.connection() as conn:
            row = conn.execute("SELECT consecutive_failures FROM cron_jobs WHERE job_id=?", (job_id,)).fetchone()
            fails = int(row["consecutive_failures"]) if row else 0
            if bump_failure is True:
                fails += 1
            elif bump_failure is False:
                fails = 0
            enabled_val = 0 if disable else None
            if enabled_val is not None:
                conn.execute(
                    """UPDATE cron_jobs SET next_run_at=?, consecutive_failures=?,
                       last_run_at=COALESCE(?, last_run_at), last_status=COALESCE(?, last_status), enabled=? WHERE job_id=?""",
                    (next_iso, fails, last_run_iso, last_status, enabled_val, job_id),
                )
            else:
                conn.execute(
                    """UPDATE cron_jobs SET next_run_at=?, consecutive_failures=?,
                       last_run_at=COALESCE(?, last_run_at), last_status=COALESCE(?, last_status) WHERE job_id=?""",
                    (next_iso, fails, last_run_iso, last_status, job_id),
                )

    def record_run(self, job_id: str, *, scheduled_for: str, started: datetime, finished: datetime, ok: bool, reply: str = "", error: str = "") -> str:
        run_id = uuid.uuid4().hex
        with self.repo.connection() as conn:
            conn.execute(
                """INSERT INTO cron_job_runs(
                    run_id, job_id, scheduled_for, started_at, finished_at, duration_ms,
                    status, reply_preview, error)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    run_id, job_id, scheduled_for, _iso(started), _iso(finished),
                    max(0, int((finished - started).total_seconds() * 1000)),
                    "success" if ok else "failed", reply[:500], error[:500],
                ),
            )
        return run_id

    def runs_for(self, job_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
        with self.repo.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM cron_job_runs WHERE job_id=? ORDER BY started_at DESC LIMIT ?",
                (job_id, min(max(limit, 1), 200)),
            ).fetchall()
        return [dict(r) for r in rows]


class CronRunner:
    """Evaluates due cron jobs and dispatches them through an async callback.

    ``execute_cb(job: dict) -> tuple[bool, str, str]`` (ok, reply_text, error_text)
    is supplied by the gateway (runs AgentRuntime / orchestrator and delivers
    the reply to the configured channel/chat_id).
    """

    def __init__(self, store: CronJobStore, execute_cb: Any, *, max_concurrent: int = 4) -> None:
        self.store = store
        self.execute_cb = execute_cb
        self._inflight: dict[str, set[asyncio.Task[Any]]] = {}
        self._sem = asyncio.Semaphore(max(1, max_concurrent))

    def running_job_ids(self) -> list[str]:
        return [jid for jid, tasks in self._inflight.items() if any(not t.done() for t in tasks)]

    async def tick(self, now: datetime | None = None) -> dict[str, int]:
        now_dt = now or datetime.now(UTC)
        for jid in list(self._inflight):
            live = {t for t in self._inflight[jid] if not t.done()}
            if live:
                self._inflight[jid] = live
            else:
                del self._inflight[jid]

        due = self.store.due_jobs(now_dt)
        stats = {"due": len(due), "executed": 0, "skipped_misfire": 0, "skipped_overlap": 0, "failed": 0}

        for job in due:
            cron = CronExpression(job["cron_expr"])
            tz = job["timezone"]
            cursor = _parse_iso(job["next_run_at"])
            missed_slots: list[datetime] = []
            for _ in range(21):
                missed_slots.append(cursor)
                nxt = cron.next_after(cursor, timezone=tz)
                if nxt.astimezone(UTC) > now_dt:
                    break
                cursor = nxt
            next_future = cron.next_after(now_dt, timezone=tz)
            missed_count = len(missed_slots)
            policy = job["misfire_policy"]

            if policy == "skip" and missed_count > 1:
                stats["skipped_misfire"] += 1
                self.store.set_next_run(job["job_id"], next_future, last_status="misfire_skipped")
                continue

            runs_to_start = min(missed_count, 20) if policy == "fire_all" else 1
            for idx in range(runs_to_start):
                if job["overlap_policy"] == "skip" and self._inflight.get(job["job_id"]):
                    stats["skipped_overlap"] += 1
                    break
                slot_dt = missed_slots[idx]
                # Advance next_run_at before dispatching so another tick cannot double-pick it
                self.store.set_next_run(job["job_id"], next_future)
                task = asyncio.create_task(self._run_one(job, slot_dt))
                self._inflight.setdefault(job["job_id"], set()).add(task)
                stats["executed"] += 1
                if job["overlap_policy"] == "skip":
                    break

        return stats

    async def trigger_now(self, job_id: str) -> dict[str, Any]:
        """Synchronously execute a job now (admin manual trigger), recording history."""
        job = self.store.get(job_id)
        if job is None:
            raise KeyError(f"未知 cron 任务: {job_id}")
        started = datetime.now(UTC)
        try:
            ok, reply, err = await self.execute_cb(job)
        except Exception as exc:  # noqa: BLE001
            ok, reply, err = False, "", f"{type(exc).__name__}: {exc}"
        finished = datetime.now(UTC)
        run_id = self.store.record_run(
            job_id, scheduled_for=_iso(started), started=started, finished=finished,
            ok=ok, reply=reply, error=err,
        )
        cron = CronExpression(job["cron_expr"])
        next_future = cron.next_after(datetime.now(UTC), timezone=job["timezone"])
        self.store.set_next_run(
            job_id, next_future, last_status="success" if ok else "failed",
            bump_failure=False if ok else True,
            disable=(not ok and int(job["consecutive_failures"]) + 1 >= int(job["max_consecutive_failures"])),
        )
        return {
            "run_id": run_id, "ok": ok, "reply": reply, "error": err,
            "duration_ms": int((finished - started).total_seconds() * 1000),
            "next_run_at": _iso(next_future),
        }

    async def _run_one(self, job: dict[str, Any], slot_dt: datetime) -> None:
        import time

        started = datetime.now(UTC)
        t0 = time.perf_counter()
        ok = False
        reply = ""
        err = ""
        async with self._sem:
            try:
                ok, reply, err = await self.execute_cb(job)
            except Exception as exc:  # noqa: BLE001
                ok = False
                err = f"{type(exc).__name__}: {exc}"
        finished = datetime.now(UTC)
        self.store.record_run(
            job["job_id"], scheduled_for=_iso(slot_dt), started=started, finished=finished,
            ok=ok, reply=reply, error=err,
        )
        cron = CronExpression(job["cron_expr"])
        next_future = cron.next_after(datetime.now(UTC), timezone=job["timezone"])
        cur = self.store.get(job["job_id"])
        cur_fails = int(cur["consecutive_failures"]) if cur else 0
        will_disable = (not ok and cur_fails + 1 >= int(job["max_consecutive_failures"]))
        self.store.set_next_run(
            job["job_id"], next_future,
            last_status="success" if ok else "failed",
            bump_failure=False if ok else True, disable=will_disable,
        )
        if will_disable:
            logger.error("cron_job_auto_disabled", extra={"job": job["name"], "failures": cur_fails + 1})
        logger.info("cron_job_run_finished", extra={"job": job["name"], "ok": ok, "ms": round((time.perf_counter() - t0) * 1000)})
