"""Dual-backend PostgreSQL support: SQL dialect unit tests + live PG integration tests.

Unit tests for ``storage/dialect.py`` always run. Integration tests require a
reachable PostgreSQL instance via ``IMGW_TEST_PG_DSN`` (CI provisions a real
``postgres:16-alpine`` service container); they skip cleanly when unset/unreachable.
"""

from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

psycopg = pytest.importorskip("psycopg")

from fastapi.testclient import TestClient  # noqa: E402

from im_gateway.app import build_app  # noqa: E402
from im_gateway.config.settings import Settings  # noqa: E402
from im_gateway.domain.enums import ChannelType  # noqa: E402
from im_gateway.domain.events import EventEnvelope, OutboundMessage  # noqa: E402
from im_gateway.gateway.cron import CronJobStore, CronRunner  # noqa: E402
from im_gateway.im.feishu.client import FeishuClient  # noqa: E402
from im_gateway.security.approval import ApprovalService  # noqa: E402
from im_gateway.storage.dialect import (  # noqa: E402
    PG_WRITE_LOCK_SQL, TABLE_PK_COLUMNS, qmark_to_pyformat, translate_pg_sql,
)
from im_gateway.storage.postgres import PGQueueRepository, PostgresRepository  # noqa: E402
from im_gateway.storage.repositories import (  # noqa: E402
    AlertRepository, ArchiveRepository, AuditChainRepository, ComplianceRepository,
    DeadLetterRepository, MemoryRepository, PluginStateRepository, QueueRepository,
    RBACRepository, ReminderRepository, TraceRepository, UsageRepository,
)

PG_DSN = os.environ.get("IMGW_TEST_PG_DSN", "").strip()

# =====================================================================
# 1. Dialect translator unit tests (no PostgreSQL server required)
# =====================================================================


def test_qmark_to_pyformat_placeholders_literals_and_percents():
    sql = "SELECT * FROM t WHERE a=? AND note='50% ? ''x''' AND b LIKE ? -- trailing ?\n/* ? */ AND c=?"
    out = qmark_to_pyformat(sql)
    assert out == "SELECT * FROM t WHERE a=%s AND note='50%% ? ''x''' AND b LIKE %s -- trailing ?\n/* ? */ AND c=%s"
    # Double-quoted identifiers containing '?' are untouched
    assert qmark_to_pyformat('SELECT "we?ird" FROM t WHERE x=?') == 'SELECT "we?ird" FROM t WHERE x=%s'


def test_translate_begin_pragma_insert_idioms_and_passthrough():
    s, noop = translate_pg_sql("BEGIN IMMEDIATE")
    assert not noop and s == PG_WRITE_LOCK_SQL
    _, noop_c = translate_pg_sql("COMMIT")
    assert noop_c is True
    p, noop_p = translate_pg_sql("PRAGMA quick_check(1)")
    assert not noop_p and p == "SELECT 1 AS quick_check"
    pr, noop_pr = translate_pg_sql("PRAGMA journal_mode=WAL")
    assert noop_pr

    ig, _ = translate_pg_sql("INSERT OR IGNORE INTO processed_events(event_id, processed_at) VALUES (?, ?);")
    assert ig == "INSERT INTO processed_events(event_id, processed_at) VALUES (%s, %s) ON CONFLICT DO NOTHING"

    rep, _ = translate_pg_sql(
        "INSERT OR REPLACE INTO rbac_assignments(subject_id, role_name, resource_scope, granted_by, granted_at) VALUES (?, ?, ?, ?, ?)"
    )
    assert rep.startswith("INSERT INTO rbac_assignments (")
    assert "ON CONFLICT (subject_id, role_name, resource_scope) DO UPDATE SET granted_by=EXCLUDED.granted_by, granted_at=EXCLUDED.granted_at" in rep
    assert "subject_id=EXCLUDED.subject_id" not in rep

    tr, _ = translate_pg_sql(
        "INSERT OR REPLACE INTO traces(trace_id, span_id, parent_span_id, name, service, start_ns, end_ns, status, attrs) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
    )
    assert "ON CONFLICT (trace_id, span_id) DO UPDATE SET" in tr and "parent_span_id=EXCLUDED.parent_span_id" in tr

    ins, _ = translate_pg_sql("SELECT session_id FROM sessions WHERE instr(payload, ?) > 0")
    assert ins == "SELECT session_id FROM sessions WHERE strpos(payload, %s) > 0"

    native = "INSERT INTO schema_meta(key, value) VALUES (%s, %s) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
    assert translate_pg_sql(native)[0] == native
    # LIKE wildcards passed via SQL literal + placeholder
    like_sql, _ = translate_pg_sql("SELECT * FROM t WHERE content LIKE ? ESCAPE '\\'")
    assert like_sql == "SELECT * FROM t WHERE content LIKE %s ESCAPE '\\'"


# =====================================================================
# 2. Live PostgreSQL fixtures & schema parity check
# =====================================================================


@pytest.fixture
def pg_repo() -> PostgresRepository:
    if not PG_DSN:
        pytest.skip("IMGW_TEST_PG_DSN not set (requires live PostgreSQL)")
    admin = psycopg.connect(PG_DSN, autocommit=True, connect_timeout=5)
    admin.execute("DROP SCHEMA public CASCADE")
    admin.execute("CREATE SCHEMA public")
    admin.close()
    r = PostgresRepository(PG_DSN, pool_size=12)
    r.migrate()
    yield r
    r.close()


def _pg_fetch_all(repo: PostgresRepository, sql: str, params: tuple = ()) -> list[dict]:
    with psycopg.connect(repo.dsn, row_factory=psycopg.rows.dict_row) as c:
        return c.execute(sql, params).fetchall()


def test_pg_schema_matches_sqlite_v4_tables_columns_and_pks(pg_repo: PostgresRepository):
    """Prevent schema drift between SQLite migrations and PG_DDL permanently."""
    import sqlite3

    from im_gateway.storage.migrations import MIGRATIONS

    sq = sqlite3.connect(":memory:")
    for _, stmts in sorted(MIGRATIONS.items()):
        for s in stmts:
            sq.execute(s)

    pg_tables = {r["table_name"] for r in _pg_fetch_all(pg_repo, "SELECT table_name FROM information_schema.tables WHERE table_schema='public'")}
    sq_tables = {r[0] for r in sq.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    assert set(TABLE_PK_COLUMNS) == sq_tables
    assert sq_tables == pg_tables

    for t in sorted(sq_tables):
        sq_info = sq.execute(f"PRAGMA table_info({t})").fetchall()
        sq_cols = {r[1] for r in sq_info}
        pg_cols = {r["column_name"] for r in _pg_fetch_all(pg_repo, "SELECT column_name FROM information_schema.columns WHERE table_schema='public' AND table_name=%s", (t,))}
        assert sq_cols == pg_cols, f"column mismatch on {t}: {sq_cols ^ pg_cols}"

        pk_rows = _pg_fetch_all(
            pg_repo,
            """SELECT kcu.column_name FROM information_schema.table_constraints tc
               JOIN information_schema.key_column_usage kcu
                 ON tc.constraint_name=kcu.constraint_name AND tc.table_schema=kcu.table_schema
               WHERE tc.constraint_type='PRIMARY KEY' AND tc.table_name=%s
               ORDER BY kcu.ordinal_position""",
            (t,),
        )
        assert {r["column_name"] for r in pk_rows} == set(TABLE_PK_COLUMNS[t]), f"PK mismatch on {t}"


# =====================================================================
# 3. Typed repositories on real PostgreSQL
# =====================================================================


def test_pg_typed_repositories_lifecycles(pg_repo: PostgresRepository):
    # QueueRepository (SQLite-flavored SQL through dialect bridge)
    qr = QueueRepository(pg_repo)
    env = EventEnvelope(event_id="pg-q-1", channel=ChannelType.FEISHU, event_type="im.message.receive_v1",
                        chat_id="oc_q1", sender_id="ou_q1", text="queue test")
    assert qr.enqueue(env) is True and qr.enqueue(env) is False
    claimed = qr.claim(worker_id="w1", batch_size=5)
    assert len(claimed) == 1 and claimed[0]["attempts"] == 1
    qr.extend_lease(claimed[0]["id"], 60)
    assert qr.release_to_pending(claimed[0]["id"], retry_delay_seconds=0, error="retry me") is True
    again = qr.claim(worker_id="w1", batch_size=5)
    assert len(again) == 1
    assert qr.move_to_dlq(again[0]["id"], "fatal error") is True
    assert qr.list_items(status="pending") == []  # dead item removed from event_queue
    st = qr.stats()
    assert st["dead_letters"] == 1  # exercised fetchone()[0] via PGRow

    # DeadLetterRepository: lastrowid from sequence lastval()
    dq = DeadLetterRepository(pg_repo)
    unreplayed_before = dq.count(unreplayed_only=True)
    dl_id = dq.add(env, handler="agent", last_error="fatal error", attempts=2)
    assert dl_id > 0 and dq.get(dl_id)["last_error"] == "fatal error"
    assert dq.count(unreplayed_only=True) == unreplayed_before + 1
    assert len(dq.list(unreplayed_only=True, channel="feishu", chat_id="oc_q1")) >= 1
    assert dq.mark_replayed([dl_id]) == 1
    assert dq.count(unreplayed_only=True) == unreplayed_before
    assert dq.delete([dl_id]) == 1

    # ArchiveRepository (INSERT OR IGNORE + LIKE)
    ar = ArchiveRepository(pg_repo)
    assert ar.record(message_id="msg-a-1", channel="feishu", chat_id="oc_arc", sender_id="ou_arc",
                     direction="in", content="归档内容关键词alpha") is True
    assert ar.record(message_id="msg-a-1", channel="feishu", chat_id="oc_arc", sender_id="ou_arc",
                     direction="in", content="重复消息应忽略") is False
    assert ar.query(chat_id="oc_arc") and ar.count() == 1
    assert ar.delete_for_subject("ou_arc") == 1 and ar.count() == 0

    # UsageRepository (ROUND numeric cast on PG)
    ur = UsageRepository(pg_repo)
    ur.record(provider="claude-code", prompt_tokens=100, completion_tokens=50, duration_ms=120, status="ok")
    ur.record(provider="codex", prompt_tokens=80, completion_tokens=40, duration_ms=90, status="ok")
    totals = ur.totals()
    assert totals and isinstance(ur.by_provider(), list) and len(ur.by_provider()) == 2

    # MemoryRepository (ON CONFLICT DO UPDATE upsert)
    mr = MemoryRepository(pg_repo)
    mr.upsert(memory_id="m1", scope="user", subject_id="ou_mem", kind="preference",
              content="喜欢清茶", keywords=["茶", "偏好"], importance=2.5)
    mr.upsert(memory_id="m1", scope="user", subject_id="ou_mem", kind="preference",
              content="喜欢龙井茶", keywords=["茶"], importance=3.0)
    assert mr.get("m1")["content"] == "喜欢龙井茶"
    mr.touch(["m1"])
    assert mr.get("m1")["access_count"] >= 1
    assert len(mr.list_for_subject("user", "ou_mem")) == 1
    assert mr.delete(["m1"]) == 1

    # ReminderRepository
    rr = ReminderRepository(pg_repo)
    rr.create(reminder_id="rem-1", channel="feishu", chat_id="oc_r", target_id="ou_r",
              text="开会", run_at=datetime.now(UTC) - timedelta(seconds=5))
    due = rr.due()
    assert any(d["id"] == "rem-1" for d in due)
    rr.complete("rem-1", success=True)
    assert all(d["id"] != "rem-1" for d in rr.due())

    # TraceRepository (INSERT OR REPLACE composite PK)
    tr = TraceRepository(pg_repo)
    tr.save_spans([{"trace_id": "tr1", "span_id": "sp1", "name": "op", "start_ns": 100, "end_ns": 200, "attrs": {}}])
    tr.save_spans([{"trace_id": "tr1", "span_id": "sp1", "name": "op-renamed", "start_ns": 100, "end_ns": 260, "attrs": {"k": 1}}])
    spans = tr.get_trace("tr1")
    assert len(spans) == 1 and spans[0]["name"] == "op-renamed"

    # AlertRepository
    al = AlertRepository(pg_repo)
    aid = al.fire(rule="queue_depth", severity="warning", message="队列堆积")
    assert al.firing_count() >= 1 and al.resolve(aid) is True

    # PluginStateRepository (ON CONFLICT(name) upsert)
    ps = PluginStateRepository(pg_repo)
    ps.save("plug-a", version="1.0.0", enabled=True, config={"k": "v1"})
    assert ps.get("plug-a")["version"] == "1.0.0"
    assert any(p["name"] == "plug-a" for p in ps.list())

    # ComplianceRepository retention policies
    cr = ComplianceRepository(pg_repo)
    cr.upsert_policy("p-msg", "message_archive", 30, enabled=True)
    cr.mark_policy_purged("p-msg", 12)
    pols = cr.list_policies()
    assert any(p["policy_name"] == "p-msg" and p["last_purge_count"] == 12 for p in pols)


def test_pg_audit_chain_concurrent_append_serialized_by_advisory_lock(pg_repo: PostgresRepository):
    audit = AuditChainRepository(pg_repo)

    def append_one(i: int) -> int:
        return audit.append(event=f"evt.{i}", actor=f"user{i}", action="test", detail={"i": i})

    with ThreadPoolExecutor(max_workers=8) as pool:
        seqs = list(pool.map(append_one, range(40)))
    assert sorted(seqs) == list(range(1, 41))  # zero seq collisions / forks
    v = audit.verify_all()
    assert v.ok and v.checked == 40
    seq, head = audit.head()
    assert seq == 40 and len(head) == 64

    # Tamper detection on PG
    with pg_repo.connection() as conn:
        conn.execute("UPDATE audit_entries SET actor=? WHERE seq=?", ("attacker", 10))
    bad = audit.verify_all()
    assert not bad.ok and bad.first_bad_seq == 10


def test_pg_rbac_roles_assign_upsert_and_engine(pg_repo: PostgresRepository):
    from im_gateway.security.rbac import RBACEngine

    rr = RBACRepository(pg_repo)
    rr.upsert_role("ops-pg", ["sessions:read"], description="PG ops")
    rr.assign("u100", "ops-pg", scope="*", granted_by="admin1")
    rr.assign("u100", "ops-pg", scope="*", granted_by="admin2")  # INSERT OR REPLACE on composite PK
    rows = rr.assignments_for("u100")
    assert len(rows) == 1 and rows[0]["granted_by"] == "admin2"

    eng = RBACEngine(rr)
    eng.ensure_default_roles()
    assert eng.explain("u100", "sessions:read").allowed
    assert not eng.explain("u100", "config:write").allowed
    assert rr.revoke("u100", "ops-pg") is True
    assert rr.assignments_for("u100") == []


def test_pg_approval_cas_race_and_cron_runner(pg_repo: PostgresRepository):
    svc = ApprovalService(pg_repo, hmac_key="pg-test-hmac")
    ev = EventEnvelope(event_id="ap-pg-1", channel=ChannelType.FEISHU, event_type="im.message.receive_v1",
                       chat_id="oc_ap_pg", sender_id="ou_ap", text="DROP TABLE users")
    req = svc.create_request(ev)

    # 6 threads race to decide the same request -> CAS lets exactly one win
    def race(i: int):
        return svc.decide(req["request_id"], "approve", actor_id=f"actor-{i}")

    with ThreadPoolExecutor(max_workers=6) as pool:
        decisions = list(pool.map(race, range(6)))
    assert sum(1 for d in decisions if d.ok) == 1, [(d.ok, d.status) for d in decisions]

    winner_req = svc.store.get(req["request_id"])
    renv = svc.make_replay_envelope(winner_req)
    assert svc.verify_execution_envelope(renv)[0] is True
    assert svc.verify_execution_envelope(renv)[0] is False

    # Cron store + runner on PG
    store = CronJobStore(pg_repo)
    j = store.create(name="pg-cron-unit", cron_expr="*/5 * * * *", channel="feishu", chat_id="oc_c_pg", prompt_text="汇总")

    async def cb(job: dict) -> tuple[bool, str, str]:
        return True, f"ran {job['name']}", ""

    import asyncio
    runner = CronRunner(store, cb)
    res = asyncio.run(runner.trigger_now(j["job_id"]))
    assert res["ok"] and res["reply"] == "ran pg-cron-unit"
    runs = store.runs_for(j["job_id"])
    assert len(runs) == 1 and runs[0]["status"] == "success"
    assert store.update(j["job_id"], {"enabled": False})["enabled"] == 0
    assert store.delete(j["job_id"]) is True


def test_pg_compliance_erase_pseudonymize_and_pgqueue_dlq_replay(pg_repo: PostgresRepository):
    from im_gateway.gateway.replay import ReplayService
    from im_gateway.security.compliance import ComplianceService
    from im_gateway.storage.repositories import ArchiveRepository

    pqr = PGQueueRepository(pg_repo)
    qr_typed = QueueRepository(pg_repo)
    dl = DeadLetterRepository(pg_repo)
    ar = ArchiveRepository(pg_repo)

    # Dead-letter via PGQueueRepository -> row must be removed so replay can re-enqueue same event_id
    env = EventEnvelope(event_id="pg-replay-ev1", channel=ChannelType.FEISHU, event_type="im.message.receive_v1",
                        chat_id="oc_rp", sender_id="ou_rp", text="poison task")
    pqr.enqueue(env, max_attempts=1)
    claimed = pqr.claim(worker_id="w-dlq", batch_size=1)
    assert len(claimed) == 1
    assert pqr.move_to_dlq(claimed[0]["id"], "unrecoverable") is True
    assert pqr.list_items() == []

    # Replay via ReplayService (exercises replay_jobs table & dlq mark_replayed)
    svc = ReplayService(repo=pg_repo, dlq_repo=dl, queue_repo=pqr, archive_repo=ar)
    rep = svc.replay_dlq(ids=None, limit=10, dry_run=False, actor="pg-test")
    assert rep["requeued"] == 1, rep
    assert len(pqr.list_items(status="pending")) == 1  # re-enqueued original event_id!
    assert dl.count(unreplayed_only=True) == 0
    # Also admin retry_item on pending row works
    pend = pqr.list_items(status="pending")[0]
    assert pqr.retry_item(pend["id"]) is True
    pqr.ack(pend["id"])
    assert qr_typed.stats()["done"] >= 1

    # Compliance erasure: instr->strpos + advisory lock + commit/rollback
    ar.record(message_id="cm-1", channel="feishu", chat_id="oc_comp_subj", sender_id="ou_comp_subj",
              direction="in", content="包含敏感主体标识 ou_comp_subj 的内容")
    from im_gateway.domain.sessions import Session
    comp_sess = Session(session_id="sess-pg-c", channel=ChannelType.FEISHU, chat_id="oc_comp_group")
    comp_sess.context.summary = "关于主体 ou_comp_subj 的会话摘要"
    pg_repo.save_session(comp_sess)
    cs = ComplianceService(pg_repo, audit_chain=AuditChainRepository(pg_repo))
    exp = cs.export_subject("ou_comp_subj")
    assert exp
    erased = cs.erase_subject("ou_comp_subj", requested_by="tester", scope="all")
    assert erased and (erased.get("deleted", {}).get("message_archive", 0) >= 1)


def test_pg_plugin_package_and_admin_service_data_ops(pg_repo: PostgresRepository, tmp_path: Path):
    from im_gateway.admin.service import AdminContext, AdminService
    from im_gateway.plugins.market import PluginPackageManager

    svc = AdminService(AdminContext(
        settings=Settings(sqlite_path=tmp_path / "x.db"), repo=pg_repo,
        runtime_state_path=tmp_path / "state.json",
    ))
    # Overview & queue/DLQ admin paths that were previously disabled on PG
    ov = svc.overview()
    assert ov
    ev_page = svc.list_events(limit=10)
    assert "items" in ev_page and "stats" in ev_page
    assert svc.dlq_repo is not None and svc.queue_repo is not None
    assert svc.list_dlq()["items"] == []
    assert svc.retry_events([999999])["retried"] == 0
    # Package manager filesystem + plugin_states repository on PG
    pm = PluginPackageManager(tmp_path / "pkgstore")
    d = tmp_path / "demo-plug"
    d.mkdir()
    (d / "plugin.yaml").write_text("name: demo-plug\nversion: 1.0.0\nentry: main.py\n", encoding="utf-8")
    (d / "main.py").write_text("X = 1\n", encoding="utf-8")
    inst = pm.install_from_dir(d)
    d2 = tmp_path / "demo-plug-2"
    d2.mkdir()
    (d2 / "plugin.yaml").write_text("name: demo-plug\nversion: 1.1.0\nentry: main.py\n", encoding="utf-8")
    (d2 / "main.py").write_text("X = 2\n", encoding="utf-8")
    pm.install_from_dir(d2)
    assert inst["version"] == "1.0.0" and pm.rollback("demo-plug")


# =====================================================================
# 4. Full gateway e2e on real PostgreSQL
# =====================================================================


class _OfflineFeishu(FeishuClient):
    def __init__(self, settings: Settings) -> None:
        super().__init__(settings)
        self.sent: list[OutboundMessage] = []
        self.cards: list[tuple[str, dict]] = []
        self.card_updates: list[tuple[str, dict]] = []

    async def send(self, message: OutboundMessage) -> bool:
        self.sent.append(message)
        return True

    async def send_card(self, target_id: str, card: dict) -> str:
        self.cards.append((target_id, card))
        return f"om_pg_card_{len(self.cards)}"

    async def update_card(self, message_id: str, card: dict) -> bool:
        self.card_updates.append((message_id, card))
        return True


def _post_text(client: TestClient, text: str, *, chat: str, sender: str, tag: str) -> None:
    import json
    r = client.post("/webhook", json={
        "schema": "2.0",
        "header": {"event_id": f"pg-ev-{tag}", "event_type": "im.message.receive_v1", "token": ""},
        "event": {
            "sender": {"sender_type": "user", "sender_id": {"open_id": sender}},
            "message": {
                "message_id": f"pg-om-{tag}", "chat_id": chat, "message_type": "text",
                "content": json.dumps({"text": text}),
            },
        },
    })
    assert r.status_code == 200, r.text


def _wait(pred, timeout: float = 20.0):
    end = time.time() + timeout
    while time.time() < end:
        v = pred()
        if v:
            return v
        time.sleep(0.1)
    raise AssertionError("PG condition timed out")


def test_pg_full_gateway_webhook_admin_approval_and_audit(pg_repo: PostgresRepository, tmp_path: Path):
    cfg = Settings(
        storage_backend="postgres", postgres_dsn=pg_repo.dsn,
        sqlite_path=tmp_path / "unused.db", agent_working_dir=str(tmp_path / "work"),
        plugin_sandbox_mode="off", enable_builtin_plugins=False,
        agent_provider="custom-stdio", agent_timeout_seconds=15,
        feishu_app_id="cli_pg", feishu_app_secret="sec", admin_token="root-pg-token",
    )
    application = build_app(cfg)
    off = _OfflineFeishu(cfg)
    with TestClient(application) as client:
        application.state.gateway.adapters.register(off)
        H = {"Authorization": "Bearer root-pg-token"}
        assert client.get("/healthz").status_code == 200
        assert client.get("/readyz").status_code == 200

        _post_text(client, "你好，这是运行在 PG 上的普通消息", chat="oc_pg_app", sender="ou_pg_app", tag="m1")
        _wait(lambda: (lambda r: r if r.status_code == 200 and r.json().get("message_count", 0) >= 2 else None)(
            client.get("/admin/api/v1/sessions/feishu/oc_pg_app", headers=H)))

        # Every parameter-less GET admin route responds without server error on PG.
        # Enumerate via the OpenAPI schema: since FastAPI 0.169 `include_router`
        # keeps sub-routes inside an `_IncludedRouter` container instead of
        # flattening them into `application.routes`, so walking that list no
        # longer sees the admin API at all.
        spec = client.get("/openapi.json").json()
        admin_gets = sorted(
            p for p, ops in spec.get("paths", {}).items()
            if p.startswith("/admin/api/v1/") and "{" not in p and "get" in ops
        )
        assert len(admin_gets) >= 25
        for p in admin_gets:
            resp = client.get(p, headers=H)
            assert resp.status_code < 500, f"{p} -> {resp.status_code}: {resp.text[:300]}"

        # High-risk approval via slash command over PG queue + worker pool
        _post_text(client, "rm -rf /srv/pg-important", chat="oc_pg_appr", sender="ou_pg_ap", tag="risk")
        appr = application.state.approval_service
        pending = _wait(lambda: appr.store.list(status="pending", chat_id="oc_pg_appr"))
        rid = pending[0]["request_id"]
        _post_text(client, f"/approve {rid[:8]}", chat="oc_pg_appr", sender="ou_pg_ap", tag="appr-ok")
        _wait(lambda: appr.store.get(rid)["consumed"] == 1, timeout=25)
        time.sleep(0.8)

        # Exactly one assistant execution of risky text recorded in session on PG
        s_pg = client.get("/admin/api/v1/sessions/feishu/oc_pg_appr", headers=H).json()
        exec_msgs = [m for m in s_pg["messages"] if m["role"] == "assistant" and "rm -rf /srv/pg-important" in m["text"]]
        assert len(exec_msgs) == 1, exec_msgs

        # Audit chain grew (created/approved records) and verifies intact on PG
        audit_v = client.get("/admin/api/v1/audit/verify", headers=H).json()
        assert audit_v["ok"] is True and audit_v["checked"] >= 2

        # Cron REST on PG: create, run-now (runs runtime + delivers via adapter), history, delete
        rc = client.post("/admin/api/v1/cron/jobs", headers=H, json={
            "name": "pg-api-cron", "cron_expr": "0 9 * * *", "channel": "feishu",
            "chat_id": "oc_pg_cron_out", "prompt_text": "定时问候PG",
        })
        assert rc.status_code == 200, rc.text
        jid = rc.json()["job_id"]
        rr = client.post(f"/admin/api/v1/cron/jobs/{jid}/run", headers=H)
        assert rr.status_code == 200 and rr.json()["ok"] is True and "定时问候PG" in rr.json()["reply"]
        assert len(client.get(f"/admin/api/v1/cron/jobs/{jid}/runs", headers=H).json()["items"]) == 1
        assert client.delete(f"/admin/api/v1/cron/jobs/{jid}", headers=H).status_code == 200

        # Compliance export & erasure over PG
        ce = client.post("/admin/api/v1/compliance/export", headers=H, json={"subject_id": "ou_pg_app"})
        assert ce.status_code == 200
        cer = client.post("/admin/api/v1/compliance/erase", headers=H, json={
            "subject_id": "ou_pg_app", "scope": "all", "confirm": True, "reason": "PG e2e 擦除验证",
        })
        assert cer.status_code == 200, cer.text
        # Session for oc_pg_app removed after erase (chat_id matched or scrubbed)
        after = client.get("/admin/api/v1/sessions/feishu/oc_pg_app", headers=H)
        assert after.status_code in (200, 404)
