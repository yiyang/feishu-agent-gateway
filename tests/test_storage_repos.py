from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from im_gateway.storage.repositories import (
    AlertRepository,
    ArchiveRepository,
    AuditChainRepository,
    ComplianceRepository,
    MemoryRepository,
    PluginStateRepository,
    RBACRepository,
    ReminderRepository,
    TraceRepository,
    UsageRepository,
)
from im_gateway.storage.sqlite import SQLiteRepository


@pytest.fixture()
def repo(tmp_path):
    r = SQLiteRepository(tmp_path / "repos.db")
    yield r
    r.close()


def test_migration_upgrades_from_v1_to_current(tmp_path) -> None:
    db = tmp_path / "mig.db"
    import sqlite3
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    conn.execute("INSERT INTO schema_meta VALUES ('version', '1')")
    # Simulate v1 tables
    conn.execute("CREATE TABLE processed_events (event_id TEXT PRIMARY KEY, processed_at TIMESTAMP NOT NULL)")
    conn.commit()
    conn.close()

    r = SQLiteRepository(db)
    with r.connection() as c:
        v = c.execute("SELECT value FROM schema_meta WHERE key='version'").fetchone()["value"]
        from im_gateway.storage.migrations import SCHEMA_VERSION
        assert int(v) == SCHEMA_VERSION == 5
        tables = {row["name"] for row in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"event_queue", "dead_letters", "memories", "audit_entries", "rbac_roles",
            "approval_requests", "cron_jobs", "cron_job_runs"} <= tables
    r.close()


def test_audit_chain_repo_append_and_verify(repo: SQLiteRepository) -> None:
    a = AuditChainRepository(repo)
    for i in range(10):
        a.append(event="user.msg", actor=f"u{i}", action="chat", detail={"i": i})
    v = a.verify_all()
    assert v.ok and v.checked == 10
    seq, head = a.head()
    assert seq == 10 and len(head) == 64

    # Tamper DB directly
    with repo.connection() as c:
        c.execute("UPDATE audit_entries SET actor='mallory' WHERE seq=5")
    bad = a.verify_all()
    assert not bad.ok and bad.first_bad_seq == 5


def test_archive_query_pagination_and_delete(repo: SQLiteRepository) -> None:
    a = ArchiveRepository(repo)
    base = datetime.now(UTC)
    for i in range(20):
        a.record(
            message_id=f"m{i}", channel="feishu", chat_id="c1" if i % 2 == 0 else "c2",
            sender_id=f"u{i % 3}", direction="inbound", content=f"hello world {i}", ts=base + timedelta(seconds=i),
        )
    page1 = a.query(chat_id="c1", limit=3)
    assert len(page1) == 3
    page2 = a.query(chat_id="c1", before_row_id=page1[-1]["row_id"], limit=3)
    assert all(r["row_id"] < page1[-1]["row_id"] for r in page2)
    assert len(a.query(search="world 19")) == 1
    deleted = a.delete_for_subject("c2")
    assert deleted == 10 and a.count() == 10


def test_usage_memory_reminder_repos(repo: SQLiteRepository) -> None:
    u = UsageRepository(repo)
    for i in range(3):
        u.record(provider="claude-code", sender_id="u1", prompt_tokens=100, completion_tokens=50, cost_usd=0.01 * i)
    tot = u.totals(sender_id="u1")
    assert tot["turns"] == 3 and tot["prompt_tokens"] == 300
    assert u.by_provider()[0]["provider"] == "claude-code"

    m = MemoryRepository(repo)
    m.upsert(memory_id="mem1", scope="user", subject_id="u1", kind="pref", content="喜欢简洁回答", keywords=["简洁", "回答"])
    m.upsert(memory_id="mem1", scope="user", subject_id="u1", kind="pref", content="喜欢极简回答", keywords=["极简"])
    items = m.list_for_subject("user", "u1")
    assert len(items) == 1 and "极简" in items[0]["content"]
    m.touch(["mem1"])
    assert m.get("mem1")["access_count"] == 1

    r = ReminderRepository(repo)
    r.create(reminder_id="rem1", channel="feishu", chat_id="c1", target_id="u1", text="喝水", run_at=datetime.now(UTC) - timedelta(seconds=1), repeat_seconds=60)
    due = r.due()
    assert len(due) == 1 and due[0]["id"] == "rem1"
    r.complete("rem1", success=True)
    assert r.list(chat_id="c1")[0]["status"] == "pending"  # repeat rescheduled
    assert r.cancel("rem1")


def test_rbac_plugin_trace_alert_compliance_repos(repo: SQLiteRepository) -> None:
    rbac = RBACRepository(repo)
    rbac.upsert_role("operator", ["queue:read", "dlq:retry"], builtin=True)
    rbac.upsert_role("lead", ["admin:*"], parent_role="operator")
    rbac.assign("u1", "lead", granted_by="admin")
    assert rbac.get_role("operator")["permissions"] == ["queue:read", "dlq:retry"]
    assert len(rbac.list_roles()) == 2
    assert rbac.revoke("u1", "lead")
    assert not rbac.delete_role("operator")  # builtin protected

    ps = PluginStateRepository(repo)
    ps.save("jinshentan", version="1.0.0", enabled=True, config={"style": "sharp"})
    ps.save("jinshentan", version="1.1.0", enabled=False)
    row = ps.get("jinshentan")
    assert row["version"] == "1.1.0" and not row["enabled"] and row["config_json"] == {"style": "sharp"}

    tr = TraceRepository(repo)
    tr.save_spans([
        {"trace_id": "t1", "span_id": "s1", "name": "root", "start_ns": 100, "end_ns": 500, "status": "ok"},
        {"trace_id": "t1", "span_id": "s2", "parent_span_id": "s1", "name": "agent", "start_ns": 150, "end_ns": 450, "status": "error"},
    ])
    assert len(tr.get_trace("t1")) == 2
    assert tr.recent()[0]["error_spans"] == 1

    al = AlertRepository(repo)
    aid = al.fire(rule="dlq_high", severity="warning", message="DLQ > 10")
    assert al.firing_count() == 1
    assert al.resolve(aid) and al.firing_count() == 0

    c = ComplianceRepository(repo)
    c.upsert_policy("msg_90d", "message_archive", 90)
    assert c.list_policies()[0]["ttl_days"] == 90
    req = c.create_erasure("u1", requested_by="dpo")
    c.complete_erasure(req, {"deleted": 5})
    assert c.get_erasure(req)["status"] == "done"
