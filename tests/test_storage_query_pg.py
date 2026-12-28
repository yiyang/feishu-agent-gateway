"""Tests for the safe SQL query builder and PostgreSQL repository SQL semantics."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from im_gateway.domain.enums import ChannelType, DeliveryStatus
from im_gateway.domain.events import EventEnvelope, OutboundMessage
from im_gateway.domain.sessions import Session
from im_gateway.storage.base import Repository
from im_gateway.storage.postgres import (
    PG_DDL,
    PGQueueRepository,
    PostgresDriverError,
    PostgresRepository,
)
from im_gateway.storage.query import (
    F,
    PostgresDialect,
    QueryBuildError,
    QueryBuilder,
    SQLiteDialect,
    builder_for,
)
from im_gateway.storage.sqlite import SQLiteRepository


def test_query_builder_injection_rejected_and_pagination(repo: SQLiteRepository) -> None:
    with repo.connection() as conn:
        for i in range(12):
            conn.execute(
                "INSERT INTO sessions(session_id, channel, chat_id, state, payload, created_at, updated_at, last_active_at) "
                "VALUES (?, 'feishu', ?, 'active', '{}', ?, ?, ?)",
                (f"s{i}", f"oc_{i:02d}", "2026-01-01T00:00:00", "2026-01-01T00:00:00", f"2026-02-{i+1:02d}T00:00:00"),
            )

        # Classic SQL injection in column identifier must be rejected, not interpolated.
        with pytest.raises(QueryBuildError):
            builder_for("sessions").where(F("1=1; DROP TABLE sessions--") == "x").build()
        with pytest.raises(QueryBuildError):
            QueryBuilder("sessions; DROP TABLE x", ["id"])
        with pytest.raises(QueryBuildError):
            builder_for("sessions").select("payload; SELECT 1")

        # Malicious value stays a bound parameter — table must survive intact.
        qb = builder_for("sessions").where(F("chat_id").contains("%'; DROP TABLE sessions;--"))
        sql, params = qb.build()
        assert "DROP TABLE" not in sql
        assert "%\\'" in params[0] or any("DROP TABLE" in str(p) for p in params)
        page = qb.execute_page(conn)
        assert page.total == 0
        assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 12

        # Complex boolean filter: (chat_id='oc_0' OR priority-like filter) AND ...
        qb2 = (
            builder_for("sessions")
            .where(F("chat_id").in_([f"oc_{i:02d}" for i in range(0, 12, 2)]), ~(F("state") == "deleted"))
            .order_by(F("last_active_at").desc())
            .limit(2)
            .offset(1)
        )
        page2 = qb2.execute_page(conn)
        assert page2.total == 6
        assert len(page2.items) == 2 and page2.has_more

        # Empty IN list compiles to constant false without invalid SQL syntax.
        empty_qb = builder_for("sessions").where(F("chat_id").in_([]))
        assert empty_qb.execute_page(conn).total == 0


def test_dialect_placeholders_and_limit_bounds() -> None:
    b = QueryBuilder("sessions", ["chat_id", "state"], dialect=PostgresDialect(paramstyle="numeric_dollar"))
    sql, params = b.where(F("chat_id") == "a", F("state") != "b").limit(50000).build()
    assert "$1" in sql and "$2" in sql and "$3" in sql
    assert params == ["a", "b", 1000]  # capped at max_limit
    b2 = QueryBuilder("sessions", ["chat_id"], dialect=PostgresDialect(paramstyle="pyformat")).where(F("chat_id") == "a")
    assert "%s" in b2.build()[0]


# ---------------------------------------------------------------- Fake PG DB-API

class FakePGCursor:
    def __init__(self, conn: "FakePGRaw") -> None:
        self.conn = conn
        self.rowcount = 1
        self.description: list[tuple[str]] = []
        self._rows: list[dict[str, Any]] = []
        self.closed = False

    def execute(self, sql: str, params: tuple[Any, ...] | None = None) -> None:
        assert "?" not in sql, f"QMARK found in PG SQL: {sql}"
        self.conn.executed.append((sql, params))
        self._rows = self.conn.next_rows
        self.rowcount = self.conn.next_rowcount
        self.conn.next_rows = []
        self.conn.next_rowcount = 1

    def fetchone(self) -> Any:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[dict[str, Any]]:
        return list(self._rows)

    def close(self) -> None:
        self.closed = True


class FakePGRaw:
    def __init__(self) -> None:
        self.executed: list[tuple[str, Any]] = []
        self.next_rows: list[dict[str, Any]] = []
        self.next_rowcount = 1
        self.commits = 0
        self.rollbacks = 0
        self.closed = False
        self.cursors: list[FakePGCursor] = []

    def cursor(self) -> FakePGCursor:
        c = FakePGCursor(self)
        self.cursors.append(c)
        return c

    def commit(self) -> None:
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1

    def close(self) -> None:
        self.closed = True


def test_postgres_repository_contract_and_sql() -> None:
    raws: list[FakePGRaw] = []

    def connector(dsn: str) -> FakePGRaw:
        raw = FakePGRaw()
        raws.append(raw)
        return raw

    pg = PostgresRepository("postgresql://u:p@localhost:5432/db", pool_size=2, _connector=connector)
    assert isinstance(pg, Repository)

    pg.migrate()
    all_sql = "\n".join(s for r in raws for s, _ in r.executed)
    assert "BIGSERIAL PRIMARY KEY" in all_sql
    assert "AUTOINCREMENT" not in all_sql and "PRAGMA" not in all_sql

    s = Session(session_id="ps1", channel=ChannelType.FEISHU, chat_id="oc_1")
    pg.save_session(s)
    raw = pg._acquire()
    raw.next_rows = [{"payload": s.model_dump_json()}]
    pg._release(raw)
    # Fresh session fetch path: inject rows on next connection acquired
    conn_obj = pg._acquire()
    # Put custom rows by pre-seeding connector next conn? Simpler: direct load via fresh raw with prepared rows.
    pg._release(conn_obj)

    # Custom raw whose cursor returns our desired session payload on SELECT
    class PreloadedRaw(FakePGRaw):
        def cursor(self) -> FakePGCursor:
            c = super().cursor()
            orig_exec = c.execute

            def _exec(sql: str, params: Any = None) -> None:
                orig_exec(sql, params)
                if sql.startswith("SELECT payload FROM sessions"):
                    c._rows = [{"payload": s.model_dump_json()}]
            c.execute = _exec  # type: ignore[method-assign]
            return c

    preloaded = PreloadedRaw()
    pg2 = PostgresRepository("postgresql://u:p@localhost/db", _connector=lambda dsn: preloaded)
    loaded = pg2.load_session("feishu", "oc_1")
    assert loaded is not None and loaded.session_id == "ps1"

    # claim_event honors rowcount from ON CONFLICT DO NOTHING
    preloaded.next_rowcount = 1
    assert pg2.claim_event("evt-1") is True
    preloaded.next_rowcount = 0
    assert pg2.claim_event("evt-1") is False

    # Save outbound + status update emit %s placeholders only.
    om = OutboundMessage(message_id="m1", channel=ChannelType.FEISHU, chat_id="oc_1", content="hello", format="markdown")
    pg2.save_outbound(om)
    pg2.update_delivery_status("m1", DeliveryStatus.SENT)
    pg2.close()
    pg.close()


def test_pg_queue_repository_skip_locked_and_tx_rollback() -> None:
    raws: list[FakePGRaw] = []

    def connector(dsn: str) -> FakePGRaw:
        raw = FakePGRaw()
        raws.append(raw)
        return raw

    pg = PostgresRepository("postgresql://u:p@localhost/db", _connector=connector)
    q = PGQueueRepository(pg)
    ev = EventEnvelope(event_id="qe1", channel=ChannelType.FEISHU, event_type="im.message", chat_id="c1", sender_id="u1", text="hi")

    r = connector("")
    r.next_rowcount = 1
    from im_gateway.storage.postgres import _PGConnection

    pg_q1 = PostgresRepository("postgresql://u:p@localhost/db", pool_size=1, _connector=lambda dsn: r)
    q1 = PGQueueRepository(pg_q1)
    assert q1.enqueue(ev, handler="agent") is True
    sqls = [s for s, _ in r.executed]
    assert any("INSERT INTO event_queue" in s for s in sqls)

    # Claim uses SKIP LOCKED and increments attempts atomically (fresh repo with single preloaded conn).
    r2 = FakePGRaw()
    r2.next_rows = [{"id": 9, "event_id": "qe1", "attempts": 1, "payload": ev.model_dump_json(), "status": "processing"}]
    pg_q2 = PostgresRepository("postgresql://u:p@localhost/db", pool_size=1, _connector=lambda dsn: r2)
    q2 = PGQueueRepository(pg_q2)
    items = q2.claim(worker_id="w1", batch_size=5, per_chat_serial=True)
    assert items[0]["id"] == 9
    claim_sql = r2.executed[0][0]
    assert "FOR UPDATE SKIP LOCKED" in claim_sql and "NOT EXISTS" in claim_sql

    # Exception inside connection() triggers rollback and never commits partial state.
    class BoomRaw(FakePGRaw):
        def cursor(self) -> FakePGCursor:
            c = super().cursor()
            orig = c.execute

            def _exec(sql: str, params: Any = None) -> None:
                if "BOOM" in sql:
                    raise RuntimeError("db failure")
                orig(sql, params)
            c.execute = _exec  # type: ignore[method-assign]
            return c

    boom = BoomRaw()
    pg3 = PostgresRepository("postgresql://u:p@localhost/db", _connector=lambda dsn: boom)
    with pytest.raises(RuntimeError, match="db failure"):
        with pg3.connection() as conn:
            conn.execute("SELECT BOOM")
    assert boom.commits == 0
    assert boom.rollbacks >= 1
    pg3.close()
    pg.close()
