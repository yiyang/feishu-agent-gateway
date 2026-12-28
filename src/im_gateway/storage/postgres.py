"""PostgreSQL storage backend implementing the Repository contract.

Requires ``psycopg`` (v3) at runtime (optional extra ``pip install im-gateway[pg]``).
Uses ``%s`` pyformat parameters exclusively (psycopg standard) and ``dict_row``
so rows are mappings just like ``sqlite3.Row``. Queue leasing uses
``SELECT ... FOR UPDATE SKIP LOCKED`` inside a single transaction so multiple
competing gateway instances can claim disjoint batches without global locks.
"""

from __future__ import annotations

import threading
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from queue import Empty, Queue
from typing import Any, Iterator

from im_gateway.domain.enums import DeliveryStatus
from im_gateway.domain.events import EventEnvelope, OutboundMessage
from im_gateway.domain.sessions import Session
from im_gateway.observability.logging import get_logger
from im_gateway.storage.base import Repository
from im_gateway.storage.migrations import SCHEMA_VERSION

logger = get_logger("storage.postgres")

# ISO-8601 strings in TEXT columns keep exact parity with SQLiteRepository and
# avoid implicit timezone conversions between drivers.
PG_DDL: tuple[str, ...] = (
    "CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS processed_events (
        event_id TEXT PRIMARY KEY,
        processed_at TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_processed_events_at ON processed_events(processed_at)",
    """CREATE TABLE IF NOT EXISTS sessions (
        session_id TEXT PRIMARY KEY,
        channel TEXT NOT NULL,
        chat_id TEXT NOT NULL,
        state TEXT NOT NULL,
        payload TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        last_active_at TEXT NOT NULL,
        UNIQUE(channel, chat_id)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_sessions_active ON sessions(last_active_at)",
    """CREATE TABLE IF NOT EXISTS outbound_messages (
        message_id TEXT PRIMARY KEY,
        channel TEXT NOT NULL,
        chat_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        content TEXT NOT NULL,
        format TEXT NOT NULL,
        status TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        error TEXT,
        created_at TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_outbound_status ON outbound_messages(status)",
    """CREATE TABLE IF NOT EXISTS audit_log (
        id BIGSERIAL PRIMARY KEY,
        ts TEXT NOT NULL,
        event TEXT NOT NULL,
        actor TEXT NOT NULL,
        detail TEXT NOT NULL,
        trace_id TEXT NOT NULL DEFAULT ''
    )""",
    "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts)",
    """CREATE TABLE IF NOT EXISTS event_queue (
        id BIGSERIAL PRIMARY KEY,
        event_id TEXT UNIQUE NOT NULL,
        channel TEXT NOT NULL,
        chat_id TEXT NOT NULL,
        priority INTEGER NOT NULL DEFAULT 10,
        payload TEXT NOT NULL,
        handler TEXT NOT NULL DEFAULT 'agent',
        status TEXT NOT NULL DEFAULT 'pending',
        attempts INTEGER NOT NULL DEFAULT 0,
        max_attempts INTEGER NOT NULL DEFAULT 4,
        next_run_at TEXT NOT NULL,
        lease_until TEXT,
        worker_id TEXT,
        trace_id TEXT NOT NULL DEFAULT '',
        last_error TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_eq_status_run ON event_queue(status, next_run_at, priority DESC, id)",
    "CREATE INDEX IF NOT EXISTS idx_eq_chat_status ON event_queue(channel, chat_id, status)",
    """CREATE TABLE IF NOT EXISTS dead_letters (
        id BIGSERIAL PRIMARY KEY,
        event_id TEXT NOT NULL,
        channel TEXT NOT NULL,
        chat_id TEXT NOT NULL,
        handler TEXT NOT NULL,
        payload TEXT NOT NULL,
        last_error TEXT NOT NULL,
        attempts INTEGER NOT NULL,
        trace_id TEXT NOT NULL DEFAULT '',
        failed_at TEXT NOT NULL,
        replayed INTEGER NOT NULL DEFAULT 0,
        replayed_at TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS message_archive (
        row_id BIGSERIAL PRIMARY KEY,
        message_id TEXT NOT NULL,
        channel TEXT NOT NULL,
        chat_id TEXT NOT NULL,
        sender_id TEXT NOT NULL,
        direction TEXT NOT NULL,
        msg_type TEXT NOT NULL,
        content TEXT NOT NULL,
        trace_id TEXT NOT NULL DEFAULT '',
        ts TEXT NOT NULL,
        extra TEXT NOT NULL DEFAULT '{}',
        UNIQUE(channel, message_id, direction)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_ma_chat_ts ON message_archive(channel, chat_id, ts)",
    """CREATE TABLE IF NOT EXISTS usage_ledger (
        id BIGSERIAL PRIMARY KEY,
        ts TEXT NOT NULL,
        channel TEXT NOT NULL DEFAULT '',
        chat_id TEXT NOT NULL DEFAULT '',
        sender_id TEXT NOT NULL DEFAULT '',
        provider TEXT NOT NULL,
        model TEXT NOT NULL DEFAULT '',
        prompt_tokens INTEGER NOT NULL DEFAULT 0,
        completion_tokens INTEGER NOT NULL DEFAULT 0,
        cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'ok'
    )""",
    """CREATE TABLE IF NOT EXISTS memories (
        id TEXT PRIMARY KEY,
        scope TEXT NOT NULL,
        subject_id TEXT NOT NULL,
        kind TEXT NOT NULL DEFAULT 'fact',
        content TEXT NOT NULL,
        keywords TEXT NOT NULL DEFAULT '[]',
        importance DOUBLE PRECISION NOT NULL DEFAULT 1.0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        last_used_at TEXT,
        access_count INTEGER NOT NULL DEFAULT 0,
        expires_at TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS idx_mem_subject ON memories(scope, subject_id)",
    """CREATE TABLE IF NOT EXISTS reminders (
        id TEXT PRIMARY KEY,
        channel TEXT NOT NULL,
        chat_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        text TEXT NOT NULL,
        run_at TEXT NOT NULL,
        repeat_seconds INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'pending',
        created_by TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        last_run_at TEXT,
        attempts INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS audit_entries (
        seq BIGSERIAL PRIMARY KEY,
        ts TEXT NOT NULL,
        event TEXT NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL DEFAULT '',
        resource TEXT NOT NULL DEFAULT '',
        outcome TEXT NOT NULL DEFAULT 'allow',
        detail TEXT NOT NULL DEFAULT '{}',
        trace_id TEXT NOT NULL DEFAULT '',
        prev_hash TEXT NOT NULL,
        hash TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS rbac_roles (
        name TEXT PRIMARY KEY,
        permissions TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        parent_role TEXT NOT NULL DEFAULT '',
        builtin INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS rbac_assignments (
        subject_id TEXT NOT NULL,
        role_name TEXT NOT NULL,
        resource_scope TEXT NOT NULL DEFAULT '*',
        granted_by TEXT NOT NULL DEFAULT '',
        granted_at TEXT NOT NULL,
        PRIMARY KEY(subject_id, role_name, resource_scope)
    )""",
    """CREATE TABLE IF NOT EXISTS plugin_states (
        name TEXT PRIMARY KEY,
        version TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        config_json TEXT NOT NULL DEFAULT '{}',
        installed_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'ok',
        last_error TEXT NOT NULL DEFAULT '',
        stats_json TEXT NOT NULL DEFAULT '{}'
    )""",
    """CREATE TABLE IF NOT EXISTS traces (
        trace_id TEXT NOT NULL,
        span_id TEXT NOT NULL,
        parent_span_id TEXT NOT NULL DEFAULT '',
        name TEXT NOT NULL,
        service TEXT NOT NULL DEFAULT 'im-gateway',
        start_ns BIGINT NOT NULL,
        end_ns BIGINT NOT NULL,
        status TEXT NOT NULL DEFAULT 'ok',
        attrs TEXT NOT NULL DEFAULT '{}',
        PRIMARY KEY(trace_id, span_id)
    )""",
    """CREATE TABLE IF NOT EXISTS alerts (
        id TEXT PRIMARY KEY,
        rule TEXT NOT NULL,
        severity TEXT NOT NULL,
        message TEXT NOT NULL,
        fired_at TEXT NOT NULL,
        resolved_at TEXT,
        status TEXT NOT NULL DEFAULT 'firing',
        labels TEXT NOT NULL DEFAULT '{}'
    )""",
    """CREATE TABLE IF NOT EXISTS retention_policies (
        policy_name TEXT PRIMARY KEY,
        target TEXT NOT NULL,
        ttl_days INTEGER NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        last_purge_at TEXT,
        last_purge_count INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS erasure_requests (
        request_id TEXT PRIMARY KEY,
        subject_id TEXT NOT NULL,
        scope TEXT NOT NULL DEFAULT 'all',
        status TEXT NOT NULL DEFAULT 'pending',
        requested_by TEXT NOT NULL DEFAULT '',
        requested_at TEXT NOT NULL,
        completed_at TEXT,
        report_json TEXT NOT NULL DEFAULT '{}'
    )""",
    """CREATE TABLE IF NOT EXISTS approval_requests (
        request_id TEXT PRIMARY KEY, event_id TEXT NOT NULL, channel TEXT NOT NULL,
        chat_id TEXT NOT NULL, requester_id TEXT NOT NULL, kind TEXT NOT NULL,
        summary TEXT NOT NULL, payload_json TEXT NOT NULL DEFAULT '{}',
        status TEXT NOT NULL DEFAULT 'pending', decided_by TEXT NOT NULL DEFAULT '',
        decision_reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
        decided_at TEXT, expires_at TEXT NOT NULL, card_message_id TEXT NOT NULL DEFAULT '', consumed INTEGER NOT NULL DEFAULT 0
    )""",
    "CREATE INDEX IF NOT EXISTS idx_approval_status ON approval_requests(status, expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_approval_chat ON approval_requests(chat_id, created_at)",
    """CREATE TABLE IF NOT EXISTS cron_jobs (
        job_id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, cron_expr TEXT NOT NULL,
        timezone TEXT NOT NULL DEFAULT 'Asia/Shanghai', channel TEXT NOT NULL,
        chat_id TEXT NOT NULL, sender_id TEXT NOT NULL DEFAULT 'cron',
        prompt_text TEXT NOT NULL, profile TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1, misfire_policy TEXT NOT NULL DEFAULT 'catchup_once',
        overlap_policy TEXT NOT NULL DEFAULT 'skip', max_consecutive_failures INTEGER NOT NULL DEFAULT 5,
        consecutive_failures INTEGER NOT NULL DEFAULT 0, last_run_at TEXT,
        next_run_at TEXT NOT NULL, last_status TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_cron_jobs_due ON cron_jobs(enabled, next_run_at)",
    """CREATE TABLE IF NOT EXISTS cron_job_runs (
        run_id TEXT PRIMARY KEY, job_id TEXT NOT NULL, scheduled_for TEXT NOT NULL,
        started_at TEXT NOT NULL, finished_at TEXT NOT NULL, duration_ms INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL, reply_preview TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT ''
    )""",
    "CREATE INDEX IF NOT EXISTS idx_cron_runs_job ON cron_job_runs(job_id, started_at)",
    """CREATE TABLE IF NOT EXISTS replay_jobs (
        job_id TEXT PRIMARY KEY, filter_json TEXT NOT NULL, status TEXT NOT NULL,
        total INTEGER NOT NULL DEFAULT 0, succeeded INTEGER NOT NULL DEFAULT 0,
        failed INTEGER NOT NULL DEFAULT 0, dry_run INTEGER NOT NULL DEFAULT 0,
        actor TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, finished_at TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS message_attachments (
        attachment_id TEXT PRIMARY KEY, event_id TEXT NOT NULL DEFAULT '',
        message_id TEXT NOT NULL DEFAULT '', channel TEXT NOT NULL, chat_id TEXT NOT NULL,
        sender_id TEXT NOT NULL DEFAULT '', file_name TEXT NOT NULL, mime TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL DEFAULT 'file', size_bytes BIGINT NOT NULL DEFAULT 0,
        sha256 TEXT NOT NULL DEFAULT '', storage_path TEXT NOT NULL DEFAULT '',
        extracted_path TEXT NOT NULL DEFAULT '', char_count INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'ok', error TEXT NOT NULL DEFAULT '',
        metadata_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_attach_chat_time ON message_attachments(chat_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_attach_event ON message_attachments(event_id)",
    "CREATE INDEX IF NOT EXISTS idx_attach_sender ON message_attachments(sender_id)",
    "CREATE INDEX IF NOT EXISTS idx_attach_created ON message_attachments(created_at)",
    """CREATE TABLE IF NOT EXISTS kb_collections (
        collection_id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL DEFAULT '',
        description TEXT NOT NULL DEFAULT '',
        visibility TEXT NOT NULL DEFAULT 'private',
        owner_id TEXT NOT NULL DEFAULT '',
        acl_json TEXT NOT NULL DEFAULT '{}',
        chunk_chars INTEGER NOT NULL DEFAULT 700,
        chunk_overlap INTEGER NOT NULL DEFAULT 100,
        enabled INTEGER NOT NULL DEFAULT 1,
        doc_count INTEGER NOT NULL DEFAULT 0,
        chunk_count INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_kb_collections_owner ON kb_collections(owner_id, enabled)",
    """CREATE TABLE IF NOT EXISTS kb_documents (
        doc_id TEXT PRIMARY KEY,
        collection_id TEXT NOT NULL,
        source_ref TEXT NOT NULL DEFAULT '',
        title TEXT NOT NULL,
        mime TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL DEFAULT 'text',
        content_sha256 TEXT NOT NULL DEFAULT '',
        size_chars INTEGER NOT NULL DEFAULT 0,
        chunk_count INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'ready',
        error TEXT NOT NULL DEFAULT '',
        tags_json TEXT NOT NULL DEFAULT '[]',
        created_by TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(collection_id, source_ref)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_kb_docs_col_status ON kb_documents(collection_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_kb_docs_sha ON kb_documents(content_sha256)",
    """CREATE TABLE IF NOT EXISTS kb_chunks (
        chunk_id TEXT PRIMARY KEY,
        doc_id TEXT NOT NULL,
        collection_id TEXT NOT NULL,
        chunk_index INTEGER NOT NULL DEFAULT 0,
        heading TEXT NOT NULL DEFAULT '',
        text TEXT NOT NULL,
        keywords TEXT NOT NULL DEFAULT '',
        start_char INTEGER NOT NULL DEFAULT 0,
        end_char INTEGER NOT NULL DEFAULT 0,
        token_estimate INTEGER NOT NULL DEFAULT 0,
        content_sha256 TEXT NOT NULL DEFAULT '',
        embedding TEXT NOT NULL DEFAULT '[]',
        metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        UNIQUE(doc_id, chunk_index)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_kb_chunks_col ON kb_chunks(collection_id, doc_id)",
    "CREATE INDEX IF NOT EXISTS idx_kb_chunks_doc ON kb_chunks(doc_id)",
    """CREATE TABLE IF NOT EXISTS kb_citations (
        citation_id TEXT PRIMARY KEY,
        event_id TEXT NOT NULL DEFAULT '',
        chat_id TEXT NOT NULL DEFAULT '',
        sender_id TEXT NOT NULL DEFAULT '',
        collection_id TEXT NOT NULL,
        doc_id TEXT NOT NULL,
        chunk_id TEXT NOT NULL,
        label TEXT NOT NULL DEFAULT '',
        score REAL NOT NULL DEFAULT 0,
        feedback TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_kb_cit_chat ON kb_citations(chat_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_kb_cit_doc ON kb_citations(doc_id)",
)


class PostgresDriverError(RuntimeError):
    pass


def _load_psycopg() -> Any:
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as exc:
        raise PostgresDriverError(
            "PostgreSQL 驱动未安装。请执行 `pip install 'psycopg[binary]>=3.1'` 后再启用 postgres 后端。"
        ) from exc
    return psycopg, dict_row


class PGRow(dict):
    """Dict row that also supports integer/slice indexing (e.g. ``row[0]`` for COUNT)."""

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, (int, slice)):
            return list(self.values())[key]
        return super().__getitem__(key)


class _PGCursorWrapper:
    """Normalizes cursor results into PGRow rows and closes the cursor on fetch."""

    def __init__(self, cursor: Any, *, is_empty: bool = False) -> None:
        self._cur = cursor
        self._is_empty = is_empty
        self.rowcount = 0 if is_empty else int(getattr(cursor, "rowcount", -1))

    @classmethod
    def empty(cls) -> _PGCursorWrapper:
        return cls(None, is_empty=True)

    def _close(self) -> None:
        if self._cur is None:
            return
        try:
            self._cur.close()
        except Exception:
            pass

    def __del__(self) -> None:  # ensure temp .rowcount-only cursors don't linger server-side
        self._close()

    @property
    def lastrowid(self) -> int | None:
        if self._is_empty or self._cur is None:
            return None
        try:
            val = getattr(self._cur, "lastrowid", None)
            if val:
                return int(val)
        except Exception:
            pass
        # PostgreSQL sequence fallback: lastval() on the same underlying session
        raw_conn = getattr(self._cur, "connection", None)
        if raw_conn is None:
            return None
        c2 = raw_conn.cursor()
        try:
            c2.execute("SELECT lastval() AS lastval")
            row = c2.fetchone()
            if row is None:
                return None
            val = row["lastval"] if isinstance(row, dict) else row[0]
            return int(val) if val is not None else None
        finally:
            try:
                c2.close()
            except Exception:
                pass

    def fetchone(self) -> PGRow | None:
        if self._is_empty:
            return None
        try:
            row = self._cur.fetchone()
            return self._convert(row)
        finally:
            self._close()

    def fetchall(self) -> list[PGRow]:
        if self._is_empty:
            return []
        try:
            return [self._convert(r) for r in self._cur.fetchall()]
        finally:
            self._close()

    def _convert(self, row: Any) -> PGRow | None:
        if row is None:
            return None
        if isinstance(row, PGRow):
            return row
        if isinstance(row, dict):
            return PGRow(row)
        if hasattr(row, "keys"):
            return PGRow({k: row[k] for k in row.keys()})
        desc = getattr(self._cur, "description", None) or []
        names = [d[0] if isinstance(d, (tuple, list)) else getattr(d, "name", str(d)) for d in desc]
        return PGRow(zip(names, row))

    def __getattr__(self, item: str) -> Any:
        if item.startswith("_"):
            raise AttributeError(item)
        return getattr(self._cur, item)


class _PGConnection:
    """Dialect-translating connection facade compatible with typed repositories."""

    def __init__(self, raw: Any) -> None:
        self.raw = raw

    def commit(self) -> None:
        self.raw.commit()

    def rollback(self) -> None:
        self.raw.rollback()

    def execute(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> _PGCursorWrapper:
        from im_gateway.storage.dialect import translate_pg_sql

        pg_sql, is_noop = translate_pg_sql(sql)
        if is_noop:
            return _PGCursorWrapper.empty()
        cur = self.raw.cursor()
        try:
            if params:
                cur.execute(pg_sql, tuple(params))
            else:
                cur.execute(pg_sql)
        except Exception:
            try:
                cur.close()
            except Exception:
                pass
            raise
        return _PGCursorWrapper(cur)


class PostgresRepository(Repository):
    """PostgreSQL implementation of :class:`Repository` with bounded pooling."""

    def __init__(
        self,
        dsn: str,
        *,
        pool_size: int = 10,
        connect_timeout: float = 10.0,
        _connector: Any = None,  # test seam / custom connection factory
    ) -> None:
        if not dsn.strip():
            raise ValueError("PostgreSQL DSN 不能为空")
        self.dsn = dsn
        self.pool_size = max(1, pool_size)
        self.connect_timeout = connect_timeout
        self._pool: Queue[_PGConnection] = Queue(maxsize=self.pool_size)
        self._lock = threading.Lock()
        self._closed = False
        self._created = 0
        if _connector is not None:
            self._connector = _connector
        else:
            psycopg, dict_row = _load_psycopg()

            def _connect(dsn_str: str) -> Any:
                return psycopg.connect(dsn_str, connect_timeout=int(connect_timeout), row_factory=dict_row)

            self._connector = _connect

    # ---- Pool management -------------------------------------------------
    def _new_conn(self) -> _PGConnection:
        raw = self._connector(self.dsn)
        return _PGConnection(raw)

    def _acquire(self) -> _PGConnection:
        if self._closed:
            raise RuntimeError("repository is closed")
        try:
            conn = self._pool.get_nowait()
        except Empty:
            with self._lock:
                if self._created < self.pool_size or True:  # overflow allowed like SQLite backend
                    try:
                        conn = self._new_conn()
                    except Exception:
                        raise
        # Verify liveness cheaply via rollback; discard dead connections.
        try:
            conn.raw.rollback()
        except Exception:
            try:
                conn.raw.close()
            except Exception:
                pass
            conn = self._new_conn()
        return conn

    def _release(self, conn: _PGConnection) -> None:
        if self._closed:
            try:
                conn.raw.close()
            except Exception:
                pass
            return
        try:
            conn.raw.rollback()
        except Exception:
            try:
                conn.raw.close()
            except Exception:
                pass
            return
        try:
            self._pool.put_nowait(conn)
        except Exception:
            try:
                conn.raw.close()
            except Exception:
                pass

    @contextmanager
    def connection(self) -> Iterator[_PGConnection]:
        conn = self._acquire()
        ok = False
        try:
            yield conn
            conn.raw.commit()
            ok = True
        except Exception:
            try:
                conn.raw.rollback()
            except Exception:
                pass
            raise
        finally:
            # Commit already called on success; rollback on failure before reuse.
            self._release(conn)
            _ = ok

    def ping(self) -> bool:
        with self.connection() as conn:
            row = conn.execute("SELECT 1 AS ok").fetchone()
            return bool(row and row.get("ok") == 1)

    def migrate(self) -> None:
        with self.connection() as conn:
            for stmt in PG_DDL:
                conn.execute(stmt)
            conn.execute(
                "INSERT INTO schema_meta(key, value) VALUES (%s, %s) "
                "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                ("version", str(SCHEMA_VERSION)),
            )
        logger.info("postgres_migration_applied", extra={"version": SCHEMA_VERSION})

    # ---- Event deduplication -------------------------------------------
    def claim_event(self, event_id: str, *, ttl_hours: int = 24) -> bool:
        with self.connection() as conn:
            cur = conn.execute(
                "INSERT INTO processed_events(event_id, processed_at) VALUES (%s, %s) ON CONFLICT (event_id) DO NOTHING",
                (event_id, datetime.now(UTC).isoformat()),
            )
            return int(cur.rowcount) == 1

    def clean_expired_events(self, before: datetime) -> int:
        with self.connection() as conn:
            cur = conn.execute("DELETE FROM processed_events WHERE processed_at < %s", (before.isoformat(),))
            return int(cur.rowcount)

    # ---- Sessions -------------------------------------------------------
    def save_session(self, session: Session) -> None:
        with self.connection() as conn:
            conn.execute(
                """INSERT INTO sessions(session_id, channel, chat_id, state, payload,
                                       created_at, updated_at, last_active_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                   ON CONFLICT(channel, chat_id) DO UPDATE SET
                       session_id=EXCLUDED.session_id,
                       state=EXCLUDED.state,
                       payload=EXCLUDED.payload,
                       updated_at=EXCLUDED.updated_at,
                       last_active_at=EXCLUDED.last_active_at""",
                (
                    session.session_id, session.channel.value, session.chat_id, session.state.value,
                    session.model_dump_json(), session.created_at.isoformat(),
                    session.updated_at.isoformat(), session.last_active_at.isoformat(),
                ),
            )

    def load_session(self, channel: str, chat_id: str) -> Session | None:
        with self.connection() as conn:
            row = conn.execute(
                "SELECT payload FROM sessions WHERE channel=%s AND chat_id=%s", (channel, chat_id)
            ).fetchone()
            return Session.model_validate_json(row["payload"]) if row else None

    def clean_idle_sessions(self, before: datetime) -> int:
        with self.connection() as conn:
            cur = conn.execute("DELETE FROM sessions WHERE last_active_at < %s", (before.isoformat(),))
            return int(cur.rowcount)

    # ---- Outbound delivery ---------------------------------------------
    def save_outbound(self, message: OutboundMessage) -> None:
        with self.connection() as conn:
            conn.execute(
                """INSERT INTO outbound_messages(
                       message_id, channel, chat_id, target_id, content, format,
                       status, attempts, error, created_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                   ON CONFLICT(message_id) DO UPDATE SET
                       status=EXCLUDED.status, attempts=EXCLUDED.attempts, error=EXCLUDED.error""",
                (
                    message.message_id, message.channel.value, message.chat_id, message.target_id,
                    message.content, message.format, message.status.value,
                    message.attempts, message.error, message.created_at.isoformat(),
                ),
            )

    def update_delivery_status(self, message_id: str, status: DeliveryStatus, error: str | None = None) -> None:
        with self.connection() as conn:
            conn.execute(
                "UPDATE outbound_messages SET status=%s, error=%s WHERE message_id=%s",
                (status.value, error, message_id),
            )

    # ---- Audit ----------------------------------------------------------
    def append_audit(self, event: str, *, actor: str, detail: str, trace_id: str = "") -> None:
        with self.connection() as conn:
            conn.execute(
                "INSERT INTO audit_log(ts, event, actor, detail, trace_id) VALUES (%s, %s, %s, %s, %s)",
                (datetime.now(UTC).isoformat(), event, actor, detail, trace_id),
            )

    def close(self) -> None:
        self._closed = True
        while True:
            try:
                c = self._pool.get_nowait()
                c.raw.close()
            except Empty:
                break


class PGQueueRepository:
    """PostgreSQL queue repository using ``FOR UPDATE SKIP LOCKED`` leasing.

    Drop-in compatible with ``QueueRepository`` methods consumed by
    ``PersistentWorkerPool`` and ``IngressPipeline``.
    """

    def __init__(self, repo: PostgresRepository) -> None:
        self.repo = repo

    def enqueue(
        self,
        envelope: EventEnvelope,
        *,
        handler: str = "agent",
        max_attempts: int = 4,
        delay_seconds: float = 0.0,
        priority: int | None = None,
        record_dedup: bool = True,
    ) -> bool:
        now = datetime.now(UTC)
        run_at = now + timedelta(seconds=max(0.0, delay_seconds))
        prio = int(envelope.priority if priority is None else priority)
        with self.repo.connection() as conn:
            if record_dedup:
                cur = conn.execute(
                    "INSERT INTO processed_events(event_id, processed_at) VALUES (%s, %s) ON CONFLICT (event_id) DO NOTHING",
                    (envelope.event_id, now.isoformat()),
                )
                if int(cur.rowcount) == 0:
                    return False
            cur2 = conn.execute(
                """INSERT INTO event_queue(
                       event_id, channel, chat_id, priority, payload, handler,
                       status, attempts, max_attempts, next_run_at, trace_id,
                       created_at, updated_at)
                   VALUES (%s, %s, %s, %s, %s, %s, 'pending', 0, %s, %s, %s, %s, %s)
                   ON CONFLICT (event_id) DO NOTHING""",
                (
                    envelope.event_id, envelope.channel.value, envelope.chat_id, prio,
                    envelope.model_dump_json(), handler, max_attempts,
                    run_at.isoformat(), envelope.trace_id, now.isoformat(), now.isoformat(),
                ),
            )
            return int(cur2.rowcount) != 0

    def claim(
        self,
        *,
        worker_id: str,
        batch_size: int = 10,
        lease_seconds: float = 120.0,
        per_chat_serial: bool = True,
    ) -> list[dict[str, Any]]:
        now = datetime.now(UTC)
        now_s = now.isoformat()
        lease_until = (now + timedelta(seconds=lease_seconds)).isoformat()
        serial_filter = """
            AND NOT EXISTS (
                SELECT 1 FROM event_queue p
                WHERE p.status = 'processing'
                  AND p.channel = q.channel AND p.chat_id = q.chat_id
            )
        """ if per_chat_serial else ""
        sql = f"""
            WITH candidates AS (
                SELECT id FROM event_queue q
                WHERE status = 'pending' AND next_run_at <= %s
                {serial_filter}
                ORDER BY priority DESC, id ASC
                LIMIT %s
                FOR UPDATE SKIP LOCKED
            )
            UPDATE event_queue AS t
            SET status = 'processing', attempts = t.attempts + 1,
                lease_until = %s, worker_id = %s, updated_at = %s
            FROM candidates c
            WHERE t.id = c.id
            RETURNING t.*
        """
        with self.repo.connection() as conn:
            rows = conn.execute(sql, (now_s, max(1, int(batch_size)), lease_until, worker_id, now_s)).fetchall()
        return [dict(r) for r in rows]

    def ack(self, queue_id: int) -> None:
        now = datetime.now(UTC).isoformat()
        with self.repo.connection() as conn:
            conn.execute(
                "UPDATE event_queue SET status='done', updated_at=%s, lease_until=NULL WHERE id=%s",
                (now, queue_id),
            )

    def release_to_pending(self, queue_id: int, *, retry_delay_seconds: float = 0.0, error: str = "") -> bool:
        next_run = (datetime.now(UTC) + timedelta(seconds=max(0.0, retry_delay_seconds))).isoformat()
        with self.repo.connection() as conn:
            cur = conn.execute(
                "UPDATE event_queue SET status='pending', next_run_at=%s, lease_until=NULL, last_error=%s, updated_at=%s "
                "WHERE id=%s AND status='processing'",
                (next_run, error[:500], datetime.now(UTC).isoformat(), queue_id),
            )
            return int(cur.rowcount) == 1

    def move_to_dlq(self, queue_id: int, last_error: str) -> bool:
        with self.repo.connection() as conn:
            row = conn.execute(
                "SELECT * FROM event_queue WHERE id=%s AND status='processing' FOR UPDATE", (queue_id,)
            ).fetchone()
            if not row:
                return False
            now_s = datetime.now(UTC).isoformat()
            conn.execute(
                """INSERT INTO dead_letters(event_id, channel, chat_id, handler, payload, last_error, attempts, trace_id, failed_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (row["event_id"], row["channel"], row["chat_id"], row["handler"], row["payload"],
                 last_error[:1000], int(row["attempts"]), row.get("trace_id", ""), now_s),
            )
            # Match QueueRepository semantics: dead items live in dead_letters and are
            # removed from event_queue so DLQ replay can re-enqueue the same event_id.
            conn.execute("DELETE FROM event_queue WHERE id=%s", (queue_id,))
            return True

    def retry_item(self, queue_id: int, *, reset_attempts: bool = True) -> bool:
        now_s = datetime.now(UTC).isoformat()
        with self.repo.connection() as conn:
            if reset_attempts:
                cur = conn.execute(
                    "UPDATE event_queue SET status='pending', attempts=0, next_run_at=%s, lease_until=NULL, "
                    "worker_id=NULL, updated_at=%s WHERE id=%s AND status IN ('dead','done','failed','pending','processing')",
                    (now_s, now_s, queue_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE event_queue SET status='pending', next_run_at=%s, lease_until=NULL, worker_id=NULL, updated_at=%s WHERE id=%s",
                    (now_s, now_s, queue_id),
                )
            return cur.rowcount > 0

    def list_items(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self.repo.connection() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM event_queue WHERE status=%s ORDER BY id DESC LIMIT %s",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM event_queue ORDER BY id DESC LIMIT %s", (limit,)
                ).fetchall()
        return [dict(r) for r in rows]

    def cancel_chat(self, channel: str, chat_id: str) -> int:
        with self.repo.connection() as conn:
            cur = conn.execute(
                "DELETE FROM event_queue WHERE channel=%s AND chat_id=%s AND status='pending'",
                (channel, chat_id),
            )
            return cur.rowcount

    def extend_lease(self, queue_id: int, lease_seconds: float) -> None:
        lease_until = (datetime.now(UTC) + timedelta(seconds=lease_seconds)).isoformat()
        with self.repo.connection() as conn:
            conn.execute(
                "UPDATE event_queue SET lease_until=%s, updated_at=%s WHERE id=%s",
                (lease_until, datetime.now(UTC).isoformat(), queue_id),
            )

    def recover_expired_leases(self) -> int:
        now_s = datetime.now(UTC).isoformat()
        with self.repo.connection() as conn:
            cur = conn.execute(
                "UPDATE event_queue SET status='pending', lease_until=NULL, worker_id=NULL, updated_at=%s "
                "WHERE status='processing' AND lease_until IS NOT NULL AND lease_until < %s",
                (now_s, now_s),
            )
            return int(cur.rowcount)

    def cleanup_done(self, before: datetime) -> int:
        with self.repo.connection() as conn:
            cur = conn.execute(
                "DELETE FROM event_queue WHERE status='done' AND updated_at < %s",
                (before.isoformat(),),
            )
            return int(cur.rowcount)

    def stats(self) -> dict[str, int]:
        out = {"pending": 0, "processing": 0, "done": 0, "failed": 0, "dead": 0}
        with self.repo.connection() as conn:
            for r in conn.execute("SELECT status, COUNT(*) AS n FROM event_queue GROUP BY status").fetchall():
                out[r["status"]] = int(r["n"])
        return out
