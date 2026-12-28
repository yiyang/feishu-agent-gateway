"""SQLite repository with WAL, connection pooling and JSON-serialized aggregates."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from queue import Empty, Queue

from im_gateway.domain.enums import DeliveryStatus
from im_gateway.domain.events import OutboundMessage
from im_gateway.domain.sessions import Session
from im_gateway.observability.logging import get_logger
from im_gateway.storage.base import Repository
from im_gateway.storage.migrations import MIGRATIONS, SCHEMA_VERSION

logger = get_logger("storage.sqlite")


class SQLiteRepository(Repository):
    def __init__(self, db_path: str | Path, *, pool_size: int = 5) -> None:
        self.db_path = str(db_path)
        self.pool_size = pool_size
        self._pool: Queue[sqlite3.Connection] = Queue(maxsize=pool_size)
        self._lock = threading.Lock()
        self._closed = False
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        for _ in range(pool_size):
            self._pool.put(self._make_connection())
        self.migrate()

    def _make_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def _acquire(self) -> sqlite3.Connection:
        if self._closed:
            raise RuntimeError("repository is closed")
        try:
            return self._pool.get_nowait()
        except Empty:
            return self._make_connection()

    def _release(self, conn: sqlite3.Connection) -> None:
        if self._closed:
            conn.close()
            return
        conn.rollback()  # ensure no dangling transaction
        try:
            self._pool.put_nowait(conn)
        except Exception:  # queue full
            conn.close()

    from contextlib import contextmanager as _cm

    @_cm
    def connection(self):
        """Yield a pooled connection with commit-on-success / rollback-on-error."""
        conn = self._acquire()
        try:
            with conn:
                yield conn
        finally:
            self._release(conn)

    def migrate(self) -> None:
        conn = self._acquire()
        try:
            with conn:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
                )
                current = conn.execute(
                    "SELECT value FROM schema_meta WHERE key='version'"
                ).fetchone()
                version = int(current["value"]) if current else 0
                for v in range(version + 1, SCHEMA_VERSION + 1):
                    for stmt in MIGRATIONS[v]:
                        conn.execute(stmt)
                    conn.execute(
                        "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('version', ?)",
                        (str(v),),
                    )
                    logger.info("migration_applied", extra={"version": v})
        finally:
            self._release(conn)

    # ---- Event deduplication -------------------------------------------
    def claim_event(self, event_id: str, *, ttl_hours: int = 24) -> bool:
        conn = self._acquire()
        try:
            with conn:
                row = conn.execute(
                    "SELECT 1 FROM processed_events WHERE event_id=?", (event_id,)
                ).fetchone()
                if row:
                    return False
                conn.execute(
                    "INSERT INTO processed_events(event_id, processed_at) VALUES (?, ?)",
                    (event_id, datetime.now(UTC).isoformat()),
                )
                return True
        finally:
            self._release(conn)

    def clean_expired_events(self, before: datetime) -> int:
        conn = self._acquire()
        try:
            with conn:
                cur = conn.execute(
                    "DELETE FROM processed_events WHERE processed_at < ?",
                    (before.isoformat(),),
                )
                return cur.rowcount
        finally:
            self._release(conn)

    # ---- Sessions -------------------------------------------------------
    def save_session(self, session: Session) -> None:
        conn = self._acquire()
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO sessions(session_id, channel, chat_id, state, payload,
                                         created_at, updated_at, last_active_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(channel, chat_id) DO UPDATE SET
                        session_id=excluded.session_id,
                        state=excluded.state,
                        payload=excluded.payload,
                        updated_at=excluded.updated_at,
                        last_active_at=excluded.last_active_at
                    """,
                    (
                        session.session_id,
                        session.channel.value,
                        session.chat_id,
                        session.state.value,
                        session.model_dump_json(),
                        session.created_at.isoformat(),
                        session.updated_at.isoformat(),
                        session.last_active_at.isoformat(),
                    ),
                )
        finally:
            self._release(conn)

    def load_session(self, channel: str, chat_id: str) -> Session | None:
        conn = self._acquire()
        try:
            row = conn.execute(
                "SELECT payload FROM sessions WHERE channel=? AND chat_id=?",
                (channel, chat_id),
            ).fetchone()
            return Session.model_validate_json(row["payload"]) if row else None
        finally:
            self._release(conn)

    def clean_idle_sessions(self, before: datetime) -> int:
        conn = self._acquire()
        try:
            with conn:
                cur = conn.execute(
                    "DELETE FROM sessions WHERE last_active_at < ?", (before.isoformat(),)
                )
                return cur.rowcount
        finally:
            self._release(conn)

    # ---- Outbound delivery ---------------------------------------------
    def save_outbound(self, message: OutboundMessage) -> None:
        conn = self._acquire()
        try:
            with conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO outbound_messages(
                        message_id, channel, chat_id, target_id, content, format,
                        status, attempts, error, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        message.message_id,
                        message.channel.value,
                        message.chat_id,
                        message.target_id,
                        message.content,
                        message.format,
                        message.status.value,
                        message.attempts,
                        message.error,
                        message.created_at.isoformat(),
                    ),
                )
        finally:
            self._release(conn)

    def update_delivery_status(
        self, message_id: str, status: DeliveryStatus, error: str | None = None
    ) -> None:
        conn = self._acquire()
        try:
            with conn:
                conn.execute(
                    "UPDATE outbound_messages SET status=?, error=? WHERE message_id=?",
                    (status.value, error, message_id),
                )
        finally:
            self._release(conn)

    # ---- Audit ----------------------------------------------------------
    def append_audit(self, event: str, *, actor: str, detail: str, trace_id: str = "") -> None:
        conn = self._acquire()
        try:
            with conn:
                conn.execute(
                    "INSERT INTO audit_log(ts, event, actor, detail, trace_id) VALUES (?, ?, ?, ?, ?)",
                    (datetime.now(UTC).isoformat(), event, actor, detail, trace_id),
                )
        finally:
            self._release(conn)

    def close(self) -> None:
        self._closed = True
        while True:
            try:
                conn = self._pool.get_nowait()
                conn.close()
            except Empty:
                break
