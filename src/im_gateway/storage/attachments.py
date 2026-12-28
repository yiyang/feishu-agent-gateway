"""Typed repository for inbound attachment metadata (SQLite + PostgreSQL)."""

from __future__ import annotations

import json
from typing import Any

from im_gateway.storage.query import F, OrderSpec, builder_for

_COLUMNS = [
    "attachment_id", "event_id", "message_id", "channel", "chat_id", "sender_id",
    "file_name", "mime", "kind", "size_bytes", "sha256", "storage_path",
    "extracted_path", "char_count", "status", "error", "metadata_json", "created_at",
]


def _decode_row(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    out = dict(row)
    raw_meta = out.pop("metadata_json", "{}") or "{}"
    try:
        out["metadata"] = json.loads(raw_meta) if isinstance(raw_meta, str) else dict(raw_meta)
    except (ValueError, TypeError):
        out["metadata"] = {}
    return out


class AttachmentRepository:
    """Stores attachment metadata, hashes, storage pointers and status."""

    def __init__(self, repo: Any, *, postgres: bool = False) -> None:
        self.repo = repo
        self.postgres = postgres

    def record_batch(self, rows: list[dict[str, Any]]) -> int:
        if not rows:
            return 0
        written = 0
        with self.repo.connection() as conn:
            for r in rows:
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO message_attachments(
                        attachment_id, event_id, message_id, channel, chat_id, sender_id,
                        file_name, mime, kind, size_bytes, sha256, storage_path,
                        extracted_path, char_count, status, error, metadata_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        r.get("attachment_id", ""), r.get("event_id", ""), r.get("message_id", ""),
                        r.get("channel", ""), r.get("chat_id", ""), r.get("sender_id", ""),
                        r.get("file_name", ""), r.get("mime", ""), r.get("kind", "file"),
                        int(r.get("size_bytes", 0) or 0), r.get("sha256", ""), r.get("storage_path", ""),
                        r.get("extracted_path", ""), int(r.get("char_count", 0) or 0), r.get("status", "ok"),
                        r.get("error", ""), r.get("metadata_json", "{}"), r.get("created_at", ""),
                    ),
                )
                if int(cur.rowcount) == 1:
                    written += 1
        return written

    def get(self, attachment_ref: str) -> dict[str, Any] | None:
        """Lookup by exact attachment_id or unique hex prefix (>= 4 chars)."""
        ref = (attachment_ref or "").strip()
        if not ref:
            return None
        with self.repo.connection() as conn:
            row = conn.execute(
                f"SELECT {', '.join(_COLUMNS)} FROM message_attachments WHERE attachment_id=?",
                (ref,),
            ).fetchone()
            if row is not None:
                return _decode_row(dict(row))
            if len(ref) < 4:
                return None
            rows = conn.execute(
                f"SELECT {', '.join(_COLUMNS)} FROM message_attachments "
                "WHERE substr(attachment_id, 1, ?) = ? ORDER BY created_at DESC LIMIT 2",
                (len(ref), ref),
            ).fetchall()
        if len(rows) == 1:
            return _decode_row(dict(rows[0]))
        return None

    def list(
        self,
        *,
        channel: str | None = None,
        chat_id: str | None = None,
        sender_id: str | None = None,
        event_id: str | None = None,
        kind: str | None = None,
        status: str | None = None,
        search: str = "",
        limit: int = 50,
        offset: int = 0,
        cap_limit: int | None = None,
    ) -> dict[str, Any]:
        qb = builder_for("message_attachments", postgres=self.postgres)
        for col, val in (
            ("channel", channel), ("chat_id", chat_id), ("sender_id", sender_id),
            ("event_id", event_id), ("kind", kind), ("status", status),
        ):
            if val:
                qb.where(F(col) == val)
        if search:
            qb.where(F("file_name").contains(search))
        qb.select(*_COLUMNS)
        qb.order_by(OrderSpec("created_at", True))

        eff_limit = min(max(1, int(limit)), 200)
        eff_offset = max(0, int(offset))
        if cap_limit is not None:
            qb.limit(cap_limit).offset(0)
        else:
            qb.limit(eff_limit).offset(eff_offset)
        with self.repo.connection() as conn:
            page = qb.execute_page(conn)
        items = []
        for r in page.items:
            d = _decode_row(r) or {}
            items.append(d)
        data = page.to_dict()
        data["items"] = items
        return data
