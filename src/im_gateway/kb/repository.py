"""Dual-backend (SQLite / PostgreSQL) persistence for Knowledge Base & RAG.

Uses ``?``-style placeholders exclusively: ``PostgresRepository`` connections run
``translate_pg_sql`` via the dialect bridge (advisory xact lock for
``BEGIN IMMEDIATE``, ``?`` → ``%s``, ``INSERT OR IGNORE`` → ``ON CONFLICT DO NOTHING``),
so one repository implementation serves both backends identically.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any, Iterable

VALID_VISIBILITY = frozenset({"private", "public", "scoped"})


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _json_loads(raw: Any, default: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    try:
        val = json.loads(raw or "")
        return val if val is not None else default
    except (ValueError, TypeError):
        return default


def _decode_collection(row: Any) -> dict[str, Any] | None:
    if row is None:
        return None
    d = dict(row)
    d["enabled"] = int(d.get("enabled") or 0)
    d["acl"] = _json_loads(d.pop("acl_json", "{}"), {})
    return d


def _decode_doc(row: Any) -> dict[str, Any] | None:
    if row is None:
        return None
    d = dict(row)
    d["tags"] = _json_loads(d.pop("tags_json", "[]"), [])
    return d


def _decode_chunk(row: Any) -> dict[str, Any]:
    d = dict(row)
    d["metadata"] = _json_loads(d.pop("metadata_json", "{}"), {})
    return d


def parse_acl(acl: dict[str, Any] | None) -> dict[str, list[str]]:
    acl = acl or {}
    out: dict[str, list[str]] = {}
    for key in ("chat_ids", "sender_ids", "roles", "editors", "editor_roles"):
        vals = acl.get(key) or []
        if isinstance(vals, str):
            vals = [v.strip() for v in vals.split(",") if v.strip()]
        out[key] = [str(v).strip() for v in vals if str(v).strip()][:500]
    return out


class KnowledgeRepository:
    """Typed repository for knowledge collections, documents, chunks and citations."""

    def __init__(self, repo: Any) -> None:
        self.repo = repo

    # ---- Collections ---------------------------------------------------------

    def create_collection(
        self,
        *,
        name: str,
        title: str = "",
        description: str = "",
        visibility: str = "private",
        owner_id: str = "",
        acl: dict[str, Any] | None = None,
        chunk_chars: int = 700,
        chunk_overlap: int = 100,
        enabled: bool = True,
    ) -> dict[str, Any]:
        name_norm = (name or "").strip()
        if not name_norm or len(name_norm) > 80:
            raise ValueError("知识库名称必填且长度不能超过 80 字符")
        if any(ch.isspace() for ch in name_norm):
            raise ValueError("知识库名称不能包含空格（建议使用英文短横线命名，如 product-docs）")
        if visibility not in VALID_VISIBILITY:
            raise ValueError(f"visibility 必须是 {sorted(VALID_VISIBILITY)} 之一")
        if chunk_chars < 50 or chunk_overlap < 0 or chunk_overlap >= chunk_chars:
            raise ValueError("分块参数不合法：chunk_chars >= 50 且 0 <= chunk_overlap < chunk_chars")
        cid = uuid.uuid4().hex
        now = _now()
        with self.repo.connection() as conn:
            exists = conn.execute("SELECT 1 FROM kb_collections WHERE name=?", (name_norm,)).fetchone()
            if exists:
                raise ValueError(f"知识库名称已存在：{name_norm}")
            conn.execute(
                "INSERT INTO kb_collections(collection_id, name, title, description, visibility, owner_id, acl_json, chunk_chars, chunk_overlap, enabled, doc_count, chunk_count, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?)",
                (
                    cid, name_norm, (title or name_norm)[:120], (description or "")[:2000],
                    visibility, owner_id, json.dumps(parse_acl(acl), ensure_ascii=False),
                    int(chunk_chars), int(chunk_overlap), 1 if enabled else 0, now, now,
                ),
            )
        return self.get_collection(cid)  # type: ignore[return-value]

    def get_collection(self, collection_ref: str) -> dict[str, Any] | None:
        ref = (collection_ref or "").strip()
        if not ref:
            return None
        with self.repo.connection() as conn:
            row = conn.execute("SELECT * FROM kb_collections WHERE collection_id=? OR name=?", (ref, ref)).fetchone()
            if row:
                return _decode_collection(row)
            if len(ref) >= 4:
                rows = conn.execute(
                    "SELECT * FROM kb_collections WHERE substr(collection_id, 1, ?)=? LIMIT 3",
                    (len(ref), ref),
                ).fetchall()
                if len(rows) == 1:
                    return _decode_collection(rows[0])
        return None

    def list_collections(
        self,
        *,
        owner_id: str | None = None,
        enabled_only: bool = False,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(1000, int(limit)))
        sql = "SELECT * FROM kb_collections WHERE 1=1"
        params: list[Any] = []
        if owner_id is not None:
            sql += " AND owner_id=?"
            params.append(owner_id)
        if enabled_only:
            sql += " AND enabled=1"
        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        with self.repo.connection() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = _decode_collection(r)
            if d is not None:
                out.append(d)
        return out

    def update_collection(self, collection_ref: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        cur = self.get_collection(collection_ref)
        if cur is None:
            return None
        allowed = {"title", "description", "visibility", "acl", "chunk_chars", "chunk_overlap", "enabled"}
        updates: dict[str, Any] = {k: v for k, v in (patch or {}).items() if k in allowed}
        if not updates:
            return cur
        if "visibility" in updates and updates["visibility"] not in VALID_VISIBILITY:
            raise ValueError("非法 visibility")
        if "acl" in updates:
            updates["acl_json"] = json.dumps(parse_acl(updates.pop("acl")), ensure_ascii=False)
        if "enabled" in updates:
            updates["enabled"] = 1 if updates["enabled"] else 0
        cc = int(updates.get("chunk_chars", cur["chunk_chars"]))
        co = int(updates.get("chunk_overlap", cur["chunk_overlap"]))
        if cc < 50 or co < 0 or co >= cc:
            raise ValueError("分块参数不合法")
        sets = ", ".join(f"{k}=?" for k in updates) + ", updated_at=?"
        params = list(updates.values()) + [_now(), cur["collection_id"]]
        with self.repo.connection() as conn:
            conn.execute(f"UPDATE kb_collections SET {sets} WHERE collection_id=?", tuple(params))
        return self.get_collection(cur["collection_id"])

    def delete_collection(self, collection_ref: str) -> bool:
        cur = self.get_collection(collection_ref)
        if cur is None:
            return False
        cid = cur["collection_id"]
        with self.repo.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM kb_citations WHERE collection_id=?", (cid,))
            conn.execute("DELETE FROM kb_chunks WHERE collection_id=?", (cid,))
            conn.execute("DELETE FROM kb_documents WHERE collection_id=?", (cid,))
            cur_del = conn.execute("DELETE FROM kb_collections WHERE collection_id=?", (cid,))
            return cur_del.rowcount == 1

    def refresh_counts(self, collection_id: str) -> None:
        now = _now()
        with self.repo.connection() as conn:
            doc_n = conn.execute(
                "SELECT COUNT(*) AS n FROM kb_documents WHERE collection_id=? AND status='ready'",
                (collection_id,),
            ).fetchone()["n"]
            chunk_n = conn.execute(
                "SELECT COUNT(*) AS n FROM kb_chunks WHERE collection_id=?",
                (collection_id,),
            ).fetchone()["n"]
            conn.execute(
                "UPDATE kb_collections SET doc_count=?, chunk_count=?, updated_at=? WHERE collection_id=?",
                (int(doc_n), int(chunk_n), now, collection_id),
            )

    # ---- ACL checks -----------------------------------------------------------

    @staticmethod
    def can_read(
        col: dict[str, Any], *, sender_id: str = "", chat_id: str = "", roles: Iterable[str] = ()
    ) -> bool:
        if not col or not int(col.get("enabled", 1)):
            return False
        vis = col.get("visibility", "private")
        if vis == "public":
            return True
        owner = col.get("owner_id") or ""
        if sender_id and owner and sender_id == owner:
            return True
        if vis == "scoped":
            acl = parse_acl(col.get("acl"))
            if sender_id and sender_id in acl["sender_ids"]:
                return True
            if chat_id and chat_id in acl["chat_ids"]:
                return True
            rset = set(roles)
            if rset and rset.intersection(acl["roles"]):
                return True
        return False

    @staticmethod
    def can_write(
        col: dict[str, Any], *, sender_id: str = "", roles: Iterable[str] = (), is_admin: bool = False
    ) -> bool:
        if not col:
            return False
        if is_admin:
            return True
        owner = col.get("owner_id") or ""
        if sender_id and owner and sender_id == owner:
            return True
        acl = parse_acl(col.get("acl"))
        if sender_id and sender_id in acl["editors"]:
            return True
        rset = set(roles)
        return bool(rset and rset.intersection(acl["editor_roles"]))

    def accessible_collections(
        self, *, sender_id: str = "", chat_id: str = "", roles: Iterable[str] = (), include_disabled: bool = False
    ) -> list[dict[str, Any]]:
        cols = self.list_collections(enabled_only=not include_disabled, limit=500)
        return [c for c in cols if self.can_read(c, sender_id=sender_id, chat_id=chat_id, roles=roles)]

    # ---- Documents ---------------------------------------------------------------

    def get_document(self, doc_ref: str) -> dict[str, Any] | None:
        ref = (doc_ref or "").strip()
        if not ref:
            return None
        with self.repo.connection() as conn:
            row = conn.execute("SELECT * FROM kb_documents WHERE doc_id=?", (ref,)).fetchone()
            if row:
                return _decode_doc(row)
            if len(ref) >= 6:
                rows = conn.execute(
                    "SELECT * FROM kb_documents WHERE substr(doc_id, 1, ?)=? LIMIT 3",
                    (len(ref), ref),
                ).fetchall()
                if len(rows) == 1:
                    return _decode_doc(rows[0])
        return None

    def find_doc_by_source(self, collection_id: str, source_ref: str) -> dict[str, Any] | None:
        with self.repo.connection() as conn:
            row = conn.execute(
                "SELECT * FROM kb_documents WHERE collection_id=? AND source_ref=?",
                (collection_id, source_ref),
            ).fetchone()
        return _decode_doc(row)

    def list_documents(
        self,
        *,
        collection_id: str | None = None,
        status: str | None = None,
        search: str = "",
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        where = ["1=1"]
        params: list[Any] = []
        if collection_id:
            where.append("collection_id=?")
            params.append(collection_id)
        if status:
            where.append("status=?")
            params.append(status)
        if search.strip():
            where.append("LOWER(title) LIKE ?")
            params.append(f"%{search.strip().lower()}%")
        wsql = " AND ".join(where)
        lim = max(1, min(500, int(limit)))
        off = max(0, int(offset))
        with self.repo.connection() as conn:
            total = int(conn.execute(f"SELECT COUNT(*) AS n FROM kb_documents WHERE {wsql}", tuple(params)).fetchone()["n"])
            rows = conn.execute(
                f"SELECT * FROM kb_documents WHERE {wsql} ORDER BY updated_at DESC LIMIT ? OFFSET ?",
                tuple(params + [lim, off]),
            ).fetchall()
        return {"total": total, "items": [_decode_doc(r) for r in rows]}

    def save_document_and_chunks(
        self,
        *,
        collection: dict[str, Any],
        doc_id: str | None,
        source_ref: str,
        title: str,
        mime: str,
        kind: str,
        content_sha256: str,
        size_chars: int,
        tags: list[str],
        created_by: str,
        chunks: list[dict[str, Any]],
        status: str = "ready",
        error: str = "",
    ) -> tuple[dict[str, Any], str]:
        """Atomically upsert a document and replace its chunks.

        Returns ``(doc_row, action)`` where action is ``created`` / ``updated`` /
        ``unchanged``. ``unchanged`` skips chunk rewrite when content hash matches
        and document was already ready.
        """
        cid = collection["collection_id"]
        now = _now()
        with self.repo.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = None
            if doc_id:
                r = conn.execute("SELECT * FROM kb_documents WHERE doc_id=?", (doc_id,)).fetchone()
                existing = _decode_doc(r)
            if existing is None and source_ref:
                r = conn.execute(
                    "SELECT * FROM kb_documents WHERE collection_id=? AND source_ref=?",
                    (cid, source_ref),
                ).fetchone()
                existing = _decode_doc(r)

            if (
                existing is not None
                and existing["content_sha256"] == content_sha256
                and existing["status"] == "ready"
                and int(existing["chunk_count"]) == len(chunks)
            ):
                return existing, "unchanged"

            final_doc_id = existing["doc_id"] if existing is not None else (doc_id or uuid.uuid4().hex)
            src_ref = source_ref or f"doc-{final_doc_id[:12]}"
            action = "updated" if existing is not None else "created"
            tags_json = json.dumps(list(tags or [])[:20], ensure_ascii=False)
            err = (error or "")[:1000]

            # Chunk IDs are deterministic per (doc, index, content) for idempotent replay
            chunk_rows: list[tuple[Any, ...]] = []
            for i, ch in enumerate(chunks):
                import hashlib

                ch_text = str(ch["text"])
                ch_sha = hashlib.sha256(ch_text.encode("utf-8")).hexdigest()
                ch_id = ch.get("chunk_id") or hashlib.sha256(
                    f"{final_doc_id}:{i}:{ch_sha}".encode("utf-8")
                ).hexdigest()[:40]
                chunk_rows.append((
                    ch_id, final_doc_id, cid, int(ch["chunk_index"]), str(ch.get("heading") or ""),
                    ch_text, str(ch.get("keywords") or ""), int(ch.get("start_char") or 0),
                    int(ch.get("end_char") or 0), int(ch.get("token_estimate") or 0),
                    ch_sha, str(ch.get("embedding") or "[]"),
                    json.dumps(ch.get("metadata") or {}, ensure_ascii=False), now,
                ))

            if existing is None:
                conn.execute(
                    "INSERT INTO kb_documents(doc_id, collection_id, source_ref, title, mime, kind, content_sha256, size_chars, chunk_count, status, error, tags_json, created_by, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        final_doc_id, cid, src_ref, title[:200], mime[:120], kind[:40], content_sha256,
                        int(size_chars), len(chunks), status, err, tags_json, created_by, now, now,
                    ),
                )
            else:
                conn.execute(
                    "UPDATE kb_documents SET title=?, mime=?, kind=?, content_sha256=?, size_chars=?, chunk_count=?, status=?, error=?, tags_json=?, updated_at=? WHERE doc_id=?",
                    (
                        title[:200], mime[:120], kind[:40], content_sha256, int(size_chars),
                        len(chunks), status, err, tags_json, now, final_doc_id,
                    ),
                )

            conn.execute("DELETE FROM kb_chunks WHERE doc_id=?", (final_doc_id,))
            for row in chunk_rows:
                conn.execute(
                    "INSERT INTO kb_chunks(chunk_id, doc_id, collection_id, chunk_index, heading, text, keywords, start_char, end_char, token_estimate, content_sha256, embedding, metadata_json, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    row,
                )
        self.refresh_counts(cid)
        doc_row = self.get_document(final_doc_id)
        assert doc_row is not None
        return doc_row, action

    def set_document_status(self, doc_ref: str, status: str) -> bool:
        if status not in ("ready", "disabled", "failed"):
            raise ValueError("非法文档状态")
        doc = self.get_document(doc_ref)
        if doc is None:
            return False
        with self.repo.connection() as conn:
            conn.execute(
                "UPDATE kb_documents SET status=?, updated_at=? WHERE doc_id=?",
                (status, _now(), doc["doc_id"]),
            )
        return True

    def delete_document(self, doc_ref: str) -> bool:
        doc = self.get_document(doc_ref)
        if doc is None:
            return False
        cid = doc["collection_id"]
        with self.repo.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM kb_citations WHERE doc_id=?", (doc["doc_id"],))
            conn.execute("DELETE FROM kb_chunks WHERE doc_id=?", (doc["doc_id"],))
            cur = conn.execute("DELETE FROM kb_documents WHERE doc_id=?", (doc["doc_id"],))
            ok = cur.rowcount == 1
        self.refresh_counts(cid)
        return ok

    def doc_title_map(self, doc_ids: list[str]) -> dict[str, str]:
        ids = list(dict.fromkeys(d for d in doc_ids if d))[:5000]
        if not ids:
            return {}
        out: dict[str, str] = {}
        with self.repo.connection() as conn:
            for i in range(0, len(ids), 500):
                batch = ids[i : i + 500]
                ph = ",".join("?" for _ in batch)
                rows = conn.execute(
                    f"SELECT doc_id, title FROM kb_documents WHERE doc_id IN ({ph})",
                    tuple(batch),
                ).fetchall()
                for r in rows:
                    out[str(r["doc_id"])] = str(r["title"])
        return out

    def list_document_chunks(self, doc_ref: str, *, limit: int = 500) -> list[dict[str, Any]]:
        doc = self.get_document(doc_ref)
        if doc is None:
            return []
        with self.repo.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM kb_chunks WHERE doc_id=? ORDER BY chunk_index ASC LIMIT ?",
                (doc["doc_id"], max(1, min(5000, int(limit)))),
            ).fetchall()
        return [_decode_chunk(r) for r in rows]

    # ---- Candidate chunk retrieval -------------------------------------------------

    def fetch_candidate_chunks(
        self,
        collection_ids: list[str],
        terms: list[str],
        *,
        max_candidates: int = 4000,
        min_doc_status: str = "ready",
    ) -> list[dict[str, Any]]:
        """Fetch ACL-filtered chunks for in-process BM25 + vector ranking.

        SQL pre-filters by accessible collection_ids and top search terms via
        ``LOWER(keywords) LIKE ?`` (case-insensitive on both SQLite & PG); when no
        terms are extracted it falls back to bounded recent chunks per collection.
        """
        if not collection_ids:
            return []
        distinct_terms = sorted({t.lower() for t in terms if t and t.strip()}, key=lambda s: (-len(s), s))[:16]
        rows_out: list[Any] = []
        per_col_cap = max(250, int(max_candidates) // max(1, len(collection_ids)))
        base_sql = (
            "SELECT * FROM kb_chunks WHERE collection_id=? "
            "AND doc_id IN (SELECT doc_id FROM kb_documents WHERE status=? AND collection_id=?)"
        )
        with self.repo.connection() as conn:
            for cid in collection_ids:
                # 1. Keyword-matched chunks (bounded)
                if distinct_terms:
                    or_parts = " OR ".join("keywords LIKE ?" for _ in distinct_terms)
                    q_match = base_sql + f" AND ({or_parts}) ORDER BY created_at DESC LIMIT ?"
                    params: list[Any] = [cid, min_doc_status, cid] + [f"%{t}%" for t in distinct_terms] + [per_col_cap]
                    rows_out.extend(conn.execute(q_match, tuple(params)).fetchall())
                # 2. Bounded recency pool guarantees vector/BM25 recall for unindexed or 1-char terms
                q_recent = base_sql + " ORDER BY created_at DESC LIMIT ?"
                rows_out.extend(conn.execute(q_recent, (cid, min_doc_status, cid, per_col_cap // 2)).fetchall())

        # Deduplicate by chunk_id (defensive)
        seen: set[str] = set()
        dedup: list[dict[str, Any]] = []
        for r in rows_out:
            d = _decode_chunk(r)
            if d["chunk_id"] not in seen:
                seen.add(d["chunk_id"])
                dedup.append(d)
        return dedup[:max_candidates]

    # ---- Citations & feedback ---------------------------------------------------------

    def record_citations(self, rows: list[dict[str, Any]]) -> int:
        if not rows:
            return 0
        now = _now()
        n = 0
        with self.repo.connection() as conn:
            for r in rows:
                cur = conn.execute(
                    "INSERT OR IGNORE INTO kb_citations(citation_id, event_id, chat_id, sender_id, collection_id, doc_id, chunk_id, label, score, feedback, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?)",
                    (
                        r.get("citation_id") or uuid.uuid4().hex,
                        r.get("event_id", ""), r.get("chat_id", ""), r.get("sender_id", ""),
                        r["collection_id"], r["doc_id"], r["chunk_id"],
                        r.get("label", ""), float(r.get("score", 0.0)), now,
                    ),
                )
                if cur.rowcount:
                    n += 1
        return n

    def list_citations(
        self, *, doc_id: str | None = None, chat_id: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        where = ["1=1"]
        params: list[Any] = []
        if doc_id:
            where.append("doc_id=?")
            params.append(doc_id)
        if chat_id:
            where.append("chat_id=?")
            params.append(chat_id)
        params.append(max(1, min(500, int(limit))))
        with self.repo.connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM kb_citations WHERE {' AND '.join(where)} ORDER BY created_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [dict(r) for r in rows]

    def set_citation_feedback(self, citation_ref: str, feedback: str) -> bool:
        if feedback not in ("", "helpful", "wrong"):
            raise ValueError("feedback 必须是 helpful / wrong / 空字符串")
        with self.repo.connection() as conn:
            cur = conn.execute(
                "UPDATE kb_citations SET feedback=? WHERE citation_id=? OR substr(citation_id, 1, ?)=?",
                (feedback, citation_ref, len(citation_ref), citation_ref),
            )
            return cur.rowcount == 1
