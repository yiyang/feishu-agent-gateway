"""SQL dialect bridge enabling SQLite-flavored typed repositories on PostgreSQL.

The typed repositories in ``storage/repositories.py`` and platform stores
(``security/approval.py``, ``gateway/cron.py``, ``security/compliance.py``) are
written against SQLite idioms (``?`` bind parameters, ``BEGIN IMMEDIATE``
write serialization, ``INSERT OR IGNORE`` / ``INSERT OR REPLACE``, ``instr``).

``PostgresRepository`` routes all SQL executed through ``connection()`` via
:func:`translate_pg_sql`, producing psycopg 3 compatible ``pyformat`` SQL:
  * ``BEGIN IMMEDIATE`` -> transaction-scoped PostgreSQL advisory lock, which
    preserves SQLite's single-writer serialization for read-modify-write
    transactions (audit hash chain, queue leasing, erasure) and is automatically
    released on the surrounding context manager's COMMIT/ROLLBACK.
  * ``INSERT OR IGNORE`` -> ``INSERT ... ON CONFLICT DO NOTHING``.
  * ``INSERT OR REPLACE`` -> ``INSERT ... ON CONFLICT (<pk>) DO UPDATE SET ...``
    using the verified SQLite/PG primary-key map below.
  * ``instr(a, b)`` -> PostgreSQL ``strpos(a, b)``.
  * ``?`` -> ``%s`` outside literals/comments, with literal ``%`` escaped as ``%%``
    everywhere else so psycopg's client-side parameter interpolation never trips
    on SQL LIKE wildcards or modulo expressions. SQL already written for
    PostgreSQL (using ``%s`` and no ``?``) passes through unchanged.

SQLite-only ``PRAGMA`` statements and bare ``COMMIT``/``ROLLBACK`` are turned into
safe no-ops (transaction boundaries are owned by ``PostgresRepository.connection``).
"""

from __future__ import annotations

import re
from typing import Any

# Fixed advisory-lock key ("im_gw_w" namespace) shared by all explicit BEGIN IMMEDIATE blocks.
PG_WRITE_LOCK_KEY = 1298025543
PG_WRITE_LOCK_SQL = f"SELECT pg_advisory_xact_lock({PG_WRITE_LOCK_KEY}) AS locked"

# Primary key column sets verified identical between SQLite migrations v1..v4 and PG_DDL.
TABLE_PK_COLUMNS: dict[str, list[str]] = {
    "alerts": ["id"],
    "approval_requests": ["request_id"],
    "audit_entries": ["seq"],
    "audit_log": ["id"],
    "cron_job_runs": ["run_id"],
    "cron_jobs": ["job_id"],
    "dead_letters": ["id"],
    "kb_chunks": ["chunk_id"],
    "kb_citations": ["citation_id"],
    "kb_collections": ["collection_id"],
    "kb_documents": ["doc_id"],
    "erasure_requests": ["request_id"],
    "event_queue": ["id"],
    "memories": ["id"],
    "message_archive": ["row_id"],
    "message_attachments": ["attachment_id"],
    "outbound_messages": ["message_id"],
    "plugin_states": ["name"],
    "processed_events": ["event_id"],
    "rbac_assignments": ["subject_id", "role_name", "resource_scope"],
    "rbac_roles": ["name"],
    "reminders": ["id"],
    "replay_jobs": ["job_id"],
    "retention_policies": ["policy_name"],
    "schema_meta": ["key"],
    "sessions": ["session_id"],
    "traces": ["trace_id", "span_id"],
    "usage_ledger": ["id"],
}

_RE_OR_IGNORE = re.compile(r"\bINSERT\s+OR\s+IGNORE\s+INTO\b", re.I)
_RE_OR_REPLACE = re.compile(r"\bINSERT\s+OR\s+REPLACE\s+INTO\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", re.I)
_RE_INSTR = re.compile(r"\binstr\s*\(", re.I)


def qmark_to_pyformat(sql: str) -> str:
    """Convert ``?`` placeholders to ``%s`` and escape literal ``%`` safely.

    ``?`` inside string literals, quoted identifiers, or comments is preserved.
    Literal ``%`` (including inside ``LIKE 'foo%'`` literals) becomes ``%%`` so
    psycopg's pyformat formatter treats it as a literal percent sign.
    """
    out: list[str] = []
    i, n = 0, len(sql)
    state = "normal"  # normal | sq | dq | lc | bc
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        if state == "normal":
            if ch == "'":
                state = "sq"
                out.append(ch)
            elif ch == '"':
                state = "dq"
                out.append(ch)
            elif ch == "-" and nxt == "-":
                state = "lc"
                out.append("--")
                i += 2
                continue
            elif ch == "/" and nxt == "*":
                state = "bc"
                out.append("/*")
                i += 2
                continue
            elif ch == "?":
                out.append("%s")
            elif ch == "%":
                out.append("%%")
            else:
                out.append(ch)
        elif state == "sq":
            if ch == "%":
                out.append("%%")
            else:
                out.append(ch)
            if ch == "'":
                if nxt == "'":  # escaped quote '' stays in string literal
                    out.append("'")
                    i += 2
                    continue
                state = "normal"
        elif state == "dq":
            out.append(ch)
            if ch == '"':
                if nxt == '"':
                    out.append('"')
                    i += 2
                    continue
                state = "normal"
        elif state == "lc":
            out.append("%%" if ch == "%" else ch)
            if ch == "\n":
                state = "normal"
        elif state == "bc":
            out.append("%%" if ch == "%" else ch)
            if ch == "*" and nxt == "/":
                out.append("/")
                i += 2
                state = "normal"
                continue
        i += 1
    return "".join(out)


def _find_matching_paren(s: str, open_idx: int) -> int:
    depth = 0
    for i in range(open_idx, len(s)):
        if s[i] == "(":
            depth += 1
        elif s[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    raise ValueError(f"Unbalanced parentheses in INSERT OR REPLACE: {s[:120]}")


def _rewrite_insert_or_replace(sql: str) -> str:
    m = _RE_OR_REPLACE.search(sql)
    if not m:
        return sql
    table = m.group(1)
    open_idx = m.end() - 1
    close_idx = _find_matching_paren(sql, open_idx)
    cols = [c.strip().strip('"') for c in sql[open_idx + 1:close_idx].split(",") if c.strip()]
    pks = TABLE_PK_COLUMNS.get(table, [])
    pk_present = [p for p in pks if p in cols]
    if not pks or len(pk_present) != len(pks):
        # Fallback to conflict-free upsert on primary key if declared
        target = ", ".join(pks) if pks else (cols[0] if cols else "id")
    else:
        target = ", ".join(pk_present)
    non_pk = [c for c in cols if c not in pks]
    if non_pk:
        set_clause = ", ".join(f"{c}=EXCLUDED.{c}" for c in non_pk)
        suffix = f" ON CONFLICT ({target}) DO UPDATE SET {set_clause}"
    else:
        suffix = f" ON CONFLICT ({target}) DO NOTHING"

    rebuilt = sql[:m.start()] + f"INSERT INTO {table} ({', '.join(cols)})" + sql[close_idx + 1:]
    rebuilt = rebuilt.rstrip().rstrip(";")
    # Insert ON CONFLICT before RETURNING if the caller appended one
    ridx = rebuilt.upper().rfind(" RETURNING ")
    if ridx != -1:
        return rebuilt[:ridx] + suffix + rebuilt[ridx:]
    return rebuilt + suffix


def translate_pg_sql(sql: str) -> tuple[str, bool]:
    """Translate one SQLite-flavored statement for PostgreSQL.

    Returns ``(pg_sql, is_noop)``. When ``is_noop`` is True the statement should
    not be sent to the server (a synthetic empty result may be returned).
    """
    stripped = sql.strip().rstrip(";").strip()
    if not stripped:
        return "SELECT 1", True
    upper = stripped.upper()

    if upper in ("BEGIN", "BEGIN IMMEDIATE", "BEGIN DEFERRED", "BEGIN EXCLUSIVE"):
        return PG_WRITE_LOCK_SQL, False
    if upper in ("COMMIT", "ROLLBACK", "END"):
        return "SELECT 1", True
    if upper.startswith("PRAGMA"):
        if upper.startswith("PRAGMA QUICK_CHECK"):
            return "SELECT 1 AS quick_check", False
        return "SELECT 1", True

    out = sql.rstrip().rstrip(";")
    if _RE_OR_IGNORE.search(out):
        out = _RE_OR_IGNORE.sub("INSERT INTO", out, count=1)
        if " on conflict" not in out.lower():
            out = out + " ON CONFLICT DO NOTHING"
    elif _RE_OR_REPLACE.search(out):
        out = _rewrite_insert_or_replace(out)

    out = _RE_INSTR.sub("strpos(", out)
    if "?" in out:
        out = qmark_to_pyformat(out)
    return out, False


def rewrite_for_postgres(sql: str) -> str:
    """Convenience single-string helper (ignores noop flag)."""
    return translate_pg_sql(sql)[0]


def extract_pk_columns_from_repo(repo: Any) -> dict[str, list[str]]:
    """Return the static verified PK map (exposed for diagnostics/tests)."""
    return {k: list(v) for k, v in TABLE_PK_COLUMNS.items()}
