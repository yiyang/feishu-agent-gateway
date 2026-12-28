"""Injection-safe SQL query builder with strict identifier whitelisting.

Design:
  * Column and table names must match ``^[A-Za-z_][A-Za-z0-9_]*$`` AND belong to
    the table's declared column allowlist — user input never reaches SQL syntax.
  * All values are bound parameters; the dialect controls placeholder style
    (``?`` for SQLite, ``%s`` for psycopg, ``$n`` for native asyncpg/libpq).
  * Supports composable boolean expressions via Python operators:
    ``(F("status") == "pending") & (F("priority") >= 10)`` or ``~F("enabled").eq(1)``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Sequence

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class QueryBuildError(ValueError):
    pass


class SQLDialect:
    name = "generic"

    def placeholder(self, index: int) -> str:
        return "?"

    def like_operator(self) -> str:
        return "LIKE"


class SQLiteDialect(SQLDialect):
    name = "sqlite"

    def placeholder(self, index: int) -> str:
        return "?"


class PostgresDialect(SQLDialect):
    name = "postgres"

    def __init__(self, paramstyle: str = "pyformat") -> None:
        if paramstyle not in ("pyformat", "numeric_dollar", "qmark"):
            raise ValueError(f"unsupported paramstyle: {paramstyle}")
        self.paramstyle = paramstyle

    def placeholder(self, index: int) -> str:
        if self.paramstyle == "pyformat":
            return "%s"
        if self.paramstyle == "numeric_dollar":
            return f"${index + 1}"
        return "?"

    def like_operator(self) -> str:
        return "ILIKE"


@dataclass(frozen=True)
class OrderSpec:
    column: str
    descending: bool = False


class F:
    """Column reference factory with comparison operators producing Filter nodes."""

    __slots__ = ("name",)

    def __init__(self, name: str) -> None:
        self.name = name

    def _cmp(self, op: str, value: Any) -> "Filter":
        return Filter("cmp", column=self.name, op=op, value=value)

    def eq(self, value: Any) -> "Filter":
        return Filter("isnull", column=self.name, value=None) if value is None else self._cmp("=", value)

    def ne(self, value: Any) -> "Filter":
        return Filter("isnotnull", column=self.name, value=None) if value is None else self._cmp("!=", value)

    def gt(self, value: Any) -> "Filter":
        return self._cmp(">", value)

    def gte(self, value: Any) -> "Filter":
        return self._cmp(">=", value)

    def lt(self, value: Any) -> "Filter":
        return self._cmp("<", value)

    def lte(self, value: Any) -> "Filter":
        return self._cmp("<=", value)

    def in_(self, values: Iterable[Any]) -> "Filter":
        return Filter("in", column=self.name, value=list(values))

    def not_in(self, values: Iterable[Any]) -> "Filter":
        return Filter("notin", column=self.name, value=list(values))

    def like(self, pattern: str) -> "Filter":
        return Filter("like", column=self.name, value=pattern)

    def contains(self, fragment: str) -> "Filter":
        escaped = fragment.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return Filter("like_escape", column=self.name, value=f"%{escaped}%")

    def is_null(self, is_null: bool = True) -> "Filter":
        return Filter("isnull" if is_null else "isnotnull", column=self.name, value=None)

    def between(self, low: Any, high: Any) -> "Filter":
        return Filter("between", column=self.name, value=(low, high))

    def asc(self) -> OrderSpec:
        return OrderSpec(self.name, False)

    def desc(self) -> OrderSpec:
        return OrderSpec(self.name, True)

    def __eq__(self, value: Any) -> "Filter":  # type: ignore[override]
        return self.eq(value)

    def __ne__(self, value: Any) -> "Filter":  # type: ignore[override]
        return self.ne(value)

    def __lt__(self, value: Any) -> "Filter":
        return self.lt(value)

    def __le__(self, value: Any) -> "Filter":
        return self.lte(value)

    def __gt__(self, value: Any) -> "Filter":
        return self.gt(value)

    def __ge__(self, value: Any) -> "Filter":
        return self.gte(value)


@dataclass
class Filter:
    kind: str
    column: str = ""
    op: str = ""
    value: Any = None
    children: tuple["Filter", ...] = ()

    def __and__(self, other: "Filter") -> "Filter":
        return Filter("and", children=(self, other))

    def __or__(self, other: "Filter") -> "Filter":
        return Filter("or", children=(self, other))

    def __invert__(self) -> "Filter":
        return Filter("not", children=(self,))


def raw_filter(sql_predicate: str, params: Sequence[Any] = ()) -> Filter:
    """Allow trusted internal predicates (never pass raw user strings here)."""
    return Filter("raw", op=sql_predicate, value=list(params))


def _compile(f: Filter, cols: set[str], dialect: SQLDialect, params: list[Any]) -> str:
    def bind(v: Any) -> str:
        params.append(v)
        return dialect.placeholder(len(params) - 1)

    def col_ref(c: str) -> str:
        if not _IDENT_RE.match(c) or c not in cols:
            raise QueryBuildError(f"列名不在白名单或格式非法: {c!r}")
        return c

    if f.kind == "and" or f.kind == "or":
        if not f.children:
            return "1=1"
        joiner = " AND " if f.kind == "and" else " OR "
        parts = [f"({_compile(ch, cols, dialect, params)})" for ch in f.children]
        return joiner.join(parts)
    if f.kind == "not":
        if len(f.children) != 1:
            raise QueryBuildError("NOT 条件必须恰好包含一个子表达式")
        return f"NOT ({_compile(f.children[0], cols, dialect, params)})"
    if f.kind == "raw":
        params.extend(f.value or [])
        return f"({f.op})"

    c = col_ref(f.column)
    if f.kind in ("isnull", "isnotnull"):
        return f"{c} IS NULL" if f.kind == "isnull" else f"{c} IS NOT NULL"
    if f.kind == "cmp":
        return f"{c} {f.op} {bind(f.value)}"
    if f.kind in ("in", "notin"):
        vals = list(f.value or [])
        if not vals:
            return "1=0" if f.kind == "in" else "1=1"
        phs = ", ".join(bind(v) for v in vals)
        op = "IN" if f.kind == "in" else "NOT IN"
        return f"{c} {op} ({phs})"
    if f.kind == "like":
        return f"{c} {dialect.like_operator()} {bind(f.value)}"
    if f.kind == "like_escape":
        return f"{c} {dialect.like_operator()} {bind(f.value)} ESCAPE '\\'"
    if f.kind == "between":
        low, high = f.value
        return f"{c} BETWEEN {bind(low)} AND {bind(high)}"
    raise QueryBuildError(f"不支持的过滤表达式类型: {f.kind}")


@dataclass(frozen=True)
class Page:
    items: list[dict[str, Any]]
    total: int
    limit: int
    offset: int

    @property
    def has_more(self) -> bool:
        return self.offset + len(self.items) < self.total

    def to_dict(self) -> dict[str, Any]:
        return {
            "items": self.items,
            "total": self.total,
            "limit": self.limit,
            "offset": self.offset,
            "has_more": self.offset + len(self.items) < self.total,
        }


class QueryBuilder:
    """Fluent SELECT / COUNT query builder for one whitelisted table."""

    def __init__(
        self,
        table: str,
        allowed_columns: Sequence[str],
        *,
        dialect: SQLDialect | None = None,
        default_limit: int = 50,
        max_limit: int = 1000,
    ) -> None:
        if not _IDENT_RE.match(table):
            raise QueryBuildError(f"非法表名: {table!r}")
        self.table = table
        self.columns = set(allowed_columns)
        if not self.columns or not all(_IDENT_RE.match(c) for c in self.columns):
            raise QueryBuildError("列白名单为空或含非法列名")
        self.dialect = dialect or SQLiteDialect()
        self.default_limit = default_limit
        self.max_limit = max_limit
        self._select_cols: list[str] = []
        self._filters: list[Filter] = []
        self._orders: list[OrderSpec] = []
        self._limit: int | None = None
        self._offset: int = 0

    def select(self, *cols: str) -> "QueryBuilder":
        for c in cols:
            self._validate_col(c)
        self._select_cols = list(cols)
        return self

    def where(self, *filters: Filter | None) -> "QueryBuilder":
        for f in filters:
            if f is not None:
                self._filters.append(f)
        return self

    def order_by(self, *orders: OrderSpec | str) -> "QueryBuilder":
        for o in orders:
            if isinstance(o, OrderSpec):
                self._validate_col(o.column)
                self._orders.append(o)
            else:
                self._validate_col(o)
                self._orders.append(OrderSpec(o, False))
        return self

    def limit(self, n: int | None) -> "QueryBuilder":
        self._limit = n
        return self

    def offset(self, n: int) -> "QueryBuilder":
        if n < 0:
            raise QueryBuildError("offset 不能为负")
        self._offset = max(0, n)
        return self

    def _validate_col(self, col: str) -> None:
        if not _IDENT_RE.match(col) or col not in self.columns:
            raise QueryBuildError(f"非法或不允许的列名: {col!r}")

    def _where_sql(self, params: list[Any]) -> str:
        if not self._filters:
            return ""
        combined = self._filters[0]
        for f in self._filters[1:]:
            combined = combined & f
        return " WHERE " + _compile(combined, self.columns, self.dialect, params)

    def build(self) -> tuple[str, list[Any]]:
        cols_sql = ", ".join(self._select_cols) if self._select_cols else "*"
        params: list[Any] = []
        sql = f"SELECT {cols_sql} FROM {self.table}" + self._where_sql(params)
        if self._orders:
            sql += " ORDER BY " + ", ".join(f"{o.column} {'DESC' if o.descending else 'ASC'}" for o in self._orders)
        limit = self._limit if self._limit is not None else self.default_limit
        limit = max(1, min(int(limit), self.max_limit))
        sql += f" LIMIT {self.dialect.placeholder(len(params))}"
        params.append(limit)
        if self._offset > 0:
            sql += f" OFFSET {self.dialect.placeholder(len(params))}"
            params.append(self._offset)
        return sql, params

    def count_query(self) -> tuple[str, list[Any]]:
        params: list[Any] = []
        sql = f"SELECT COUNT(*) AS total FROM {self.table}" + self._where_sql(params)
        return sql, params

    def execute_page(self, conn: Any) -> Page:
        count_sql, count_params = self.count_query()
        row = conn.execute(count_sql, tuple(count_params)).fetchone()
        if row is None:
            total = 0
        elif isinstance(row, dict):
            total = int(row.get("total", 0))
        else:
            total = int(row[0])
        sql, params = self.build()
        rows = conn.execute(sql, tuple(params)).fetchall()
        items = [dict(r) if isinstance(r, dict) or hasattr(r, "keys") else dict(zip(self._select_cols or sorted(self.columns), r)) for r in rows]
        limit = self._limit if self._limit is not None else self.default_limit
        return Page(items=items, total=total, limit=max(1, min(int(limit), self.max_limit)), offset=self._offset)


TABLE_SCHEMAS: dict[str, list[str]] = {
    "sessions": ["session_id", "channel", "chat_id", "state", "created_at", "updated_at", "last_active_at"],
    "outbound_messages": ["message_id", "channel", "chat_id", "target_id", "content", "format", "status", "attempts", "error", "created_at"],
    "audit_log": ["id", "ts", "event", "actor", "detail", "trace_id"],
    "event_queue": ["id", "event_id", "channel", "chat_id", "priority", "handler", "status", "attempts", "max_attempts", "next_run_at", "lease_until", "worker_id", "trace_id", "last_error", "created_at", "updated_at"],
    "dead_letters": ["id", "event_id", "channel", "chat_id", "handler", "last_error", "attempts", "trace_id", "failed_at", "replayed"],
    "message_archive": ["row_id", "message_id", "channel", "chat_id", "sender_id", "direction", "msg_type", "content", "trace_id", "ts"],
    "message_attachments": ["attachment_id", "event_id", "message_id", "channel", "chat_id", "sender_id", "file_name", "mime", "kind", "size_bytes", "sha256", "storage_path", "extracted_path", "char_count", "status", "error", "metadata_json", "created_at"],
    "usage_ledger": ["id", "ts", "channel", "chat_id", "sender_id", "provider", "model", "prompt_tokens", "completion_tokens", "cost_usd", "duration_ms", "status"],
    "reminders": ["id", "channel", "chat_id", "target_id", "text", "run_at", "repeat_seconds", "status", "created_by", "created_at"],
    "kb_collections": ["collection_id", "name", "title", "description", "visibility", "owner_id", "acl_json", "chunk_chars", "chunk_overlap", "enabled", "doc_count", "chunk_count", "created_at", "updated_at"],
    "kb_documents": ["doc_id", "collection_id", "source_ref", "title", "mime", "kind", "content_sha256", "size_chars", "chunk_count", "status", "error", "tags_json", "created_by", "created_at", "updated_at"],
    "kb_chunks": ["chunk_id", "doc_id", "collection_id", "chunk_index", "heading", "text", "keywords", "start_char", "end_char", "token_estimate", "content_sha256", "embedding", "metadata_json", "created_at"],
    "kb_citations": ["citation_id", "event_id", "chat_id", "sender_id", "collection_id", "doc_id", "chunk_id", "label", "score", "feedback", "created_at"],
}


def builder_for(table: str, *, postgres: bool = False) -> QueryBuilder:
    if table not in TABLE_SCHEMAS:
        raise QueryBuildError(f"未注册的查询表: {table}")
    dialect: SQLDialect = PostgresDialect() if postgres else SQLiteDialect()
    return QueryBuilder(table, TABLE_SCHEMAS[table], dialect=dialect)
