"""Schema definitions for the SQLite backend (versioned)."""

from __future__ import annotations

SCHEMA_VERSION = 6

MIGRATION_1 = (
    """
    CREATE TABLE IF NOT EXISTS schema_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS processed_events (
        event_id TEXT PRIMARY KEY,
        processed_at TIMESTAMP NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_processed_events_at ON processed_events(processed_at)",
    """
    CREATE TABLE IF NOT EXISTS sessions (
        session_id TEXT PRIMARY KEY,
        channel TEXT NOT NULL,
        chat_id TEXT NOT NULL,
        state TEXT NOT NULL,
        payload TEXT NOT NULL,
        created_at TIMESTAMP NOT NULL,
        updated_at TIMESTAMP NOT NULL,
        last_active_at TIMESTAMP NOT NULL,
        UNIQUE(channel, chat_id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_sessions_active ON sessions(last_active_at)",
    """
    CREATE TABLE IF NOT EXISTS outbound_messages (
        message_id TEXT PRIMARY KEY,
        channel TEXT NOT NULL,
        chat_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        content TEXT NOT NULL,
        format TEXT NOT NULL,
        status TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        error TEXT,
        created_at TIMESTAMP NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_outbound_status ON outbound_messages(status)",
    """
    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TIMESTAMP NOT NULL,
        event TEXT NOT NULL,
        actor TEXT NOT NULL,
        detail TEXT NOT NULL,
        trace_id TEXT NOT NULL DEFAULT ''
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts)",
)

MIGRATION_2 = (
    """
    CREATE TABLE IF NOT EXISTS event_queue (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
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
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_eq_status_run ON event_queue(status, next_run_at, priority DESC, id)",
    "CREATE INDEX IF NOT EXISTS idx_eq_chat_status ON event_queue(channel, chat_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_eq_lease ON event_queue(status, lease_until)",
    """
    CREATE TABLE IF NOT EXISTS dead_letters (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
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
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_dlq_failed_at ON dead_letters(failed_at)",
    """
    CREATE TABLE IF NOT EXISTS replay_jobs (
        job_id TEXT PRIMARY KEY,
        filter_json TEXT NOT NULL,
        status TEXT NOT NULL,
        total INTEGER NOT NULL DEFAULT 0,
        succeeded INTEGER NOT NULL DEFAULT 0,
        failed INTEGER NOT NULL DEFAULT 0,
        dry_run INTEGER NOT NULL DEFAULT 0,
        actor TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        finished_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS message_archive (
        row_id INTEGER PRIMARY KEY AUTOINCREMENT,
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
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_ma_chat_ts ON message_archive(channel, chat_id, ts)",
    "CREATE INDEX IF NOT EXISTS idx_ma_ts ON message_archive(ts)",
    "CREATE INDEX IF NOT EXISTS idx_ma_sender ON message_archive(sender_id)",
    """
    CREATE TABLE IF NOT EXISTS usage_ledger (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        channel TEXT NOT NULL DEFAULT '',
        chat_id TEXT NOT NULL DEFAULT '',
        sender_id TEXT NOT NULL DEFAULT '',
        provider TEXT NOT NULL,
        model TEXT NOT NULL DEFAULT '',
        prompt_tokens INTEGER NOT NULL DEFAULT 0,
        completion_tokens INTEGER NOT NULL DEFAULT 0,
        cost_usd REAL NOT NULL DEFAULT 0,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'ok'
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_usage_ts ON usage_ledger(ts)",
    "CREATE INDEX IF NOT EXISTS idx_usage_sender ON usage_ledger(sender_id, ts)",
    """
    CREATE TABLE IF NOT EXISTS memories (
        id TEXT PRIMARY KEY,
        scope TEXT NOT NULL,
        subject_id TEXT NOT NULL,
        kind TEXT NOT NULL DEFAULT 'fact',
        content TEXT NOT NULL,
        keywords TEXT NOT NULL DEFAULT '[]',
        importance REAL NOT NULL DEFAULT 1.0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        last_used_at TEXT,
        access_count INTEGER NOT NULL DEFAULT 0,
        expires_at TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_mem_subject ON memories(scope, subject_id)",
    """
    CREATE TABLE IF NOT EXISTS reminders (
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
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_rem_run ON reminders(status, run_at)",
    """
    CREATE TABLE IF NOT EXISTS audit_entries (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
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
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_audit_chain_ts ON audit_entries(ts)",
    """
    CREATE TABLE IF NOT EXISTS rbac_roles (
        name TEXT PRIMARY KEY,
        permissions TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        parent_role TEXT NOT NULL DEFAULT '',
        builtin INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS rbac_assignments (
        subject_id TEXT NOT NULL,
        role_name TEXT NOT NULL,
        resource_scope TEXT NOT NULL DEFAULT '*',
        granted_by TEXT NOT NULL DEFAULT '',
        granted_at TEXT NOT NULL,
        PRIMARY KEY(subject_id, role_name, resource_scope)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS plugin_states (
        name TEXT PRIMARY KEY,
        version TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        config_json TEXT NOT NULL DEFAULT '{}',
        installed_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'ok',
        last_error TEXT NOT NULL DEFAULT '',
        stats_json TEXT NOT NULL DEFAULT '{}'
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS traces (
        trace_id TEXT NOT NULL,
        span_id TEXT NOT NULL,
        parent_span_id TEXT NOT NULL DEFAULT '',
        name TEXT NOT NULL,
        service TEXT NOT NULL DEFAULT 'im-gateway',
        start_ns INTEGER NOT NULL,
        end_ns INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'ok',
        attrs TEXT NOT NULL DEFAULT '{}',
        PRIMARY KEY(trace_id, span_id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_traces_start ON traces(start_ns)",
)

MIGRATION_3 = (
    """
    CREATE TABLE IF NOT EXISTS alerts (
        id TEXT PRIMARY KEY,
        rule TEXT NOT NULL,
        severity TEXT NOT NULL,
        message TEXT NOT NULL,
        fired_at TEXT NOT NULL,
        resolved_at TEXT,
        status TEXT NOT NULL DEFAULT 'firing',
        labels TEXT NOT NULL DEFAULT '{}'
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS retention_policies (
        policy_name TEXT PRIMARY KEY,
        target TEXT NOT NULL,
        ttl_days INTEGER NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        last_purge_at TEXT,
        last_purge_count INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS erasure_requests (
        request_id TEXT PRIMARY KEY,
        subject_id TEXT NOT NULL,
        scope TEXT NOT NULL DEFAULT 'all',
        status TEXT NOT NULL DEFAULT 'pending',
        requested_by TEXT NOT NULL DEFAULT '',
        requested_at TEXT NOT NULL,
        completed_at TEXT,
        report_json TEXT NOT NULL DEFAULT '{}'
    )
    """,
)


MIGRATION_4 = (
    """
    CREATE TABLE IF NOT EXISTS approval_requests (
        request_id TEXT PRIMARY KEY,
        event_id TEXT NOT NULL,
        channel TEXT NOT NULL,
        chat_id TEXT NOT NULL,
        requester_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        summary TEXT NOT NULL,
        payload_json TEXT NOT NULL DEFAULT '{}',
        status TEXT NOT NULL DEFAULT 'pending',
        decided_by TEXT NOT NULL DEFAULT '',
        decision_reason TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        decided_at TEXT,
        expires_at TEXT NOT NULL,
        card_message_id TEXT NOT NULL DEFAULT '',
        consumed INTEGER NOT NULL DEFAULT 0
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_approval_status ON approval_requests(status, expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_approval_chat ON approval_requests(chat_id, created_at)",
    """
    CREATE TABLE IF NOT EXISTS cron_jobs (
        job_id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        cron_expr TEXT NOT NULL,
        timezone TEXT NOT NULL DEFAULT 'Asia/Shanghai',
        channel TEXT NOT NULL,
        chat_id TEXT NOT NULL,
        sender_id TEXT NOT NULL DEFAULT 'cron',
        prompt_text TEXT NOT NULL,
        profile TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        misfire_policy TEXT NOT NULL DEFAULT 'catchup_once',
        overlap_policy TEXT NOT NULL DEFAULT 'skip',
        max_consecutive_failures INTEGER NOT NULL DEFAULT 5,
        consecutive_failures INTEGER NOT NULL DEFAULT 0,
        last_run_at TEXT,
        next_run_at TEXT NOT NULL,
        last_status TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_cron_jobs_due ON cron_jobs(enabled, next_run_at)",
    """
    CREATE TABLE IF NOT EXISTS cron_job_runs (
        run_id TEXT PRIMARY KEY,
        job_id TEXT NOT NULL,
        scheduled_for TEXT NOT NULL,
        started_at TEXT NOT NULL,
        finished_at TEXT NOT NULL,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL,
        reply_preview TEXT NOT NULL DEFAULT '',
        error TEXT NOT NULL DEFAULT ''
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_cron_runs_job ON cron_job_runs(job_id, started_at)",
)

MIGRATION_5 = (
    """
    CREATE TABLE IF NOT EXISTS message_attachments (
        attachment_id TEXT PRIMARY KEY,
        event_id TEXT NOT NULL DEFAULT '',
        message_id TEXT NOT NULL DEFAULT '',
        channel TEXT NOT NULL,
        chat_id TEXT NOT NULL,
        sender_id TEXT NOT NULL DEFAULT '',
        file_name TEXT NOT NULL,
        mime TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL DEFAULT 'file',
        size_bytes INTEGER NOT NULL DEFAULT 0,
        sha256 TEXT NOT NULL DEFAULT '',
        storage_path TEXT NOT NULL DEFAULT '',
        extracted_path TEXT NOT NULL DEFAULT '',
        char_count INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'ok',
        error TEXT NOT NULL DEFAULT '',
        metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_attach_chat_time ON message_attachments(chat_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_attach_event ON message_attachments(event_id)",
    "CREATE INDEX IF NOT EXISTS idx_attach_sender ON message_attachments(sender_id)",
    "CREATE INDEX IF NOT EXISTS idx_attach_created ON message_attachments(created_at)",
)

MIGRATION_6 = (
    """
    CREATE TABLE IF NOT EXISTS kb_collections (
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
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_kb_collections_owner ON kb_collections(owner_id, enabled)",
    """
    CREATE TABLE IF NOT EXISTS kb_documents (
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
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_kb_docs_col_status ON kb_documents(collection_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_kb_docs_sha ON kb_documents(content_sha256)",
    """
    CREATE TABLE IF NOT EXISTS kb_chunks (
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
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_kb_chunks_col ON kb_chunks(collection_id, doc_id)",
    "CREATE INDEX IF NOT EXISTS idx_kb_chunks_doc ON kb_chunks(doc_id)",
    """
    CREATE TABLE IF NOT EXISTS kb_citations (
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
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_kb_cit_chat ON kb_citations(chat_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_kb_cit_doc ON kb_citations(doc_id)",
)

MIGRATIONS: dict[int, tuple[str, ...]] = {
    1: MIGRATION_1,
    2: MIGRATION_2,
    3: MIGRATION_3,
    4: MIGRATION_4,
    5: MIGRATION_5,
    6: MIGRATION_6,
}
