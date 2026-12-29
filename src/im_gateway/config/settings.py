"""Strongly-typed application settings with startup validation.

All settings are sourced from environment variables (optionally loaded from a
``.env`` file by :func:`im_gateway.config.loader.load_settings`). Validation is
eager and fails fast at startup rather than at the first webhook.
"""

from __future__ import annotations

import re
from enum import StrEnum
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class SettingsError(ValueError):
    """Raised when configuration is invalid or incomplete."""


class StorageBackend(StrEnum):
    SQLITE = "sqlite"
    POSTGRES = "postgres"


class LogFormat(StrEnum):
    JSON = "json"
    CONSOLE = "console"


class Settings(BaseSettings):
    """Validated runtime configuration.

    Secret fields are wrapped in :class:`~pydantic.SecretStr` so accidental
    ``repr()`` or logging never leaks their plaintext. Use ``.get_secret_value()``
    explicitly at the point of use.
    """

    model_config = SettingsConfigDict(
        env_prefix="IMGW_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ---- Application ----------------------------------------------------
    app_name: str = "im-gateway"
    environment: Literal["development", "staging", "production"] = "development"
    debug: bool = False
    host: str = "0.0.0.0"
    port: int = Field(default=8000, ge=1, le=65535)

    # ---- Feishu credentials ---------------------------------------------
    # Backwards-compatible aliases: the legacy deployment used FEISHU_* names.
    feishu_app_id: str = Field(default="", alias="FEISHU_APP_ID")
    feishu_app_secret: SecretStr = Field(default=SecretStr(""), alias="FEISHU_APP_SECRET")
    feishu_verification_token: SecretStr = Field(
        default=SecretStr(""), alias="FEISHU_VERIFICATION_TOKEN"
    )
    feishu_encrypt_key: SecretStr = Field(default=SecretStr(""), alias="FEISHU_ENCRYPT_KEY")
    feishu_base_url: str = "https://open.feishu.cn/open-apis"

    # ---- Encryption / secrets -------------------------------------------
    # 32-byte base64url or hex key for AES-256-GCM at rest. Auto-generated
    # (ephemeral) when unset in development; mandatory in production.
    master_key: SecretStr = Field(default=SecretStr(""))
    webhook_tolerance_seconds: int = Field(default=300, ge=0, le=3600)

    # ---- Storage ---------------------------------------------------------
    storage_backend: StorageBackend = StorageBackend.SQLITE
    sqlite_path: Path = Path("data/im_gateway.db")
    sqlite_pool_size: int = Field(default=5, ge=1, le=50)
    postgres_dsn: SecretStr = Field(default=SecretStr(""))

    # ---- Agent / LLM (pluggable headless backends) -----------------------
    # iFlow was retired; the gateway now talks to any headless agent declared
    # by a profile (claude-code / codex / gemini-cli / opencode / custom).
    agent_provider: str = "claude-code"
    agent_profiles_file: Path | None = None
    agent_working_dir: Path | None = None
    agent_timeout_seconds: int = Field(default=120, ge=5, le=3600)
    max_history_tokens: int = Field(default=80000, ge=1000)
    chars_per_token: int = Field(default=3, ge=1)

    # ---- Event gateway ---------------------------------------------------
    event_dedup_ttl_hours: int = Field(default=24, ge=1)
    event_queue_size: int = Field(default=1024, ge=16)
    event_max_retries: int = Field(default=3, ge=0, le=10)
    cleanup_interval_seconds: int = Field(default=3600, ge=60)

    # ---- Observability ---------------------------------------------------
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_format: LogFormat = LogFormat.JSON
    log_file: Path | None = None
    log_max_bytes: int = Field(default=10 * 1024 * 1024, ge=1024)
    log_backup_count: int = Field(default=5, ge=0)

    # ---- Security / audit ------------------------------------------------
    rate_limit_per_minute: int = Field(default=60, ge=1)
    audit_retention_days: int = Field(default=90, ge=1)
    allowed_origins: tuple[str, ...] = ()
    admin_enabled: bool = True
    admin_token: SecretStr = Field(default=SecretStr(""))
    admin_api_tokens: dict[str, str] = Field(default_factory=dict)  # token -> RBAC subject_id
    policy_file: Path | None = None
    enable_pii_outbound_mask: bool = False

    # ---- Multi-channel credentials (optional; only enabled channels configured) --
    wecom_corp_id: str = ""
    wecom_corp_secret: SecretStr = Field(default=SecretStr(""))
    wecom_agent_id: str = ""
    wecom_token: str = ""
    wecom_aes_key: str = ""
    dingtalk_secret: str = ""
    dingtalk_webhook_url: str = ""
    slack_bot_token: SecretStr = Field(default=SecretStr(""))
    slack_signing_secret: SecretStr = Field(default=SecretStr(""))

    # ---- Orchestration, plugins & media -----------------------------------
    agent_fallback_chain: list[str] = Field(default_factory=list)
    enable_builtin_plugins: bool = True
    enable_agent_tools: bool = False
    tool_allowed_http_hosts: list[str] = Field(default_factory=list)
    tool_granted_permissions: list[str] = Field(default_factory=list)
    tool_medium_risk_policy: Literal["allow", "approve", "deny"] = "allow"
    tool_high_risk_policy: Literal["allow", "approve", "deny"] = "approve"
    tool_require_approval: list[str] = Field(default_factory=list)
    tool_max_total_calls: int = Field(default=8, ge=1, le=50)
    tool_max_rounds: int = Field(default=3, ge=1, le=10)
    tool_deduplicate_calls: bool = True
    tool_scan_outputs_for_injection: bool = True
    tool_output_block_score: float = Field(default=2.5, ge=1.0, le=20.0)
    plugin_sandbox_mode: Literal["inprocess", "subprocess", "off"] = "inprocess"
    worker_count: int = Field(default=4, ge=1, le=128)
    alert_webhook_url: str = ""
    alert_webhook_kind: Literal["generic", "feishu", "dingtalk"] = "generic"
    otlp_endpoint: str = ""
    asr_base_url: str = ""
    asr_api_key: SecretStr = Field(default=SecretStr(""))
    tts_base_url: str = ""
    tts_api_key: SecretStr = Field(default=SecretStr(""))
    tts_model: str = "tts-1"
    tts_voice: str = "alloy"

    # ---- Attachments / document understanding / vision -------------------------
    enable_attachments: bool = True
    attachment_max_file_mb: int = Field(default=30, ge=1, le=200)
    attachment_max_per_message: int = Field(default=6, ge=1, le=20)
    attachment_inline_chars: int = Field(default=24_000, ge=1000, le=200_000)
    attachment_single_inline_chars: int = Field(default=12_000, ge=500, le=100_000)
    attachment_image_max_dim: int = Field(default=1568, ge=256, le=8192)
    attachment_storage_quota_mb: int = Field(default=1024, ge=64, le=102_400)
    attachment_ttl_hours: float = Field(default=24.0, ge=1.0, le=720.0)
    vision_caption_enabled: bool = False
    vision_base_url: str = ""
    vision_api_key: SecretStr = Field(default=SecretStr(""))
    vision_model: str = "gpt-4o-mini"

    # ---- Knowledge base / hybrid RAG -----------------------------------------
    enable_kb: bool = True
    kb_auto_recall: bool = False
    kb_default_top_k: int = Field(default=4, ge=1, le=20)
    kb_max_context_chars: int = Field(default=4500, ge=500, le=50_000)
    kb_max_document_chars: int = Field(default=500_000, ge=1000, le=2_000_000)
    kb_default_chunk_chars: int = Field(default=700, ge=50, le=10_000)
    kb_default_chunk_overlap: int = Field(default=100, ge=0, le=2000)
    kb_threat_scan: bool = True
    kb_embedding_base_url: str = ""
    kb_embedding_api_key: SecretStr = Field(default=SecretStr(""))
    kb_embedding_model: str = "text-embedding-3-small"
    kb_embedding_dims: int = Field(default=256, ge=32, le=4096)

    # ---- Streaming cards, human approval & cron --------------------------------
    enable_streaming_cards: bool = False
    streaming_card_interval_seconds: float = 1.2
    enable_approval_guard: bool = True
    approval_ttl_seconds: int = Field(default=600, ge=30, le=86400)
    approval_approver_ids: list[str] = Field(default_factory=list)
    approval_extra_patterns: list[str] = Field(default_factory=list)
    enable_cron_jobs: bool = True
    cron_tick_seconds: float = Field(default=5.0, ge=0.5, le=60.0)
    abac_policy_file: Path | None = None

    @field_validator("feishu_app_id")
    @classmethod
    def _check_app_id(cls, value: str) -> str:
        if value and not re.fullmatch(r"cli_[A-Za-z0-9]+", value):
            raise ValueError("FEISHU_APP_ID must look like 'cli_...'")
        return value

    @field_validator("sqlite_path")
    @classmethod
    def _check_sqlite_path(cls, value: Path) -> Path:
        if value == Path(":memory:"):
            return value
        if value.parent == Path("") or str(value.parent) == ".":
            return value
        return value

    @model_validator(mode="after")
    def _validate_startup(self) -> Settings:
        """Fail fast on missing mandatory settings for the chosen environment."""
        problems: list[str] = []

        # In production both Feishu credentials are mandatory.
        if self.environment == "production":
            if not self.feishu_app_id:
                problems.append("FEISHU_APP_ID is required in production")
            if not self.feishu_app_secret.get_secret_value():
                problems.append("FEISHU_APP_SECRET is required in production")
            if not self.master_key.get_secret_value():
                problems.append("IMGW_MASTER_KEY is required in production")
            if self.debug:
                problems.append("debug must be disabled in production")
            # FeishuClient.verify_and_parse() only authenticates the callback
            # when an encrypt key (HMAC signature) or a verification token is
            # configured; with neither, every inbound webhook is accepted
            # unauthenticated. Refuse to start production that way rather than
            # leaving an open endpoint that can forge arbitrary user messages.
            if not self.feishu_encrypt_key.get_secret_value() and not self.feishu_verification_token.get_secret_value():
                problems.append(
                    "FEISHU_ENCRYPT_KEY or FEISHU_VERIFICATION_TOKEN is required in production "
                    "(without one of them webhook callbacks are not authenticated)"
                )

        if self.storage_backend is StorageBackend.POSTGRES and not self.postgres_dsn.get_secret_value():
            problems.append("IMGW_POSTGRES_DSN is required when storage_backend=postgres")

        if problems:
            raise SettingsError("; ".join(problems))
        return self

    def secret_fingerprint(self) -> dict[str, str]:
        """Return non-sensitive fingerprints suitable for startup logs."""
        def _fp(secret: SecretStr) -> str:
            raw = secret.get_secret_value()
            return "<unset>" if not raw else f"sha256:{__import__('hashlib').sha256(raw.encode()).hexdigest()[:12]}"
        return {
            "app_id": self.feishu_app_id or "<unset>",
            "app_secret": _fp(self.feishu_app_secret),
            "encrypt_key": _fp(self.feishu_encrypt_key),
            "master_key": _fp(self.master_key),
        }
