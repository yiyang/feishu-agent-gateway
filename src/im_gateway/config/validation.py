"""Deep configuration diagnostics beyond Pydantic field validation.

Produces structured ``Diagnostic`` items with codes, severity, field path and
actionable remediation hints. ``assert_healthy`` raises ``SettingsError`` only
for ERROR-level findings so warnings never block a development boot.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from im_gateway.agent.profiles import ProfileRegistry
from im_gateway.config.settings import Settings, SettingsError, StorageBackend


class Severity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


@dataclass(frozen=True)
class Diagnostic:
    code: str
    severity: Severity
    path: str
    message: str
    hint: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity.value,
            "path": self.path,
            "message": self.message,
            "hint": self.hint,
        }


@dataclass
class ValidationReport:
    diagnostics: list[Diagnostic]

    @property
    def errors(self) -> list[Diagnostic]:
        return [d for d in self.diagnostics if d.severity is Severity.ERROR]

    @property
    def warnings(self) -> list[Diagnostic]:
        return [d for d in self.diagnostics if d.severity is Severity.WARNING]

    @property
    def ok(self) -> bool:
        return not self.errors

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }

    def raise_if_invalid(self) -> None:
        if self.errors:
            msg = "; ".join(f"{d.code}({d.path}): {d.message}" for d in self.errors)
            raise SettingsError(msg)


def validate_deep(
    cfg: Settings,
    *,
    check_agent_binary: bool = True,
    check_fs: bool = True,
) -> ValidationReport:
    diags: list[Diagnostic] = []

    # 1. Production hardening ------------------------------------------------
    if cfg.environment == "production":
        if not cfg.feishu_encrypt_key.get_secret_value():
            diags.append(
                Diagnostic(
                    "PROD_ENCRYPT_KEY_UNSET",
                    Severity.WARNING,
                    "FEISHU_ENCRYPT_KEY",
                    "encrypted event payloads are disabled in production",
                    "configure an Encrypt Key in Feishu developer console",
                )
            )
        if not cfg.feishu_verification_token.get_secret_value():
            diags.append(
                Diagnostic(
                    "PROD_TOKEN_UNSET",
                    Severity.ERROR,
                    "FEISHU_VERIFICATION_TOKEN",
                    "webhook verification token is empty in production",
                    "set FEISHU_VERIFICATION_TOKEN",
                )
            )
        if "*" in cfg.allowed_origins:
            diags.append(
                Diagnostic(
                    "CORS_WILDCARD_PROD",
                    Severity.ERROR,
                    "IMGW_ALLOWED_ORIGINS",
                    "wildcard CORS origin is forbidden in production",
                    "set explicit admin console origins",
                )
            )
        if cfg.port == 8000 and not os.environ.get("IMGW_BEHIND_PROXY"):
            diags.append(
                Diagnostic(
                    "PROD_PLAIN_PORT",
                    Severity.INFO,
                    "IMGW_PORT",
                    "plain HTTP listener on 8000; ensure TLS termination at reverse proxy",
                    "set IMGW_BEHIND_PROXY=1 behind nginx/ingress",
                )
            )

    # 2. Storage -------------------------------------------------------------
    if cfg.storage_backend is StorageBackend.SQLITE and check_fs:
        if cfg.sqlite_path != Path(":memory:"):
            parent = cfg.sqlite_path.parent
            if parent.exists() and not os.access(parent, os.W_OK):
                diags.append(
                    Diagnostic(
                        "SQLITE_PARENT_READONLY",
                        Severity.ERROR,
                        "IMGW_SQLITE_PATH",
                        f"directory {parent} is not writable",
                        "grant write permission or change IMGW_SQLITE_PATH",
                    )
                )
            if cfg.sqlite_pool_size > 20:
                diags.append(
                    Diagnostic(
                        "SQLITE_POOL_LARGE",
                        Severity.WARNING,
                        "IMGW_SQLITE_POOL_SIZE",
                        "large SQLite pool under write-heavy load can contend on WAL",
                        "5-10 connections is usually optimal for SQLite",
                    )
                )

    # 3. Agent profiles ------------------------------------------------------
    reg = ProfileRegistry(extra_file=cfg.agent_profiles_file)
    names = reg.names()
    if cfg.agent_provider not in names:
        diags.append(
            Diagnostic(
                "AGENT_PROFILE_UNKNOWN",
                Severity.ERROR,
                "IMGW_AGENT_PROVIDER",
                f"profile '{cfg.agent_provider}' not found (available: {', '.join(names)})",
                "fix IMGW_AGENT_PROVIDER or add an agent_profiles.yaml entry",
            )
        )
    elif check_agent_binary:
        p = reg.get(cfg.agent_provider)
        argv0 = p.command[0] if p.command else ""
        if argv0 and not shutil.which(argv0) and not Path(argv0).is_file():
            diags.append(
                Diagnostic(
                    "AGENT_BINARY_MISSING",
                    Severity.WARNING,
                    "IMGW_AGENT_PROVIDER",
                    f"binary '{argv0}' not found on PATH",
                    "install the CLI or configure a fallback profile chain",
                )
            )

    # 4. Queue & retry sanity ------------------------------------------------
    if cfg.event_max_retries > 5:
        diags.append(
            Diagnostic(
                "RETRY_STORM_RISK",
                Severity.WARNING,
                "IMGW_EVENT_MAX_RETRIES",
                "more than 5 retries with exponential backoff can stall a chat",
                "keep max retries at 2-3 and let DLQ handle poison events",
            )
        )
    if cfg.agent_timeout_seconds < 15:
        diags.append(
            Diagnostic(
                "AGENT_TIMEOUT_SHORT",
                Severity.WARNING,
                "IMGW_AGENT_TIMEOUT_SECONDS",
                "timeouts below 15s frequently abort cold-starting CLI agents",
                "use >= 60s for coding CLIs",
            )
        )

    # 5. Log file writability ------------------------------------------------
    if cfg.log_file is not None and check_fs:
        log_parent = cfg.log_file.parent
        if log_parent.exists() and not os.access(log_parent, os.W_OK):
            diags.append(
                Diagnostic(
                    "LOG_DIR_READONLY",
                    Severity.ERROR,
                    "IMGW_LOG_FILE",
                    f"log directory {log_parent} is not writable",
                    "fix permissions or use stdout JSON logs",
                )
            )

    return ValidationReport(diags)


def diff_settings(before: Settings, after: Settings) -> dict[str, tuple[object, object]]:
    """Compare two Settings instances, redacting SecretStr values."""
    from pydantic import SecretStr

    changes: dict[str, tuple[object, object]] = {}
    for field_name in Settings.model_fields:
        old = getattr(before, field_name)
        new = getattr(after, field_name)
        if old == new:
            continue
        if isinstance(old, SecretStr) or isinstance(new, SecretStr):
            changes[field_name] = (
                "<changed>" if old != new else "<same>",
                "<changed>" if old != new else "<same>",
            )
        else:
            changes[field_name] = (old, new)
    return changes
