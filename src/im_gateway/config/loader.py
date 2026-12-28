"""Settings loading with legacy config migration."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

from im_gateway.config.secrets import generate_master_key
from im_gateway.config.settings import Settings, SettingsError


def _migrate_legacy_env() -> None:
    """Map legacy FEISHU_* / PROXY_* env vars onto the new IMGW_* namespace.

    The legacy deployment used bare ``FEISHU_APP_ID``, ``PROXY_HOST`` etc.
    Pydantic field aliases already cover FEISHU_*; here we additionally bridge
    PROXY_HOST/PROXY_PORT and IFLOW_API_URL so old `.env` files keep working.
    """
    legacy_map = {
        "PROXY_HOST": "IMGW_HOST",
        "PROXY_PORT": "IMGW_PORT",
        "LOG_FILE": "IMGW_LOG_FILE",
    }
    for old, new in legacy_map.items():
        if old in os.environ and new not in os.environ:
            os.environ[new] = os.environ[old]


def load_settings(
    *,
    env_file: str | Path | None = ".env",
    generate_ephemeral_master_key: bool = True,
) -> Settings:
    """Load and validate settings, generating an ephemeral dev key if needed.

    In development an unset ``IMGW_MASTER_KEY`` gets a random per-process key
    so the gateway boots out of the box; encrypted data will not survive a
    restart until a persistent key is configured. Production rejects this.
    """
    if env_file is not None:
        load_dotenv(env_file, override=False)
    _migrate_legacy_env()

    ephemeral = False
    if generate_ephemeral_master_key and not os.environ.get("IMGW_MASTER_KEY"):
        if os.environ.get("IMGW_ENVIRONMENT", "development") != "production":
            os.environ["IMGW_MASTER_KEY"] = generate_master_key()
            ephemeral = True

    try:
        settings = Settings()
    except SettingsError:
        raise
    if ephemeral:
        # Keep the key off persistent config; it lives only in this process.
        os.environ.pop("IMGW_MASTER_KEY", None)
    return settings
