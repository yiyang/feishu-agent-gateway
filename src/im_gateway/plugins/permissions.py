"""Declarative plugin permissions and manifests."""

from __future__ import annotations

import hashlib
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator

from im_gateway.agent.tools import validate_json_schema


class Permission(StrEnum):
    READ_MESSAGE = "message:read"
    SEND_MESSAGE = "message:send"
    CALL_AGENT = "agent:call"
    NETWORK = "network:outbound"
    STORAGE = "storage:rw"
    READ_ENV = "env:read"
    STORAGE_READ = "storage:read"
    REMINDER_WRITE = "reminder:write"
    MEMORY_READ = "memory:read"


class PermissionError(RuntimeError):
    """Raised when a plugin requests an undeclared permission."""


class ResourceLimits(BaseModel):
    # NOTE: the sandbox enforces this via RLIMIT_AS on the worker process. The
    # worker must import the plugin SDK, which pulls in pydantic-core (a large
    # Rust extension); importing it needs well over 256 MB of address space, so
    # a lower default makes every subprocess-sandboxed plugin fail to load with
    # "failed to map segment from shared object". 512 MB is the measured floor.
    max_memory_mb: int = Field(default=512, ge=32, le=4096)
    max_cpu_seconds: int = Field(default=20, ge=1, le=300)
    max_open_files: int = Field(default=64, ge=16, le=1024)
    max_wall_seconds: float = Field(default=10.0, ge=0.5, le=120.0)


class PluginManifest(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    version: str = "1.0.0"
    description: str = ""
    author: str = ""
    license: str = "MIT"
    entry: str = "main.py"
    permissions: set[Permission] = Field(default_factory=set)
    triggers: list[str] = Field(default_factory=list)
    hooks: list[str] = Field(default_factory=list)
    config_schema: dict[str, Any] = Field(default_factory=dict)
    default_config: dict[str, Any] = Field(default_factory=dict)
    dependencies: list[str] = Field(default_factory=list)
    min_gateway_version: str = "0.1.0"
    sha256: str = ""
    enabled: bool = True
    resources: ResourceLimits = Field(default_factory=ResourceLimits)

    @field_validator("name")
    @classmethod
    def _check_name(cls, v: str) -> str:
        if not all(c.isalnum() or c in "-_" for c in v) or v.startswith("."):
            raise ValueError("plugin name must be alphanumeric/dash/underscore")
        return v

    @field_validator("entry")
    @classmethod
    def _check_entry(cls, v: str) -> str:
        if v.startswith("/") or ".." in v:
            raise ValueError("entry must be a relative file inside the plugin directory")
        return v

    @classmethod
    def from_file(cls, path: Path) -> PluginManifest:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return cls.model_validate(data)

    def allows(self, permission: Permission) -> bool:
        return permission in self.permissions

    def validate_config(self, config: dict[str, Any]) -> list[str]:
        if not self.config_schema:
            return []
        return validate_json_schema(config, self.config_schema)

    def verify_sha256(self, folder: Path) -> bool:
        """Verify pinned entry sha256 if provided."""
        if not self.sha256:
            return True
        target = folder / self.entry
        if not target.exists():
            return False
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        return digest.lower() == self.sha256.lower()
