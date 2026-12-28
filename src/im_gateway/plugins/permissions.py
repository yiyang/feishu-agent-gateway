"""Declarative plugin permissions and manifests."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path

import yaml
from pydantic import BaseModel, Field


class Permission(StrEnum):
    READ_MESSAGE = "message:read"
    SEND_MESSAGE = "message:send"
    CALL_AGENT = "agent:call"
    NETWORK = "network:outbound"
    STORAGE = "storage:rw"
    READ_ENV = "env:read"


class PermissionError(RuntimeError):
    """Raised when a plugin requests an undeclared permission."""


class PluginManifest(BaseModel):
    name: str = Field(min_length=1)
    version: str = "1.0.0"
    description: str = ""
    entry: str = "main.py"
    permissions: set[Permission] = Field(default_factory=set)
    triggers: list[str] = Field(default_factory=list)
    enabled: bool = True

    @classmethod
    def from_file(cls, path: Path) -> PluginManifest:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return cls.model_validate(data)

    def allows(self, permission: Permission) -> bool:
        return permission in self.permissions
