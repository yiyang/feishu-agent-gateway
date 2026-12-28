"""Plugin base class and restricted execution context."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from im_gateway.domain.events import EventEnvelope
from im_gateway.plugins.permissions import Permission, PermissionError


@dataclass
class PluginContext:
    """Capabilities granted to a plugin, gated by its manifest permissions."""

    manifest_permissions: set[Permission]
    config: dict[str, Any] = field(default_factory=dict)
    events: list[str] = field(default_factory=list)
    outbound: list[str] = field(default_factory=list)
    storage: dict[str, Any] = field(default_factory=dict)

    def require(self, permission: Permission) -> None:
        if permission not in self.manifest_permissions:
            raise PermissionError(f"plugin lacks permission: {permission.value}")

    def emit_reply(self, text: str) -> None:
        self.require(Permission.SEND_MESSAGE)
        self.outbound.append(text)

    def store(self, key: str, value: Any) -> None:
        self.require(Permission.STORAGE)
        self.storage[key] = value


class PluginBase(ABC):
    """All gateway extensions subclass this; core code is never modified."""

    @property
    @abstractmethod
    def name(self) -> str: ...

    def on_load(self, ctx: PluginContext) -> None:
        pass

    def on_unload(self) -> None:
        pass

    @abstractmethod
    def can_handle(self, event: EventEnvelope) -> bool: ...

    @abstractmethod
    def handle(self, event: EventEnvelope, ctx: PluginContext) -> str | None:
        """Return a reply string, or None to let the event fall through to the agent."""
