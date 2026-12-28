"""Repository protocol — storage backend contract."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime

from im_gateway.domain.enums import DeliveryStatus
from im_gateway.domain.events import OutboundMessage
from im_gateway.domain.sessions import Session


class Repository(ABC):
    """Persistence contract implemented by SQLite / PostgreSQL backends."""

    # ---- Event deduplication -------------------------------------------
    @abstractmethod
    def claim_event(self, event_id: str, *, ttl_hours: int = 24) -> bool:
        """Atomically claim an event id. Return True if first time, False if duplicate."""

    @abstractmethod
    def clean_expired_events(self, before: datetime) -> int:
        """Delete processed events older than ``before``; return count."""

    # ---- Sessions -------------------------------------------------------
    @abstractmethod
    def save_session(self, session: Session) -> None:
        """Upsert a session."""

    @abstractmethod
    def load_session(self, channel: str, chat_id: str) -> Session | None:
        """Load a session by channel + chat id."""

    @abstractmethod
    def clean_idle_sessions(self, before: datetime) -> int:
        """Delete sessions not active since ``before``."""

    # ---- Outbound delivery ---------------------------------------------
    @abstractmethod
    def save_outbound(self, message: OutboundMessage) -> None:
        """Persist an outbound message."""

    @abstractmethod
    def update_delivery_status(self, message_id: str, status: DeliveryStatus, error: str | None = None) -> None:
        """Update delivery status of an outbound message."""

    # ---- Audit ----------------------------------------------------------
    @abstractmethod
    def append_audit(self, event: str, *, actor: str, detail: str, trace_id: str = "") -> None:
        """Append an immutable audit record."""

    @abstractmethod
    def migrate(self) -> None:
        """Create or upgrade schema."""

    @abstractmethod
    def close(self) -> None:
        """Release all resources."""
