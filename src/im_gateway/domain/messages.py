"""Message value objects."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, Field


class TextContent(BaseModel):
    text: str


class ContentPart(BaseModel):
    """A single typed part of a rich message."""

    kind: Literal["text", "image", "audio", "file", "mention"]
    text: str | None = None
    resource_key: str | None = None
    mime_type: str | None = None


class ChatMessage(BaseModel):
    """One turn in a conversation, independent of transport."""

    message_id: str
    role: Literal["user", "assistant", "system"]
    parts: list[ContentPart] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, str] = Field(default_factory=dict)

    @property
    def plain_text(self) -> str:
        return "".join(p.text for p in self.parts if p.kind == "text" and p.text)

    @classmethod
    def from_text(cls, message_id: str, role: str, text: str, **meta: str) -> ChatMessage:
        return cls(
            message_id=message_id,
            role=role,  # type: ignore[arg-type]
            parts=[ContentPart(kind="text", text=text)],
            metadata=meta,
        )


NonEmptyText = Annotated[str, Field(min_length=1)]
