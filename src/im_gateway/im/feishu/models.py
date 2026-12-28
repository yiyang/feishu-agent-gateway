"""Typed Pydantic models for Feishu Open Platform payloads."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class SenderId(BaseModel):
    model_config = ConfigDict(extra="ignore")
    open_id: str = ""
    union_id: str = ""
    user_id: str = ""


class Sender(BaseModel):
    model_config = ConfigDict(extra="ignore")
    sender_type: str = "user"
    sender_id: SenderId = Field(default_factory=SenderId)


class Mention(BaseModel):
    model_config = ConfigDict(extra="ignore")
    key: str = ""
    id: dict[str, Any] = Field(default_factory=dict)
    name: str = ""
    tenant_key: str = ""


class MessageBody(BaseModel):
    model_config = ConfigDict(extra="ignore")
    message_id: str = ""
    root_id: str = ""
    parent_id: str = ""
    create_time: str = ""
    update_time: str = ""
    chat_id: str = ""
    thread_id: str = ""
    chat_type: Literal["p2p", "group", ""] = ""
    message_type: str = "text"
    content: str = "{}"
    mentions: list[Mention] = Field(default_factory=list)


class ReceiveEventBody(BaseModel):
    model_config = ConfigDict(extra="ignore")
    sender: Sender = Field(default_factory=Sender)
    message: MessageBody = Field(default_factory=MessageBody)


class EventHeader(BaseModel):
    model_config = ConfigDict(extra="ignore")
    event_id: str = ""
    event_type: str = ""
    create_time: str = ""
    token: str = ""
    app_id: str = ""
    tenant_key: str = ""


class CallbackEnvelope(BaseModel):
    model_config = ConfigDict(extra="ignore")
    schema_: str = Field(default="2.0", alias="schema")
    type: str = ""
    challenge: str = ""
    header: EventHeader = Field(default_factory=EventHeader)
    event: dict[str, Any] = Field(default_factory=dict)


class TokenResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")
    code: int = 0
    msg: str = "ok"
    tenant_access_token: str = ""
    expire: int = 7200


class UploadResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")
    code: int = 0
    msg: str = ""
    data: dict[str, Any] = Field(default_factory=dict)

    @property
    def file_key(self) -> str:
        return str(self.data.get("file_key", ""))

    @property
    def image_key(self) -> str:
        return str(self.data.get("image_key", ""))


class BotInfo(BaseModel):
    model_config = ConfigDict(extra="ignore")
    open_id: str = ""
    app_name: str = ""
    avatar_url: str = ""


class ChatInfo(BaseModel):
    model_config = ConfigDict(extra="ignore")
    chat_id: str = ""
    name: str = ""
    description: str = ""
    chat_type: str = "group"
    member_total: int = 0
    external: bool = False
    owner_id: str = ""


class MemberItem(BaseModel):
    model_config = ConfigDict(extra="ignore")
    member_id: str = ""
    name: str = ""
    member_id_type: str = "open_id"
    tenant_key: str = ""


class CardActionOperator(BaseModel):
    model_config = ConfigDict(extra="ignore")
    open_id: str = ""
    union_id: str = ""
    user_id: str = ""


class CardActionContext(BaseModel):
    model_config = ConfigDict(extra="ignore")
    open_message_id: str = ""
    open_chat_id: str = ""


class CardActionEvent(BaseModel):
    """``card.action.trigger`` event structure."""

    model_config = ConfigDict(extra="ignore")
    operator: CardActionOperator = Field(default_factory=CardActionOperator)
    context: CardActionContext = Field(default_factory=CardActionContext)
    action: dict[str, Any] = Field(default_factory=dict)


class PagedList(BaseModel):
    items: list[dict[str, Any]] = Field(default_factory=list)
    page_token: str = ""
    has_more: bool = False
    total: int = 0
