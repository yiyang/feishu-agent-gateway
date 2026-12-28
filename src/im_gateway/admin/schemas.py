"""Pydantic request DTOs for the management REST API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class DLQReplayRequest(BaseModel):
    ids: list[int] | None = None
    channel: str | None = None
    limit: int = Field(default=100, ge=1, le=1000)
    dry_run: bool = False


class DLQDeleteRequest(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=1000)


class ArchiveReplayRequest(BaseModel):
    chat_id: str | None = None
    channel: str | None = None
    since_minutes: int = Field(default=60, ge=1, le=10080)
    limit: int = Field(default=100, ge=1, le=1000)
    handler: str = "agent"
    dry_run: bool = True


class QueueRetryRequest(BaseModel):
    queue_ids: list[int] = Field(min_length=1, max_length=500)


class PluginConfigRequest(BaseModel):
    config: dict[str, Any]


class PluginInstallRequest(BaseModel):
    archive_path: str = Field(min_length=1, max_length=1024)


class PluginEnabledRequest(BaseModel):
    enabled: bool


class ProfileSwitchRequest(BaseModel):
    profile: str = Field(min_length=1, max_length=64)


class FallbackChainRequest(BaseModel):
    chain: list[str]


class AgentTestRequest(BaseModel):
    profile: str | None = None
    prompt: str = Field(min_length=1, max_length=32000)
    allow_fallback: bool = True


class RulesUpdateRequest(BaseModel):
    rules: list[dict[str, Any]]


class SessionPatchRequest(BaseModel):
    profile: str | None = None
    persona: str | None = None
    system_prompt: str | None = None
    clear_profile: bool = False


class ConfigValidateRequest(BaseModel):
    patch: dict[str, Any]


class SnapshotCreateRequest(BaseModel):
    note: str = ""
    author: str = ""


class SnapshotRollbackRequest(BaseModel):
    version: int = Field(ge=1)


class RoleCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=64)
    permissions: list[str] = Field(default_factory=list)
    description: str = ""
    parent_role: str = ""


class RoleUpdateRequest(BaseModel):
    permissions: list[str]


class RoleAssignRequest(BaseModel):
    subject_id: str = Field(min_length=1, max_length=128)
    role_name: str = Field(min_length=1, max_length=64)
    scope: str = "*"


class MemoryCreateRequest(BaseModel):
    subject_id: str = Field(min_length=1, max_length=128)
    content: str = Field(min_length=1, max_length=8000)
    scope: str = "user"
    kind: str = "fact"
    importance: float = Field(default=1.0, ge=0.1, le=5.0)


class MemoryDeleteRequest(BaseModel):
    memory_ids: list[str] = Field(min_length=1, max_length=500)


class ReminderCreateRequest(BaseModel):
    channel: str = "feishu"
    chat_id: str = Field(min_length=1)
    target_id: str = ""
    text: str = Field(min_length=1, max_length=2000)
    when: str = Field(min_length=1, description="自然时间表达式，如 10m、每30m、明天09:00、ISO时间")
    repeat_seconds: int = Field(default=0, ge=0, le=86400 * 30)


class ComplianceExportRequest(BaseModel):
    subject_id: str = Field(min_length=1, max_length=128)
    scope: str = "all"


class ComplianceEraseRequest(BaseModel):
    subject_id: str = Field(min_length=1, max_length=128)
    scope: str = "all"
    confirm: bool = False
    reason: str = "data_subject_request"


class RetentionPolicyRequest(BaseModel):
    policy_name: str = Field(min_length=1, max_length=64)
    target: str = Field(min_length=1)
    ttl_days: int = Field(ge=1, le=3650)
    enabled: bool = True


class PolicyRulesRequest(BaseModel):
    default_allow: bool = True
    rules: list[dict[str, Any]]


class SimulateChatRequest(BaseModel):
    channel: str = "feishu"
    chat_id: str = Field(min_length=1)
    sender_id: str = "admin-simulator"
    text: str = Field(min_length=1, max_length=32000)
    profile: str | None = None
    run_policy: bool = True


class ThreatInspectRequest(BaseModel):
    text: str = Field(default="", max_length=100000)
    direction: Literal["inbound", "outbound", "command"] = "inbound"


class CronJobCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    cron_expr: str = Field(min_length=5, max_length=100)
    channel: str = "feishu"
    chat_id: str = Field(min_length=1, max_length=120)
    prompt_text: str = Field(min_length=1, max_length=16000)
    timezone: str = "Asia/Shanghai"
    sender_id: str = "cron"
    profile: str = ""
    misfire_policy: Literal["catchup_once", "skip", "fire_all"] = "catchup_once"
    overlap_policy: Literal["skip", "parallel"] = "skip"
    enabled: bool = True
    max_consecutive_failures: int = Field(default=5, ge=1, le=100)


class CronJobUpdateRequest(BaseModel):
    name: str | None = None
    cron_expr: str | None = None
    chat_id: str | None = None
    channel: str | None = None
    prompt_text: str | None = None
    profile: str | None = None
    enabled: bool | None = None
    misfire_policy: str | None = None
    overlap_policy: str | None = None


class ApprovalDecideRequest(BaseModel):
    action: Literal["approve", "reject"]
    reason: str = Field(default="", max_length=500)


class ABACRulesUpdateRequest(BaseModel):
    rules: list[dict[str, Any]]
    default_allow: bool | None = None


class ABACTestRequest(BaseModel):
    subject: str
    action: str
    resource: dict[str, Any] = Field(default_factory=dict)
    roles: list[str] = Field(default_factory=list)
    client_ip: str = ""
