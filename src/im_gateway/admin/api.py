"""FastAPI router exposing the RBAC-protected management REST API."""

from __future__ import annotations

import functools
import inspect
from typing import Any, Callable

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from im_gateway.admin.auth import AdminAuthManager, AdminGuard, Principal, TokenIssueRequest
from im_gateway.admin.schemas import (
    AgentTestRequest,
    ArchiveReplayRequest,
    ConfigValidateRequest,
    DLQDeleteRequest,
    DLQReplayRequest,
    FallbackChainRequest,
    MemoryCreateRequest,
    MemoryDeleteRequest,
    PluginConfigRequest,
    PluginEnabledRequest,
    PluginInstallRequest,
    PolicyRulesRequest,
    ProfileSwitchRequest,
    QueueRetryRequest,
    ReminderCreateRequest,
    RetentionPolicyRequest,
    RoleAssignRequest,
    RoleCreateRequest,
    RoleUpdateRequest,
    RulesUpdateRequest,
    SessionPatchRequest,
    SimulateChatRequest,
    SnapshotCreateRequest,
    SnapshotRollbackRequest,
    ThreatInspectRequest,
    ABACRulesUpdateRequest,
    ABACTestRequest,
    ApprovalDecideRequest,
    CronJobCreateRequest,
    CronJobUpdateRequest,
    KBAttachmentIngestRequest,
    KBCreateRequest,
    KBIngestRequest,
    KBSearchRequest,
    KBUpdateRequest,
)
from im_gateway.admin.service import AdminService
from im_gateway.admin.ui import render_console_html
from im_gateway.kb.service import KnowledgeBaseError
from im_gateway.observability.logging import get_logger

logger = get_logger("admin.api")


def create_admin_router(
    service: AdminService,
    auth_manager: AdminAuthManager,
    guard: AdminGuard,
    *,
    api_prefix: str = "/admin/api/v1",
    ui_base_path: str = "/admin",
) -> APIRouter:
    router = APIRouter()

    def guarded(permission: str | None):
        def deco(fn: Callable):
            sig = inspect.signature(fn)
            principal_param = inspect.Parameter(
                "_guard_principal", kind=inspect.Parameter.KEYWORD_ONLY,
                default=Depends(guard.require(permission)),
            )

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any):
                kwargs.pop("_guard_principal", None)
                try:
                    res = fn(*args, **kwargs)
                    if inspect.isawaitable(res):
                        res = await res
                    return res
                except HTTPException:
                    raise
                except KnowledgeBaseError as exc:
                    raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
                except KeyError as exc:
                    raise HTTPException(status_code=404, detail=str(exc.args[0] if exc.args else exc)) from exc
                except PermissionError as exc:
                    raise HTTPException(status_code=403, detail=str(exc)) from exc
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail=str(exc)) from exc
                except TimeoutError as exc:
                    raise HTTPException(status_code=504, detail=f"操作超时：{exc}") from exc
                except RuntimeError as exc:
                    raise HTTPException(status_code=503, detail=str(exc)) from exc

            base_params = [p for p in sig.parameters.values() if p.name != "_guard_principal"]
            async_wrapper.__signature__ = sig.replace(parameters=base_params + [principal_param])  # type: ignore[attr-defined]
            return async_wrapper
        return deco

    # ---- Console SPA -------------------------------------------------
    @router.get(f"{ui_base_path}", include_in_schema=False, response_class=HTMLResponse)
    @router.get(f"{ui_base_path}/", include_in_schema=False, response_class=HTMLResponse)
    async def console_page() -> HTMLResponse:
        return HTMLResponse(render_console_html(api_prefix=api_prefix))

    # ---- Auth --------------------------------------------------------
    @router.post(f"{api_prefix}/auth/token")
    async def issue_token(body: TokenIssueRequest, _principal: Principal = Depends(guard.require("overview:read"))) -> dict[str, Any]:
        if _principal.via != "bootstrap" and body.subject != _principal.subject:
            raise HTTPException(status_code=403, detail="非超级管理员只能为自己签发访问令牌")
        if body.ttl_seconds < 60 or body.ttl_seconds > 86400 * 7:
            raise HTTPException(status_code=400, detail="ttl_seconds 须在 60 到 604800 之间")
        tok = auth_manager.issue_token(body.subject, scopes=body.scopes, ttl_seconds=body.ttl_seconds)
        return {"token": tok, "expires_in": body.ttl_seconds, "subject": body.subject}

    @router.get(f"{api_prefix}/auth/me")
    async def whoami(_principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        perms = []
        for p in ("overview:read", "sessions:write", "dlq:write", "plugins:write", "agents:write", "config:write", "rbac:write", "compliance:write", "audit:read"):
            allowed = _principal.via == "bootstrap" or (
                service.rbac.authorize(_principal.subject, p) if service.rbac is not None else True
            )
            perms.append({"permission": p, "allowed": allowed})
        return {"principal": _principal.to_dict(), "permissions": perms, "api_prefix": api_prefix}

    # ---- Overview, health, report, adapters --------------------------
    @router.get(f"{api_prefix}/overview")
    @guarded("overview:read")
    async def overview() -> dict[str, Any]:
        return service.overview()

    @router.get(f"{api_prefix}/health")
    @guarded("overview:read")
    async def health() -> JSONResponse:
        code, body = service.health()
        return JSONResponse(body, status_code=code)

    @router.get(f"{api_prefix}/report")
    @guarded("overview:read")
    async def report(hours: int = Query(default=24, ge=1, le=720), fmt: str = "json") -> Any:
        rep = service.operations_report(hours=hours, markdown=(fmt == "markdown"))
        if fmt == "markdown":
            return PlainTextResponse(rep, media_type="text/markdown; charset=utf-8")
        return rep

    @router.get(f"{api_prefix}/adapters")
    @guarded("overview:read")
    async def adapters() -> dict[str, Any]:
        return service.adapters_info()

    # ---- Sessions ----------------------------------------------------
    @router.get(f"{api_prefix}/sessions")
    @guarded("sessions:read")
    async def list_sessions(
        channel: str | None = None, state: str | None = None, search: str = "",
        limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
        _principal: Principal = Depends(guard.require(None)),
    ) -> dict[str, Any]:
        return service.list_sessions(channel=channel, state=state, search=search, limit=limit, offset=offset, principal=_principal)

    @router.get(f"{api_prefix}/sessions/{{channel}}/{{chat_id}}")
    @guarded("sessions:read")
    async def get_session(channel: str, chat_id: str, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        data = service.get_session(channel, chat_id, principal=_principal)
        if data is None:
            raise HTTPException(status_code=404, detail="会话不存在")
        return data

    @router.patch(f"{api_prefix}/sessions/{{channel}}/{{chat_id}}")
    @guarded("sessions:write")
    async def patch_session(channel: str, chat_id: str, body: SessionPatchRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.patch_session(
            channel, chat_id, profile=body.profile, persona=body.persona,
            system_prompt=body.system_prompt, clear_profile=body.clear_profile, actor=_principal.subject,
        )

    @router.delete(f"{api_prefix}/sessions/{{channel}}/{{chat_id}}")
    @guarded("sessions:write")
    async def delete_session(channel: str, chat_id: str, messages_only: bool = False, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        service.delete_session(channel, chat_id, actor=_principal.subject, keep_messages_only=messages_only)
        return {"ok": True}

    # ---- Messages ----------------------------------------------------
    @router.get(f"{api_prefix}/messages")
    @guarded("messages:read")
    async def list_messages(
        channel: str | None = None, chat_id: str | None = None, sender_id: str | None = None,
        direction: str | None = None, search: str = "",
        limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
        _principal: Principal = Depends(guard.require(None)),
    ) -> dict[str, Any]:
        return service.list_messages(
            channel=channel, chat_id=chat_id, sender_id=sender_id, direction=direction,
            search=search, limit=limit, offset=offset, principal=_principal,
        )

    @router.get(f"{api_prefix}/attachments")
    @guarded("messages:read")
    async def list_attachments(
        channel: str | None = None, chat_id: str | None = None, sender_id: str | None = None,
        kind: str | None = None, status: str | None = None, search: str = "",
        limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
        _principal: Principal = Depends(guard.require(None)),
    ) -> dict[str, Any]:
        return service.list_attachments(
            channel=channel, chat_id=chat_id, sender_id=sender_id, kind=kind, status=status,
            search=search, limit=limit, offset=offset, principal=_principal,
        )

    @router.get(f"{api_prefix}/attachments/{{attachment_ref}}")
    @guarded("messages:read")
    async def get_attachment(attachment_ref: str, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        data = service.get_attachment(attachment_ref, principal=_principal)
        if data is None:
            raise HTTPException(status_code=404, detail="附件记录不存在或前缀不唯一")
        return data

    # ---- Queue, events, DLQ, replay ---------------------------------
    @router.get(f"{api_prefix}/events")
    @guarded("queue:read")
    async def list_events(
        status: str | None = None, channel: str | None = None,
        limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        return service.list_events(status=status, channel=channel, limit=limit, offset=offset)

    @router.post(f"{api_prefix}/queue/pause")
    @guarded("queue:write")
    async def pause_queue(_principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.set_queue_paused(True, actor=_principal.subject)

    @router.post(f"{api_prefix}/queue/resume")
    @guarded("queue:write")
    async def resume_queue(_principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.set_queue_paused(False, actor=_principal.subject)

    @router.post(f"{api_prefix}/queue/retry")
    @guarded("queue:write")
    async def retry_events(body: QueueRetryRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.retry_events(body.queue_ids, actor=_principal.subject)

    @router.get(f"{api_prefix}/dlq")
    @guarded("dlq:read")
    async def list_dlq(
        limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
        channel: str | None = None, unreplayed_only: bool = False, chat_id: str | None = None,
    ) -> dict[str, Any]:
        return service.list_dlq(limit=limit, offset=offset, channel=channel, unreplayed_only=unreplayed_only, chat_id=chat_id)

    @router.post(f"{api_prefix}/dlq/replay")
    @guarded("dlq:write")
    async def replay_dlq(body: DLQReplayRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.replay_dlq(body, actor=_principal.subject)

    @router.post(f"{api_prefix}/dlq/delete")
    @guarded("dlq:write")
    async def delete_dlq(body: DLQDeleteRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.delete_dlq(body, actor=_principal.subject)

    @router.post(f"{api_prefix}/replay/archive")
    @guarded("replay:write")
    async def replay_archive(body: ArchiveReplayRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return await service.replay_archive(body, actor=_principal.subject)

    # ---- Plugins -----------------------------------------------------
    @router.get(f"{api_prefix}/plugins")
    @guarded("plugins:read")
    async def list_plugins() -> dict[str, Any]:
        return {"items": service.list_plugins()}

    @router.get(f"{api_prefix}/plugins/hooks")
    @guarded("plugins:read")
    async def plugin_hooks() -> dict[str, Any]:
        return service.hooks_status()

    @router.post(f"{api_prefix}/plugins/reload-all")
    @guarded("plugins:write")
    async def reload_all_plugins(_principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.reload_plugin(None, actor=_principal.subject)

    @router.post(f"{api_prefix}/plugins/install")
    @guarded("plugins:write")
    async def install_plugin(body: PluginInstallRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.install_plugin(body.archive_path, actor=_principal.subject)

    @router.post(f"{api_prefix}/plugins/{{name}}/enabled")
    @guarded("plugins:write")
    async def set_plugin_enabled(name: str, body: PluginEnabledRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.set_plugin_enabled(name, body.enabled, actor=_principal.subject)

    @router.post(f"{api_prefix}/plugins/{{name}}/reload")
    @guarded("plugins:write")
    async def reload_plugin(name: str, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.reload_plugin(name, actor=_principal.subject)

    @router.put(f"{api_prefix}/plugins/{{name}}/config")
    @guarded("plugins:write")
    async def update_plugin_config(name: str, body: PluginConfigRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.update_plugin_config(name, body.config, actor=_principal.subject)

    @router.post(f"{api_prefix}/plugins/{{name}}/rollback")
    @guarded("plugins:write")
    async def rollback_plugin(name: str, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.rollback_plugin(name, actor=_principal.subject)

    # ---- Agents & rules ----------------------------------------------
    @router.get(f"{api_prefix}/agents")
    @guarded("agents:read")
    async def list_agents() -> dict[str, Any]:
        return service.list_agents()

    @router.get(f"{api_prefix}/tools")
    @guarded("agents:read")
    async def list_tools() -> dict[str, Any]:
        return service.list_tools()

    # ---- Knowledge base & hybrid RAG ---------------------------------
    @router.get(f"{api_prefix}/kb/collections")
    @guarded("memories:read")
    async def list_kb_collections() -> dict[str, Any]:
        return service.list_kb_collections()

    @router.post(f"{api_prefix}/kb/collections")
    @guarded("memories:write")
    async def create_kb_collection(body: KBCreateRequest) -> dict[str, Any]:
        return service.create_kb_collection(body)

    @router.patch(f"{api_prefix}/kb/collections/{{collection_ref}}")
    @guarded("memories:write")
    async def update_kb_collection(collection_ref: str, body: KBUpdateRequest) -> dict[str, Any]:
        return service.update_kb_collection(collection_ref, body)

    @router.delete(f"{api_prefix}/kb/collections/{{collection_ref}}")
    @guarded("memories:write")
    async def delete_kb_collection(collection_ref: str) -> dict[str, Any]:
        return service.delete_kb_collection(collection_ref)

    @router.get(f"{api_prefix}/kb/documents")
    @guarded("memories:read")
    async def list_kb_documents(
        collection: str = "", status: str | None = None, search: str = "",
        limit: int = Query(default=50, ge=1, le=500), offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        return service.list_kb_documents(collection=collection, status=status, search=search, limit=limit, offset=offset)

    @router.get(f"{api_prefix}/kb/documents/{{doc_ref}}")
    @guarded("memories:read")
    async def get_kb_document(doc_ref: str) -> dict[str, Any]:
        data = service.get_kb_document(doc_ref)
        if data is None:
            raise HTTPException(status_code=404, detail="知识库文档不存在")
        return data

    @router.delete(f"{api_prefix}/kb/documents/{{doc_ref}}")
    @guarded("memories:write")
    async def delete_kb_document(doc_ref: str) -> dict[str, Any]:
        return service.delete_kb_document(doc_ref)

    @router.post(f"{api_prefix}/kb/ingest")
    @guarded("memories:write")
    async def ingest_kb_text(body: KBIngestRequest) -> dict[str, Any]:
        return service.ingest_kb_text(body)

    @router.post(f"{api_prefix}/kb/ingest-attachment")
    @guarded("memories:write")
    async def ingest_kb_attachment(body: KBAttachmentIngestRequest) -> dict[str, Any]:
        return service.ingest_kb_attachment(body)

    @router.post(f"{api_prefix}/kb/search")
    @guarded("memories:read")
    async def search_kb(body: KBSearchRequest) -> dict[str, Any]:
        return service.search_kb(body)

    @router.post(f"{api_prefix}/agents/switch")
    @guarded("agents:write")
    async def switch_profile(body: ProfileSwitchRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.switch_default_profile(body.profile, actor=_principal.subject)

    @router.post(f"{api_prefix}/agents/fallback-chain")
    @guarded("agents:write")
    async def set_fallback_chain(body: FallbackChainRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.set_fallback_chain(body, actor=_principal.subject)

    @router.post(f"{api_prefix}/agents/test")
    @guarded("agents:write")
    async def test_agent(body: AgentTestRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return await service.test_agent(body, actor=_principal.subject)

    @router.get(f"{api_prefix}/rules")
    @guarded("agents:read")
    async def list_rules() -> dict[str, Any]:
        return service.list_rules()

    @router.put(f"{api_prefix}/rules")
    @guarded("agents:write")
    async def replace_rules(body: RulesUpdateRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.replace_rules(body.rules, actor=_principal.subject)

    @router.post(f"{api_prefix}/chat/simulate")
    @guarded("agents:write")
    async def simulate_chat(body: SimulateChatRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return await service.simulate_chat(body, actor=_principal.subject)

    # ---- Config & snapshots -----------------------------------------
    @router.get(f"{api_prefix}/config")
    @guarded("config:read")
    async def get_config() -> dict[str, Any]:
        return {"config": service.redacted_config()}

    @router.post(f"{api_prefix}/config/validate")
    @guarded("config:read")
    async def validate_config(body: ConfigValidateRequest) -> dict[str, Any]:
        return service.validate_config(body)

    @router.post(f"{api_prefix}/config/snapshots")
    @guarded("config:write")
    async def create_snapshot(body: SnapshotCreateRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.create_snapshot(body.note, body.author, actor=_principal.subject)

    @router.get(f"{api_prefix}/config/snapshots")
    @guarded("config:read")
    async def list_snapshots(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        return {"items": service.list_snapshots(limit)}

    @router.get(f"{api_prefix}/config/snapshots/diff")
    @guarded("config:read")
    async def diff_snapshots(from_version: int, to_version: int) -> dict[str, Any]:
        return {"from": from_version, "to": to_version, "diff": service.diff_snapshots(from_version, to_version)}

    @router.post(f"{api_prefix}/config/snapshots/rollback")
    @guarded("config:write")
    async def rollback_snapshot(body: SnapshotRollbackRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.rollback_snapshot(body.version, actor=_principal.subject)

    # ---- Audit, metrics, traces, alerts ------------------------------
    @router.get(f"{api_prefix}/audit")
    @guarded("audit:read")
    async def list_audit(
        limit: int = Query(default=100, ge=1, le=500), before_seq: int | None = None,
        actor: str | None = None, event: str | None = None,
    ) -> dict[str, Any]:
        return service.list_audit(limit=limit, before_seq=before_seq, actor=actor, event=event)

    @router.get(f"{api_prefix}/audit/verify")
    @guarded("audit:read")
    async def verify_audit() -> dict[str, Any]:
        return service.verify_audit()

    @router.post(f"{api_prefix}/audit/checkpoint")
    @guarded("audit:write")
    async def audit_checkpoint(_principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.create_audit_checkpoint(actor=_principal.subject)

    @router.get(f"{api_prefix}/metrics")
    @guarded("metrics:read")
    async def metrics_json() -> dict[str, Any]:
        return service.metrics_summary()

    @router.get(f"{api_prefix}/traces")
    @guarded("metrics:read")
    async def list_traces(limit: int = Query(default=50, ge=1, le=200), service_name: str | None = None) -> dict[str, Any]:
        return service.list_traces(limit=limit, service=service_name)

    @router.get(f"{api_prefix}/traces/{{trace_id}}")
    @guarded("metrics:read")
    async def get_trace(trace_id: str) -> dict[str, Any]:
        return service.get_trace(trace_id)

    @router.get(f"{api_prefix}/alerts")
    @guarded("alerts:read")
    async def list_alerts(status: str | None = None, limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        return service.list_alerts(status=status, limit=limit)

    @router.post(f"{api_prefix}/alerts/{{alert_id}}/resolve")
    @guarded("alerts:write")
    async def resolve_alert(alert_id: str, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.resolve_alert(alert_id, actor=_principal.subject)

    @router.post(f"{api_prefix}/alerts/evaluate")
    @guarded("alerts:write")
    async def evaluate_alerts(_principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return await service.evaluate_alerts(actor=_principal.subject)

    # ---- RBAC --------------------------------------------------------
    @router.get(f"{api_prefix}/rbac/roles")
    @guarded("rbac:read")
    async def list_roles() -> dict[str, Any]:
        return service.list_roles()

    @router.post(f"{api_prefix}/rbac/roles")
    @guarded("rbac:write")
    async def create_role(body: RoleCreateRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.create_role(body, actor=_principal.subject)

    @router.put(f"{api_prefix}/rbac/roles/{{name}}")
    @guarded("rbac:write")
    async def update_role(name: str, body: RoleUpdateRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.update_role(name, body.permissions, actor=_principal.subject)

    @router.delete(f"{api_prefix}/rbac/roles/{{name}}")
    @guarded("rbac:write")
    async def delete_role(name: str, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.delete_role(name, actor=_principal.subject)

    @router.get(f"{api_prefix}/rbac/assignments")
    @guarded("rbac:read")
    async def list_assignments(limit: int = Query(default=500, ge=1, le=2000)) -> dict[str, Any]:
        return service.list_assignments(limit)

    @router.post(f"{api_prefix}/rbac/assign")
    @guarded("rbac:write")
    async def assign_role(body: RoleAssignRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.assign_role(body, actor=_principal.subject)

    @router.post(f"{api_prefix}/rbac/revoke")
    @guarded("rbac:write")
    async def revoke_role(body: RoleAssignRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.revoke_role(body, actor=_principal.subject)

    @router.get(f"{api_prefix}/rbac/explain")
    @guarded("rbac:read")
    async def explain_rbac(subject_id: str, permission: str) -> dict[str, Any]:
        return service.explain_permission(subject_id, permission)

    # ---- Memories & reminders ---------------------------------------
    @router.get(f"{api_prefix}/memories")
    @guarded("memories:read")
    async def list_memories(subject_id: str = "", scope: str = "user", limit: int = Query(default=200, ge=1, le=1000)) -> dict[str, Any]:
        return service.list_memories(subject_id=subject_id, scope=scope, limit=limit)

    @router.post(f"{api_prefix}/memories")
    @guarded("memories:write")
    async def create_memory(body: MemoryCreateRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.create_memory(body, actor=_principal.subject)

    @router.post(f"{api_prefix}/memories/delete")
    @guarded("memories:write")
    async def delete_memories(body: MemoryDeleteRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.delete_memories(body.memory_ids, actor=_principal.subject)

    @router.get(f"{api_prefix}/reminders")
    @guarded("reminders:read")
    async def list_reminders(chat_id: str | None = None, status: str | None = None) -> dict[str, Any]:
        return service.list_reminders(chat_id=chat_id, status=status)

    @router.post(f"{api_prefix}/reminders")
    @guarded("reminders:write")
    async def create_reminder(body: ReminderCreateRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.create_reminder(body, actor=_principal.subject)

    @router.post(f"{api_prefix}/reminders/{{reminder_id}}/cancel")
    @guarded("reminders:write")
    async def cancel_reminder(reminder_id: str, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.cancel_reminder(reminder_id, actor=_principal.subject)

    # ---- Compliance, policy & threat --------------------------------
    @router.post(f"{api_prefix}/compliance/export")
    @guarded("compliance:read")
    async def compliance_export(body: dict[str, Any] | None = None, _principal: Principal = Depends(guard.require(None))) -> JSONResponse:
        subject_id = (body or {}).get("subject_id", "")
        scope = (body or {}).get("scope", "all")
        data = service.compliance_export(subject_id, scope, actor=_principal.subject, principal=_principal)
        return JSONResponse(
            data,
            headers={"Content-Disposition": f'attachment; filename="export-{subject_id[:12]}.json"'},
        )

    @router.post(f"{api_prefix}/compliance/erase")
    @guarded("compliance:write")
    async def compliance_erase(body: dict[str, Any], _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        from im_gateway.admin.schemas import ComplianceEraseRequest

        req = ComplianceEraseRequest.model_validate(body)
        return service.compliance_erase(req.subject_id, req.scope, req.confirm, req.reason, actor=_principal.subject)

    @router.get(f"{api_prefix}/compliance/policies")
    @guarded("compliance:read")
    async def list_policies() -> dict[str, Any]:
        return service.list_policies()

    @router.post(f"{api_prefix}/compliance/policies")
    @guarded("compliance:write")
    async def set_policy(body: RetentionPolicyRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.set_retention_policy(body, actor=_principal.subject)

    @router.put(f"{api_prefix}/policy/rules")
    @guarded("threat:write")
    async def update_policy_rules(body: PolicyRulesRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.replace_policy_rules(body.default_allow, body.rules, actor=_principal.subject)

    @router.post(f"{api_prefix}/security/threat/inspect")
    @guarded("threat:read")
    async def threat_inspect(body: ThreatInspectRequest) -> dict[str, Any]:
        return service.threat_inspect(body)

    # ---- Approvals, Cron jobs & ABAC -----------------------------------
    @router.get(f"{api_prefix}/approvals")
    @guarded("approvals:read")
    async def list_approvals(status: str | None = None, limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        return service.list_approvals(status=status, limit=limit)

    @router.post(f"{api_prefix}/approvals/{{request_id}}/decide")
    @guarded("approvals:write")
    async def decide_approval(request_id: str, body: ApprovalDecideRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return await service.decide_approval(request_id, body, actor=_principal.subject)

    @router.get(f"{api_prefix}/cron/jobs")
    @guarded("cron:read")
    async def list_cron_jobs(enabled_only: bool = False) -> dict[str, Any]:
        return service.list_cron_jobs(enabled_only=enabled_only)

    @router.post(f"{api_prefix}/cron/jobs")
    @guarded("cron:write")
    async def create_cron_job(body: CronJobCreateRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.create_cron_job(body, actor=_principal.subject)

    @router.patch(f"{api_prefix}/cron/jobs/{{job_id}}")
    @guarded("cron:write")
    async def update_cron_job(job_id: str, body: CronJobUpdateRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.update_cron_job(job_id, body, actor=_principal.subject)

    @router.delete(f"{api_prefix}/cron/jobs/{{job_id}}")
    @guarded("cron:write")
    async def delete_cron_job(job_id: str, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.delete_cron_job(job_id, actor=_principal.subject)

    @router.get(f"{api_prefix}/cron/jobs/{{job_id}}/runs")
    @guarded("cron:read")
    async def cron_job_runs(job_id: str, limit: int = Query(default=20, ge=1, le=200)) -> dict[str, Any]:
        return service.cron_job_runs(job_id, limit=limit)

    @router.post(f"{api_prefix}/cron/jobs/{{job_id}}/run")
    @guarded("cron:write")
    async def run_cron_job_now(job_id: str, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return await service.run_cron_job_now(job_id, actor=_principal.subject)

    @router.get(f"{api_prefix}/abac/rules")
    @guarded("abac:read")
    async def get_abac_rules() -> dict[str, Any]:
        return service.get_abac_rules()

    @router.put(f"{api_prefix}/abac/rules")
    @guarded("abac:write")
    async def update_abac_rules(body: ABACRulesUpdateRequest, _principal: Principal = Depends(guard.require(None))) -> dict[str, Any]:
        return service.update_abac_rules(body, actor=_principal.subject)

    @router.post(f"{api_prefix}/abac/test")
    @guarded("abac:read")
    async def test_abac(body: ABACTestRequest) -> dict[str, Any]:
        return service.test_abac(body)

    return router
