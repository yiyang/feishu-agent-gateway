"""FastAPI application factory and full platform wiring.

Connects every domain built across the rewrite phases:
  * Multi-IM adapter registry (Feishu always; WeCom / DingTalk / Slack when creds exist)
  * Persistent leased worker pool (crash recovery + per-chat serial + DLQ) + ingress rules/rate limit
  * Multi-backend headless orchestrator with fallback + hybrid memory + budget + FSM runtime
  * Policy + prompt-injection threat guardrails + outbound secret redaction
  * Plugin pipeline (in-process or subprocess isolation) + HookBus
  * Voice ASR/TTS pipeline (optional via HTTP ASR/TTS endpoints) + background scheduler
  * W3C/OpenTelemetry tracing, Prometheus metrics, health probes, alert manager
  * RBAC-protected management API + SPA console under /admin
"""

from __future__ import annotations

import asyncio
import json
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse

from im_gateway.admin.api import create_admin_router
from im_gateway.admin.auth import AdminAuthManager, AdminGuard
from im_gateway.admin.service import AdminContext, AdminService
from im_gateway.agent.cost import BudgetGuard
from im_gateway.agent.memory import MemoryManager
from im_gateway.agent.orchestrator import MultiAgentOrchestrator
from im_gateway.agent.persona import PersonaRegistry
from im_gateway.agent.profiles import ProfileRegistry
from im_gateway.agent.provider import HeadlessAgentProvider
from im_gateway.agent.runtime import AgentRuntime
from im_gateway.agent.slash import parse_remind_when
from im_gateway.agent.tool_governance import ToolGovernor, tool_fingerprint
from im_gateway.agent.tools import ToolSpec, build_default_tools, current_tool_event_var
from im_gateway.kb.service import KnowledgeBaseService
from im_gateway.config.keyring import EnvelopeCipher, StaticKeyProvider
from im_gateway.config.loader import load_settings
from im_gateway.config.redaction import Redactor
from im_gateway.config.settings import Settings, StorageBackend
from im_gateway.config.snapshots import SnapshotStore
from im_gateway.domain.enums import ChannelType, DeliveryStatus, MessageType
from im_gateway.domain.events import EventEnvelope, OutboundMessage
from im_gateway.gateway.circuit import CircuitBreaker
from im_gateway.gateway.ingress import IngressPipeline
from im_gateway.gateway.ratelimit import HierarchicalRateLimiter, LimitRule
from im_gateway.gateway.rules import RuleEngine
from im_gateway.gateway.scheduler import BackgroundScheduler
from im_gateway.gateway.worker import PersistentWorkerPool
from im_gateway.im.base import ChannelAdapter
from im_gateway.im.dingtalk.client import DingTalkClient
from im_gateway.im.feishu.client import FeishuClient
from im_gateway.im.feishu.crypto import SignatureError
from im_gateway.im.registry import AdapterRegistry
from im_gateway.im.slack.client import SlackClient
from im_gateway.im.wecom.client import WeComClient
from im_gateway.media.asr import HTTPASRProvider
from im_gateway.media.attachments import (
    AttachmentProcessor,
    VisionCaptioner,
    extract_attachment_refs,
    is_placeholder_only_text,
    make_downloader,
)
from im_gateway.media.documents import DocumentLimits
from im_gateway.media.pipeline import VoicePipeline
from im_gateway.media.storage import MediaStorage
from im_gateway.media.transcode import Transcoder
from im_gateway.media.tts import HTTPTTSProvider
from im_gateway.observability.alerts import AlertManager, default_alert_rules
from im_gateway.observability.health import HealthCheck, HealthService
from im_gateway.observability.logging import configure_logging, get_logger
from im_gateway.observability.metrics import metrics
from im_gateway.observability.otel import Tracer, extract_trace_context
from im_gateway.observability.prom import CONTENT_TYPE_PROMETHEUS, render_prometheus
from im_gateway.observability.tracing import set_trace_id
from im_gateway.plugins.hooks import HookBus
from im_gateway.plugins.loader import PluginLoader
from im_gateway.plugins.market import PluginPackageManager
from im_gateway.plugins.subprocess_host import SandboxedPluginLoader
from im_gateway.security.compliance import ComplianceService
from im_gateway.security.policy import PolicyEngine
from im_gateway.security.rbac import RBACEngine
from im_gateway.security.abac import ABACEngine
from im_gateway.security.approval import ApprovalService
from im_gateway.gateway.cron import CronJobStore, CronRunner
from im_gateway.im.feishu.streaming_card import StreamingCardSession
from im_gateway.security.threat import ThreatDetector
from im_gateway.storage.attachments import AttachmentRepository
from im_gateway.storage.postgres import PGQueueRepository, PostgresRepository
from im_gateway.storage.repositories import (
    AlertRepository,
    ArchiveRepository,
    AuditChainRepository,
    ComplianceRepository,
    DeadLetterRepository,
    MemoryRepository,
    QueueRepository,
    RBACRepository,
    ReminderRepository,
    TraceRepository,
    UsageRepository,
)
from im_gateway.storage.sqlite import SQLiteRepository

logger = get_logger("app")


@dataclass
class GatewayContainer:
    """Handles to live platform services exposed on ``app.state.gateway``."""

    settings: Settings
    repo: Any
    orchestrator: MultiAgentOrchestrator
    runtime: AgentRuntime
    workers: PersistentWorkerPool
    ingress: IngressPipeline
    adapters: AdapterRegistry
    rule_engine: RuleEngine
    profiles: ProfileRegistry
    plugins_inprocess: PluginLoader | None
    plugins_sandbox: SandboxedPluginLoader | None
    hook_bus: HookBus
    scheduler: BackgroundScheduler | None
    health: HealthService
    tracer: Tracer
    alert_manager: AlertManager
    admin_service: AdminService
    auth_manager: AdminAuthManager
    agent_handler: Any
    keyring: Any = None
    approval_service: Any = None
    cron_runner: Any = None
    cron_store: Any = None
    abac_engine: Any = None
    kb_service: Any = None


def _build_adapters(cfg: Settings) -> AdapterRegistry:
    registry = AdapterRegistry()
    registry.register(FeishuClient(cfg))
    if cfg.wecom_corp_id and cfg.wecom_corp_secret.get_secret_value():
        registry.register(WeComClient(
            corp_id=cfg.wecom_corp_id,
            corp_secret=cfg.wecom_corp_secret.get_secret_value(),
            agent_id=cfg.wecom_agent_id or 0,
            token=cfg.wecom_token,
            encoding_aes_key=cfg.wecom_aes_key,
        ))
    if cfg.dingtalk_secret or cfg.dingtalk_webhook_url:
        registry.register(DingTalkClient(
            secret=cfg.dingtalk_secret, webhook_url=cfg.dingtalk_webhook_url,
            require_sign=bool(cfg.dingtalk_secret),
        ))
    if cfg.slack_bot_token.get_secret_value() or cfg.slack_signing_secret.get_secret_value():
        registry.register(SlackClient(
            bot_token=cfg.slack_bot_token.get_secret_value(),
            signing_secret=cfg.slack_signing_secret.get_secret_value(),
        ))
    return registry


def build_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or load_settings()
    configure_logging(
        level=cfg.log_level,
        fmt=cfg.log_format.value,
        log_file=cfg.log_file,
        max_bytes=cfg.log_max_bytes,
        backup_count=cfg.log_backup_count,
    )

    is_pg = cfg.storage_backend is StorageBackend.POSTGRES
    if is_pg:
        repo: Any = PostgresRepository(cfg.postgres_dsn.get_secret_value(), pool_size=cfg.sqlite_pool_size * 2)
        repo.migrate()
        queue_repo: Any = PGQueueRepository(repo)  # native FOR UPDATE SKIP LOCKED for workers
    else:
        repo = SQLiteRepository(cfg.sqlite_path, pool_size=cfg.sqlite_pool_size)
        queue_repo = QueueRepository(repo)
    archive_repo: ArchiveRepository | None = ArchiveRepository(repo)

    usage_repo = UsageRepository(repo)
    reminder_repo = ReminderRepository(repo)
    trace_repo = TraceRepository(repo)
    dlq_repo = DeadLetterRepository(repo)
    audit_chain = AuditChainRepository(repo)
    attachment_repo = AttachmentRepository(repo, postgres=is_pg)
    alert_repo = AlertRepository(repo)
    memory_repo = MemoryRepository(repo)

    # ---- Agent orchestration & runtime ----------------------------------
    profiles = ProfileRegistry(extra_file=cfg.agent_profiles_file)
    default_profile_name = cfg.agent_provider if cfg.agent_provider in profiles.names() else "custom-stdio"
    orchestrator = MultiAgentOrchestrator(
        registry=profiles,
        default_profile=default_profile_name,
        fallback_chain=cfg.agent_fallback_chain or None,
        timeout_seconds=cfg.agent_timeout_seconds,
        working_dir=cfg.agent_working_dir,
        usage_repo=usage_repo,
    )
    provider = HeadlessAgentProvider(
        profiles.get(default_profile_name), default_timeout=cfg.agent_timeout_seconds,
        working_dir=cfg.agent_working_dir,
    )
    memory_manager = MemoryManager(memory_repo) if memory_repo is not None else None
    budget_guard = BudgetGuard(usage_repo) if usage_repo is not None else None
    personas = PersonaRegistry()

    def _tool_memory_search(query: str, context: Any = None) -> list[dict[str, Any]]:
        """Recall memories strictly scoped to the authenticated sender_id.

        Never accepts a user/subject id from model arguments — prevents the LLM
        from being talked into reading another user's private memory.
        """
        if memory_manager is None:
            return []
        sender_id = (context.sender_id or "") if context is not None else ""
        if not sender_id:
            raise PermissionError("memory_search 需要已认证的用户身份上下文")
        hits = memory_manager.recall(scope="user", subject_id=sender_id, query=query, top_k=5)
        return [{"kind": h.kind, "content": h.content} for h in hits]

    def _tool_create_reminder(when: str, text: str, context: Any = None) -> dict[str, Any]:
        chat_id = (context.chat_id or "") if context is not None else ""
        sender_id = (context.sender_id or "") if context is not None else ""
        if not chat_id or not sender_id:
            raise PermissionError("create_reminder 需要当前会话与用户身份上下文")
        run_at, repeat_seconds = parse_remind_when(when)
        channel_val = (context.channel or ChannelType.FEISHU.value) if context is not None else ChannelType.FEISHU.value
        target_id = chat_id if chat_id.startswith("oc_") else sender_id
        rid = uuid.uuid4().hex
        reminder_repo.create(
            reminder_id=rid, channel=channel_val, chat_id=chat_id, target_id=target_id,
            text=text, run_at=run_at, repeat_seconds=repeat_seconds, created_by=sender_id,
        )
        return {
            "reminder_id": rid[:12], "text": text, "run_at": run_at.isoformat(),
            "repeat_seconds": repeat_seconds, "message": f"已设置提醒：{text}（{run_at.isoformat()}）",
        }

    tool_governor: ToolGovernor | None = None
    tools = None
    if cfg.enable_agent_tools:
        tools = build_default_tools(
            memory_search_fn=_tool_memory_search,
            reminder_fn=_tool_create_reminder,
            allowed_http_hosts=tuple(cfg.tool_allowed_http_hosts),
        )
        tool_governor = ToolGovernor(
            granted_permissions=set(cfg.tool_granted_permissions) if cfg.tool_granted_permissions else None,
            medium_policy=cfg.tool_medium_risk_policy,
            high_policy=cfg.tool_high_risk_policy,
            require_approval_tools=cfg.tool_require_approval,
            max_total_calls=cfg.tool_max_total_calls,
            deduplicate=cfg.tool_deduplicate_calls,
            scan_outputs=cfg.tool_scan_outputs_for_injection,
            output_block_score=cfg.tool_output_block_score,
        )
    kb_service: KnowledgeBaseService | None = None
    if cfg.enable_kb:
        kb_service = KnowledgeBaseService(
            repo, settings=cfg,
            default_chunk_chars=cfg.kb_default_chunk_chars,
            default_chunk_overlap=cfg.kb_default_chunk_overlap,
            max_document_chars=cfg.kb_max_document_chars,
            default_top_k=cfg.kb_default_top_k,
            max_context_chars=cfg.kb_max_context_chars,
            auto_threat_scan=cfg.kb_threat_scan,
        )
        if tools is not None:
            async def _kb_search_tool(args: dict[str, Any], context: Any = None) -> dict[str, Any]:
                if kb_service is None:
                    return {"results": [], "count": 0}
                sender_id = (context.sender_id or "") if context is not None else ""
                chat_id = (context.chat_id or "") if context is not None else ""
                kres = await asyncio.to_thread(
                    kb_service.search, args["query"],
                    sender_id=sender_id, chat_id=chat_id,
                    top_k=int(args.get("top_k") or cfg.kb_default_top_k),
                    record_citations=False,
                )
                return {
                    "count": kres["count"],
                    "results": [
                        {"label": h["label"], "title": h["title"], "heading": h["heading"],
                         "snippet": h["snippet"], "score": h["score"]}
                        for h in kres["hits"]
                    ],
                }

            tools.register(ToolSpec(
                name="kb_search",
                description="在当前用户有权限访问的知识库中混合检索相关资料（返回标题、章节与内容片段）",
                parameters={
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "maxLength": 300},
                        "top_k": {"type": "integer", "minimum": 1, "maximum": 8},
                    },
                    "required": ["query"],
                },
                handler=_kb_search_tool, permission="kb:read", risk_level="low",
            ))

    runtime = AgentRuntime(
        provider=provider, repo=repo, settings=cfg, personas=personas,
        orchestrator=orchestrator, memory_manager=memory_manager,
        tool_registry=tools, budget_guard=budget_guard, reminder_repo=reminder_repo,
        max_tool_rounds=cfg.tool_max_rounds, tool_governor=tool_governor, kb_service=kb_service,
    )

    # ---- Channels, rate limit & rules -----------------------------------
    adapters = _build_adapters(cfg)
    rate_limiter = HierarchicalRateLimiter(
        global_rule=LimitRule("global", limit=cfg.rate_limit_per_minute, window_seconds=60.0),
        user_rule=LimitRule("user", limit=cfg.rate_limit_per_minute, window_seconds=60.0),
    )
    rule_engine = RuleEngine(default_handler="agent", default_profile=default_profile_name)

    # ---- Plugins & Hooks ------------------------------------------------
    hook_bus = HookBus()
    data_dir = Path(cfg.agent_working_dir) if cfg.agent_working_dir else cfg.sqlite_path.parent
    plugin_root = data_dir / "plugins"
    plugins_inprocess: PluginLoader | None = None
    plugins_sandbox: SandboxedPluginLoader | None = None
    if cfg.plugin_sandbox_mode != "off":
        from im_gateway.plugins.builtin_catalog import install_builtin_plugins

        if cfg.enable_builtin_plugins:
            try:
                install_builtin_plugins(plugin_root)
            except Exception as exc:
                logger.warning("builtin_plugins_install_failed", extra={"error": str(exc)})
        if cfg.plugin_sandbox_mode == "subprocess":
            plugins_sandbox = SandboxedPluginLoader(plugin_root, hook_bus=hook_bus)
            try:
                plugins_sandbox.load_all()
            except Exception as exc:
                logger.warning("subprocess_plugins_load_failed", extra={"error": str(exc)})
        else:
            plugins_inprocess = PluginLoader(plugin_root, hook_bus=hook_bus)
            try:
                plugins_inprocess.reload_all()
            except Exception as exc:
                logger.warning("plugins_load_failed", extra={"error": str(exc)})

    if plugins_inprocess is not None:
        plugins_inprocess.set_hook_bus(hook_bus)

    async def _prompt_hook_bridge(prompt_text: str, ev: EventEnvelope) -> str:
        res = await hook_bus.run(
            "pre_agent_prompt",
            {"text": prompt_text, "profile": orchestrator.default_profile, "event_id": ev.event_id, "chat_id": ev.chat_id},
        )
        out = res.get("text")
        return out if isinstance(out, str) and out.strip() else prompt_text

    runtime.prompt_hook = _prompt_hook_bridge

    pkg_manager = PluginPackageManager(plugin_root.parent / "plugin_packages")

    # ---- Media / voice pipeline ----------------------------------------
    media_storage = MediaStorage(
        data_dir / "media",
        max_total_bytes=cfg.attachment_storage_quota_mb * 1024 * 1024,
        max_single_file_bytes=cfg.attachment_max_file_mb * 1024 * 1024,
        default_ttl_seconds=cfg.attachment_ttl_hours * 3600.0,
    )
    transcoder = Transcoder()
    asr_providers = []
    tts_providers = []
    if cfg.asr_base_url:
        asr_providers.append(HTTPASRProvider(
            base_url=cfg.asr_base_url, api_key=cfg.asr_api_key.get_secret_value(), provider_name="http-asr"
        ))
    if cfg.tts_base_url:
        tts_providers.append(HTTPTTSProvider(
            base_url=cfg.tts_base_url, api_key=cfg.tts_api_key.get_secret_value(),
            model=cfg.tts_model, default_voice=cfg.tts_voice,
        ))
    voice_pipeline: VoicePipeline | None = None
    if asr_providers or tts_providers:
        from im_gateway.media.asr import FallbackASR, MockASRProvider
        from im_gateway.media.tts import FallbackTTS

        asr_chain = FallbackASR(asr_providers) if asr_providers else MockASRProvider("")
        tts_chain = FallbackTTS(tts_providers) if tts_providers else None
        voice_pipeline = VoicePipeline(storage=media_storage, transcoder=transcoder, asr=asr_chain, tts=tts_chain)

    # ---- Security guards -----------------------------------------------
    redactor = Redactor()
    threat = ThreatDetector(redactor=redactor)
    if kb_service is not None:
        kb_service.threat_scanner = threat

    def _attachment_threat_scan(text: str) -> tuple[str, bool]:
        ta = threat.inspect_inbound(text)
        if not ta.allowed:
            return "", True
        if ta.action == "sanitize":
            return ta.sanitized_text, False
        return text, False

    def _attachment_security_event(kind: str, detail: dict[str, Any]) -> None:
        metrics.counter("security.attachment_threat_blocked").inc()
        try:
            audit_chain.append(
                event=kind, actor=str(detail.get("sender_id", "")), action="attachment",
                outcome="deny", detail=detail,
            )
        except Exception as exc:
            logger.warning("attachment_audit_failed", extra={"error": str(exc)})

    vision_captioner = None
    if cfg.vision_caption_enabled and cfg.vision_base_url:
        vision_captioner = VisionCaptioner(
            base_url=cfg.vision_base_url,
            api_key=cfg.vision_api_key.get_secret_value(),
            model=cfg.vision_model,
        )
    attachment_processor: AttachmentProcessor | None = None
    attachment_downloader = None
    if cfg.enable_attachments:
        attachment_processor = AttachmentProcessor(
            storage=media_storage,
            limits=DocumentLimits(max_file_bytes=cfg.attachment_max_file_mb * 1024 * 1024),
            max_attachments_per_message=cfg.attachment_max_per_message,
            total_inline_chars=cfg.attachment_inline_chars,
            single_inline_chars=cfg.attachment_single_inline_chars,
            image_max_dimension=cfg.attachment_image_max_dim,
            vision=vision_captioner,
            threat_scanner=_attachment_threat_scan,
            on_security_event=_attachment_security_event,
        )
        attachment_downloader = make_downloader(adapters, max_bytes=cfg.attachment_max_file_mb * 1024 * 1024)
    policy_engine = PolicyEngine([])
    if cfg.policy_file and Path(cfg.policy_file).exists():
        try:
            policy_engine = PolicyEngine.load_file(cfg.policy_file)
        except Exception as exc:
            logger.warning("policy_file_load_failed", extra={"error": str(exc)})
    # Envelope cipher ready for at-rest payload sealing consumers
    kek_hex = cfg.master_key.get_secret_value() or ("00" * 32)
    try:
        keyring = EnvelopeCipher(StaticKeyProvider({1: bytes.fromhex(kek_hex) if len(kek_hex) == 64 else __import__("hashlib").sha256(kek_hex.encode()).digest()}))
    except Exception:
        keyring = None

    # ---- Tracing & health ----------------------------------------------
    tracer = Tracer(
        trace_repo=trace_repo, otlp_endpoint=cfg.otlp_endpoint,
        environment=cfg.environment, service_name=cfg.app_name,
    )
    health = HealthService(cache_ttl_seconds=1.5)
    health.register(HealthCheck("storage", health.sqlite_probe(repo) if not is_pg else (lambda: {"ok": repo.ping(), "backend": "postgres"}), critical=True))
    health.register(HealthCheck("disk", health.disk_probe(data_dir), critical=False))
    health.register(HealthCheck("memory", health.memory_probe(), critical=False))
    health.register(HealthCheck("agents", health.agents_probe(orchestrator, require_default=False), critical=False))
    health.register(HealthCheck("queue", health.queue_probe(queue_repo, dlq_repo=dlq_repo), critical=False))

    # ---- Alert manager -------------------------------------------------
    alert_manager = AlertManager(alert_repo=alert_repo, rules=default_alert_rules())
    if cfg.alert_webhook_url:
        alert_manager.register_http_notifier(cfg.alert_webhook_url, kind=cfg.alert_webhook_kind)

    # ---- Approval, ABAC & Cron platform services ------------------------
    approval_service: ApprovalService | None = ApprovalService(
        repo, hmac_key=cfg.master_key.get_secret_value() or "dev-approval-key",
        audit_chain=audit_chain, default_ttl_seconds=cfg.approval_ttl_seconds,
        approver_ids=cfg.approval_approver_ids, extra_patterns=cfg.approval_extra_patterns,
    )

    if tool_governor is not None:
        tool_governor.threat_scanner = threat

        async def _tool_governance_event(event_name: str, payload: dict[str, Any]) -> None:
            tool_label = str(payload.get("tool", ""))
            metrics.counter(f"agent.{event_name}").inc(tool_label)
            if event_name in (
                "tool.output_filtered", "tool.permission_denied",
                "tool.risk_denied", "tool.fingerprint_mismatch",
            ) and audit_chain is not None:
                try:
                    audit_chain.append(
                        event=f"security.{event_name}", actor="agent-tool", action="tool_call",
                        resource=tool_label, outcome="deny", detail=payload,
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("tool_audit_failed", extra={"error": str(exc)})

        async def _tool_approval_handler(
            tool_name: str, arguments: dict[str, Any], reason: str, ctx: Any = None
        ) -> dict[str, Any]:
            ev = current_tool_event_var.get()
            if ev is None:
                return {"decision": "deny", "reason": "缺少当前会话上下文，无法发起工具审批"}
            pending_tool = {
                "name": tool_name,
                "arguments": dict(arguments) if isinstance(arguments, dict) else {},
                "fingerprint": tool_fingerprint(tool_name, arguments if isinstance(arguments, dict) else {}),
            }
            # EventEnvelope.metadata is dict[str, str]; persist grant as JSON string
            ev_for_req = ev.model_copy(update={
                "metadata": {**dict(ev.metadata), "pending_tool_json": json.dumps(pending_tool, ensure_ascii=False)}
            })
            summary = f"{tool_name} {json.dumps(arguments, ensure_ascii=False, default=str)}"
            req = approval_service.create_request(
                ev_for_req, kind="tool_call",
                risk_reason=f"Agent 请求调用工具 {tool_name}（{reason}）",
                summary_override=summary,
            )
            fa = adapters.get(ChannelType.FEISHU)
            if isinstance(fa, FeishuClient):
                try:
                    sent_card_id = await asyncio.wait_for(
                        fa.send_card(ev.chat_id, approval_service.build_card(req)), timeout=5.0
                    )
                    if sent_card_id:
                        approval_service.store.set_card_message_id(req["request_id"], sent_card_id)
                except Exception as exc:  # noqa: BLE001 - card delivery is best effort; text notice follows
                    logger.warning("tool_approval_card_send_failed", extra={"error": str(exc)})
            metrics.counter("security.tool_approval_created").inc(tool_name)
            return {"decision": "pending", "reason": reason, "request": req}

        tool_governor.approval_handler = _tool_approval_handler
        tool_governor.on_event = _tool_governance_event
    cron_store: CronJobStore | None = CronJobStore(repo)
    cron_runner: CronRunner | None = None
    abac_engine = ABACEngine()
    if cfg.abac_policy_file and Path(cfg.abac_policy_file).exists():
        try:
            abac_engine = ABACEngine.load_file(cfg.abac_policy_file)
        except Exception as exc:
            logger.warning("abac_policy_load_failed", extra={"error": str(exc)})

    # ---- Workers & core message handler --------------------------------
    async def _cron_execute(job: dict[str, Any]) -> tuple[bool, str, str]:
        ch_val = job["channel"]
        try:
            ch = ChannelType(ch_val)
        except ValueError:
            return False, "", f"unknown cron channel {ch_val}"
        ev = EventEnvelope(
            event_id=f"cron-{job['job_id']}-{uuid.uuid4().hex[:8]}",
            channel=ch, event_type="cron.trigger",
            chat_id=job["chat_id"], sender_id=job["sender_id"],
            text=job["prompt_text"],
            metadata={"target_profile": job["profile"]} if job.get("profile") else {},
        )
        try:
            turn = await runtime.handle(ev)
            reply_text = turn.reply
            # Deliver to configured channel/chat_id (target_id chat_id resolves via oc_ prefix)
            adapter = adapters.get(ch)
            delivered = False
            if adapter is not None:
                delivered = bool(await adapter.send(OutboundMessage(
                    message_id=f"cron-out-{uuid.uuid4().hex[:12]}",
                    channel=ch, chat_id=job["chat_id"], target_id=job["chat_id"],
                    content=reply_text, format="markdown",
                )))
            return True, reply_text, "" if delivered or adapter is not None else "adapter not registered"
        except Exception as exc:  # noqa: BLE001
            return False, "", f"{type(exc).__name__}: {exc}"

    if cron_store is not None and cfg.enable_cron_jobs:
        cron_runner = CronRunner(cron_store, _cron_execute)

    async def _enqueue_approved(req: dict[str, Any]) -> bool:
        if approval_service is None:
            return False
        env = approval_service.make_replay_envelope(req)
        if env is None:
            return False
        return await asyncio.to_thread(
            queue_repo.enqueue, env,
            handler="agent", max_attempts=max(1, cfg.event_max_retries), record_dedup=False,
        )

    async def agent_handler(event: EventEnvelope) -> None:
        tid = event.trace_id or uuid.uuid4().hex
        set_trace_id(tid)
        feishu_adapter = adapters.get(ChannelType.FEISHU)

        # 0. Human approval callbacks (card button or /approve /reject slash)
        if approval_service is not None and approval_service.is_card_approval_event(event):
            kind, msg, req = approval_service.handle_event(event)
            if kind == "approved" and req is not None:
                ok = await _enqueue_approved(req)
                msg = f"{msg}\n执行队列投递：{'成功' if ok else '失败（请检查队列状态）'}"
                # Update original approval card in place when it came from card action
                if event.event_type == "card.action.trigger" and event.message_id and isinstance(feishu_adapter, FeishuClient):
                    try:
                        await feishu_adapter.update_card(event.message_id, approval_service.build_card(req))
                    except Exception:
                        pass
            elif req is not None and event.event_type == "card.action.trigger" and event.message_id and isinstance(feishu_adapter, FeishuClient):
                try:
                    await feishu_adapter.update_card(event.message_id, approval_service.build_card(req))
                except Exception:
                    pass
            await _deliver_reply(adapters, repo, event, msg)
            return

        # 1. Pre-ingress plugin hooks & event transformation
        tx_payload = await hook_bus.run(
            "transform_event",
            {"text": event.text, "event_id": event.event_id, "chat_id": event.chat_id},
            stop_on_cancel=True,
        )
        if tx_payload.get("cancel"):
            return
        if isinstance(tx_payload.get("text"), str):
            event.text = tx_payload["text"]

        hook_payload = await hook_bus.run("pre_ingress", {"event_id": event.event_id, "text": event.text}, stop_on_cancel=True)
        if hook_payload.get("cancel"):
            return

        # 2. Approved execution token verification (single-use HMAC bound to chat)
        already_approved = False
        preapproved_tools: list[dict[str, Any]] = []
        if approval_service is not None and event.metadata.get("approval_id"):
            ok_token, msg_token, _rid = approval_service.verify_execution_envelope(event)
            if not ok_token:
                await _deliver_reply(adapters, repo, event, f"审批校验未通过：{msg_token}")
                return
            already_approved = True
            # Extract tool-call grants ONLY from the server-side approval row after
            # HMAC + chat binding + single-use consumption have all succeeded.
            req_row = approval_service.store.get(_rid)
            if req_row is not None and req_row.get("kind") == "tool_call":
                try:
                    payload_data = json.loads(req_row.get("payload_json") or "{}")
                    raw_pt = (payload_data.get("metadata") or {}).get("pending_tool_json")
                    pt = json.loads(raw_pt) if isinstance(raw_pt, str) else None
                    if isinstance(pt, dict) and isinstance(pt.get("name"), str):
                        preapproved_tools.append(pt)
                except json.JSONDecodeError:
                    pass

        # 3. Policy & threat checks
        pd = policy_engine.evaluate(event)
        if not pd.allowed:
            await _deliver_reply(adapters, repo, event, f"已被访问策略拦截：{pd.reason}")
            return
        ta = threat.inspect_inbound(event.text)
        if not ta.allowed:
            metrics.counter("security.threat_blocked").inc(event.channel.value)
            if audit_chain is not None:
                audit_chain.append(event="security.threat_blocked", actor=event.sender_id, action="message", outcome="deny", detail=ta.to_dict(), trace_id=tid)
            await _deliver_reply(adapters, repo, event, "检测到疑似提示词注入或恶意指令，已拦截。")
            return
        if ta.action == "sanitize":
            event.text = ta.sanitized_text

        # 4. High-risk operation human approval interception
        if approval_service is not None and cfg.enable_approval_guard and not already_approved:
            risky, risk_label = approval_service.assess(event.text)
            if risky:
                req = approval_service.create_request(event, kind="high_risk_command", risk_reason=risk_label)
                card = approval_service.build_card(req)
                sent_card_id = ""
                if isinstance(feishu_adapter, FeishuClient):
                    try:
                        sent_card_id = await feishu_adapter.send_card(event.chat_id, card)
                    except Exception as exc:
                        logger.warning("approval_card_send_failed", extra={"error": str(exc)})
                if sent_card_id:
                    approval_service.store.set_card_message_id(req["request_id"], sent_card_id)
                notice = (
                    f"⚠️ 检测到高危操作（{risk_label}），已提交人工审批。\n"
                    f"- 单据号：`{req['request_id']}`\n"
                    f"- 快捷审批：回复 `/approve {req['request_id'][:8]}` 批准，或 `/reject {req['request_id'][:8]} 原因` 拒绝。"
                )
                await _deliver_reply(adapters, repo, event, notice)
                return

        # 5. Voice message transcription if audio and voice pipeline configured
        # Note: both download_resource_bytes and transcribe_bytes are coroutines and must be awaited directly.
        if event.message_type is MessageType.AUDIO and voice_pipeline is not None and adapters.get(event.channel) is not None:
            file_key = event.raw_content.get("file_key") or ""
            if file_key and feishu_adapter is not None and hasattr(feishu_adapter, "download_resource_bytes"):
                try:
                    audio_bytes = await feishu_adapter.download_resource_bytes(
                        event.message_id, file_key, resource_type="file"
                    )
                    vr = await voice_pipeline.transcribe_bytes(audio_bytes, suffix=".ogg")
                    if vr.text.strip():
                        event.metadata["original_text"] = event.text
                        event.text = vr.text.strip()
                        event.metadata["asr_backend"] = vr.asr_backend
                except Exception as exc:
                    logger.warning("voice_transcribe_failed", extra={"error": str(exc)})

        # 5b. Attachment / image / document understanding pipeline
        if (
            attachment_processor is not None
            and attachment_downloader is not None
            and cfg.enable_attachments
            and not event.metadata.get("attachment_processed")
        ):
            refs = extract_attachment_refs(event)
            if refs:
                abundle = await attachment_processor.process(event, attachment_downloader)
                try:
                    attachment_repo.record_batch(abundle.to_db_rows(event))
                except Exception as exc:
                    logger.warning("attachment_persist_failed", extra={"error": str(exc)})
                metrics.counter("media.attachments_processed").inc(event.channel.value)
                if audit_chain is not None:
                    try:
                        audit_chain.append(
                            event="attachment.processed",
                            actor=event.sender_id,
                            action="attachment",
                            outcome="ok" if abundle.failed_count == 0 else "partial",
                            detail={
                                "total": abundle.total_count,
                                "succeeded": abundle.success_count,
                                "failed": abundle.failed_count,
                                "items": [{"file": it.file_name, "status": it.status, "sha256": it.sha256[:16]} for it in abundle.items],
                            },
                            trace_id=tid,
                        )
                    except Exception as exc:
                        logger.warning("attachment_audit_append_failed", extra={"error": str(exc)})
                if abundle.total_count > 0:
                    if abundle.success_count == 0 and abundle.failed_count > 0 and is_placeholder_only_text(event.text, event.message_type):
                        reasons = "；".join(f"{it.file_name}: {it.error}" for it in abundle.items[:3])
                        await _deliver_reply(adapters, repo, event, f"附件处理失败：{reasons}\n请重新发送文件，或把主要内容粘贴为文字。")
                        return
                    attachment_processor.apply_to_event(event, abundle)

        # 5c. Optional automatic Knowledge Base recall (ACL-scoped, citation-verified)
        kb_recall: dict[str, Any] | None = None
        extra_ctx = ""
        if kb_service is not None and cfg.kb_auto_recall and not event.text.strip().startswith("/"):
            try:
                kres = await asyncio.to_thread(
                    kb_service.search, event.text,
                    sender_id=event.sender_id, chat_id=event.chat_id,
                    top_k=cfg.kb_default_top_k, event_id=event.event_id,
                )
                if kres["count"] > 0:
                    kb_recall = kres
                    extra_ctx = kres["context"]
                    metrics.counter("kb.auto_recall_used").inc()
            except Exception as exc:  # noqa: BLE001 - auxiliary recall never blocks core chat
                logger.warning("kb_auto_recall_failed", extra={"error": str(exc)})

        # 6. Slash command hook interception
        command_reply: str | None = None
        if event.text.strip().startswith("/"):
            parts = event.text.strip().split()
            cmd_res = await hook_bus.run(
                "on_command",
                {"command": parts[0], "args": parts[1:], "text": event.text, "event_id": event.event_id},
                stop_on_cancel=True,
            )
            if isinstance(cmd_res.get("reply"), str):
                command_reply = cmd_res["reply"]
            elif cmd_res.get("cancel"):
                return

        # 7. Plugin message dispatch (sandboxed)
        reply: str | None = command_reply
        if reply is None:
            try:
                if plugins_sandbox is not None:
                    reply = await asyncio.to_thread(plugins_sandbox.dispatch, event)
                elif plugins_inprocess is not None:
                    reply = await asyncio.to_thread(plugins_inprocess.dispatch, event)
            except Exception as exc:
                logger.warning("plugin_dispatch_failed", extra={"error": str(exc)})

        if reply is None:
            # Streaming card path for Feishu when enabled
            preferred = event.metadata.get("target_profile") or orchestrator.default_profile
            prof_obj = profiles.get(preferred) if preferred in profiles.names() else profiles.get(orchestrator.default_profile)
            use_stream = (
                cfg.enable_streaming_cards
                and event.channel is ChannelType.FEISHU
                and isinstance(feishu_adapter, FeishuClient)
                and event.message_type is not MessageType.INTERACTIVE
            )
            if use_stream:
                card_sess = StreamingCardSession(
                    feishu_adapter, event.chat_id,
                    target_id=event.chat_id,
                    title=f"{prof_obj.name} · 生成中",
                    min_interval_seconds=cfg.streaming_card_interval_seconds,
                )
                started_card = await card_sess.start()
                with tracer.span("agent.turn.stream", kind="internal", trace_id=tid, attributes={"channel": event.channel.value, "profile": prof_obj.name}):
                    try:
                        turn = await runtime.handle(
                            event,
                            stream_delta_cb=card_sess.on_delta if started_card else None,
                            preapproved_tools=preapproved_tools or None,
                            extra_context=extra_ctx,
                        )
                        if kb_recall is not None and kb_service is not None and turn.handled_by == "agent":
                            final_txt, stripped = kb_service.clean_answer_citations(turn.reply, kb_recall)
                            if stripped:
                                metrics.counter("kb.hallucinated_citations_stripped").inc(by=stripped)
                            turn = replace(turn, reply=final_txt + "\n\n" + kb_recall["source_footer"])
                        scan = threat.scan_outbound(turn.reply, mask_pii=cfg.enable_pii_outbound_mask)
                        final_text = scan.sanitized_text
                        footer = f"profile={turn.provider} · {turn.elapsed_seconds:.1f}s" + (" · 已降级" if turn.fell_back else "")
                        await card_sess.finish(final_text, footer=footer)
                        await hook_bus.run("post_agent_reply", {"reply": final_text, "event_id": event.event_id})
                        if scan.redacted_outbound_count:
                            metrics.counter("security.outbound_secrets_redacted").inc(event.channel.value)
                        try:
                            msg_rec = OutboundMessage(
                                message_id=event.message_id or event.event_id or uuid.uuid4().hex,
                                channel=event.channel, chat_id=event.chat_id,
                                target_id=card_sess.message_id or event.chat_id,
                                content=final_text, format="markdown",
                                status=DeliveryStatus.SENT,
                            )
                            repo.save_outbound(msg_rec)
                            repo.update_delivery_status(msg_rec.message_id, DeliveryStatus.SENT, None)
                        except Exception as exc:
                            logger.warning("stream_outbound_persist_failed", extra={"error": str(exc)})
                        return
                    except Exception as exc:  # noqa: BLE001 - partial stream already delivered; fail card gracefully
                        logger.warning("stream_turn_failed", extra={"error": str(exc)})
                        await card_sess.fail(str(exc), partial_text=card_sess.updater.text)
                        return

            with tracer.span("agent.turn", kind="internal", trace_id=tid, attributes={"channel": event.channel.value, "profile": orchestrator.default_profile}):
                turn = await runtime.handle(event, preapproved_tools=preapproved_tools or None, extra_context=extra_ctx)
            reply = turn.reply
            if kb_recall is not None and kb_service is not None and turn.handled_by == "agent":
                reply, stripped = kb_service.clean_answer_citations(reply, kb_recall)
                if stripped:
                    metrics.counter("kb.hallucinated_citations_stripped").inc(by=stripped)
                if kb_recall["source_footer"]:
                    reply = f"{reply}\n\n{kb_recall['source_footer']}"
            post_payload = await hook_bus.run("post_agent_reply", {"reply": reply, "user_text": event.text, "event_id": event.event_id})
            if isinstance(post_payload.get("reply"), str):
                reply = post_payload["reply"]

        # 8. Outbound secret / PII leak protection + on_reply_ready hook
        scan = threat.scan_outbound(reply, mask_pii=cfg.enable_pii_outbound_mask)
        final_reply = scan.sanitized_text
        if scan.redacted_outbound_count:
            metrics.counter("security.outbound_secrets_redacted").inc(event.channel.value)

        ready = await hook_bus.run("on_reply_ready", {"text": final_reply, "deliver": True, "chat_id": event.chat_id})
        if ready.get("deliver") is False:
            logger.info("reply_suppressed_by_hook", extra={"event_id": event.event_id})
            return
        if isinstance(ready.get("text"), str):
            final_reply = ready["text"]

        await _deliver_reply(adapters, repo, event, final_reply)

    cb = CircuitBreaker(name="agent-handler", failure_threshold=20, reset_timeout_seconds=30)
    workers = PersistentWorkerPool(
        queue_repo=queue_repo, handlers={"agent": agent_handler},
        archive_repo=archive_repo, worker_count=cfg.worker_count,
        max_queue_depth=cfg.event_queue_size * 100, circuit_breaker=None,  # breaker inside handler-specific concerns
    )
    _ = cb
    ingress = IngressPipeline(
        registry=adapters, workers=workers, rules=rule_engine,
        rate_limiter=rate_limiter, max_attempts=max(1, cfg.event_max_retries),
    )

    scheduler = BackgroundScheduler(
        reminder_repo=reminder_repo, adapter_registry=adapters,
        queue_repo=queue_repo, archive_repo=archive_repo, usage_repo=usage_repo,
        trace_repo=trace_repo, compliance_repo=ComplianceRepository(repo), hook_bus=hook_bus,
        tick_seconds=min(5.0, max(1.0, cfg.cron_tick_seconds)), retention_days_messages=90, retention_days_traces=7,
        cron_runner=cron_runner, approval_service=approval_service,
    )

    # ---- Admin context & service ---------------------------------------
    rbac_repo = RBACRepository(repo)
    rbac_engine = RBACEngine(rbac_repo)
    rbac_engine.ensure_default_roles()
    compliance_service = ComplianceService(repo, audit_chain=audit_chain)

    admin_ctx = AdminContext(
        settings=cfg, repo=repo, orchestrator=orchestrator, runtime=runtime,
        profiles=profiles, workers=workers, adapters=adapters, rule_engine=rule_engine,
        plugins_inprocess=plugins_inprocess, plugins_sandbox=plugins_sandbox,
        pkg_manager=pkg_manager, hook_bus=hook_bus,
        snapshot_store=SnapshotStore(data_dir / "config_snapshots"),
        alert_manager=alert_manager, health_service=health, tracer=tracer,
        rbac_engine=rbac_engine, compliance_service=compliance_service,
        policy_engine=policy_engine, threat_detector=threat, redactor=redactor,
        runtime_state_path=data_dir / "admin_runtime_state.json",
        abac_engine=abac_engine, approval_service=approval_service,
        cron_store=cron_store, cron_runner=cron_runner, kb_service=kb_service,
    )
    admin_service = AdminService(admin_ctx)
    auth_manager = AdminAuthManager(cfg)
    guard = AdminGuard(auth_manager, rbac_engine=rbac_engine, audit_chain=audit_chain)

    # ---- FastAPI app & lifespan ----------------------------------------
    @asynccontextmanager
    async def lifespan(_: FastAPI):
        await workers.start()
        if scheduler is not None:
            await scheduler.start()
        logger.info(
            "gateway_started",
            extra={"agent_profile": orchestrator.default_profile, "env": cfg.environment, "storage": "postgres" if is_pg else "sqlite"},
        )
        await hook_bus.run("on_startup", {"env": cfg.environment})
        try:
            yield
        finally:
            await hook_bus.run("on_shutdown", {})
            if scheduler is not None:
                await scheduler.stop()
            await workers.stop(drain_timeout=10.0)
            tracer.close()
            health.close()
            if plugins_sandbox is not None:
                plugins_sandbox.close_all()
            if plugins_inprocess is not None:
                plugins_inprocess._sandbox.shutdown()
            feishu = adapters.get(ChannelType.FEISHU)
            if isinstance(feishu, FeishuClient):
                await feishu.close()
            repo.close()

    application = FastAPI(title="IM Agent Gateway", version="1.0.0", lifespan=lifespan)
    application.state.settings = cfg
    application.state.repo = repo
    application.state.gateway = GatewayContainer(
        settings=cfg, repo=repo, orchestrator=orchestrator, runtime=runtime,
        workers=workers, ingress=ingress, adapters=adapters, rule_engine=rule_engine,
        profiles=profiles, plugins_inprocess=plugins_inprocess, plugins_sandbox=plugins_sandbox,
        hook_bus=hook_bus, scheduler=scheduler, health=health, tracer=tracer,
        alert_manager=alert_manager, admin_service=admin_service,
        auth_manager=auth_manager, agent_handler=agent_handler, keyring=keyring,
        approval_service=approval_service, cron_runner=cron_runner, cron_store=cron_store,
        abac_engine=abac_engine, kb_service=kb_service,
    )
    application.state.cron_runner = cron_runner
    application.state.cron_store = cron_store
    application.state.approval_service = approval_service
    application.state.abac_engine = abac_engine
    # Backward-compatible state handles used by tests / operators
    application.state.orchestrator = orchestrator
    application.state.workers = workers
    application.state.profiles = profiles
    application.state.runtime = runtime
    application.state.feishu = adapters.get(ChannelType.FEISHU)
    application.state.plugins = plugins_inprocess

    if cfg.admin_enabled:
        application.include_router(create_admin_router(admin_service, auth_manager, guard))

    @application.get("/")
    async def root_health() -> dict[str, object]:
        return {"status": "ok", "service": "im-gateway", "agent_profile": orchestrator.default_profile}

    @application.get("/metrics")
    async def get_metrics() -> dict[str, object]:
        return metrics.snapshot()

    @application.get("/metrics/prometheus", response_class=PlainTextResponse)
    async def get_prometheus_metrics() -> Response:
        q = queue_repo.stats() if hasattr(queue_repo, "stats") else {}
        extra = [(f"queue_{k}", float(v), f"Queue {k} count", None) for k, v in q.items()]
        body = render_prometheus(metrics, extra_gauges=extra)
        return Response(content=body, media_type=CONTENT_TYPE_PROMETHEUS)

    @application.get("/profiles")
    async def list_profiles() -> dict[str, object]:
        return {"active": orchestrator.default_profile, "available": profiles.names()}

    @application.get("/health/live")
    @application.get("/healthz")
    async def health_live() -> dict[str, Any]:
        return health.liveness()

    @application.get("/health/ready")
    @application.get("/readyz")
    @application.get("/health")
    async def health_ready() -> JSONResponse:
        code, body = health.readiness(force=False)
        return JSONResponse(body, status_code=code)

    async def _process_webhook(channel_name: str, request: Request) -> JSONResponse:
        body = await request.body()
        headers = dict(request.headers)
        trace_id, _remote_parent, _tp_header = extract_trace_context(headers)
        set_trace_id(trace_id)

        adapter = adapters.get(channel_name)
        if adapter is None:
            raise HTTPException(status_code=404, detail=f"channel '{channel_name}' not configured")
        try:
            envelope = adapter.verify_and_parse(headers, body)
        except SignatureError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"invalid webhook payload: {exc}") from exc

        if envelope is None:
            payload = _safe_json(body)
            if isinstance(payload, dict) and (payload.get("type") == "url_verification" or "challenge" in payload and payload.get("schema") is None):
                ch = payload.get("challenge")
                if ch is not None:
                    return JSONResponse({"challenge": ch})
            # WeCom/DingTalk echo string verification or ignored bot message
            payload2 = _safe_json(body)
            if isinstance(payload2, dict) and payload2.get("echostr") is not None and hasattr(adapter, "verify_echostr"):
                try:
                    echo_plain = adapter.verify_echostr(
                        headers.get("msg_signature", ""), headers.get("timestamp", ""), headers.get("nonce", ""), payload2["echostr"]
                    )
                    return Response(content=echo_plain, media_type="text/plain")
                except Exception as exc:
                    raise HTTPException(status_code=403, detail=str(exc)) from exc
            return JSONResponse({"code": 0, "msg": "ignored"})

        envelope.trace_id = trace_id
        decision = rule_engine.resolve(envelope)
        envelope.metadata["route_rule"] = decision.rule_name
        if decision.target_profile:
            envelope.metadata["target_profile"] = decision.target_profile

        if rate_limiter is not None:
            rl = rate_limiter.check(envelope)
            if not rl.allowed:
                metrics.counter("gateway.rate_limited").inc(channel_name)
                return JSONResponse(
                    {"code": 429, "msg": f"rate limited ({rl.scope})"},
                    status_code=429, headers={"Retry-After": str(max(1, int(rl.retry_after_seconds)))},
                )
        try:
            ok = await workers.submit(envelope, handler=decision.handler or "agent", max_attempts=max(1, cfg.event_max_retries), dedup=True)
        except RuntimeError as exc:
            return JSONResponse({"code": 503, "msg": str(exc)}, status_code=503)
        return JSONResponse({"code": 0, "msg": "success" if ok else "duplicate"})

    @application.post("/webhook")
    async def feishu_webhook_legacy(request: Request) -> JSONResponse:
        return await _process_webhook("feishu", request)

    @application.post("/webhooks/{channel_name}")
    async def channel_webhook(channel_name: str, request: Request) -> JSONResponse:
        if channel_name not in {c.value for c in ChannelType}:
            raise HTTPException(status_code=404, detail="unknown channel")
        return await _process_webhook(channel_name, request)

    return application


def _safe_json(body: bytes) -> Any:
    try:
        return json.loads(body.decode("utf-8") or "{}")
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}


async def _deliver_reply(
    adapters: AdapterRegistry, repo: Any, event: EventEnvelope, reply: str
) -> None:
    adapter: ChannelAdapter | None = adapters.get(event.channel)
    msg = OutboundMessage(
        message_id=event.message_id or event.event_id or uuid.uuid4().hex,
        channel=event.channel, chat_id=event.chat_id,
        target_id=event.sender_id, content=reply, format="markdown",
    )
    ok = False
    err: str | None = None
    if adapter is not None:
        try:
            ok = bool(await adapter.send(msg))
        except Exception as exc:
            err = str(exc)[:300]
            logger.warning("outbound_send_failed", extra={"error": err, "channel": event.channel.value})
    else:
        err = "adapter not registered"
    msg.status = DeliveryStatus.SENT if ok else DeliveryStatus.FAILED
    msg.error = err
    try:
        repo.save_outbound(msg)
        repo.update_delivery_status(msg.message_id, msg.status, err)
    except Exception as exc:
        logger.warning("outbound_persist_failed", extra={"error": str(exc)})


app = build_app()
