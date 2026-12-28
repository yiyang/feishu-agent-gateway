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
from dataclasses import dataclass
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
from im_gateway.agent.tools import build_default_tools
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
from im_gateway.security.threat import ThreatDetector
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
        queue_repo: Any = PGQueueRepository(repo)
        archive_repo: ArchiveRepository | None = None
        typed_sqlite = False
    else:
        repo = SQLiteRepository(cfg.sqlite_path, pool_size=cfg.sqlite_pool_size)
        queue_repo = QueueRepository(repo)
        typed_sqlite = True
        archive_repo = ArchiveRepository(repo)

    usage_repo = UsageRepository(repo) if typed_sqlite else None
    reminder_repo = ReminderRepository(repo) if typed_sqlite else None
    trace_repo = TraceRepository(repo) if typed_sqlite else None
    dlq_repo = DeadLetterRepository(repo) if typed_sqlite else None
    audit_chain = AuditChainRepository(repo) if typed_sqlite else None
    alert_repo = AlertRepository(repo) if typed_sqlite else None
    memory_repo = MemoryRepository(repo) if typed_sqlite else None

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
    tools = build_default_tools() if cfg.enable_agent_tools else None
    runtime = AgentRuntime(
        provider=provider, repo=repo, settings=cfg, personas=personas,
        orchestrator=orchestrator, memory_manager=memory_manager,
        tool_registry=tools, budget_guard=budget_guard, reminder_repo=reminder_repo,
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
            plugins_sandbox = SandboxedPluginLoader(plugin_root)
            try:
                plugins_sandbox.load_all()
            except Exception as exc:
                logger.warning("subprocess_plugins_load_failed", extra={"error": str(exc)})
        else:
            plugins_inprocess = PluginLoader(plugin_root)
            try:
                plugins_inprocess.reload_all()
            except Exception as exc:
                logger.warning("plugins_load_failed", extra={"error": str(exc)})

    pkg_manager = PluginPackageManager(plugin_root.parent / "plugin_packages") if typed_sqlite else None

    # ---- Media / voice pipeline ----------------------------------------
    media_storage = MediaStorage(data_dir / "media")
    transcoder = Transcoder()
    asr_providers = []
    tts_providers = []
    if cfg.asr_base_url:
        asr_providers.append(HTTPASRProvider(
            base_url=cfg.asr_base_url, api_key=cfg.asr_api_key.get_secret_value(), provider_name="http-asr"
        ))
    tts_backend = None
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
    if typed_sqlite and dlq_repo is not None:
        health.register(HealthCheck("queue", health.queue_probe(queue_repo, dlq_repo=dlq_repo), critical=False))

    # ---- Alert manager -------------------------------------------------
    alert_manager = AlertManager(alert_repo=alert_repo, rules=default_alert_rules())
    if cfg.alert_webhook_url:
        alert_manager.register_http_notifier(cfg.alert_webhook_url, kind=cfg.alert_webhook_kind)

    # ---- Workers & core message handler --------------------------------
    async def agent_handler(event: EventEnvelope) -> None:
        tid = event.trace_id or uuid.uuid4().hex
        set_trace_id(tid)
        hook_payload = await hook_bus.run("pre_ingress", {"event_id": event.event_id, "text": event.text}, stop_on_cancel=True)
        if hook_payload.get("cancel"):
            return

        # Policy & threat checks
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

        # Voice message transcription if audio and voice pipeline configured
        if event.message_type is MessageType.AUDIO and voice_pipeline is not None and adapters.get(event.channel) is not None:
            file_key = event.raw_content.get("file_key") or ""
            feishu_adapter = adapters.get(ChannelType.FEISHU)
            if file_key and isinstance(feishu_adapter, FeishuClient):
                try:
                    audio_bytes = await asyncio.to_thread(
                        feishu_adapter.download_resource_bytes, event.message_id, file_key, resource_type="file"
                    )
                    vr = await asyncio.to_thread(voice_pipeline.transcribe_bytes, audio_bytes, suffix=".ogg")
                    if vr.text.strip():
                        event.text = vr.text.strip()
                        event.metadata["asr_backend"] = vr.asr_backend
                except Exception as exc:
                    logger.warning("voice_transcribe_failed", extra={"error": str(exc)})

        # Plugin interception first (sandboxed, non-blocking for loop)
        reply: str | None = None
        try:
            if plugins_sandbox is not None:
                reply = await asyncio.to_thread(plugins_sandbox.dispatch, event)
            elif plugins_inprocess is not None:
                reply = await asyncio.to_thread(plugins_inprocess.dispatch, event)
        except Exception as exc:
            logger.warning("plugin_dispatch_failed", extra={"error": str(exc)})

        if reply is None:
            with tracer.span("agent.turn", kind="internal", trace_id=tid, attributes={"channel": event.channel.value, "profile": orchestrator.default_profile}):
                turn = await runtime.handle(event)
            reply = turn.reply
            post_payload = await hook_bus.run("post_agent_reply", {"reply": reply, "event_id": event.event_id})
            if isinstance(post_payload.get("reply"), str):
                reply = post_payload["reply"]

        # Outbound secret / PII leak protection
        scan = threat.scan_outbound(reply, mask_pii=cfg.enable_pii_outbound_mask)
        final_reply = scan.sanitized_text
        if scan.redacted_outbound_count:
            metrics.counter("security.outbound_secrets_redacted").inc(event.channel.value)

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

    scheduler: BackgroundScheduler | None = None
    if typed_sqlite and reminder_repo is not None:
        scheduler = BackgroundScheduler(
            reminder_repo=reminder_repo, adapter_registry=adapters,
            queue_repo=queue_repo, archive_repo=archive_repo, usage_repo=usage_repo,
            trace_repo=trace_repo, compliance_repo=ComplianceRepository(repo), hook_bus=hook_bus,
            tick_seconds=5.0, retention_days_messages=90, retention_days_traces=7,
        )

    # ---- Admin context & service ---------------------------------------
    rbac_repo = RBACRepository(repo) if typed_sqlite else None
    rbac_engine = RBACEngine(rbac_repo) if rbac_repo is not None else None
    if rbac_engine is not None:
        rbac_engine.ensure_default_roles()
    compliance_service = ComplianceService(repo, audit_chain=audit_chain) if typed_sqlite else None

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
    )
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
