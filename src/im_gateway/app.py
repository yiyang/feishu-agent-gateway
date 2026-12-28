"""FastAPI application factory and wiring."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from im_gateway.agent.persona import PersonaRegistry
from im_gateway.agent.profiles import ProfileRegistry
from im_gateway.agent.provider import HeadlessAgentProvider
from im_gateway.agent.runtime import AgentRuntime
from im_gateway.config.loader import load_settings
from im_gateway.config.settings import Settings
from im_gateway.domain.enums import ChannelType
from im_gateway.domain.events import EventEnvelope, OutboundMessage
from im_gateway.gateway.dispatcher import EventDispatcher
from im_gateway.gateway.router import Route, Router
from im_gateway.im.feishu.client import FeishuClient
from im_gateway.im.feishu.crypto import SignatureError
from im_gateway.observability.logging import configure_logging, get_logger
from im_gateway.plugins.loader import PluginLoader
from im_gateway.observability.metrics import metrics
from im_gateway.storage.sqlite import SQLiteRepository

logger = get_logger("app")


def build_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or load_settings()
    configure_logging(
        level=cfg.log_level,
        fmt=cfg.log_format.value,
        log_file=cfg.log_file,
        max_bytes=cfg.log_max_bytes,
        backup_count=cfg.log_backup_count,
    )

    repo = SQLiteRepository(cfg.sqlite_path, pool_size=cfg.sqlite_pool_size)
    profiles = ProfileRegistry(extra_file=cfg.agent_profiles_file)
    profile = profiles.get(cfg.agent_provider)
    provider = HeadlessAgentProvider(
        profile, default_timeout=cfg.agent_timeout_seconds, working_dir=cfg.agent_working_dir
    )
    personas = PersonaRegistry()
    runtime = AgentRuntime(provider=provider, repo=repo, settings=cfg, personas=personas)
    feishu = FeishuClient(cfg)
    plugin_root = cfg.agent_working_dir / "plugins" if cfg.agent_working_dir else Path("plugins")
    plugins = PluginLoader(plugin_root)
    plugins.reload_all()

    async def agent_handler(event: EventEnvelope) -> None:
        # Plugins intercept first (hot-reloadable, sandboxed); fall through to agent.
        reply = await asyncio.to_thread(plugins.dispatch, event)
        if reply is None:
            reply = (await runtime.handle(event)).reply
        outbound = OutboundMessage(
            message_id=event.message_id,
            channel=event.channel,
            chat_id=event.chat_id,
            target_id=event.sender_id,
            content=reply,
            format="markdown",
        )
        ok = await feishu.send(outbound)
        repo.update_delivery_status(
            event.message_id,
            "sent" if ok else "failed",  # type: ignore[arg-type]
        )

    router = Router(
        [
            Route("default", "agent", channels=(ChannelType.FEISHU,)),
        ]
    )
    dispatcher = EventDispatcher(
        repo=repo,
        router=router,
        handlers={"agent": agent_handler},
        max_retries=cfg.event_max_retries,
        dedup_ttl_hours=cfg.event_dedup_ttl_hours,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        dispatcher.start()
        logger.info("gateway_started", extra={"agent_profile": profile.name, "env": cfg.environment})
        try:
            yield
        finally:
            await dispatcher.stop()
            repo.close()

    application = FastAPI(title="IM Agent Gateway", version="0.1.0", lifespan=lifespan)
    application.state.settings = cfg
    application.state.repo = repo
    application.state.dispatcher = dispatcher
    application.state.profiles = profiles
    application.state.runtime = runtime
    application.state.feishu = feishu
    application.state.plugins = plugins

    @application.get("/")
    async def health() -> dict[str, object]:
        return {"status": "ok", "service": "im-gateway", "agent_profile": profile.name}

    @application.get("/metrics")
    async def get_metrics() -> dict[str, object]:
        return metrics.snapshot()

    @application.get("/profiles")
    async def list_profiles() -> dict[str, object]:
        return {"active": profile.name, "available": profiles.names()}

    @application.post("/webhook")
    async def webhook(request: Request) -> JSONResponse:
        body = await request.body()
        headers = dict(request.headers)
        try:
            envelope = feishu.verify_and_parse(headers, body)
        except SignatureError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        if envelope is None:
            # url_verification challenge or bot-originated message
            import json

            payload = json.loads(body.decode("utf-8") or "{}")
            if payload.get("type") == "url_verification":
                return JSONResponse({"challenge": payload.get("challenge")})
            return JSONResponse({"code": 0, "msg": "ignored"})
        await dispatcher.submit(envelope)
        return JSONResponse({"code": 0, "msg": "success"})

    return application


app = build_app()
