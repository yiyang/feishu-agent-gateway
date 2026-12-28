"""Command-line interface (Typer + Rich) for operating and verifying im-gateway."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import typer
import yaml
from rich.console import Console
from rich.table import Table

from im_gateway.app import build_app
from im_gateway.config.loader import load_settings
from im_gateway.config.secrets import SecretCipher, generate_master_key
from im_gateway.observability.logging import configure_logging

app = typer.Typer(help="IM Agent Gateway control CLI", no_args_is_help=True)
console = Console()
err_console = Console(stderr=True)

keyring_app = typer.Typer(help="Envelope KEK keyring operations", no_args_is_help=True)
secrets_app = typer.Typer(help="Encrypt / decrypt values with IMGW_MASTER_KEY", no_args_is_help=True)
audit_app = typer.Typer(help="Tamper-evident audit chain operations", no_args_is_help=True)
dlq_app = typer.Typer(help="Dead-letter queue inspection and replay", no_args_is_help=True)
sessions_app = typer.Typer(help="Session inspection and export", no_args_is_help=True)
plugins_app = typer.Typer(help="Plugin installation, listing and rollback", no_args_is_help=True)
rules_app = typer.Typer(help="Routing rule validation", no_args_is_help=True)
policy_app = typer.Typer(help="Access policy validation and evaluation", no_args_is_help=True)
compliance_app = typer.Typer(help="Data subject export, erasure and retention", no_args_is_help=True)
threat_app = typer.Typer(help="Prompt-injection and outbound secret scanning", no_args_is_help=True)
approvals_app = typer.Typer(help="Human approval requests inspection and decision", no_args_is_help=True)
cron_app = typer.Typer(help="Scheduled cron jobs management", no_args_is_help=True)
attachments_app = typer.Typer(help="Inbound attachment metadata and extracted text", no_args_is_help=True)
tools_app = typer.Typer(help="Gateway tool catalog and governance policy inspection", no_args_is_help=True)
kb_app = typer.Typer(help="Knowledge base management and hybrid RAG search", no_args_is_help=True)

for _sub, _name in [
    (keyring_app, "keyring"), (secrets_app, "secrets"), (audit_app, "audit"),
    (dlq_app, "dlq"), (sessions_app, "sessions"), (plugins_app, "plugins"),
    (rules_app, "rules"), (policy_app, "policy"), (compliance_app, "compliance"),
    (threat_app, "threat"), (approvals_app, "approvals"), (cron_app, "cron"),
    (attachments_app, "attachments"), (tools_app, "tools"), (kb_app, "kb"),
]:
    app.add_typer(_sub, name=_name)


def _settings(sqlite_path: Path | None = None) -> Any:
    cfg = load_settings()
    configure_logging(level=cfg.log_level, fmt="console")
    if sqlite_path is not None:
        cfg.sqlite_path = sqlite_path
    return cfg


def _sqlite_repo(cfg: Any) -> Any:
    from im_gateway.storage.sqlite import SQLiteRepository

    if str(getattr(cfg.storage_backend, "value", cfg.storage_backend)) != "sqlite":
        err_console.print("[red]该 CLI 子命令直接访问本地 SQLite 仓储；PostgreSQL 部署请使用 Admin REST API。[/red]")
        raise typer.Exit(code=2)
    return SQLiteRepository(cfg.sqlite_path, pool_size=cfg.sqlite_pool_size)


def _data_dir(cfg: Any) -> Path:
    d = Path(cfg.agent_working_dir) if cfg.agent_working_dir else Path(cfg.sqlite_path).parent
    d.mkdir(parents=True, exist_ok=True)
    return d


def _print_json(data: Any) -> None:
    console.print_json(json.dumps(data, ensure_ascii=False, default=str))


# =====================================================================
# Core server & configuration commands (backward-compatible signatures)
# =====================================================================

@app.command()
def profiles(
    show_details: bool = typer.Option(False, "--details", help="Show profile descriptions"),
    profiles_file: Path | None = typer.Option(None, "--file", help="Extra profiles YAML"),
) -> None:
    """List available headless agent profiles."""
    cfg = load_settings()
    configure_logging(level=cfg.log_level, fmt="console")
    from im_gateway.agent.profiles import ProfileRegistry

    reg = ProfileRegistry(extra_file=profiles_file or cfg.agent_profiles_file)
    table = Table(title="Headless Agent Profiles")
    table.add_column("Name", style="cyan")
    table.add_column("Format")
    table.add_column("Command")
    if show_details:
        table.add_column("Description")
    for name in reg.names():
        p = reg.get(name)
        row = [
            ("*" if name == cfg.agent_provider else " ") + name,
            p.output_format.value,
            " ".join(p.command),
        ]
        if show_details:
            row.append(p.description + (" [DEPRECATED]" if p.deprecated else ""))
        table.add_row(*row)
    console.print(table)


@app.command()
def keygen() -> None:
    """Generate a new master key for IMGW_MASTER_KEY."""
    console.print("[bold]IMGW_MASTER_KEY[/bold] =")
    console.print(generate_master_key())


@app.command()
def check() -> None:
    """Validate configuration without starting the server."""
    cfg = load_settings()
    console.print("[green]配置校验通过[/green]")
    console.print(f"  agent_provider = {cfg.agent_provider}")
    console.print(f"  storage_backend = {cfg.storage_backend.value}")
    console.print(f"  environment = {cfg.environment}")
    console.print(f"  secrets = {cfg.secret_fingerprint()}")


@app.command()
def serve(
    host: str | None = None,
    port: int | None = None,
    env_file: Path | None = typer.Option(None, "--env-file", help="Load dotenv file before settings"),
) -> None:
    """Start the gateway HTTP server."""
    import uvicorn

    if env_file is not None:
        from dotenv import load_dotenv

        load_dotenv(env_file, override=True)
    cfg = load_settings()
    uvicorn.run(
        build_app(cfg),
        host=host or cfg.host,
        port=port or cfg.port,
    )


ENV_TEMPLATE = """# IM Agent Gateway 环境配置（由 im-gateway init 生成）
IMGW_ENVIRONMENT=development
IMGW_HOST=0.0.0.0
IMGW_PORT=8000
IMGW_MASTER_KEY={master_key}
IMGW_FEISHU_APP_ID={feishu_app_id}
IMGW_FEISHU_APP_SECRET={feishu_app_secret}
IMGW_FEISHU_VERIFICATION_TOKEN={feishu_verification_token}
IMGW_FEISHU_ENCRYPT_KEY={feishu_encrypt_key}
IMGW_AGENT_PROVIDER=custom-stdio
IMGW_AGENT_PROFILES_FILE={profiles_file}
IMGW_AGENT_FALLBACK_CHAIN=["custom-stdio"]
IMGW_SQLITE_PATH={sqlite_path}
IMGW_ADMIN_ENABLED=true
IMGW_ADMIN_TOKEN={admin_token}
IMGW_LOG_LEVEL=INFO
IMGW_LOG_FORMAT=console
"""


@app.command("init")
def init_project(
    directory: Path = typer.Option(Path("."), "--dir", help="Target directory"),
    force: bool = typer.Option(False, "--force", help="Overwrite existing files"),
    feishu_app_id: str = typer.Option("", "--feishu-app-id"),
    feishu_app_secret: str = typer.Option("", "--feishu-app-secret"),
    admin_token: str = typer.Option("", "--admin-token"),
) -> None:
    """Scaffold .env, data dir, example agent profiles, policy and routing rules."""
    import secrets as py_secrets

    target = directory.resolve()
    target.mkdir(parents=True, exist_ok=True)
    data_dir = target / "data"
    data_dir.mkdir(exist_ok=True)
    config_dir = target / "config"
    config_dir.mkdir(exist_ok=True)

    env_path = target / ".env"
    if env_path.exists() and not force:
        err_console.print(f"[yellow]{env_path} 已存在，跳过（使用 --force 覆盖）[/yellow]")
    else:
        env_path.write_text(
            ENV_TEMPLATE.format(
                master_key=generate_master_key(),
                feishu_app_id=feishu_app_id or "cli_replace_me",
                feishu_app_secret=feishu_app_secret or "replace_with_feishu_secret",
                feishu_verification_token="replace_token",
                feishu_encrypt_key="replace_encrypt_key",
                profiles_file=str((config_dir / "agent_profiles.yaml").resolve()),
                sqlite_path=str((data_dir / "im_gateway.db").resolve()),
                admin_token=admin_token or py_secrets.token_urlsafe(24),
            ),
            encoding="utf-8",
        )
        try:
            env_path.chmod(0o600)
        except OSError:
            pass

    profiles_path = config_dir / "agent_profiles.yaml"
    if not profiles_path.exists() or force:
        profiles_path.write_text(yaml.safe_dump({
            "profiles": [
                {
                    "name": "local-echo",
                    "command": ["cat"],
                    "prompt_mode": "stdin",
                    "output_format": "text",
                    "description": "本地回显测试后端（零外部依赖）",
                },
                {
                    "name": "my-claude-wrapper",
                    "command": ["claude", "-p", "{prompt}", "--output-format", "json"],
                    "prompt_mode": "arg",
                    "output_format": "json",
                    "reply_key": "result",
                    "session_key": "session_id",
                    "session_flag": "--resume {session}",
                    "description": "自定义 Claude Code 包装（持久会话）",
                },
            ]
        }, allow_unicode=True, sort_keys=False), encoding="utf-8")

    policy_path = config_dir / "policy.yaml"
    if not policy_path.exists() or force:
        policy_path.write_text(yaml.safe_dump({
            "default_allow": True,
            "rules": [
                {"name": "block-dangerous-slash", "effect": "deny", "priority": 200,
                 "slash_commands": ["/exec", "/shell"], "reason": "禁止高危斜杠命令"},
                {"name": "block-overlong", "effect": "deny", "priority": 150,
                 "max_text_chars": 16000, "reason": "单条消息不得超过 16000 字符"},
            ],
        }, allow_unicode=True, sort_keys=False), encoding="utf-8")

    rules_path = config_dir / "routing_rules.json"
    if not rules_path.exists() or force:
        rules_path.write_text(json.dumps([
            {"name": "code-review-route", "priority": 120,
             "when": {"field": "text", "op": "contains", "value": "代码审查"},
             "handler": "agent", "profile": "local-echo"},
        ], ensure_ascii=False, indent=2), encoding="utf-8")

    console.print(f"[green]初始化完成：[/green]{target}")
    for p in (env_path, profiles_path, policy_path, rules_path):
        console.print(f"  - {p}")
    console.print("提示：请编辑 .env 填入真实飞书凭证，并将 IMGW_AGENT_PROVIDER 改为你的 headless agent。")


# =====================================================================
# Keyring & secrets
# =====================================================================

@keyring_app.command("init")
def keyring_init(
    path: Path = typer.Option(Path("data/keyring.json"), "--file", help="Keyring JSON file"),
) -> None:
    """Create a versioned file keyring with 0600 permissions."""
    from im_gateway.config.keyring import FileKeyProvider

    if path.exists():
        raise typer.BadParameter(f"{path} already exists")
    provider = FileKeyProvider(path)
    console.print(f"[green]已创建密钥环[/green] {path} (active_version={provider.active_version()})")


@keyring_app.command("rotate")
def keyring_rotate(
    path: Path = typer.Option(..., "--file", exists=True, help="Keyring JSON file"),
) -> None:
    """Generate a new KEK version and mark it active (old DEKs still decryptable)."""
    from im_gateway.config.keyring import FileKeyProvider

    provider = FileKeyProvider(path)
    new_version = provider.rotate()
    console.print(f"[green]密钥轮换完成[/green] active_version={new_version}, versions={provider.versions()}")


@keyring_app.command("rewrap")
def keyring_rewrap(
    tokens: list[str] = typer.Argument(None, help="Envelope tokens to rewrap"),
    file: Path | None = typer.Option(None, "--file", help="File containing one token per line"),
    path: Path = typer.Option(..., "--keyring", exists=True, help="FileKeyProvider JSON"),
) -> None:
    """Re-wrap envelope tokens under the active KEK without changing plaintext."""
    from im_gateway.config.keyring import EnvelopeCipher, FileKeyProvider

    items = list(tokens or [])
    if file is not None:
        items += [line.strip() for line in file.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not items:
        raise typer.BadParameter("Provide tokens as arguments or via --file")
    cipher = EnvelopeCipher(FileKeyProvider(path))
    rotated = 0
    for tok in items:
        new_tok, did = cipher.rotate_token(tok)
        cipher.decrypt(new_tok)  # verify integrity before output
        rotated += int(did)
        console.print(new_tok, soft_wrap=True)
    err_console.print(f"共处理 {len(items)} 个令牌，其中 {rotated} 个已换钥封装。")


@keyring_app.command("status")
def keyring_status(path: Path = typer.Option(..., "--file", exists=True)) -> None:
    """Show keyring versions and active KEK."""
    from im_gateway.config.keyring import FileKeyProvider

    p = FileKeyProvider(path)
    _print_json({"path": str(path), "active_version": p.active_version(), "versions": p.versions()})


@secrets_app.command("encrypt")
def secrets_encrypt(
    value: str = typer.Argument(..., help="Plaintext value"),
    master_key: str | None = typer.Option(None, "--master-key", help="Override IMGW_MASTER_KEY"),
    context: str = typer.Option("cli", "--context", help="Domain-separation context"),
) -> None:
    """Encrypt a secret string using AES-256-GCM with IMGW_MASTER_KEY."""
    key = master_key or _settings().master_key.get_secret_value()
    token = SecretCipher(key, context=context.encode()).encrypt(value)
    console.print(token, soft_wrap=True)


@secrets_app.command("decrypt")
def secrets_decrypt(
    token: str = typer.Argument(..., help="Ciphertext token"),
    master_key: str | None = typer.Option(None, "--master-key"),
    context: str = typer.Option("cli", "--context"),
) -> None:
    """Decrypt a token produced by `im-gateway secrets encrypt`."""
    key = master_key or _settings().master_key.get_secret_value()
    console.print(SecretCipher(key, context=context.encode()).decrypt(token))


# =====================================================================
# Audit chain
# =====================================================================

@audit_app.command("verify")
def audit_verify(sqlite_path: Path | None = typer.Option(None, "--db")) -> None:
    """Verify hash chain integrity of audit_entries."""
    from im_gateway.storage.repositories import AuditChainRepository

    repo = _sqlite_repo(_settings(sqlite_path))
    chain = AuditChainRepository(repo)
    result = chain.verify_all()
    head_seq, head_hash = chain.head()
    ok = bool(getattr(result, "ok", result))
    payload = {
        "ok": ok, "head_seq": head_seq, "head_hash": head_hash,
        "detail": getattr(result, "__dict__", str(result)),
    }
    _print_json(payload)
    if not ok:
        raise typer.Exit(code=1)


@audit_app.command("export")
def audit_export(
    out: Path = typer.Option(..., "--out", help="Output JSONL file"),
    limit: int = typer.Option(500, "--limit", min=1, max=1000),
    actor: str | None = typer.Option(None, "--actor"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Export audit chain records to a JSONL file (ordered by seq ascending)."""
    from im_gateway.storage.repositories import AuditChainRepository

    repo = _sqlite_repo(_settings(sqlite_path))
    rows = list(reversed(AuditChainRepository(repo).list(limit=limit, actor=actor)))
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False, default=str) + "\n")
    console.print(f"[green]导出 {len(rows)} 条审计记录 -> {out}[/green]")


@audit_app.command("checkpoint")
def audit_checkpoint(sqlite_path: Path | None = typer.Option(None, "--db")) -> None:
    """Emit an HMAC-signed checkpoint of the current audit chain head."""
    from im_gateway.security.integrity import sign_checkpoint
    from im_gateway.storage.repositories import AuditChainRepository

    cfg = _settings(sqlite_path)
    chain = AuditChainRepository(_sqlite_repo(cfg))
    seq, head_hash = chain.head()
    secret = cfg.master_key.get_secret_value().encode()
    sig = sign_checkpoint(head_hash, seq, secret)
    _print_json({"seq": seq, "head_hash": head_hash, "signature": sig, "ts": datetime.now(UTC).isoformat()})


# =====================================================================
# DLQ
# =====================================================================

@dlq_app.command("list")
def dlq_list(
    limit: int = typer.Option(20, "--limit"),
    channel: str | None = typer.Option(None, "--channel"),
    unreplayed_only: bool = typer.Option(False, "--unreplayed"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """List dead-lettered events."""
    from im_gateway.storage.repositories import DeadLetterRepository

    dlq_repo = DeadLetterRepository(_sqlite_repo(_settings(sqlite_path)))
    rows = dlq_repo.list(limit=limit, channel=channel, unreplayed_only=unreplayed_only)
    table = Table(title=f"Dead Letters (unreplayed total={dlq_repo.count(unreplayed_only=True)})")
    for col in ("id", "event_id", "channel", "chat_id", "attempts", "last_error"):
        table.add_column(col)
    for r in rows:
        table.add_row(str(r["id"]), str(r["event_id"])[:24], r["channel"], r["chat_id"][:20], str(r["attempts"]), str(r["last_error"])[:40])
    console.print(table)


@dlq_app.command("retry")
def dlq_retry(
    ids: list[int] | None = typer.Argument(None, help="DLQ row ids; omit with --all"),
    all_unreplayed: bool = typer.Option(False, "--all", help="Replay all unreplayed DLQ items"),
    dry_run: bool = typer.Option(False, "--dry-run"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Requeue dead letters back into the persistent queue."""
    from im_gateway.storage.repositories import ArchiveRepository, DeadLetterRepository, QueueRepository
    from im_gateway.gateway.replay import ReplayService

    repo = _sqlite_repo(_settings(sqlite_path))
    svc = ReplayService(
        repo=repo, dlq_repo=DeadLetterRepository(repo),
        queue_repo=QueueRepository(repo), archive_repo=ArchiveRepository(repo),
    )
    if ids is None and not all_unreplayed:
        raise typer.BadParameter("Specify DLQ ids or --all")
    result = svc.replay_dlq(ids=None if all_unreplayed else ids, limit=500, dry_run=dry_run, actor="cli")
    _print_json(result)


@dlq_app.command("purge")
def dlq_purge(
    ids: list[int] = typer.Argument(..., help="DLQ row ids to permanently delete"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Permanently delete specified DLQ rows."""
    from im_gateway.storage.repositories import DeadLetterRepository

    deleted = DeadLetterRepository(_sqlite_repo(_settings(sqlite_path))).delete(ids)
    console.print(f"[green]已删除 {deleted} 条死信[/green]")


# =====================================================================
# Sessions
# =====================================================================

@sessions_app.command("list")
def sessions_list(
    limit: int = typer.Option(20, "--limit"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """List recent sessions from SQLite."""
    repo = _sqlite_repo(_settings(sqlite_path))
    with repo.connection() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM sessions ORDER BY updated_at DESC LIMIT ?", (limit,)).fetchall()]
    table = Table(title=f"Sessions ({len(rows)})")
    cols = list(rows[0].keys()) if rows else ["channel", "chat_id"]
    for c in cols:
        table.add_column(c)
    for r in rows:
        table.add_row(*[str(r.get(c, ""))[:40] for c in cols])
    console.print(table)


@sessions_app.command("export")
def sessions_export(
    out: Path = typer.Option(..., "--out", help="Output JSON file"),
    chat_id: str | None = typer.Option(None, "--chat-id"),
    limit: int = typer.Option(200, "--limit"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Export archived conversation messages for a chat (or all chats)."""
    from im_gateway.storage.repositories import ArchiveRepository

    repo = _sqlite_repo(_settings(sqlite_path))
    rows = ArchiveRepository(repo).query(chat_id=chat_id, limit=limit)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"count": len(rows), "messages": rows}, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    console.print(f"[green]导出 {len(rows)} 条消息 -> {out}[/green]")


# =====================================================================
# Plugins
# =====================================================================

def _plugin_root(cfg: Any) -> Path:
    return _data_dir(cfg) / "plugins"


@plugins_app.command("builtins")
def plugins_builtins() -> None:
    """List built-in plugin catalog entries."""
    from im_gateway.plugins.builtin_catalog import BUILTIN_PLUGINS
    import yaml as _yaml

    table = Table(title="Built-in Plugins")
    for col in ("name", "version", "default_enabled", "permissions"):
        table.add_column(col)
    for name, bundle in sorted(BUILTIN_PLUGINS.items()):
        meta = _yaml.safe_load(bundle["manifest"]) or {}
        table.add_row(name, str(meta.get("version", "")), str(meta.get("enabled", True)), ", ".join(meta.get("permissions") or []))
    console.print(table)


@plugins_app.command("install-builtins")
def plugins_install_builtins(
    only: list[str] | None = typer.Option(None, "--only"),
    enable_disabled: bool = typer.Option(False, "--enable-disabled"),
) -> None:
    """Install built-in plugin source bundles into the runtime plugins directory."""
    from im_gateway.plugins.builtin_catalog import install_builtin_plugins

    root = _plugin_root(_settings())
    names = install_builtin_plugins(root, only=list(only) if only else None, enable_disabled=enable_disabled)
    console.print(f"[green]已安装 {len(names)} 个内置插件到 {root}:[/green] {', '.join(names)}")


@plugins_app.command("list")
def plugins_list(loaded_only: bool = typer.Option(False, "--loaded")) -> None:
    """List plugins on disk (and their enabled state)."""
    from im_gateway.plugins.loader import PluginLoader

    loader = PluginLoader(_plugin_root(_settings()))
    loader.reload_all()
    rows = loader.details()
    if loaded_only:
        loaded_names = set(loader.names())
        rows = [r for r in rows if r.get("name") in loaded_names]
    table = Table(title=f"Plugins in {_plugin_root(_settings())}")
    for col in ("name", "version", "enabled", "loaded", "permissions"):
        table.add_column(col)
    for r in rows:
        table.add_row(str(r.get("name")), str(r.get("version", "")), str(r.get("enabled")), str(r.get("name") in loader.names()), ", ".join(r.get("permissions") or []))
    console.print(table)


@plugins_app.command("install")
def plugins_install(
    source: Path = typer.Argument(..., exists=True, help="Plugin directory or .zip/.tar archive"),
) -> None:
    """Install a plugin package into versioned storage and activate it."""
    from im_gateway.plugins.market import PackageSecurityError, PluginPackageManager

    pkg = PluginPackageManager(_data_dir(_settings()) / "plugin_store")
    try:
        info = pkg.install_from_dir(source) if source.is_dir() else pkg.install_from_archive(source)
    except (PackageSecurityError, ValueError, KeyError) as exc:
        err_console.print(f"[red]安装失败：{exc}[/red]")
        raise typer.Exit(code=1) from exc
    _print_json(info)


@plugins_app.command("rollback")
def plugins_rollback(name: str = typer.Argument(..., help="Plugin name")) -> None:
    """Rollback an installed plugin to its previous active version."""
    from im_gateway.plugins.market import PluginPackageManager

    pkg = PluginPackageManager(_data_dir(_settings()) / "plugin_store")
    try:
        _print_json(pkg.rollback(name))
    except KeyError as exc:
        raise typer.BadParameter(f"插件不存在或无历史版本: {name}") from exc


# =====================================================================
# Rules & Policy validation
# =====================================================================

_VALID_RULE_OPS = {"eq", "neq", "in", "not_in", "contains", "not_contains", "startswith", "endswith", "gt", "gte", "lt", "lte", "regex", "exists"}


def _validate_rule_dicts(raw: Any) -> tuple[int, list[str]]:
    from im_gateway.gateway.rules import RoutingRule

    errors: list[str] = []
    items = raw if isinstance(raw, list) else (raw.get("rules", []) if isinstance(raw, dict) else None)
    if items is None or not isinstance(items, list):
        return 0, ["规则文件必须为 JSON/YAML 数组，或包含 rules 数组"]
    valid = 0
    for idx, item in enumerate(items):
        try:
            rule = RoutingRule.from_dict(item)
            if not rule.name:
                raise ValueError("name 不能为空")
            conds = [rule.condition]
            while conds:
                c = conds.pop()
                if c.all_of:
                    conds.extend(c.all_of)
                if c.any_of:
                    conds.extend(c.any_of)
                if c.negate is not None:
                    conds.append(c.negate)
                if c.field and c.op not in _VALID_RULE_OPS:
                    raise ValueError(f"不支持的运算符 {c.op!r}")
                if not c.field and not (c.all_of or c.any_of or c.negate):
                    raise ValueError("条件缺少 field")
            valid += 1
        except Exception as exc:  # noqa: BLE001
            errors.append(f"第 {idx + 1} 条规则无效: {exc}")
    return valid, errors


@rules_app.command("validate")
def rules_validate(file: Path = typer.Argument(..., exists=True, dir_okay=False)) -> None:
    """Validate a routing rules JSON/YAML file."""
    text = file.read_text(encoding="utf-8")
    raw = json.loads(text) if file.suffix.lower() == ".json" else yaml.safe_load(text)
    valid, errors = _validate_rule_dicts(raw)
    if errors:
        for e in errors:
            err_console.print(f"[red]✗ {e}[/red]")
        raise typer.Exit(code=1)
    console.print(f"[green]✓ 路由规则校验通过（{valid} 条规则）[/green]")


@policy_app.command("validate")
def policy_validate(file: Path = typer.Argument(..., exists=True, dir_okay=False)) -> None:
    """Validate an access policy YAML file (CIDR, regex, time window, tz)."""
    from im_gateway.security.policy import PolicyEngine

    engine = PolicyEngine.load_file(file)
    rules = engine.list_rules()
    console.print(f"[green]✓ 访问策略校验通过（{len(rules)} 条规则，default_allow={engine.default_allow}）[/green]")
    table = Table(title="Policy Rules")
    for col in ("name", "effect", "priority", "constraints"):
        table.add_column(col)
    for r in rules:
        desc = ", ".join(k for k in ("cidrs", "chat_ids", "sender_ids", "text_regex", "slash_commands", "max_text_chars", "start_hour") if r.get(k))
        table.add_row(str(r["name"]), r["effect"], str(r["priority"]), desc or "-")
    console.print(table)


@policy_app.command("test")
def policy_test(
    file: Path = typer.Argument(..., exists=True, dir_okay=False),
    text: str = typer.Option("hello", "--text"),
    chat_id: str = typer.Option("oc_test", "--chat-id"),
    sender_id: str = typer.Option("ou_test", "--sender"),
    client_ip: str = typer.Option("", "--ip"),
) -> None:
    """Evaluate an access policy file against a synthetic message."""
    from im_gateway.domain.enums import ChannelType
    from im_gateway.domain.events import EventEnvelope
    from im_gateway.security.policy import PolicyEngine

    engine = PolicyEngine.load_file(file)
    ev = EventEnvelope(event_id="cli-policy-test", channel=ChannelType.FEISHU, event_type="im.message.receive_v1", chat_id=chat_id, sender_id=sender_id, text=text)
    decision = engine.evaluate(ev, client_ip=client_ip)
    _print_json({
        "allowed": decision.allowed, "matched_rule": decision.matched_rule,
        "effect": decision.effect, "reason": decision.reason,
    })


# =====================================================================
# Direct model testing, loadtest, benchmark, contracts, chaos
# =====================================================================

@app.command("test-agent")
def test_agent(
    prompt: str = typer.Argument(..., help="Prompt text to send to the agent"),
    profile: str | None = typer.Option(None, "--profile", help="Profile name (default: cfg.agent_provider)"),
    session: str | None = typer.Option(None, "--session", help="Resume session id"),
    fallback_chain: list[str] | None = typer.Option(None, "--fallback", help="Ordered fallback profiles"),
    timeout: int = typer.Option(120, "--timeout", min=5),
) -> None:
    """Invoke a headless agent profile directly from the terminal."""
    from im_gateway.agent.orchestrator import MultiAgentOrchestrator
    from im_gateway.agent.profiles import ProfileRegistry

    cfg = _settings()
    reg = ProfileRegistry(extra_file=cfg.agent_profiles_file)
    chain = list(fallback_chain or cfg.agent_fallback_chain)
    if profile:
        reg_chain = [profile] + [p for p in chain if p != profile]
    else:
        reg_chain = [cfg.agent_provider] + [p for p in chain if p != cfg.agent_provider]

    orch = MultiAgentOrchestrator(
        registry=reg, default_profile=reg_chain[0],
        fallback_chain=reg_chain[1:], timeout_seconds=timeout,
    )
    session_map = {reg_chain[0]: session} if session else None
    try:
        result = asyncio.run(orch.complete(prompt, session_map=session_map))
    except Exception as exc:  # noqa: BLE001
        err_console.print(f"[red]模型调用失败：{type(exc).__name__}: {exc}[/red]")
        raise typer.Exit(code=1) from exc
    console.print(Panel_fit(result.reply))
    console.print(
        f"[dim]profile={result.profile} session_id={result.session_id or '-'} "
        f"elapsed={result.elapsed_seconds:.2f}s fell_back={result.fell_back}[/dim]"
    )


def Panel_fit(text: str) -> Any:
    from rich.panel import Panel

    return Panel(text or "(空回复)", title="Agent Reply", border_style="green")


@app.command("loadtest")
def loadtest_cmd(
    target: str = typer.Option(..., "--url", help="Target base URL, e.g. http://127.0.0.1:8000"),
    path: str = typer.Option("/healthz", "--path"),
    method: str = typer.Option("GET", "--method"),
    body: str | None = typer.Option(None, "--json", help="JSON request body string"),
    requests: int = typer.Option(200, "--requests", min=1),
    concurrency: int = typer.Option(20, "--concurrency", min=1),
    rps: float | None = typer.Option(None, "--rps"),
    duration: float | None = typer.Option(None, "--duration", help="Run for N seconds instead of fixed count"),
    header: list[str] | None = typer.Option(None, "--header", help="Extra 'K: V' header (repeatable)"),
    out: Path | None = typer.Option(None, "--out", help="Write JSON report to file"),
    max_p95_ms: float | None = typer.Option(None, "--max-p95-ms", help="Fail (exit 1) if P95 latency exceeds this"),
) -> None:
    """Run HTTP load test against a running gateway (or any HTTP endpoint)."""
    from im_gateway.testing.loadgen import LoadGenerator

    headers: dict[str, str] = {}
    for h in header or []:
        if ":" not in h:
            raise typer.BadParameter(f"--header 需为 'Key: Value' 格式: {h}")
        k, v = h.split(":", 1)
        headers[k.strip()] = v.strip()
    parsed_body = json.loads(body) if body else None

    async def _run() -> Any:
        async with LoadGenerator(target, concurrency=concurrency, headers=headers) as gen:
            return await gen.run(
                method=method, path=path, json_body=parsed_body,
                requests=requests, duration_seconds=duration, rps=rps, name=f"{method.upper()} {path}",
            )

    report = asyncio.run(_run())
    console.print(report.to_markdown())
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    if max_p95_ms is not None and report.latency_ms["p95"] > max_p95_ms:
        err_console.print(f"[red]P95 {report.latency_ms['p95']:.2f}ms 超过阈值 {max_p95_ms}ms[/red]")
        raise typer.Exit(code=1)


@app.command("benchmark")
def benchmark_cmd(
    scale: float = typer.Option(1.0, "--scale", help="Scale factor for iterations"),
    category: str | None = typer.Option(None, "--category"),
    out: Path | None = typer.Option(None, "--out", help="Save JSON results"),
    work_dir: Path | None = typer.Option(None, "--work-dir"),
) -> None:
    """Run built-in micro-benchmarks over real gateway code paths."""
    from im_gateway.testing.benchmark import build_default_suite, render_benchmark_markdown

    with tempfile_dir(work_dir) as wd:
        suite = build_default_suite(work_dir=wd, scale=scale)
        results = suite.run(category=category)
    console.print(render_benchmark_markdown(results))
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps([r.to_dict() for r in results], ensure_ascii=False, indent=2), encoding="utf-8")


from contextlib import contextmanager


@contextmanager
def tempfile_dir(path: Path | None):
    import tempfile

    if path is not None:
        path.mkdir(parents=True, exist_ok=True)
        yield path
    else:
        with tempfile.TemporaryDirectory(prefix="imgw-bench-") as d:
            yield Path(d)


@app.command("contract-test")
def contract_test_cmd(
    no_live: bool = typer.Option(False, "--no-live", help="Skip live stdio subprocess roundtrip"),
    out: Path | None = typer.Option(None, "--out"),
) -> None:
    """Run adapter and headless agent profile contract suites."""
    from im_gateway.testing.contract import run_adapter_contract_suite, run_profile_contract_suite

    r1 = asyncio.run(run_adapter_contract_suite())
    r2 = run_profile_contract_suite(live_stdio=not no_live)
    for rep in (r1, r2):
        table = Table(title=f"{rep.suite}: {rep.passed} passed / {rep.failed} failed")
        for col in ("case", "result", "duration_ms", "detail"):
            table.add_column(col)
        for c in rep.cases:
            table.add_row(c.name, "[green]PASS[/green]" if c.passed else "[red]FAIL[/red]", f"{c.duration_ms:.2f}", c.detail[:80])
        console.print(table)
    if out is not None:
        out.write_text(json.dumps({"adapters": r1.to_dict(), "profiles": r2.to_dict()}, ensure_ascii=False, indent=2), encoding="utf-8")
    if not (r1.ok and r2.ok):
        raise typer.Exit(code=1)


@app.command("chaos-test")
def chaos_test_cmd(work_dir: Path | None = typer.Option(None, "--work-dir")) -> None:
    """Run real persistent-queue chaos recovery scenarios."""
    from im_gateway.testing.chaos import run_queue_recovery_scenarios

    wd = work_dir or Path(tempfile_dir_path())
    results = asyncio.run(run_queue_recovery_scenarios(wd))
    for r in results:
        status = "[green]PASS[/green]" if r.passed else "[red]FAIL[/red]"
        console.print(f"{status} {r.name} ({r.duration_seconds:.2f}s)")
        for a in r.assertions:
            mark = "✓" if a.ok else "✗"
            console.print(f"   {mark} {a.name}  [dim]{a.detail}[/dim]")
    if not all(r.passed for r in results):
        raise typer.Exit(code=1)


def tempfile_dir_path() -> str:
    import tempfile

    return tempfile.mkdtemp(prefix="imgw-chaos-")


# =====================================================================
# Compliance & threat scanning
# =====================================================================

def _compliance_service(cfg: Any) -> tuple[Any, Any]:
    from im_gateway.security.compliance import ComplianceService
    from im_gateway.storage.repositories import (
        ArchiveRepository, AuditChainRepository, ComplianceRepository, MemoryRepository,
    )

    repo = _sqlite_repo(cfg)
    svc = ComplianceService(
        repo,
        audit_chain=AuditChainRepository(repo),
        archive_repo=ArchiveRepository(repo),
        memory_repo=MemoryRepository(repo),
        compliance_repo=ComplianceRepository(repo),
    )
    return repo, svc


@compliance_app.command("export")
def compliance_export(
    subject_id: str = typer.Argument(..., help="User open_id / subject id"),
    out: Path = typer.Option(..., "--out", help="Output JSON file"),
    scope: str = typer.Option("all", "--scope"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Export all data associated with a data subject (GDPR/PIPL access right)."""
    cfg = _settings(sqlite_path)
    repo, svc = _compliance_service(cfg)
    data = svc.export_subject(subject_id, scope=scope)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    console.print(f"[green]主体 {subject_id} 数据已导出至 {out}[/green]")
    repo.close()


@compliance_app.command("erase")
def compliance_erase(
    subject_id: str = typer.Argument(...),
    confirm: bool = typer.Option(False, "--confirm", help="Required to actually execute erasure"),
    reason: str = typer.Option("user_request", "--reason"),
    requested_by: str = typer.Option("cli-admin", "--requested-by"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Erase/pseudonymize subject data while preserving immutable audit hashes."""
    if not confirm:
        err_console.print("[red]拒绝执行：数据擦除不可逆，请显式传入 --confirm[/red]")
        raise typer.Exit(code=2)
    cfg = _settings(sqlite_path)
    repo, svc = _compliance_service(cfg)
    report = svc.erase_subject(subject_id, requested_by=requested_by, reason=reason)
    _print_json(report)
    repo.close()


@compliance_app.command("retention-run")
def compliance_retention_run(sqlite_path: Path | None = typer.Option(None, "--db")) -> None:
    """Enforce configured data retention TTL policies now."""
    cfg = _settings(sqlite_path)
    repo, svc = _compliance_service(cfg)
    _print_json(svc.enforce_policies())
    repo.close()


@threat_app.command("scan")
def threat_scan(
    text: str = typer.Argument(..., help="Text to inspect for prompt injection / secrets"),
    block_threshold: float = typer.Option(5.0, "--block-threshold"),
) -> None:
    """Inspect inbound text for prompt injection and outbound text for secrets."""
    from im_gateway.security.threat import ThreatDetector

    det = ThreatDetector(block_threshold=block_threshold)
    assessment = det.inspect_inbound(text)
    scan = det.scan_outbound(text)
    _print_json({"inbound": assessment.to_dict(), "outbound": scan.to_dict()})


# =====================================================================
# Human approvals & cron jobs (local SQLite operators)
# =====================================================================


def _approval_service_for(cfg: Any) -> Any:
    from im_gateway.security.approval import ApprovalService

    return ApprovalService(
        _sqlite_repo(cfg),
        hmac_key=cfg.master_key.get_secret_value() or "dev-approval-key",
        default_ttl_seconds=cfg.approval_ttl_seconds,
        approver_ids=cfg.approval_approver_ids,
        extra_patterns=cfg.approval_extra_patterns,
    )


@approvals_app.command("list")
def approvals_list(
    status: str | None = typer.Option(None, "--status", help="pending/approved/rejected/expired"),
    limit: int = typer.Option(30, "--limit"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """List human-in-the-loop approval requests."""
    svc = _approval_service_for(_settings(sqlite_path))
    _print_json(svc.list_requests(status=status, limit=limit))


def _decide_cli(ref: str, action: str, actor: str, reason: str, requeue: bool, sqlite_path: Path | None) -> None:
    from im_gateway.storage.repositories import QueueRepository

    cfg = _settings(sqlite_path)
    svc = _approval_service_for(cfg)
    dec = svc.decide(ref, action, actor_id=actor, reason=reason)
    out: dict[str, Any] = {"ok": dec.ok, "status": dec.status, "message": dec.message}
    if dec.ok and dec.status == "approved" and dec.request is not None:
        if requeue:
            env = svc.make_replay_envelope(dec.request)
            repo = svc.store.repo
            out["requeued"] = bool(
                env is not None
                and QueueRepository(repo).enqueue(env, handler="agent", record_dedup=False)
            )
        out["request_id"] = dec.request["request_id"]
    _print_json(out)
    if not dec.ok:
        raise typer.Exit(code=1)


@approvals_app.command("approve")
def approvals_approve(
    ref: str = typer.Argument(..., help="Full request_id or unique prefix"),
    actor: str = typer.Option("cli-operator", "--actor"),
    reason: str = typer.Option("CLI 批准", "--reason"),
    requeue: bool = typer.Option(True, "--requeue/--no-requeue", help="Requeue approved request for execution"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Approve a pending request (optionally requeueing it immediately)."""
    _decide_cli(ref, "approve", actor, reason, requeue, sqlite_path)


@approvals_app.command("reject")
def approvals_reject(
    ref: str = typer.Argument(..., help="Full request_id or unique prefix"),
    actor: str = typer.Option("cli-operator", "--actor"),
    reason: str = typer.Option("CLI 拒绝", "--reason"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Reject a pending request."""
    _decide_cli(ref, "reject", actor, reason, False, sqlite_path)


@cron_app.command("list")
def cron_list(
    enabled_only: bool = typer.Option(False, "--enabled-only"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """List persistent cron jobs."""
    from im_gateway.gateway.cron import CronJobStore

    store = CronJobStore(_sqlite_repo(_settings(sqlite_path)))
    _print_json(store.list(enabled_only=enabled_only))


@cron_app.command("add")
def cron_add(
    name: str = typer.Option(..., "--name"),
    expr: str = typer.Option(..., "--expr", help="5 or 6 field cron expression"),
    chat_id: str = typer.Option(..., "--chat-id"),
    prompt: str = typer.Option(..., "--prompt"),
    channel: str = typer.Option("feishu", "--channel"),
    tz: str = typer.Option("Asia/Shanghai", "--tz"),
    misfire: str = typer.Option("catchup_once", "--misfire"),
    overlap: str = typer.Option("skip", "--overlap"),
    profile: str = typer.Option("", "--profile"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Create a persistent scheduled agent job."""
    from im_gateway.gateway.cron import CronJobStore

    store = CronJobStore(_sqlite_repo(_settings(sqlite_path)))
    try:
        row = store.create(
            name=name, cron_expr=expr, channel=channel, chat_id=chat_id,
            prompt_text=prompt, timezone=tz, profile=profile,
            misfire_policy=misfire, overlap_policy=overlap,
        )
    except ValueError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc
    _print_json(row)


@cron_app.command("update")
def cron_update(
    job_id: str = typer.Argument(...),
    enable: bool | None = typer.Option(None, "--enable/--disable"),
    expr: str | None = typer.Option(None, "--expr"),
    prompt: str | None = typer.Option(None, "--prompt"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Enable/disable or edit a cron job."""
    from im_gateway.gateway.cron import CronJobStore

    patch: dict[str, Any] = {}
    if enable is not None:
        patch["enabled"] = enable
    if expr is not None:
        patch["cron_expr"] = expr
    if prompt is not None:
        patch["prompt_text"] = prompt
    store = CronJobStore(_sqlite_repo(_settings(sqlite_path)))
    try:
        _print_json(store.update(job_id, patch))
    except (KeyError, ValueError) as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc


@cron_app.command("remove")
def cron_remove(
    job_id: str = typer.Argument(...),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Delete a cron job and its run history."""
    from im_gateway.gateway.cron import CronJobStore

    ok = CronJobStore(_sqlite_repo(_settings(sqlite_path))).delete(job_id)
    _print_json({"deleted": ok, "job_id": job_id})
    if not ok:
        raise typer.Exit(code=1)


@attachments_app.command("list")
def attachments_list(
    chat_id: str | None = typer.Option(None, "--chat-id"),
    channel: str | None = typer.Option(None, "--channel"),
    status: str | None = typer.Option(None, "--status", help="ok/partial/blocked/error"),
    search: str = typer.Option("", "--search", help="文件名包含关键字"),
    limit: int = typer.Option(30, "--limit", min=1, max=200),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """List processed message attachments."""
    from im_gateway.storage.attachments import AttachmentRepository

    repo = _sqlite_repo(_settings(sqlite_path))
    try:
        data = AttachmentRepository(repo).list(
            chat_id=chat_id, channel=channel, status=status, search=search, limit=limit,
        )
        _print_json(data)
    finally:
        repo.close()


@attachments_app.command("show")
def attachments_show(
    attachment_ref: str = typer.Argument(..., help="Full attachment_id or unique prefix (>=4 chars)"),
    extract_full: bool = typer.Option(False, "--full", help="Print full extracted text sidecar instead of preview"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Show one attachment's metadata and extracted text."""
    from im_gateway.storage.attachments import AttachmentRepository

    repo = _sqlite_repo(_settings(sqlite_path))
    try:
        row = AttachmentRepository(repo).get(attachment_ref)
        if row is None:
            _print_json({"found": False, "ref": attachment_ref})
            raise typer.Exit(code=1)
        sidecar = str(row.get("extracted_path") or "")
        text_content = ""
        if sidecar:
            p = Path(sidecar)
            if p.is_file():
                text_content = p.read_text(encoding="utf-8", errors="replace")
                if not extract_full:
                    text_content = text_content[:4000]
        row["extracted_text"] = text_content
        _print_json(row)
    finally:
        repo.close()


@tools_app.command("list")
def tools_list(
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Show built-in gateway tools, risk levels, permissions and effective policy from env."""
    from im_gateway.agent.tool_governance import ToolGovernor
    from im_gateway.agent.tools import build_default_tools

    cfg = _settings(sqlite_path)
    reg = build_default_tools(allowed_http_hosts=tuple(cfg.tool_allowed_http_hosts))
    gov = ToolGovernor(
        granted_permissions=set(cfg.tool_granted_permissions) if cfg.tool_granted_permissions else None,
        medium_policy=cfg.tool_medium_risk_policy, high_policy=cfg.tool_high_risk_policy,
        require_approval_tools=cfg.tool_require_approval, max_total_calls=cfg.tool_max_total_calls,
        deduplicate=cfg.tool_deduplicate_calls, scan_outputs=cfg.tool_scan_outputs_for_injection,
        output_block_score=cfg.tool_output_block_score,
    )
    items = []
    for name in reg.names():
        spec = reg.get(name)
        items.append({
            "name": name, "description": spec.description, "permission": spec.permission,
            "risk_level": spec.risk_level, "policy": gov.policy_for(spec),
        })
    _print_json({"enable_agent_tools": cfg.enable_agent_tools, "policy": gov.describe_policy(), "items": items})


def _kb_service(sqlite_path: Path | None) -> tuple[Any, Any]:
    from im_gateway.kb.service import KnowledgeBaseService

    cfg = _settings(sqlite_path)
    repo = _sqlite_repo(cfg)
    return KnowledgeBaseService(repo, settings=cfg), repo


@kb_app.command("collections")
def kb_collections(sqlite_path: Path | None = typer.Option(None, "--db")) -> None:
    """List all knowledge collections (operator view)."""
    kb, repo = _kb_service(sqlite_path)
    try:
        _print_json({"items": kb.kb_repo.list_collections(limit=500)})
    finally:
        repo.close()


@kb_app.command("create")
def kb_create(
    name: str = typer.Argument(...),
    title: str = typer.Option("", "--title"),
    visibility: str = typer.Option("private", "--visibility", help="private/public/scoped"),
    owner_id: str = typer.Option("", "--owner-id"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Create a knowledge collection."""
    kb, repo = _kb_service(sqlite_path)
    try:
        _print_json(kb.create_collection(name=name, title=title, visibility=visibility, owner_id=owner_id, is_admin=True))
    finally:
        repo.close()


@kb_app.command("docs")
def kb_docs(
    collection: str = typer.Option("", "--collection"),
    limit: int = typer.Option(50, "--limit", min=1, max=500),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """List knowledge documents."""
    kb, repo = _kb_service(sqlite_path)
    try:
        cid = None
        if collection:
            col = kb.kb_repo.get_collection(collection)
            if col is None:
                _print_json({"error": f"知识库不存在：{collection}"})
                raise typer.Exit(code=1)
            cid = col["collection_id"]
        _print_json(kb.kb_repo.list_documents(collection_id=cid, limit=limit))
    finally:
        repo.close()


@kb_app.command("ingest")
def kb_ingest(
    collection: str = typer.Argument(...),
    file: Path | None = typer.Option(None, "--file", help="Local document file (PDF/DOCX/XLSX/PPTX/HTML/CSV/TXT...)"),
    text: str = typer.Option("", "--text", help="Raw text to ingest (used when --file omitted)"),
    title: str = typer.Option("", "--title"),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Ingest a local document file or raw text into a collection."""
    kb, repo = _kb_service(sqlite_path)
    try:
        if file is not None:
            if not file.is_file():
                _print_json({"error": f"文件不存在：{file}"})
                raise typer.Exit(code=1)
            res = kb.ingest_bytes(
                collection_ref=collection, data=file.read_bytes(), filename=file.name,
                title=title or file.name, source_ref=f"cli-file:{file.resolve()}", is_admin=True,
            )
        elif text.strip():
            res = kb.ingest_text(
                collection_ref=collection, title=title or f"{collection} 文本", text=text,
                source_ref="", is_admin=True,
            )
        else:
            raise typer.BadParameter("必须提供 --file 或 --text")
        _print_json(res)
    finally:
        repo.close()


@kb_app.command("search")
def kb_search_cli(
    query: str = typer.Argument(...),
    collection: str = typer.Option("", "--collection"),
    top_k: int = typer.Option(5, "--top-k", min=1, max=20),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Run hybrid BM25 + vector RAG search across collections."""
    kb, repo = _kb_service(sqlite_path)
    try:
        refs = [collection] if collection else None
        res = kb.search(query, collection_refs=refs, top_k=top_k, include_all=True, record_citations=False)
        _print_json({"query": query, "count": res["count"], "hits": res["hits"]})
    finally:
        repo.close()


@kb_app.command("delete-doc")
def kb_delete_doc(
    doc_ref: str = typer.Argument(...),
    sqlite_path: Path | None = typer.Option(None, "--db"),
) -> None:
    """Delete a knowledge document and its chunks."""
    kb, repo = _kb_service(sqlite_path)
    try:
        _print_json(kb.delete_document(doc_ref, is_admin=True))
    finally:
        repo.close()


if __name__ == "__main__":
    app()
