"""Built-in slash command engine for IM chats.

Users control the gateway directly inside chat without touching admin UI:
  /help, /new, /cancel, /status, /model, /persona, /memory, /remind,
  /reminders, /unremind, /jinshentan
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Awaitable, Callable
from zoneinfo import ZoneInfo

from im_gateway.domain.events import EventEnvelope
from im_gateway.domain.sessions import Session


@dataclass
class SlashCommand:
    name: str
    description: str
    usage: str
    handler: Callable[[list[str], EventEnvelope, Session], Awaitable[str]]


def parse_remind_when(expr: str, *, now: datetime | None = None, tz: str = "Asia/Shanghai") -> tuple[datetime, int]:
    """Parse natural time expressions into (run_at_utc, repeat_seconds).

    Supports: 30s / 10m / 2h / 3d (optional + for every: '每10m'), 'HH:MM',
    'tomorrow HH:MM', and ISO datetime strings. Returns naive->aware UTC dt.
    """
    now_utc = now or datetime.now(UTC)
    local_tz = ZoneInfo(tz)
    now_local = now_utc.astimezone(local_tz)
    s = expr.strip().lower()
    repeat_seconds = 0
    if s.startswith("每") or s.startswith("every "):
        repeat_seconds = -1  # marker: fill from duration below
        s = re.sub(r"^(每|every\s+)", "", s).strip()

    m = re.fullmatch(r"(\d+(?:\.\d+)?)(s|秒|m|min|分钟|h|hr|小时|d|天)(?:后|之后)?", s)
    if m:
        val, unit = float(m.group(1)), m.group(2)
        mult = 1 if unit in ("s", "秒") else 60 if unit in ("m", "min", "分钟") else 3600 if unit in ("h", "hr", "小时") else 86400
        secs = int(val * mult)
        if repeat_seconds == -1:
            repeat_seconds = secs
        return now_utc + timedelta(seconds=secs), repeat_seconds

    if repeat_seconds == -1:
        repeat_seconds = 0

    # HH:MM (today or tomorrow if already past)
    m = re.fullmatch(r"^(今天|明天|tomorrow\s+)?(\d{1,2})[:：](\d{2})$", s)
    if m:
        prefix = m.group(1) or ""
        hh, mm = int(m.group(2)), int(m.group(3))
        if hh > 23 or mm > 59:
            raise ValueError("小时或分钟超出范围")
        dt_local = now_local.replace(hour=hh, minute=mm, second=0, microsecond=0)
        if prefix in ("明天", "tomorrow ") or (not prefix and dt_local <= now_local):
            dt_local += timedelta(days=1)
        return dt_local.astimezone(UTC), 0

    # ISO parse fallback
    try:
        dt = datetime.fromisoformat(expr.strip())
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=local_tz)
        return dt.astimezone(UTC), 0
    except ValueError as exc:
        raise ValueError(f"无法识别时间格式 '{expr}'（示例：10m、2h、明天09:30、2026-01-01T09:00）") from exc


class SlashCommandEngine:
    def __init__(
        self,
        *,
        personas: Any = None,
        memory_manager: Any = None,
        reminder_repo: Any = None,
        cancel_cb: Callable[[str], bool] | None = None,
        profiles_fn: Callable[[], list[str]] | None = None,
        kb_service: Any = None,
    ) -> None:
        self.personas = personas
        self.memory = memory_manager
        self.kb_service = kb_service
        self.reminders = reminder_repo
        self.cancel_cb = cancel_cb
        self.profiles_fn = profiles_fn
        self._commands: dict[str, SlashCommand] = {}
        self._register_builtins()
        if self.kb_service is not None:
            async def _kb(args: list[str], ev: EventEnvelope, s: Session) -> str:
                import asyncio

                raw = args[0] if args else ""
                return await asyncio.to_thread(self.kb_service.handle_slash, raw, ev)

            self._register(SlashCommand("kb", "知识库检索与管理", "/kb <list|new|add|docs|search|del>", _kb))

    def _register(self, cmd: SlashCommand) -> None:
        self._commands[cmd.name] = cmd

    @property
    def names(self) -> list[str]:
        return sorted(self._commands)

    def is_slash(self, text: str) -> bool:
        t = text.strip()
        if not t.startswith("/"):
            return False
        first = t.split(maxsplit=1)[0].lower().lstrip("/")
        return first in self._commands

    async def execute(self, text: str, event: EventEnvelope, session: Session) -> str:
        t = text.strip()
        parts = t[1:].split(maxsplit=1)
        name = parts[0].lower() if parts and parts[0] else "help"
        rest = parts[1] if len(parts) > 1 else ""
        # Support /help subcommand or /cmd arg1 arg2
        args = rest.split() if name not in ("jinshentan", "remember", "remind", "kb") else [rest.strip()] if rest.strip() else []
        cmd = self._commands.get(name)
        if cmd is None:
            return f"未知命令 `/{name}`。发送 `/help` 查看可用命令。"
        try:
            return await cmd.handler(args, event, session)
        except ValueError as exc:
            return f"参数错误：{exc}"

    def _register_builtins(self) -> None:
        async def _help(args: list[str], ev: EventEnvelope, s: Session) -> str:
            lines = ["**可用命令**", ""]
            for n in self.names:
                c = self._commands[n]
                lines.append(f"- `/{n}`：{c.description}（用法 `{c.usage}`）")
            lines.append("\n直接发送文字即可与 AI 对话；支持多后端自动降级与 `/model` 切换。")
            return "\n".join(lines)

        self._register(SlashCommand("help", "查看帮助与命令列表", "/help", _help))

        async def _new(args: list[str], ev: EventEnvelope, s: Session) -> str:
            s.messages.clear()
            s.context.summary = ""
            s.context.provider_conversation_id = ""
            s.context.variables.pop("profile", None)
            s.context.variables["runtime_status"] = "active"
            s.touch()
            return "已开始新会话，之前的上下文与绑定模型已清空。"

        self._register(SlashCommand("new", "清空上下文开始新会话", "/new", _new))

        async def _reset(args: list[str], ev: EventEnvelope, s: Session) -> str:
            return await _new(args, ev, s)

        self._register(SlashCommand("reset", "同 /new", "/reset", _reset))

        async def _cancel(args: list[str], ev: EventEnvelope, s: Session) -> str:
            ok = self.cancel_cb(ev.chat_id) if self.cancel_cb else False
            return "已发送取消请求，正在中断当前生成。" if ok else "当前没有正在进行的生成任务。"

        self._register(SlashCommand("cancel", "中断当前正在生成的回复", "/cancel", _cancel))

        async def _status(args: list[str], ev: EventEnvelope, s: Session) -> str:
            profile = s.context.variables.get("profile", "默认")
            mem_count = 0
            if self.memory is not None:
                mem_count = len(self.memory.repo.list_for_subject("user", ev.sender_id, limit=500))
            return (
                f"**会话状态**\n"
                f"- 会话 ID：`{s.session_id[:12]}`\n"
                f"- 状态：`{s.context.variables.get('runtime_status', s.state.value)}`\n"
                f"- 人设：{s.context.persona}\n"
                f"- 指定模型：{profile}\n"
                f"- 上下文消息：{len(s.messages)} 条\n"
                f"- 绑定会话 ID：`{(s.context.provider_conversation_id or '无')[:20]}`\n"
                f"- 长期记忆：{mem_count} 条"
            )

        self._register(SlashCommand("status", "查看当前会话状态与配额信息", "/status", _status))

        async def _model(args: list[str], ev: EventEnvelope, s: Session) -> str:
            avail = self.profiles_fn() if self.profiles_fn else []
            if not args or not args[0]:
                lines = [f"当前指定模型：`{s.context.variables.get('profile', '默认自动')}`", "可用 profile："]
                lines.extend(f"- `{p}`" for p in avail)
                lines.append("\n切换：发送 `/model <名字>`；恢复自动：`/model auto`")
                return "\n".join(lines)
            target = args[0].strip()
            if target == "auto":
                s.context.variables.pop("profile", None)
                return "已恢复默认模型自动选择/降级链。"
            if avail and target not in avail:
                return f"未知模型 profile `{target}`。可选：{', '.join(avail)}"
            s.context.variables["profile"] = target
            # Changing profile invalidates foreign session id
            s.context.provider_conversation_id = ""
            return f"已切换本会话模型为 `{target}`（下一轮生效）。"

        self._register(SlashCommand("model", "查看或切换本会话使用的 Agent profile", "/model [名字|auto]", _model))

        async def _persona(args: list[str], ev: EventEnvelope, s: Session) -> str:
            names = self.personas.names() if self.personas else []
            if not args or not args[0]:
                lines = [f"当前人设：**{s.context.persona}**", "可用人设："]
                lines.extend(f"- `{n}`" for n in names)
                return "\n".join(lines)
            target = args[0].strip()
            if names and target not in names:
                return f"未知人设 `{target}`。可用：{', '.join(names)}"
            s.context.persona = target
            return f"已切换人设为 `{target}`。"

        self._register(SlashCommand("persona", "查看或切换人设（杨维斯/金圣叹等）", "/persona [名字]", _persona))

        async def _memory(args: list[str], ev: EventEnvelope, s: Session) -> str:
            if self.memory is None:
                return "长期记忆功能未启用。"
            if not args or not args[0]:
                items = self.memory.repo.list_for_subject("user", ev.sender_id, limit=20)
                if not items:
                    return "暂无长期记忆。发送 `/memory 记住：...` 或直接告诉我“我喜欢…”即可记住。"
                lines = [f"你的最近记忆（共 {len(items)} 条显示）："]
                lines.extend(f"- `{it['id'][:6]}` {it['content']}" for it in items)
                return "\n".join(lines)
            raw = " ".join(args).strip()
            if raw.startswith("清除") or raw.lower() == "clear":
                n = self.memory.delete_all(scope="user", subject_id=ev.sender_id)
                return f"已清除你的全部 {n} 条长期记忆。"
            if raw.startswith("删除") and len(raw) >= 8:
                short = raw[2:].strip()
                items = self.memory.repo.list_for_subject("user", ev.sender_id, limit=200)
                hit = [it["id"] for it in items if it["id"].startswith(short) or short in it["content"]]
                if hit:
                    self.memory.repo.delete(hit)
                    return f"已删除 {len(hit)} 条记忆。"
                return "未找到匹配的记忆。"
            self.memory.remember(scope="user", subject_id=ev.sender_id, content=raw, kind="fact", importance=1.5)
            return f"已记住：{raw}"

        self._register(SlashCommand("memory", "查看、添加或清除长期记忆", "/memory [内容|clear|删除 xxx]", _memory))

        async def _remind(args: list[str], ev: EventEnvelope, s: Session) -> str:
            if self.reminders is None:
                return "提醒功能未启用。"
            raw = " ".join(args).strip() if args else ""
            parts = raw.split(maxsplit=1)
            if len(parts) != 2:
                return "用法：`/remind 10m 喝水` 或 `/remind 每30m 起身活动` 或 `/remind 明天09:00 开会`"
            run_at, repeat_s = parse_remind_when(parts[0])
            rid = uuid_hex8()
            self.reminders.create(
                reminder_id=rid, channel=ev.channel.value, chat_id=ev.chat_id,
                target_id=ev.chat_id if ev.chat_id.startswith("oc_") else ev.sender_id,
                text=parts[1], run_at=run_at, repeat_seconds=repeat_s, created_by=ev.sender_id,
            )
            local_str = run_at.astimezone(ZoneInfo("Asia/Shanghai")).strftime("%m-%d %H:%M:%S")
            extra = f"（每 {repeat_s} 秒重复）" if repeat_s else ""
            return f"已设置提醒：{local_str}（北京时间）{extra}提醒你「{parts[1]}」，编号 `{rid}`。"

        self._register(SlashCommand("remind", "创建定时提醒", "/remind 10m 喝水", _remind))

        async def _reminders(args: list[str], ev: EventEnvelope, s: Session) -> str:
            if self.reminders is None:
                return "提醒功能未启用。"
            items = self.reminders.list(chat_id=ev.chat_id, status="pending")
            if not items:
                return "当前会话暂无待触发的提醒。"
            lines = ["**待触发提醒**"]
            for it in items:
                local = datetime.fromisoformat(it["run_at"]).astimezone(ZoneInfo("Asia/Shanghai")).strftime("%m-%d %H:%M")
                lines.append(f"- `{it['id']}` {local} — {it['text']}")
            return "\n".join(lines)

        self._register(SlashCommand("reminders", "列出当前会话的待触发提醒", "/reminders", _reminders))

        async def _unremind(args: list[str], ev: EventEnvelope, s: Session) -> str:
            if self.reminders is None:
                return "提醒功能未启用。"
            if not args or not args[0]:
                return "用法：`/unremind <提醒编号>`"
            ok = self.reminders.cancel(args[0].strip(), chat_id=ev.chat_id)
            return "已取消该提醒。" if ok else "未找到此提醒（请确认编号属于当前会话）。"

        self._register(SlashCommand("unremind", "取消指定编号的提醒", "/unremind <编号>", _unremind))


def uuid_hex8() -> str:
    import uuid

    return uuid.uuid4().hex[:8]
