"""Uniform subprocess driver for declarative headless agent profiles."""

from __future__ import annotations

import asyncio
import codecs
import json
import os
import shlex
import signal
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from im_gateway.agent.profiles import (
    AgentProfile,
    OutputFormat,
    PromptMode,
    _dig,
    extract_reply_and_session,
)
from im_gateway.observability.logging import get_logger

logger = get_logger("agent.provider")


class AgentError(RuntimeError):
    """Base error for agent invocation failures."""


class AgentTimeoutError(AgentError):
    """agent exceeded its timeout."""


class AgentExecutableNotFoundError(AgentError):
    """configured agent binary is missing."""


@dataclass(frozen=True)
class AgentResult:
    reply: str
    session_id: str
    profile: str
    elapsed_seconds: float
    stderr: str = ""


async def _terminate_process_tree(proc: asyncio.subprocess.Process, *, grace_seconds: float = 2.0) -> None:
    """Terminate a subprocess and its children (process group on POSIX)."""
    if proc.returncode is not None:
        return
    try:
        if os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                proc.terminate()
        else:  # pragma: no cover - non-posix
            proc.terminate()
    except (ProcessLookupError, PermissionError):
        return
    try:
        await asyncio.wait_for(proc.wait(), timeout=grace_seconds)
    except TimeoutError:
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGKILL)
            else:  # pragma: no cover
                proc.kill()
        except (ProcessLookupError, PermissionError):
            pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=5.0)
        except TimeoutError:
            pass


class HeadlessAgentProvider:
    """Execute any headless agent described by an :class:`AgentProfile`.

    Contract:
      * prompt delivered via stdin / argv / temp file per profile
      * optional session id injected via ``session_flag`` for continuation
      * stdout parsed according to ``output_format``
      * on failure, raises a classified :class:`AgentError`
    """

    def __init__(
        self,
        profile: AgentProfile,
        *,
        default_timeout: int = 120,
        working_dir: Path | None = None,
    ) -> None:
        self.profile = profile
        self.default_timeout = profile.timeout_seconds or default_timeout
        self.working_dir = working_dir

    def _render_command(
        self, prompt: str, session_id: str, *, prompt_file: str, model: str
    ) -> list[str]:
        p = self.profile
        placeholders = {
            "prompt": prompt,
            "prompt_file": prompt_file,
            "session": session_id,
            "model": model,
            "cwd": str(self.working_dir or Path.cwd()),
        }
        args: list[str] = []
        for template in p.command:
            args.append(self._fill(template, placeholders))
        if session_id and p.session_flag:
            # session_flag may be one token "--resume" plus "{session}" or a
            # single string "--resume {session}"; expand into argv safely.
            expanded = self._fill(p.session_flag, placeholders)
            args.extend(shlex.split(expanded))
        if model and p.model_flag:
            args.extend(shlex.split(self._fill(p.model_flag, placeholders)))
        if p.prompt_mode is PromptMode.ARG:
            args.append(prompt)
        return args

    @staticmethod
    def _fill(template: str, values: dict[str, str]) -> str:
        out = template
        for key, val in values.items():
            out = out.replace("{" + key + "}", val)
        return out

    def _env(self) -> dict[str, str]:
        env = os.environ.copy()
        env.update(self.profile.env)
        return env

    async def complete(
        self,
        prompt: str,
        *,
        session_id: str = "",
        model: str = "",
        cancel_event: asyncio.Event | None = None,
    ) -> AgentResult:
        p = self.profile
        if p.deprecated:
            logger.warning(
                "deprecated_agent_profile",
                extra={"profile": p.name, "notice": p.deprecation_notice},
            )

        timeout = p.timeout_seconds or self.default_timeout
        tmp_path: str | None = None
        proc: asyncio.subprocess.Process | None = None

        try:
            if p.prompt_mode is PromptMode.FILE:
                fd, tmp_path = tempfile.mkstemp(prefix="imgw-prompt-", suffix=".txt")
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(prompt)

            argv = self._render_command(prompt, session_id, prompt_file=tmp_path or "", model=model)
            logger.info(
                "agent_invoke",
                extra={"profile": p.name, "session": session_id, "argv0": argv[0]},
            )
            try:
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    stdin=asyncio.subprocess.PIPE if p.prompt_mode is PromptMode.STDIN else asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=self._env(),
                    cwd=str(self.working_dir) if self.working_dir else None,
                    start_new_session=(os.name == "posix"),
                )
            except FileNotFoundError as exc:
                raise AgentExecutableNotFoundError(
                    f"agent executable '{argv[0]}' not found (profile '{p.name}')"
                ) from exc

            stdin_bytes = prompt.encode("utf-8") if p.prompt_mode is PromptMode.STDIN else None

            async def _communicate() -> tuple[bytes, bytes]:
                assert proc is not None
                return await proc.communicate(stdin_bytes)

            async def _watch_cancel() -> None:
                assert cancel_event is not None and proc is not None
                await cancel_event.wait()
                await _terminate_process_tree(proc)

            tasks: list[asyncio.Task[object]] = []
            comm_task = asyncio.create_task(_communicate())
            tasks.append(comm_task)
            if cancel_event is not None:
                tasks.append(asyncio.create_task(_watch_cancel()))

            try:
                stdout_b, stderr_b = await asyncio.wait_for(comm_task, timeout=timeout)
            except TimeoutError as exc:
                await _terminate_process_tree(proc, grace_seconds=1.0)
                raise AgentTimeoutError(
                    f"agent '{p.name}' timed out after {timeout}s"
                ) from exc
            finally:
                for t in tasks:
                    if t is not comm_task:
                        t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

            stdout = stdout_b.decode("utf-8", errors="replace")
            stderr = stderr_b.decode("utf-8", errors="replace")
            elapsed = 0.0  # filled by caller timing if needed

            if proc.returncode != 0:
                logger.error(
                    "agent_failed",
                    extra={
                        "profile": p.name,
                        "returncode": proc.returncode,
                        "stderr": stderr[:500],
                    },
                )
                raise AgentError(
                    f"agent '{p.name}' exited with code {proc.returncode}: {stderr.strip()[:300]}"
                )

            reply, session = extract_reply_and_session(stdout, p)
            return AgentResult(
                reply=reply,
                session_id=session or session_id,
                profile=p.name,
                elapsed_seconds=elapsed,
                stderr=stderr[:500],
            )
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

    async def stream(
        self,
        prompt: str,
        *,
        session_id: str = "",
        model: str = "",
        on_delta: Callable[[str], Awaitable[None]] | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> AgentResult:
        """Run the agent and emit reply text incrementally as stdout arrives.

        - ``text`` output: incremental UTF-8 safe decoding (no broken CJK chars).
        - ``jsonl`` output: line-by-line parsing. Handles BOTH delta lines and
          cumulative-snapshot lines (detects snapshot by prefix growth).
        - ``json`` output: reads whole JSON then emits once (non-streaming CLI).

        Raises ``AgentError`` on non-zero exit or cancel, ``AgentTimeoutError`` on timeout.
        """
        import time

        started = time.perf_counter()
        p = self.profile
        timeout = p.timeout_seconds or self.default_timeout
        tmp_path: str | None = None
        proc: asyncio.subprocess.Process | None = None

        try:
            if p.prompt_mode is PromptMode.FILE:
                fd, tmp_path = tempfile.mkstemp(prefix="imgw-prompt-", suffix=".txt")
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(prompt)

            argv = self._render_command(prompt, session_id, prompt_file=tmp_path or "", model=model)
            try:
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    stdin=asyncio.subprocess.PIPE if p.prompt_mode is PromptMode.STDIN else asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=self._env(),
                    cwd=str(self.working_dir) if self.working_dir else None,
                    start_new_session=(os.name == "posix"),
                )
            except FileNotFoundError as exc:
                raise AgentExecutableNotFoundError(
                    f"agent executable '{argv[0]}' not found (profile '{p.name}')"
                ) from exc

            stderr_chunks: list[bytes] = []

            async def _drain_stderr() -> None:
                assert proc is not None and proc.stderr is not None
                while True:
                    chunk = await proc.stderr.read(4096)
                    if not chunk:
                        break
                    if sum(len(c) for c in stderr_chunks) < 65536:
                        stderr_chunks.append(chunk)

            if proc.stdin is not None and p.prompt_mode is PromptMode.STDIN:
                proc.stdin.write(prompt.encode("utf-8"))
                await proc.stdin.drain()
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except Exception:  # pragma: no cover
                    pass

            stderr_task = asyncio.create_task(_drain_stderr())
            accumulated = ""
            pending_jsonl = bytearray()
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

            async def _emit(delta_text: str) -> None:
                nonlocal accumulated
                if not delta_text:
                    return
                accumulated += delta_text
                if on_delta is not None:
                    await on_delta(delta_text)

            def _ingest_line(raw_line: str) -> str:
                """Return delta text from a JSONL line (empty string if none)."""
                line = raw_line.strip()
                if not line:
                    return ""
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    # Non-JSON status/log line: only emit if profile is pure text stream
                    return "" if p.output_format is OutputFormat.JSONL else line + "\n"
                if not isinstance(obj, dict):
                    return ""
                # Prefer explicit event type match for JSONL profiles
                if p.reply_event:
                    if obj.get("type") != p.reply_event:
                        # Some stream-json CLIs emit assistant message events with content blocks
                        return _extract_nested_delta(obj, p, reply_event_only=False) if obj.get("type") in ("stream_event", "assistant") and p.name.startswith("claude") else ""
                    key_path = p.reply_event_key or "text"
                    val = _dig(obj, key_path)
                    if val is None:
                        val = obj.get("text") or obj.get("result")
                    return str(val) if val is not None else ""
                return _extract_nested_delta(obj, p, reply_event_only=False)

            async def _consume_stdout() -> None:
                assert proc is not None and proc.stdout is not None
                if p.output_format is OutputFormat.TEXT:
                    while True:
                        piece = await proc.stdout.read(256)
                        if not piece:
                            break
                        txt = decoder.decode(piece)
                        await _emit(txt)
                    tail = decoder.decode(b"", final=True)
                    if tail:
                        await _emit(tail)
                elif p.output_format is OutputFormat.JSONL:
                    while True:
                        raw = await proc.stdout.readline()
                        if not raw:
                            break
                        pending_jsonl.extend(raw)
                        txt = _ingest_line(raw.decode("utf-8", errors="replace"))
                        if not txt:
                            continue
                        # Snapshot vs delta heuristic: if new text extends accumulated text, diff it
                        if accumulated and txt.startswith(accumulated) and len(txt) > len(accumulated):
                            await _emit(txt[len(accumulated):])
                        elif not accumulated:
                            await _emit(txt)
                        elif txt == accumulated:
                            continue
                        else:
                            await _emit(txt)
                else:  # JSON
                    raw_all = await proc.stdout.read()
                    pending_jsonl.extend(raw_all)
                    reply, _ = extract_reply_and_session(raw_all.decode("utf-8", errors="replace"), p)
                    await _emit(reply)

            consume_task = asyncio.create_task(_consume_stdout())
            cancel_task = asyncio.create_task(cancel_event.wait()) if cancel_event is not None else None

            wait_set = {consume_task} | ({cancel_task} if cancel_task is not None else set())
            try:
                done, _ = await asyncio.wait(
                    wait_set, timeout=timeout,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if not done:
                    raise AgentTimeoutError(f"agent '{p.name}' stream timed out after {timeout}s")
                if cancel_task is not None and cancel_task in done and not consume_task.done():
                    await _terminate_process_tree(proc)
                    raise AgentError(f"agent '{p.name}' invocation cancelled")
                # Consume raised an exception?
                await consume_task
                await asyncio.wait_for(proc.wait(), timeout=10)
            except AgentError:
                await _terminate_process_tree(proc)
                raise
            except TimeoutError as exc:
                raise AgentTimeoutError(f"agent '{p.name}' exited but pipes did not close ({timeout}s)") from exc
            finally:
                for t in (consume_task, cancel_task, stderr_task):
                    if t is not None and not t.done():
                        t.cancel()
                await asyncio.gather(consume_task, stderr_task, *([cancel_task] if cancel_task else []), return_exceptions=True)

            stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace")
            if cancel_event is not None and cancel_event.is_set():
                raise AgentError(f"agent '{p.name}' invocation cancelled")
            if proc.returncode != 0:
                raise AgentError(f"agent '{p.name}' exited with code {proc.returncode}: {stderr_text.strip()[:300]}")

            raw_text = bytes(pending_jsonl).decode("utf-8", errors="replace")
            _, parsed_sid = extract_reply_and_session(raw_text, p)
            return AgentResult(
                reply=accumulated.strip(),
                session_id=parsed_sid or session_id,
                profile=p.name,
                elapsed_seconds=time.perf_counter() - started,
                stderr=stderr_text[:500],
            )
        finally:
            if proc is not None and proc.returncode is None:
                await _terminate_process_tree(proc, grace_seconds=0.5)
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass


def _extract_nested_delta(obj: dict[str, Any], p: AgentProfile, *, reply_event_only: bool) -> str:
    """Extract text from a JSON object using configured keys and common CLI schemas."""
    if p.reply_key:
        v = _dig(obj, p.reply_key)
        if v is not None:
            return str(v)
    # Claude Code stream-json deltas
    if obj.get("type") == "stream_event":
        ev = obj.get("event") or {}
        if ev.get("type") == "content_block_delta":
            d = ev.get("delta") or {}
            if d.get("text"):
                return str(d["text"])
    # Codex / OpenAI style
    for key in ("text", "result", "response", "content"):
        v = obj.get(key)
        if isinstance(v, str) and v:
            return v
    # Generic delta objects
    d = obj.get("delta")
    if isinstance(d, dict) and d.get("text"):
        return str(d["text"])
    if isinstance(d, str):
        return d
    return ""
