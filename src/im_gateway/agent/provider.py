"""Uniform subprocess driver for declarative headless agent profiles."""

from __future__ import annotations

import asyncio
import os
import shlex
import tempfile
from dataclasses import dataclass
from pathlib import Path

from im_gateway.agent.profiles import (
    AgentProfile,
    OutputFormat,
    PromptMode,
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
                if proc.returncode is None:
                    proc.terminate()

            tasks: list[asyncio.Task[object]] = []
            comm_task = asyncio.create_task(_communicate())
            tasks.append(comm_task)
            if cancel_event is not None:
                tasks.append(asyncio.create_task(_watch_cancel()))

            try:
                stdout_b, stderr_b = await asyncio.wait_for(comm_task, timeout=timeout)
            except TimeoutError as exc:
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()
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
