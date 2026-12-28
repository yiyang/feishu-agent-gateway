"""Restricted execution sandbox for untrusted plugins.

Three layers:
  1. Static AST checks (block dangerous imports / calls / magic attributes).
  2. Runtime guard that temporarily strips dangerous names from ``builtins``,
     serialized under a lock so concurrent dispatches never race.
  3. Execution timeout via a dedicated worker pool so a stuck plugin cannot
     block the gateway event loop.

This is a best-effort software sandbox, not a security boundary against
adversarial code. True isolation requires a subprocess/container.
"""

from __future__ import annotations

import ast
import builtins
import concurrent.futures
import threading
from contextlib import contextmanager
from typing import Any, Callable, Iterator, TypeVar

_BLOCKED_IMPORTS = {
    "os", "subprocess", "sys", "shutil", "socket", "importlib", "ctypes", "pty",
    "multiprocessing", "pickle", "marshal", "tempfile", "signal", "threading",
    "asyncio", "urllib", "http", "requests", "httpx", "pathlib", "builtins",
}
_BLOCKED_CALLS = {
    "eval", "exec", "compile", "__import__", "open", "breakpoint",
    "globals", "locals", "vars", "getattr", "setattr", "delattr", "input", "help",
}
# Names stripped from the global builtins module during plugin execution.
# Keep this subset narrow so test runners and async runtime internals stay intact.
_RUNTIME_BLOCKED_CALLS = frozenset({
    "eval", "exec", "compile", "__import__", "open", "breakpoint", "input", "help",
})

T = TypeVar("T")


class SandboxViolation(RuntimeError):
    """Raised when plugin source violates sandbox policy."""


class SandboxTimeout(SandboxViolation):
    """Raised when plugin execution exceeds its time budget."""


def check_source(source: str) -> None:
    """Reject obviously dangerous imports, calls and magic attributes via AST."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        raise SandboxViolation(f"syntax error: {exc}") from exc
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in _BLOCKED_IMPORTS:
                    raise SandboxViolation(f"blocked import: {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root in _BLOCKED_IMPORTS:
                raise SandboxViolation(f"blocked import: {node.module}")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in _BLOCKED_CALLS:
                raise SandboxViolation(f"blocked call: {node.func.id}")
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__") and node.attr.endswith("__"):
                raise SandboxViolation(f"blocked magic attribute: {node.attr}")


class PluginSandbox:
    """Timeout-bounded execution with scoped restricted builtins."""

    def __init__(self, default_timeout_sec: float = 2.0) -> None:
        self.default_timeout_sec = default_timeout_sec
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=4, thread_name_prefix="plugin-sandbox"
        )
        self._exec_lock = threading.Lock()

    @contextmanager
    def restricted_builtins(self) -> Iterator[None]:
        """Legacy global builtins guard; kept for backward compatibility."""
        saved = {name: getattr(builtins, name, None) for name in _RUNTIME_BLOCKED_CALLS}
        try:
            for name in _RUNTIME_BLOCKED_CALLS:
                if hasattr(builtins, name):
                    delattr(builtins, name)
            yield
        finally:
            for name, val in saved.items():
                if val is not None:
                    setattr(builtins, name, val)

    def execute(
        self,
        fn: Callable[..., T],
        *args: Any,
        timeout_sec: float | None = None,
        **kwargs: Any,
    ) -> T:
        """Run ``fn`` with restricted builtins and a hard timeout."""
        budget = self.default_timeout_sec if timeout_sec is None else timeout_sec
        if budget <= 0:
            raise SandboxViolation("timeout_sec must be positive")

        with self._exec_lock, self.restricted_builtins():
            future = self._executor.submit(fn, *args, **kwargs)
            try:
                return future.result(timeout=budget)
            except concurrent.futures.TimeoutError as exc:
                future.cancel()
                raise SandboxTimeout(f"plugin execution timed out after {budget}s") from exc

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
