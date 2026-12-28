"""Restricted execution sandbox for untrusted plugins.

Two layers:
  1. Static source checks (block dangerous imports / calls before loading).
  2. Runtime guard on builtins (strip __import__ / open / eval / exec) during
     plugin execution — a best-effort software sandbox, not a security boundary
     against adversarial code. True isolation requires a subprocess/container.
"""

from __future__ import annotations

import ast
import builtins
from contextlib import contextmanager
from typing import Iterator

_BLOCKED_IMPORTS = {"os", "subprocess", "sys", "shutil", "socket", "importlib", "ctypes", "pty"}
_BLOCKED_CALLS = {"eval", "exec", "compile", "__import__", "open", "breakpoint", "globals", "locals"}


class SandboxViolation(RuntimeError):
    """Raised when plugin source violates sandbox policy."""


def check_source(source: str) -> None:
    """Reject obviously dangerous imports and calls via AST inspection."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        raise SandboxViolation(f"syntax error: {exc}") from exc
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in _BLOCKED_IMPORTS:
                    raise SandboxViolation(f"blocked import: {alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".")[0] in _BLOCKED_IMPORTS:
                raise SandboxViolation(f"blocked import: {node.module}")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in _BLOCKED_CALLS:
                raise SandboxViolation(f"blocked call: {node.func.id}")


class PluginSandbox:
    @contextmanager
    def restricted_builtins(self) -> Iterator[None]:
        """Temporarily remove dangerous builtins from the global namespace."""
        saved = {name: getattr(builtins, name, None) for name in _BLOCKED_CALLS}
        try:
            for name in _BLOCKED_CALLS:
                if hasattr(builtins, name):
                    delattr(builtins, name)
            yield
        finally:
            for name, val in saved.items():
                if val is not None:
                    setattr(builtins, name, val)
