"""In-sandbox plugin worker entry point (runs as a separate process).

Protocol: newline-delimited JSON on stdout (stderr reserved for logs).
Request:  {"id": int, "method": "load"|"can_handle"|"handle"|"hook"|"set_config"|"ping"|"shutdown", "params": {...}}
Response: {"id": int, "result": ...} or {"id": int, "error": "..."}
"""

from __future__ import annotations

import asyncio
import importlib.util
import inspect
import json
import sys
import traceback
from pathlib import Path
from typing import Any


class SandboxWorker:
    def __init__(self) -> None:
        self.plugin = None
        self.ctx = None
        self.module: Any = None
        self.hook_handlers: dict[str, Any] = {}
        self.hook_priorities: dict[str, int] = {}

    @staticmethod
    def _run_maybe_async(value: Any) -> Any:
        if inspect.isawaitable(value):
            return asyncio.run(value)
        return value

    def load(self, params: dict) -> dict[str, Any]:
        from im_gateway.plugins.hooks import VALID_HOOKS
        from im_gateway.plugins.permissions import Permission
        from im_gateway.plugins.sdk import PluginBase, PluginContext
        from im_gateway.plugins.sandbox import check_source

        folder = Path(params["folder"])
        entry = folder / params.get("entry", "main.py")
        permissions = set(params.get("permissions", []))
        config = dict(params.get("config") or {})

        source = entry.read_text(encoding="utf-8")
        check_source(source)

        mod_name = "_sandboxed_plugin_main"
        spec = importlib.util.spec_from_file_location(mod_name, str(entry))
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load plugin module")
        module = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = module
        # Ensure plugin folder is importable for sibling helper modules
        if str(folder) not in sys.path:
            sys.path.insert(0, str(folder))
        spec.loader.exec_module(module)

        plugin = None
        for obj in list(vars(module).values()):
            if isinstance(obj, type) and issubclass(obj, PluginBase) and obj is not PluginBase:
                plugin = obj()
                break
        if plugin is None:
            raise RuntimeError("no PluginBase subclass found")

        perm_objs = {Permission(p) for p in permissions}
        ctx = PluginContext(manifest_permissions=perm_objs, config=config)
        plugin.on_load(ctx)

        self.plugin = plugin
        self.ctx = ctx
        self.module = module

        # Discover hook handlers identically to the in-process loader:
        # HOOK_HANDLERS dict -> plugin method -> module-level function
        self.hook_handlers = {}
        self.hook_priorities = {}
        module_map = getattr(module, "HOOK_HANDLERS", None)
        priorities = getattr(module, "HOOK_PRIORITIES", {}) or {}
        for h in params.get("hooks", []) or []:
            if h not in VALID_HOOKS:
                continue
            fn = None
            if isinstance(module_map, dict) and callable(module_map.get(h)):
                fn = module_map[h]
            elif callable(getattr(plugin, h, None)):
                fn = getattr(plugin, h)
            elif callable(getattr(module, h, None)):
                fn = getattr(module, h)
            if fn is not None:
                self.hook_handlers[h] = fn
                self.hook_priorities[h] = int(priorities.get(h, getattr(fn, "hook_priority", 100)))

        return {
            "loaded": True,
            "hooks": list(self.hook_handlers.keys()),
            "priorities": dict(self.hook_priorities),
        }

    def can_handle(self, params: dict) -> bool:
        assert self.plugin is not None
        event = self._to_event(params["event"])
        return bool(self.plugin.can_handle(event))

    def handle(self, params: dict) -> str | None:
        assert self.plugin is not None and self.ctx is not None
        event = self._to_event(params["event"])
        res = self.plugin.handle(event, self.ctx)
        return str(res) if res is not None else None

    def run_hook(self, params: dict) -> dict[str, Any] | None:
        name = params.get("hook", "")
        fn = self.hook_handlers.get(name)
        if fn is None:
            return None
        payload = params.get("payload") or {}
        if not isinstance(payload, dict):
            raise ValueError("hook payload must be a JSON object")
        res = self._run_maybe_async(fn(payload))
        # HookBus only merges dict returns; non-dict results are ignored there too
        return res if isinstance(res, dict) else None

    def set_config(self, params: dict) -> bool:
        if self.ctx is None or self.plugin is None:
            raise RuntimeError("plugin not loaded")
        cfg = dict(params.get("config") or {})
        self.ctx.config = cfg
        cb = getattr(self.plugin, "on_config_update", None)
        if callable(cb):
            self._run_maybe_async(cb(cfg))
        return True

    def shutdown(self) -> bool:
        if self.plugin is not None:
            try:
                cb = getattr(self.plugin, "on_unload", None)
                if callable(cb):
                    cb()
            except Exception:
                pass
        self.plugin = None
        self.hook_handlers = {}
        return True

    @staticmethod
    def _to_event(data: dict):
        from im_gateway.domain.events import EventEnvelope

        return EventEnvelope.model_validate(data)


def main() -> None:
    worker = SandboxWorker()
    stdin = sys.stdin
    stdout = sys.stdout

    # Redirect Python-level print() inside plugin to stderr so protocol isn't corrupted
    sys.stdout = sys.stderr

    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        rid = req.get("id", 0)
        method = req.get("method", "")
        params = req.get("params", {}) or {}
        try:
            if method == "load":
                result = worker.load(params)
            elif method == "can_handle":
                result = worker.can_handle(params)
            elif method == "handle":
                result = worker.handle(params)
            elif method == "hook":
                result = worker.run_hook(params)
            elif method in ("set_config", "on_config"):
                result = worker.set_config(params)
            elif method == "ping":
                result = "pong"
            elif method == "shutdown":
                worker.shutdown()
                stdout.write(json.dumps({"id": rid, "result": True}) + "\n")
                stdout.flush()
                break
            else:
                raise RuntimeError(f"unknown method {method}")
            resp = {"id": rid, "result": result}
        except Exception as exc:
            resp = {"id": rid, "error": f"{type(exc).__name__}: {exc}", "trace": traceback.format_exc(limit=5)[-1500:]}
        try:
            stdout.write(json.dumps(resp, ensure_ascii=False, default=str) + "\n")
            stdout.flush()
        except (BrokenPipeError, ValueError):
            break


if __name__ == "__main__":
    main()
