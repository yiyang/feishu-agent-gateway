"""In-sandbox plugin worker entry point (runs as a separate process).

Protocol: newline-delimited JSON on stdin/stdout (stderr reserved for logs).
Request:  {"id": int, "method": "load"|"can_handle"|"handle"|"on_config", "params": {...}}
Response: {"id": int, "result": ...} or {"id": int, "error": "..."}
"""

from __future__ import annotations

import importlib.util
import json
import sys
import traceback
from pathlib import Path


class SandboxWorker:
    def __init__(self) -> None:
        self.plugin = None
        self.ctx = None

    def load(self, params: dict) -> bool:
        folder = Path(params["folder"])
        entry = folder / params.get("entry", "main.py")
        permissions = set(params.get("permissions", []))
        config = params.get("config", {})

        from im_gateway.plugins.permissions import Permission
        from im_gateway.plugins.sdk import PluginBase, PluginContext

        source = entry.read_text(encoding="utf-8")
        from im_gateway.plugins.sandbox import check_source

        check_source(source)

        # Isolate module namespace per worker
        mod_name = "_sandboxed_plugin_main"
        spec = importlib.util.spec_from_file_location(mod_name, str(entry))
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load plugin module")
        module = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = module
        # Ensure plugin folder is importable for sibling helper modules
        sys.path.insert(0, str(folder))
        spec.loader.exec_module(module)

        for obj in vars(module).values():
            if isinstance(obj, type) and issubclass(obj, PluginBase) and obj is not PluginBase:
                self.plugin = obj()
                break
        if self.plugin is None:
            raise RuntimeError("no PluginBase subclass found")

        perm_objs = {Permission(p) for p in permissions}
        self.ctx = PluginContext(manifest_permissions=perm_objs)
        self.ctx.config = config  # type: ignore[attr-defined]
        self.plugin.on_load(self.ctx)
        return True

    def can_handle(self, params: dict) -> bool:
        assert self.plugin is not None
        event = self._to_event(params["event"])
        return bool(self.plugin.can_handle(event))

    def handle(self, params: dict) -> str | None:
        assert self.plugin is not None and self.ctx is not None
        event = self._to_event(params["event"])
        return self.plugin.handle(event, self.ctx)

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
            elif method == "ping":
                result = "pong"
            elif method == "shutdown":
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
