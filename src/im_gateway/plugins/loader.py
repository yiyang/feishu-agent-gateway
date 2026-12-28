"""Plugin loader with manifest validation, static sandbox check and hot-reload."""

from __future__ import annotations

import importlib.util
import sys
import threading
from pathlib import Path
from typing import Any

from im_gateway.observability.logging import get_logger
from im_gateway.plugins.permissions import PluginManifest
from im_gateway.plugins.sandbox import PluginSandbox, check_source
from im_gateway.plugins.sdk import PluginBase, PluginContext

logger = get_logger("plugins.loader")


class PluginLoadError(RuntimeError):
    """Raised when a plugin fails to load."""


class PluginLoader:
    """Loads plugins from ``<root>/<name>/plugin.yaml`` + ``<name>/<entry>``."""

    def __init__(self, root: Path, sandbox: PluginSandbox | None = None, hook_bus: Any = None) -> None:
        self.root = Path(root)
        self._configs: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()
        self._sandbox = sandbox or PluginSandbox()
        self._plugins: dict[str, PluginBase] = {}
        self._manifests: dict[str, PluginManifest] = {}
        self._contexts: dict[str, PluginContext] = {}
        self._disabled: set[str] = set()
        self._force_enabled: set[str] = set()
        self._hook_bus = hook_bus
        self._bound_hooks: dict[str, list[str]] = {}

    def _load_one(self, folder: Path) -> None:
        manifest_path = folder / "plugin.yaml"
        if not manifest_path.exists():
            return
        manifest = PluginManifest.from_file(manifest_path)
        with self._lock:
            self._manifests[manifest.name] = manifest
        if not manifest.enabled and manifest.name not in self._force_enabled:
            return
        if manifest.name in self._disabled:
            return
        entry = folder / manifest.entry
        if not entry.exists():
            raise PluginLoadError(f"plugin '{manifest.name}' entry missing: {entry}")
        source = entry.read_text(encoding="utf-8")
        check_source(source)

        mod_name = f"imgw_plugin_{manifest.name}"
        spec = importlib.util.spec_from_file_location(mod_name, entry)
        if spec is None or spec.loader is None:
            raise PluginLoadError(f"cannot create spec for {entry}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = module
        spec.loader.exec_module(module)

        plugin = next(
            (
                obj()
                for obj in vars(module).values()
                if isinstance(obj, type)
                and issubclass(obj, PluginBase)
                and obj is not PluginBase
            ),
            None,
        )
        if plugin is None:
            raise PluginLoadError(f"plugin '{manifest.name}' has no PluginBase subclass")

        merged_cfg = dict(manifest.default_config or {})
        merged_cfg.update(self._configs.get(manifest.name) or {})
        ctx = PluginContext(manifest_permissions=set(manifest.permissions), config=merged_cfg)
        self._sandbox.execute(plugin.on_load, ctx)
        with self._lock:
            self._plugins[manifest.name] = plugin
            self._manifests[manifest.name] = manifest
            self._contexts[manifest.name] = ctx
        self._bind_plugin_hooks(manifest.name, module, plugin, manifest)
        logger.info("plugin_loaded", extra={"plugin": manifest.name, "version": manifest.version})

    def set_hook_bus(self, bus: Any) -> None:
        """Attach/replace a HookBus and bind hooks for already-loaded plugins."""
        old = self._hook_bus
        if old is not None and old is not bus:
            for name in list(self._bound_hooks):
                old.unregister_plugin(name)
        self._bound_hooks.clear()
        self._hook_bus = bus
        if bus is not None:
            for name, plugin in list(self._plugins.items()):
                module = sys.modules.get(f"imgw_plugin_{name}")
                m = self._manifests.get(name)
                if m is not None and module is not None:
                    self._bind_plugin_hooks(name, module, plugin, m)

    def _bind_plugin_hooks(self, name: str, module: Any, plugin: PluginBase, manifest: PluginManifest) -> None:
        if self._hook_bus is None:
            return
        from im_gateway.plugins.hooks import VALID_HOOKS

        if self._bound_hooks.get(name):
            self._hook_bus.unregister_plugin(name)
            self._bound_hooks.pop(name, None)
        if name in self._disabled:
            return
        module_map = getattr(module, "HOOK_HANDLERS", None)
        priorities = getattr(module, "HOOK_PRIORITIES", {}) or {}
        bound: list[str] = []
        for h in manifest.hooks:
            if h not in VALID_HOOKS:
                logger.warning("plugin_unknown_hook_skipped", extra={"plugin": name, "hook": h})
                continue
            fn = None
            if isinstance(module_map, dict) and callable(module_map.get(h)):
                fn = module_map[h]
            elif callable(getattr(plugin, h, None)):
                fn = getattr(plugin, h)
            elif callable(getattr(module, h, None)):
                fn = getattr(module, h)
            if fn is None:
                logger.warning("plugin_hook_handler_missing", extra={"plugin": name, "hook": h})
                continue
            prio = int(priorities.get(h, getattr(fn, "hook_priority", 100)))
            self._hook_bus.register(name, h, fn, priority=prio)
            bound.append(h)
        if bound:
            self._bound_hooks[name] = bound
            logger.info("plugin_hooks_bound", extra={"plugin": name, "hooks": bound})

    def _unbind_plugin_hooks(self, name: str) -> None:
        self._bound_hooks.pop(name, None)
        if self._hook_bus is not None:
            self._hook_bus.unregister_plugin(name)

    def reload_all(self) -> None:
        """Hot-reload all plugins (unload old instances first)."""
        with self._lock:
            for name in list(set(self._plugins) | set(self._bound_hooks)):
                self._unbind_plugin_hooks(name)
            for plugin in self._plugins.values():
                try:
                    plugin.on_unload()
                except Exception as exc:
                    logger.warning("plugin_unload_error", extra={"error": str(exc)})
            self._plugins.clear()
            self._manifests.clear()
            self._contexts.clear()
        if not self.root.exists():
            return
        for folder in sorted(self.root.iterdir()):
            if folder.is_dir():
                try:
                    self._load_one(folder)
                except Exception as exc:
                    logger.error(
                        "plugin_load_failed", extra={"folder": folder.name, "error": str(exc)}
                    )

    def dispatch(self, event: object) -> str | None:
        """Return the first non-None plugin reply, or None to fall through."""
        with self._lock:
            candidates = [(name, plugin, self._contexts[name]) for name, plugin in self._plugins.items()]
        for name, plugin, ctx in candidates:
            if name in self._disabled:
                continue
            try:
                if self._sandbox.execute(plugin.can_handle, event):
                    reply = self._sandbox.execute(plugin.handle, event, ctx)
                    if reply is not None:
                        return reply
            except Exception as exc:
                logger.error("plugin_handle_failed", extra={"plugin": name, "error": str(exc)})
        return None

    def names(self) -> list[str]:
        with self._lock:
            return sorted(self._plugins)

    def set_enabled(self, name: str, enabled: bool) -> bool:
        with self._lock:
            known = name in self._manifests or (self.root / name / "plugin.yaml").exists()
            if not known:
                return False
            if enabled:
                self._disabled.discard(name)
                self._force_enabled.add(name)
                if name in self._plugins and name not in self._bound_hooks:
                    m = self._manifests.get(name)
                    mod = sys.modules.get(f"imgw_plugin_{name}")
                    if m is not None and mod is not None:
                        self._bind_plugin_hooks(name, mod, self._plugins[name], m)
                if name not in self._plugins:
                    try:
                        self._load_one(self.root / name)
                    except Exception as exc:
                        logger.error("plugin_enable_load_failed", extra={"plugin": name, "error": str(exc)})
                        return False
            else:
                self._disabled.add(name)
                self._force_enabled.discard(name)
                self._unbind_plugin_hooks(name)
            return True

    def set_config(self, name: str, config: dict[str, Any]) -> bool:
        """Apply new configuration live to a running in-process plugin instance."""
        with self._lock:
            self._configs[name] = dict(config)
            ctx = self._contexts.get(name)
            plugin = self._plugins.get(name)
        if ctx is None or plugin is None:
            return False
        ctx.config = dict(config)
        cb = getattr(plugin, "on_config_update", None)
        if callable(cb):
            self._sandbox.execute(cb, config)
        return True

    def reload_plugin(self, name: str) -> bool:
        folder = self.root / name
        if not folder.exists():
            return False
        self._unbind_plugin_hooks(name)
        with self._lock:
            old = self._plugins.pop(name, None)
            self._contexts.pop(name, None)
            self._manifests.pop(name, None)
        if old is not None:
            try:
                old.on_unload()
            except Exception as exc:
                logger.warning("plugin_unload_error", extra={"plugin": name, "error": str(exc)})
        self._load_one(folder)
        return True

    def details(self) -> list[dict[str, object]]:
        with self._lock:
            out: list[dict[str, object]] = []
            for name in sorted(set(self._plugins) | set(self._manifests)):
                m = self._manifests.get(name)
                out.append({
                    "name": name,
                    "version": m.version if m else "",
                    "description": m.description if m else "",
                    "enabled": name in self._plugins and name not in self._disabled,
                    "mode": "inprocess",
                    "loaded": name in self._plugins,
                    "permissions": [str(p) for p in m.permissions] if m else [],
                    "triggers": list(m.triggers) if m else [],
                    "hooks": list(m.hooks) if m else [],
                    "hooks_active": len(self._bound_hooks.get(name, [])),
                })
            return out
