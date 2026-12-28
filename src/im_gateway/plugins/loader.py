"""Plugin loader with manifest validation, static sandbox check and hot-reload."""

from __future__ import annotations

import importlib.util
import sys
import threading
from pathlib import Path

from im_gateway.observability.logging import get_logger
from im_gateway.plugins.permissions import PluginManifest
from im_gateway.plugins.sandbox import PluginSandbox, check_source
from im_gateway.plugins.sdk import PluginBase, PluginContext

logger = get_logger("plugins.loader")


class PluginLoadError(RuntimeError):
    """Raised when a plugin fails to load."""


class PluginLoader:
    """Loads plugins from ``<root>/<name>/plugin.yaml`` + ``<name>/<entry>``."""

    def __init__(self, root: Path, sandbox: PluginSandbox | None = None) -> None:
        self.root = Path(root)
        self._lock = threading.RLock()
        self._sandbox = sandbox or PluginSandbox()
        self._plugins: dict[str, PluginBase] = {}
        self._manifests: dict[str, PluginManifest] = {}
        self._contexts: dict[str, PluginContext] = {}
        self._disabled: set[str] = set()
        self._force_enabled: set[str] = set()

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

        ctx = PluginContext(manifest_permissions=set(manifest.permissions))
        self._sandbox.execute(plugin.on_load, ctx)
        with self._lock:
            self._plugins[manifest.name] = plugin
            self._manifests[manifest.name] = manifest
            self._contexts[manifest.name] = ctx
        logger.info("plugin_loaded", extra={"plugin": manifest.name, "version": manifest.version})

    def reload_all(self) -> None:
        """Hot-reload all plugins (unload old instances first)."""
        with self._lock:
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
                if name not in self._plugins:
                    try:
                        self._load_one(self.root / name)
                    except Exception as exc:
                        logger.error("plugin_enable_load_failed", extra={"plugin": name, "error": str(exc)})
                        return False
            else:
                self._disabled.add(name)
                self._force_enabled.discard(name)
            return True

    def reload_plugin(self, name: str) -> bool:
        folder = self.root / name
        if not folder.exists():
            return False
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
                })
            return out
