"""Plugin SDK, hot-reload and sandbox isolation."""

from im_gateway.plugins.loader import PluginLoader, PluginLoadError
from im_gateway.plugins.permissions import Permission, PermissionError, PluginManifest
from im_gateway.plugins.sdk import PluginBase, PluginContext
from im_gateway.plugins.sandbox import PluginSandbox, SandboxViolation

__all__ = [
    "Permission",
    "PermissionError",
    "PluginBase",
    "PluginContext",
    "PluginLoader",
    "PluginLoadError",
    "PluginManifest",
    "PluginSandbox",
    "SandboxViolation",
]
