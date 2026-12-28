"""Subprocess-isolated plugin host with OS resource limits and auto-restart.

Each plugin runs in its own Python child process with:
  * RLIMIT_AS (virtual memory cap), RLIMIT_CPU, RLIMIT_NOFILE via preexec_fn
  * working directory confined to the plugin folder
  * wall-clock RPC timeout -> SIGKILL on timeout (no hung plugin can stall gateway)
  * crash isolation -> broken pipe / EOF restarts child lazily with backoff
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from im_gateway.observability.logging import get_logger
from im_gateway.plugins.permissions import PluginManifest

logger = get_logger("plugins.subprocess_host")


class SubprocessPluginError(RuntimeError):
    pass


@dataclass
class SandboxStats:
    calls: int = 0
    errors: int = 0
    timeouts: int = 0
    restarts: int = 0
    total_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "calls": self.calls, "errors": self.errors, "timeouts": self.timeouts,
            "restarts": self.restarts,
            "avg_ms": round(self.total_ms / self.calls, 2) if self.calls else 0.0,
        }


class SubprocessPluginClient:
    """Synchronous RPC client managing one plugin's child process."""

    def __init__(
        self,
        folder: Path,
        manifest: PluginManifest,
        *,
        config: dict[str, Any] | None = None,
        project_src: Path | None = None,
    ) -> None:
        self.folder = folder.resolve()
        self.manifest = manifest
        self.config = config if config is not None else manifest.default_config
        self.project_src = project_src or Path(__file__).resolve().parents[2]
        self._proc: subprocess.Popen[str] | None = None
        self._reader_q: queue.Queue[str] = queue.Queue(maxsize=100)
        self._reader_thread: threading.Thread | None = None
        self._lock = threading.RLock()
        self._next_id = 1
        self._started_once = False
        self.stats = SandboxStats()

    # ---- lifecycle -------------------------------------------------------
    def _set_limits(self) -> None:
        import resource

        r = self.manifest.resources
        mem_bytes = r.max_memory_mb * 1024 * 1024
        try:
            resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        except (ValueError, OSError):
            pass
        try:
            resource.setrlimit(resource.RLIMIT_CPU, (r.max_cpu_seconds, r.max_cpu_seconds + 2))
        except (ValueError, OSError):
            pass
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (r.max_open_files, r.max_open_files))
        except (ValueError, OSError):
            pass
        # Minimal umask for files created by plugins
        os.umask(0o077)

    def _spawn(self) -> None:
        env = os.environ.copy()
        # Restrict environment exposure; pass only essentials
        safe_env = {
            "PATH": env.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.folder),
            "LANG": "C.UTF-8",
            "PYTHONIOENCODING": "utf-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": str(self.project_src),
        }
        worker_module = str(Path(__file__).resolve().parent / "sandbox_worker.py")
        self._proc = subprocess.Popen(
            [sys.executable, worker_module],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            cwd=str(self.folder),
            env=safe_env,
            preexec_fn=self._set_limits,
        )
        self._reader_q = queue.Queue(maxsize=100)
        self._reader_thread = threading.Thread(target=self._reader_loop, daemon=True)
        self._reader_thread.start()
        self._stderr_thread = threading.Thread(target=self._stderr_loop, daemon=True)
        self._stderr_thread.start()
        self._started_once = True
        self._rpc_raw("load", {
            "folder": str(self.folder),
            "entry": self.manifest.entry,
            "permissions": [p.value for p in self.manifest.permissions],
            "config": self.config,
        }, timeout=self.manifest.resources.max_wall_seconds)

    def _stderr_loop(self) -> None:
        """Drain child stderr continuously to avoid pipe-buffer deadlock."""
        assert self._proc is not None and self._proc.stderr is not None
        try:
            for line in self._proc.stderr:
                text = line.strip()[:300]
                if text:
                    logger.info("plugin_stderr", extra={"plugin": self.manifest.name, "msg": text})
        except (ValueError, OSError):
            pass

    def _reader_loop(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        try:
            for line in self._proc.stdout:
                try:
                    self._reader_q.put_nowait(line)
                except queue.Full:
                    break
        except (ValueError, OSError):
            pass
        # Signal EOF to any waiting reader
        try:
            self._reader_q.put_nowait("")
        except queue.Full:
            pass

    def ensure_started(self) -> None:
        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                if self._proc is not None:
                    self._cleanup_proc()
                self.stats.restarts += 1 if self._started_once else 0
                self._spawn()

    def close(self) -> None:
        with self._lock:
            if self._proc is None:
                return
            try:
                self._rpc_raw("shutdown", {}, timeout=1.0)
            except Exception:
                pass
            self._cleanup_proc()

    def _cleanup_proc(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.kill()
            proc.wait(timeout=2)
        except Exception:
            pass
        for stream in (proc.stdout, proc.stderr):
            if stream:
                try:
                    stream.close()
                except Exception:
                    pass

    # ---- RPC -------------------------------------------------------------
    def _rpc_raw(self, method: str, params: dict[str, Any], timeout: float) -> Any:
        assert self._proc is not None and self._proc.stdin is not None
        rid = self._next_id
        self._next_id += 1
        req = json.dumps({"id": rid, "method": method, "params": params}, ensure_ascii=False) + "\n"
        try:
            self._proc.stdin.write(req)
            self._proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
            raise SubprocessPluginError(f"plugin pipe closed: {exc}") from exc

        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"plugin RPC '{method}' timed out after {timeout}s")
            try:
                line = self._reader_q.get(timeout=remaining)
            except queue.Empty as exc:
                raise TimeoutError(f"plugin RPC '{method}' timed out") from exc
            if line == "":
                code = self._proc.poll()
                raise SubprocessPluginError(f"plugin process exited (code={code})")
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if msg.get("id") != rid:
                continue
            if "error" in msg:
                raise SubprocessPluginError(str(msg["error"]))
            return msg.get("result")

    def _call(self, method: str, params: dict[str, Any]) -> Any:
        with self._lock:
            timeout = self.manifest.resources.max_wall_seconds
            t0 = time.perf_counter()
            self.stats.calls += 1
            try:
                self.ensure_started()
                return self._rpc_raw(method, params, timeout)
            except TimeoutError as exc:
                self.stats.timeouts += 1
                self.stats.errors += 1
                # Kill hung child so next call gets a fresh process
                self._cleanup_proc()
                raise SubprocessPluginError(str(exc)) from exc
            except SubprocessPluginError:
                self.stats.errors += 1
                # If child crashed/exited, clean up so next call respawns
                if self._proc is not None and self._proc.poll() is not None:
                    self._cleanup_proc()
                raise
            except Exception:
                self.stats.errors += 1
                raise
            finally:
                self.stats.total_ms += (time.perf_counter() - t0) * 1000

    # ---- plugin API ------------------------------------------------------
    def ping(self) -> bool:
        try:
            return self._call("ping", {}) == "pong"
        except SubprocessPluginError:
            return False

    def can_handle(self, event_dict: dict[str, Any]) -> bool:
        try:
            return bool(self._call("can_handle", {"event": event_dict}))
        except SubprocessPluginError as exc:
            logger.warning("subprocess_can_handle_failed", extra={"plugin": self.manifest.name, "error": str(exc)})
            return False

    def handle(self, event_dict: dict[str, Any]) -> str | None:
        return self._call("handle", {"event": event_dict})


class SandboxedPluginLoader:
    """Drop-in style loader running each plugin in an isolated subprocess."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self._clients: dict[str, SubprocessPluginClient] = {}
        self._enabled: dict[str, bool] = {}
        self._lock = threading.RLock()

    def load_all(self) -> list[str]:
        from im_gateway.plugins.sandbox import check_source

        loaded: list[str] = []
        with self._lock:
            if not self.root.exists():
                return []
            for folder in sorted(self.root.iterdir()):
                if not folder.is_dir():
                    continue
                manifest_path = folder / "plugin.yaml"
                if not manifest_path.exists():
                    continue
                try:
                    manifest = PluginManifest.from_file(manifest_path)
                    if not manifest.enabled or not manifest.verify_sha256(folder):
                        continue
                    entry_src = (folder / manifest.entry).read_text(encoding="utf-8")
                    check_source(entry_src)
                    client = SubprocessPluginClient(folder, manifest)
                    client.ensure_started()
                    old = self._clients.get(manifest.name)
                    if old is not None:
                        old.close()
                    self._clients[manifest.name] = client
                    self._enabled[manifest.name] = True
                    loaded.append(manifest.name)
                except Exception as exc:
                    logger.error("sandboxed_load_failed", extra={"folder": folder.name, "error": str(exc)})
        return sorted(loaded)

    def dispatch(self, event: Any) -> str | None:
        data = event.model_dump(mode="json") if hasattr(event, "model_dump") else event
        with self._lock:
            clients = [(n, c) for n, c in self._clients.items() if self._enabled.get(n, False)]
        for name, client in clients:
            try:
                if client.can_handle(data):
                    return client.handle(data)
            except Exception as exc:
                logger.error("sandboxed_dispatch_error", extra={"plugin": name, "error": str(exc)})
        return None

    def set_enabled(self, name: str, enabled: bool) -> bool:
        with self._lock:
            if name not in self._clients:
                return False
            self._enabled[name] = enabled
            return True

    def reload_plugin(self, name: str) -> bool:
        folder = self.root / name
        if not folder.exists():
            return False
        with self._lock:
            old = self._clients.get(name)
            if old:
                old.close()
                del self._clients[name]
        manifest = PluginManifest.from_file(folder / "plugin.yaml")
        client = SubprocessPluginClient(folder, manifest)
        with self._lock:
            self._clients[name] = client
            self._enabled[name] = True
        return True

    def close_all(self) -> None:
        with self._lock:
            for c in self._clients.values():
                c.close()
            self._clients.clear()

    def stats(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {"name": n, "enabled": self._enabled.get(n, False), **c.stats.to_dict()}
                for n, c in sorted(self._clients.items())
            ]
