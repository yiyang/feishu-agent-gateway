"""Plugin package manager: safe install, upgrade, rollback and uninstall.

Storage layout under ``store_root``:
    <store_root>/<plugin_name>/<version>/plugin.yaml + entry files ...
Active version recorded in ``<store_root>/_active.json``:
    {"<plugin_name>": {"current": "1.1.0", "previous": "1.0.0"}}

Safety guarantees:
  * Rejects absolute paths, ``..`` traversal and symlinks in zip/tar archives.
  * Rejects archive member count/size bombs (configurable limits).
  * Validates ``plugin.yaml`` manifest and static AST sandbox before activation.
  * Optional sha256 pin verification.
"""

from __future__ import annotations

import json
import shutil
import tarfile
import zipfile
from pathlib import Path
from typing import Any

from im_gateway.observability.logging import get_logger
from im_gateway.plugins.permissions import PluginManifest
from im_gateway.plugins.sandbox import check_source

logger = get_logger("plugins.market")


class PackageSecurityError(RuntimeError):
    pass


class PluginPackageManager:
    def __init__(self, store_root: Path, *, max_archive_bytes: int = 50 * 1024 * 1024, max_members: int = 500) -> None:
        self.store_root = Path(store_root)
        self.store_root.mkdir(parents=True, exist_ok=True)
        self.max_archive_bytes = max_archive_bytes
        self.max_members = max_members
        self._active_file = self.store_root / "_active.json"
        self._active: dict[str, dict[str, str]] = self._load_active()

    def _load_active(self) -> dict[str, dict[str, str]]:
        if self._active_file.exists():
            try:
                return json.loads(self._active_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                return {}
        return {}

    def _save_active(self) -> None:
        tmp = self._active_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._active, indent=2), encoding="utf-8")
        tmp.replace(self._active_file)

    # ---- inspection ------------------------------------------------------
    def list_installed(self) -> list[dict[str, Any]]:
        out = []
        for folder in sorted(self.store_root.iterdir()):
            if not folder.is_dir() or folder.name.startswith("_"):
                continue
            versions = []
            for v in sorted(folder.iterdir()):
                if v.is_dir() and (v / "plugin.yaml").exists():
                    m = PluginManifest.from_file(v / "plugin.yaml")
                    versions.append({"version": m.version, "description": m.description, "permissions": sorted(p.value for p in m.permissions)})
            if versions:
                active = self._active.get(folder.name, {})
                out.append({
                    "name": folder.name,
                    "current": active.get("current"),
                    "previous": active.get("previous"),
                    "versions": versions,
                })
        return out

    def active_dir(self, name: str) -> Path | None:
        cur = self._active.get(name, {}).get("current")
        if not cur:
            return None
        p = self.store_root / name / cur
        return p if p.exists() else None

    def _validate_source_tree(self, tree_root: Path) -> tuple[Path, str, str, PluginManifest]:
        """Validate extracted tree; returns (resolved_dir, name, version, manifest)."""
        candidate = tree_root
        manifest_file = candidate / "plugin.yaml"
        if not manifest_file.exists():
            subdirs = [d for d in candidate.iterdir() if d.is_dir()]
            files = [f for f in candidate.iterdir() if f.is_file()]
            if len(subdirs) == 1 and not files and (subdirs[0] / "plugin.yaml").exists():
                candidate = subdirs[0]
            else:
                raise ValueError("archive must contain plugin.yaml at root or single wrapper dir")

        manifest = PluginManifest.from_file(candidate / "plugin.yaml")
        entry_path = candidate / manifest.entry
        if not entry_path.is_file():
            raise ValueError(f"plugin entry missing: {manifest.entry}")
        check_source(entry_path.read_text(encoding="utf-8"))
        if not manifest.verify_sha256(candidate):
            raise PackageSecurityError(f"sha256 mismatch for {manifest.name}")
        return candidate, manifest.name, manifest.version, manifest

    # ---- install / upgrade / rollback ------------------------------------
    def install_from_dir(self, source_dir: Path, *, activate: bool = True) -> dict[str, Any]:
        source_dir = Path(source_dir).resolve()
        _, name, version, _ = self._validate_source_tree(source_dir)
        dest = self.store_root / name / version
        tmp = self.store_root / name / f".tmp-{version}"
        if tmp.exists():
            shutil.rmtree(tmp)
        shutil.copytree(source_dir, tmp)
        if dest.exists():
            shutil.rmtree(dest)
        tmp.rename(dest)
        return self._record_active(name, version, activate)

    def install_from_archive(self, archive_path: Path, *, activate: bool = True) -> dict[str, Any]:
        archive_path = Path(archive_path)
        if archive_path.stat().st_size > self.max_archive_bytes:
            raise PackageSecurityError("archive exceeds size limit")
        staging = self.store_root / "_staging"
        if staging.exists():
            shutil.rmtree(staging)
        staging.mkdir(parents=True)

        try:
            if zipfile.is_zipfile(archive_path):
                self._safe_extract_zip(archive_path, staging)
            elif tarfile.is_tarfile(archive_path):
                self._safe_extract_tar(archive_path, staging)
            else:
                raise ValueError("unsupported archive format (only .zip or .tar[.gz])")

            actual_root, name, version, _ = self._validate_source_tree(staging)
            dest = self.store_root / name / version
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(actual_root, dest)
            return self._record_active(name, version, activate)
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    def _check_member_name(self, name: str) -> None:
        p = Path(name)
        if p.is_absolute() or ".." in p.parts or not name or name.startswith("\\"):
            raise PackageSecurityError(f"unsafe archive path: {name}")
        # Windows drive letter check
        if len(name) >= 2 and name[1] == ":":
            raise PackageSecurityError(f"drive-letter path forbidden: {name}")

    def _safe_extract_zip(self, path: Path, dest: Path) -> None:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
            if len(infos) > self.max_members:
                raise PackageSecurityError("archive contains too many entries")
            total = sum(i.file_size for i in infos)
            if total > self.max_archive_bytes * 2:
                raise PackageSecurityError("archive uncompressed size exceeds limit")
            for info in infos:
                self._check_member_name(info.filename)
                # Unix symlink bit in external_attr
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    raise PackageSecurityError(f"symlink forbidden in zip: {info.filename}")
            zf.extractall(dest)

    def _safe_extract_tar(self, path: Path, dest: Path) -> None:
        with tarfile.open(path) as tf:
            members = tf.getmembers()
            if len(members) > self.max_members:
                raise PackageSecurityError("archive contains too many entries")
            for m in members:
                self._check_member_name(m.name)
                if m.issym() or m.islnk() or m.isdev():
                    raise PackageSecurityError(f"links/devices forbidden in tar: {m.name}")
            tf.extractall(dest, members=members)

    def _record_active(self, name: str, version: str, activate: bool) -> dict[str, Any]:
        entry = self._active.get(name, {})
        prev = entry.get("current")
        if activate and prev and prev != version:
            entry["previous"] = prev
        if activate:
            entry["current"] = version
        self._active[name] = entry
        self._save_active()
        logger.info("plugin_package_installed", extra={"plugin": name, "version": version, "activate": activate})
        return {"name": name, "version": version, "activated": activate, "previous": entry.get("previous")}

    def rollback(self, name: str) -> dict[str, Any]:
        entry = self._active.get(name)
        if not entry or not entry.get("previous"):
            raise KeyError(f"no previous version available to roll back for '{name}'")
        cur, prev = entry["current"], entry["previous"]
        entry["current"], entry["previous"] = prev, cur
        self._active[name] = entry
        self._save_active()
        return {"name": name, "current": prev, "previous": cur}

    def uninstall(self, name: str) -> bool:
        target = self.store_root / name
        if not target.exists():
            return False
        shutil.rmtree(target)
        self._active.pop(name, None)
        self._save_active()
        return True
