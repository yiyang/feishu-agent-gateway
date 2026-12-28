"""Configuration snapshots, deep diffing and rollback."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def deep_diff(a: Any, b: Any, *, prefix: str = "") -> dict[str, dict[str, Any]]:
    """Return ``{path: {'before': ..., 'after': ...}}`` for changed leaves."""
    out: dict[str, dict[str, Any]] = {}
    if isinstance(a, dict) and isinstance(b, dict):
        for key in sorted(set(a) | set(b)):
            path = f"{prefix}.{key}" if prefix else str(key)
            if key not in a:
                out[path] = {"before": None, "after": b[key], "change": "added"}
            elif key not in b:
                out[path] = {"before": a[key], "after": None, "change": "removed"}
            else:
                out.update(deep_diff(a[key], b[key], prefix=path))
    elif a != b:
        out[prefix or "$"] = {"before": a, "after": b, "change": "modified"}
    return out


@dataclass
class ConfigSnapshot:
    version: int
    created_at: str
    author: str
    note: str
    data: dict[str, Any]
    checksum: str = field(default="")

    def __post_init__(self) -> None:
        if not self.checksum:
            self.checksum = self.compute_checksum()

    def compute_checksum(self) -> str:
        canonical = json.dumps(self.data, sort_keys=True, ensure_ascii=False, default=str)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def verify(self) -> bool:
        return self.compute_checksum() == self.checksum

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "created_at": self.created_at,
            "author": self.author,
            "note": self.note,
            "checksum": self.checksum,
            "data": self.data,
        }


class SnapshotStore:
    """Filesystem-backed snapshot store with integrity verification."""

    def __init__(self, directory: str | Path) -> None:
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    def _path(self, version: int) -> Path:
        return self.dir / f"snapshot-{version:05d}.json"

    def _next_version(self) -> int:
        versions = [
            int(p.stem.split("-")[1])
            for p in self.dir.glob("snapshot-*.json")
            if p.stem.split("-")[1].isdigit()
        ]
        return (max(versions) + 1) if versions else 1

    def save(self, data: dict[str, Any], *, author: str = "system", note: str = "") -> ConfigSnapshot:
        snap = ConfigSnapshot(
            version=self._next_version(),
            created_at=datetime.now(UTC).isoformat(),
            author=author,
            note=note,
            data=data,
        )
        self._path(snap.version).write_text(
            json.dumps(snap.to_dict(), ensure_ascii=False, indent=2, default=str), encoding="utf-8"
        )
        return snap

    def list(self, limit: int = 50) -> list[ConfigSnapshot]:
        paths = sorted(self.dir.glob("snapshot-*.json"), reverse=True)[:limit]
        return [self._load_path(p) for p in paths]

    def get(self, version: int) -> ConfigSnapshot:
        return self._load_path(self._path(version))

    def _load_path(self, path: Path) -> ConfigSnapshot:
        if not path.exists():
            raise KeyError(f"snapshot not found: {path.name}")
        raw = json.loads(path.read_text(encoding="utf-8"))
        snap = ConfigSnapshot(
            version=raw["version"],
            created_at=raw["created_at"],
            author=raw["author"],
            note=raw["note"],
            data=raw["data"],
            checksum=raw["checksum"],
        )
        if not snap.verify():
            raise ValueError(f"snapshot {snap.version} checksum mismatch (tampered?)")
        return snap

    def diff(self, from_version: int, to_version: int) -> dict[str, dict[str, Any]]:
        return deep_diff(self.get(from_version).data, self.get(to_version).data)

    def rollback(self, to_version: int, *, author: str = "operator") -> ConfigSnapshot:
        target = self.get(to_version)
        return self.save(
            target.data,
            author=author,
            note=f"rollback to snapshot v{to_version} (original note: {target.note})",
        )
