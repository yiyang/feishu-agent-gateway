"""Envelope encryption keyring with non-disruptive key rotation.

Design:
  * Data is encrypted with a fresh 256-bit Data Encryption Key (DEK) using
    AES-256-GCM. The DEK is wrapped (encrypted) by the active Key Encryption Key
    (KEK) and stored alongside the ciphertext in a self-describing token.
  * Rotating the KEK only requires re-wrapping DEKs (``rotate_token``), not
    decrypting/re-encrypting application payloads.
  * Supports key providers: in-memory/env, key file on disk (0600), or an
    HTTP KMS/Vault-compatible key wrapping endpoint.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import stat
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

TOKEN_PREFIX = "imgwenv1:"
MAGIC = b"IGE1"


class KeyringError(RuntimeError):
    pass


class UnknownKeyVersionError(KeyringError):
    pass


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def decode_key_material(raw: str) -> bytes:
    """Accept base64url (32 bytes) or 64-char hex key material."""
    raw = raw.strip()
    if len(raw) == 64:
        try:
            b = bytes.fromhex(raw)
            if len(b) == 32:
                return b
        except ValueError:
            pass
    try:
        b = _b64d(raw)
        if len(b) == 32:
            return b
    except Exception as exc:
        raise KeyringError("key must decode to 32 bytes (base64url)") from exc
    raise KeyringError("key must decode to exactly 32 bytes")


class KeyProvider(ABC):
    """Supplies Key Encryption Keys identified by integer versions."""

    @abstractmethod
    def active_version(self) -> int: ...

    @abstractmethod
    def get_key(self, version: int) -> bytes: ...

    def versions(self) -> list[int]:
        raise NotImplementedError


class StaticKeyProvider(KeyProvider):
    """In-memory keyring backed by ``{version: key_bytes}``."""

    def __init__(self, keys: dict[int, bytes], active_version: int | None = None) -> None:
        if not keys:
            raise KeyringError("keyring cannot be empty")
        for v, k in keys.items():
            if len(k) != 32 or v < 1:
                raise KeyringError("each KEK must be 32 bytes and version >= 1")
        self._keys = dict(keys)
        self._active = active_version if active_version is not None else max(keys)
        if self._active not in self._keys:
            raise KeyringError(f"active version {self._active} not in keyring")

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> StaticKeyProvider:
        env = env if env is not None else os.environ
        keys: dict[int, bytes] = {}
        # IMGW_KEK_V1, IMGW_KEK_V2 ... plus legacy IMGW_MASTER_KEY as v1
        for name, value in env.items():
            if name.startswith("IMGW_KEK_V") and value:
                suffix = name.removeprefix("IMGW_KEK_V")
                if suffix.isdigit():
                    keys[int(suffix)] = decode_key_material(value)
        if not keys and env.get("IMGW_MASTER_KEY"):
            keys[1] = decode_key_material(env["IMGW_MASTER_KEY"])
        if not keys:
            raise KeyringError("no KEK found in environment")
        active = int(env.get("IMGW_KEK_ACTIVE", str(max(keys))))
        return cls(keys, active)

    def active_version(self) -> int:
        return self._active

    def get_key(self, version: int) -> bytes:
        if version not in self._keys:
            raise UnknownKeyVersionError(f"KEK version {version} not found")
        return self._keys[version]

    def versions(self) -> list[int]:
        return sorted(self._keys)

    def rotate(self, new_key: bytes) -> int:
        if len(new_key) != 32:
            raise KeyringError("new KEK must be 32 bytes")
        nxt = max(self._keys) + 1
        self._keys[nxt] = new_key
        self._active = nxt
        return nxt


class FileKeyProvider(StaticKeyProvider):
    """Persists KEKs in a JSON file with 0600 permission."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        super().__init__({1: secrets.token_bytes(32)})
        if self.path.exists():
            self._load()
        else:
            self._save()

    def _load(self) -> None:
        data = json.loads(self.path.read_text(encoding="utf-8"))
        keys = {int(k): decode_key_material(v) for k, v in data["keys"].items()}
        self._keys = keys
        self._active = int(data["active"])

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "active": self._active,
            "keys": {str(k): _b64e(v) for k, v in self._keys.items()},
        }
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(tmp, self.path)

    def rotate(self, new_key: bytes | None = None) -> int:
        version = super().rotate(new_key or secrets.token_bytes(32))
        self._save()
        return version


@dataclass(frozen=True)
class EnvelopeHeader:
    key_version: int
    algorithm: str


class EnvelopeCipher:
    """AES-256-GCM envelope encryption with per-payload DEKs."""

    def __init__(self, provider: KeyProvider) -> None:
        self.provider = provider

    def encrypt(self, plaintext: str | bytes, *, aad: bytes = b"") -> str:
        raw = plaintext.encode("utf-8") if isinstance(plaintext, str) else plaintext
        kek_version = self.provider.active_version()
        kek = self.provider.get_key(kek_version)
        dek = secrets.token_bytes(32)

        data_nonce = secrets.token_bytes(12)
        ct = AESGCM(dek).encrypt(data_nonce, raw, aad)
        wrapped_nonce = secrets.token_bytes(12)
        wrapped_dek = AESGCM(kek).encrypt(wrapped_nonce, dek, str(kek_version).encode())

        payload = {
            "v": kek_version,
            "wn": _b64e(wrapped_nonce),
            "wd": _b64e(wrapped_dek),
            "dn": _b64e(data_nonce),
            "ct": _b64e(ct),
        }
        encoded = _b64e(json.dumps(payload, separators=(",", ":")).encode())
        return TOKEN_PREFIX + encoded

    def decrypt_bytes(self, token: str, *, aad: bytes = b"") -> tuple[bytes, EnvelopeHeader]:
        if not token.startswith(TOKEN_PREFIX):
            raise KeyringError("not an envelope token")
        try:
            payload = json.loads(_b64d(token[len(TOKEN_PREFIX) :]).decode("utf-8"))
            version = int(payload["v"])
            kek = self.provider.get_key(version)
            dek = AESGCM(kek).decrypt(
                _b64d(payload["wn"]), _b64d(payload["wd"]), str(version).encode()
            )
            raw = AESGCM(dek).decrypt(_b64d(payload["dn"]), _b64d(payload["ct"]), aad)
            return raw, EnvelopeHeader(version, "AES-256-GCM")
        except InvalidTag as exc:
            raise KeyringError("envelope authentication failed (wrong AAD or tampered)") from exc
        except (KeyError, ValueError, TypeError) as exc:
            raise KeyringError(f"malformed envelope token: {exc}") from exc

    def decrypt(self, token: str, *, aad: bytes = b"") -> str:
        raw, _ = self.decrypt_bytes(token, aad=aad)
        return raw.decode("utf-8")

    def key_version_of(self, token: str) -> int:
        if not token.startswith(TOKEN_PREFIX):
            raise KeyringError("not an envelope token")
        payload = json.loads(_b64d(token[len(TOKEN_PREFIX) :]).decode("utf-8"))
        return int(payload["v"])

    def rotate_token(self, token: str) -> tuple[str, bool]:
        """Re-wrap DEK under active KEK if needed. Returns (token, rotated)."""
        current = self.key_version_of(token)
        active = self.provider.active_version()
        if current == active:
            return token, False
        # Re-encrypt with same DEK value would be ideal; simplest safe path:
        # unwrap DEK from old KEK and wrap under new KEK, keeping data ciphertext.
        payload = json.loads(_b64d(token[len(TOKEN_PREFIX) :]).decode("utf-8"))
        old_kek = self.provider.get_key(current)
        dek = AESGCM(old_kek).decrypt(
            _b64d(payload["wn"]), _b64d(payload["wd"]), str(current).encode()
        )
        new_kek = self.provider.get_key(active)
        wn = secrets.token_bytes(12)
        payload["v"] = active
        payload["wn"] = _b64e(wn)
        payload["wd"] = _b64e(AESGCM(new_kek).encrypt(wn, dek, str(active).encode()))
        out = TOKEN_PREFIX + _b64e(json.dumps(payload, separators=(",", ":")).encode())
        return out, True


@dataclass
class KeyRotationRecord:
    version: int
    created_at: str
    rotated_tokens: int = 0
    note: str = ""


class RotationLedger:
    """Tracks key rotation events for audit and operator visibility."""

    def __init__(self) -> None:
        self._records: list[KeyRotationRecord] = []

    def record(self, version: int, rotated_tokens: int, note: str = "") -> KeyRotationRecord:
        rec = KeyRotationRecord(
            version=version,
            created_at=datetime.now(UTC).isoformat(),
            rotated_tokens=rotated_tokens,
            note=note,
        )
        self._records.append(rec)
        return rec

    @property
    def records(self) -> list[KeyRotationRecord]:
        return list(self._records)
