"""Symmetric encryption, signing and log redaction utilities.

Uses AES-256-GCM for confidentiality + authenticity at rest and HMAC-SHA256
for tamper-evident tokens. Keys are derived via HKDF-SHA256 from a single
master key so rotation can be scoped by context/version.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class CryptoError(RuntimeError):
    """Raised on decryption, signing, or key parsing failure."""


def generate_master_key() -> str:
    """Return a fresh base64url-encoded 32-byte master key."""
    return base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode("ascii")


def _decode_key(master_key: str) -> bytes:
    """Accept base64url (with/without padding) or 64-char hex."""
    raw = master_key.strip()
    if re.fullmatch(r"[0-9a-fA-F]{64}", raw):
        return bytes.fromhex(raw)
    pad = "=" * (-len(raw) % 4)
    try:
        key = base64.urlsafe_b64decode(raw + pad)
    except (binascii.Error, ValueError) as exc:
        raise CryptoError("master_key must be base64url or hex encoded") from exc
    if len(key) != 32:
        raise CryptoError(f"master_key must decode to 32 bytes, got {len(key)}")
    return key


def _derive(master_key: str, context: bytes, version: int) -> bytes:
    info = b"im-gateway/v1/" + version.to_bytes(2, "big") + b"/" + context
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(_decode_key(master_key))


@dataclass(frozen=True)
class SealedBlob:
    """Versioned, self-describing ciphertext envelope."""

    version: int
    nonce: bytes
    ciphertext: bytes
    aad: bytes = b""

    def to_token(self) -> str:
        payload = {
            "v": self.version,
            "n": base64.urlsafe_b64encode(self.nonce).rstrip(b"=").decode("ascii"),
            "c": base64.urlsafe_b64encode(self.ciphertext).rstrip(b"=").decode("ascii"),
            "a": base64.urlsafe_b64encode(self.aad).rstrip(b"=").decode("ascii"),
        }
        return base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode("ascii")

    @classmethod
    def from_token(cls, token: str) -> SealedBlob:
        try:
            pad = "=" * (-len(token) % 4)
            payload = json.loads(base64.urlsafe_b64decode(token + pad))
            b64 = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
            return cls(
                version=int(payload["v"]),
                nonce=b64(payload["n"]),
                ciphertext=b64(payload["c"]),
                aad=b64(payload["a"]),
            )
        except (KeyError, TypeError, ValueError, binascii.Error) as exc:
            raise CryptoError("malformed sealed token") from exc


class SecretCipher:
    """AES-256-GCM encryption with key versioning for at-rest secrets."""

    def __init__(self, master_key: str, *, context: bytes = b"secret", version: int = 1) -> None:
        self._master_key = master_key
        self._context = context
        self._version = version
        self._key = _derive(master_key, context, version)

    def encrypt(self, plaintext: str, *, aad: bytes = b"") -> str:
        nonce = os.urandom(12)
        ct = AESGCM(self._key).encrypt(nonce, plaintext.encode("utf-8"), aad)
        return SealedBlob(self._version, nonce, ct, aad).to_token()

    def decrypt(self, token: str) -> str:
        blob = SealedBlob.from_token(token)
        if blob.version != self._version:
            raise CryptoError(f"unsupported key version {blob.version}")
        try:
            return AESGCM(self._key).decrypt(blob.nonce, blob.ciphertext, blob.aad).decode("utf-8")
        except InvalidTag as exc:
            raise CryptoError("decryption failed (wrong key or tampered data)") from exc


class CryptoBox:
    """Keyring holding multiple cipher versions for seamless rotation."""

    def __init__(self, master_key: str, *, context: bytes = b"secret") -> None:
        self._master_key = master_key
        self._context = context
        self._current_version = 1
        self._ciphers: dict[int, SecretCipher] = {
            1: SecretCipher(master_key, context=context, version=1)
        }

    def rotate_to(self, version: int) -> None:
        if version < 1:
            raise CryptoError("version must be >= 1")
        self._current_version = version
        self._ciphers.setdefault(
            version, SecretCipher(self._master_key, context=self._context, version=version)
        )

    def encrypt(self, plaintext: str, *, aad: bytes = b"") -> str:
        return self._ciphers[self._current_version].encrypt(plaintext, aad=aad)

    def decrypt(self, token: str) -> str:
        blob = SealedBlob.from_token(token)
        cipher = self._ciphers.get(blob.version)
        if cipher is None:
            raise CryptoError(f"no cipher for key version {blob.version}")
        return cipher.decrypt(token)

    def sign(self, payload: bytes) -> str:
        key = _derive(self._master_key, self._context + b":hmac", self._current_version)
        return base64.urlsafe_b64encode(hmac.new(key, payload, hashlib.sha256).digest()).rstrip(
            b"="
        ).decode("ascii")

    def verify(self, payload: bytes, signature: str) -> bool:
        expected = self.sign(payload)
        return hmac.compare_digest(expected, signature)


# ---- Log / payload redaction -------------------------------------------

SENSITIVE_KEY_RE = re.compile(
    r"(secret|token|password|passwd|key|authorization|credential|cookie|session_id)",
    re.IGNORECASE,
)
SECRET_VALUE_RE = re.compile(r"(cli_[A-Za-z0-9]{8,}|[A-Za-z0-9_-]{32,})")


def redact(value: str, *, mask: str = "***REDACTED***") -> str:
    """Mask long high-entropy tokens that appear inside free-form text."""
    return SECRET_VALUE_RE.sub(mask, value)


def redact_mapping(data: Mapping[str, Any], *, mask: str = "***REDACTED***") -> dict[str, Any]:
    """Recursively redact values whose key looks sensitive."""
    out: dict[str, Any] = {}
    for key, val in data.items():
        if SENSITIVE_KEY_RE.search(str(key)):
            out[key] = mask
        elif isinstance(val, Mapping):
            out[key] = redact_mapping(val, mask=mask)
        elif isinstance(val, list):
            out[key] = [
                redact_mapping(item, mask=mask) if isinstance(item, Mapping) else item
                for item in val
            ]
        elif isinstance(val, str):
            out[key] = redact(val, mask=mask)
        else:
            out[key] = val
    return out
