"""Feishu webhook signature verification and AES-CBC event decryption."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class SignatureError(ValueError):
    """Raised when webhook authenticity cannot be established."""


class FeishuCrypto:
    def __init__(
        self,
        *,
        encrypt_key: str = "",
        verification_token: str = "",
        timestamp_tolerance: int = 300,
    ) -> None:
        self.encrypt_key = encrypt_key
        self.verification_token = verification_token
        self.timestamp_tolerance = timestamp_tolerance

    def verify_signature(
        self, *, timestamp: str, nonce: str, body: str, signature: str
    ) -> bool:
        """Verify X-Lark-Signature = sha256(timestamp + nonce + encrypt_key + body)."""
        if not signature:
            return False
        try:
            ts = int(timestamp)
        except (TypeError, ValueError):
            return False
        if self.timestamp_tolerance > 0 and abs(int(time.time()) - ts) > self.timestamp_tolerance:
            return False
        raw = f"{timestamp}{nonce}{self.encrypt_key}{body}".encode("utf-8")
        expected = hashlib.sha256(raw).hexdigest()
        return hmac.compare_digest(expected, signature)

    def verify_token(self, token: str) -> bool:
        if not self.verification_token:
            return True
        return hmac.compare_digest(token, self.verification_token)

    def decrypt(self, encrypted: str) -> dict[str, Any]:
        """Decrypt Feishu event `encrypt` field (AES-256-CBC, key = sha256(encrypt_key))."""
        if not self.encrypt_key:
            raise SignatureError("FEISHU_ENCRYPT_KEY not configured")
        key = hashlib.sha256(self.encrypt_key.encode("utf-8")).digest()
        raw = base64.b64decode(encrypted)
        if len(raw) < 16 + 16:  # iv + at least one padded block
            raise SignatureError("ciphertext too short")
        iv, ct = raw[:16], raw[16:]
        decipher = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        padded = decipher.update(ct) + decipher.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(padded) + unpadder.finalize()
        return json.loads(plaintext.decode("utf-8"))
