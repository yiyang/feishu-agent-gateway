"""WeCom callback signature verification and AES-256-CBC encryption.

WeCom uses a 43-character Base64url EncodingAESKey (decoded by appending '='
to form a 32-byte key). Plaintext layout:
    [16 random bytes][4-byte big-endian msg length][msg][corp_id]
followed by PKCS#7 padding to 32-byte blocks, encrypted with IV = key[:16].
"""

from __future__ import annotations

import base64
import hashlib
import os
import struct
import xml.etree.ElementTree as ET

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7


class WeComCryptoError(ValueError):
    pass


def sha1_signature(token: str, timestamp: str, nonce: str, encrypt_msg: str) -> str:
    raw = "".join(sorted([token, timestamp, nonce, encrypt_msg]))
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()


class WeComCrypto:
    def __init__(self, token: str, encoding_aes_key: str, receive_id: str = "") -> None:
        self.token = token
        self.receive_id = receive_id
        try:
            self.aes_key = base64.b64decode(encoding_aes_key + "=")
        except Exception as exc:
            raise WeComCryptoError("invalid EncodingAESKey base64") from exc
        if len(self.aes_key) != 32:
            raise WeComCryptoError("EncodingAESKey must decode to 32 bytes")

    def verify_signature(
        self, signature: str, timestamp: str, nonce: str, encrypt_msg: str
    ) -> bool:
        expected = sha1_signature(self.token, timestamp, nonce, encrypt_msg)
        import hmac

        return hmac.compare_digest(expected, signature)

    def encrypt(self, message: str, *, random_prefix: bytes | None = None) -> str:
        rnd = random_prefix or os.urandom(16)
        msg_bytes = message.encode("utf-8")
        raw = rnd + struct.pack("!I", len(msg_bytes)) + msg_bytes + self.receive_id.encode("utf-8")
        padder = PKCS7(256).padder()
        padded = padder.update(raw) + padder.finalize()
        encryptor = Cipher(algorithms.AES(self.aes_key), modes.CBC(self.aes_key[:16])).encryptor()
        ct = encryptor.update(padded) + encryptor.finalize()
        return base64.b64encode(ct).decode("ascii")

    def decrypt(self, encrypt_msg: str) -> str:
        try:
            ct = base64.b64decode(encrypt_msg)
        except Exception as exc:
            raise WeComCryptoError("invalid base64 ciphertext") from exc
        decryptor = Cipher(algorithms.AES(self.aes_key), modes.CBC(self.aes_key[:16])).decryptor()
        padded = decryptor.update(ct) + decryptor.finalize()
        unpadder = PKCS7(256).unpadder()
        try:
            raw = unpadder.update(padded) + unpadder.finalize()
        except ValueError as exc:
            raise WeComCryptoError("invalid PKCS#7 padding") from exc
        if len(raw) < 20:
            raise WeComCryptoError("decrypted payload too short")
        msg_len = struct.unpack("!I", raw[16:20])[0]
        if 20 + msg_len > len(raw):
            raise WeComCryptoError("invalid message length header")
        msg = raw[20 : 20 + msg_len].decode("utf-8")
        corp_id = raw[20 + msg_len :].decode("utf-8")
        if self.receive_id and corp_id != self.receive_id:
            raise WeComCryptoError(f"corp_id mismatch: expected {self.receive_id}, got {corp_id}")
        return msg

    @staticmethod
    def parse_xml(xml_bytes: str | bytes) -> dict[str, str]:
        text = xml_bytes.decode("utf-8") if isinstance(xml_bytes, bytes) else xml_bytes
        if "<!ENTITY" in text or "<!DOCTYPE" in text:
            raise WeComCryptoError("DOCTYPE/ENTITY forbidden in XML payload")
        try:
            root = ET.fromstring(text)
        except ET.ParseError as exc:
            raise WeComCryptoError(f"malformed XML: {exc}") from exc
        return {child.tag: (child.text or "") for child in root}

    def decrypt_envelope(self, xml_bytes: str | bytes) -> dict[str, str]:
        fields = self.parse_xml(xml_bytes)
        enc = fields.get("Encrypt", "")
        if not enc:
            raise WeComCryptoError("missing Encrypt element")
        plain_xml = self.decrypt(enc)
        return self.parse_xml(plain_xml)
