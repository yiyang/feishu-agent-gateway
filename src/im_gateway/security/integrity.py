"""Tamper-evident hash-chained audit log and scoped API tokens."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any

GENESIS_HASH = "0" * 64


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_entry_hash(prev_hash: str, entry: dict[str, Any], hmac_key: bytes | None = None) -> str:
    body = canonical_json({"prev": prev_hash, "entry": entry}).encode("utf-8")
    if hmac_key:
        return hmac.new(hmac_key, body, hashlib.sha256).hexdigest()
    return hashlib.sha256(body).hexdigest()


@dataclass(frozen=True)
class ChainVerification:
    ok: bool
    checked: int
    first_bad_seq: int | None = None
    reason: str = ""
    head_hash: str = GENESIS_HASH


def verify_chain(
    entries: list[dict[str, Any]], *, hmac_key: bytes | None = None
) -> ChainVerification:
    """Verify a sequence of audit rows containing seq, prev_hash, hash and fields."""
    prev = GENESIS_HASH
    head = GENESIS_HASH
    for idx, row in enumerate(entries):
        seq = row.get("seq", idx + 1)
        if row.get("prev_hash") != prev:
            return ChainVerification(
                ok=False, checked=idx, first_bad_seq=seq, reason="prev_hash broken", head_hash=prev
            )
        payload = {
            k: v
            for k, v in row.items()
            if k not in ("hash", "prev_hash", "seq") and v is not None
        }
        expected = compute_entry_hash(prev, payload, hmac_key)
        if not hmac.compare_digest(str(row.get("hash", "")), expected):
            return ChainVerification(
                ok=False, checked=idx, first_bad_seq=seq, reason="hash mismatch", head_hash=prev
            )
        prev = expected
        head = expected
    return ChainVerification(ok=True, checked=len(entries), head_hash=head)


def sign_checkpoint(head_hash: str, entry_count: int, secret: bytes) -> str:
    msg = f"{head_hash}:{entry_count}".encode()
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def verify_checkpoint(head_hash: str, entry_count: int, signature: str, secret: bytes) -> bool:
    expected = sign_checkpoint(head_hash, entry_count, secret)
    return hmac.compare_digest(expected, signature)


class TokenIssuer:
    """Issues opaque bearer tokens and stores only SHA-256 digests."""

    PREFIX = "imgw_"

    def __init__(self, secret: bytes | None = None) -> None:
        self._secret = secret or secrets.token_bytes(32)

    def issue(self, *, scopes: list[str], subject: str, ttl_seconds: int = 3600) -> str:
        expiry = int(time.time()) + ttl_seconds
        scope_str = ",".join(sorted(scopes))
        nonce = secrets.token_urlsafe(16)
        body = f"{subject}|{scope_str}|{expiry}|{nonce}"
        sig = hmac.new(self._secret, body.encode(), hashlib.sha256).hexdigest()[:32]
        return f"{self.PREFIX}{_b64(body.encode())}.{sig}"

    def verify(self, token: str) -> dict[str, Any]:
        if not token.startswith(self.PREFIX) or "." not in token:
            raise ValueError("malformed token")
        raw_b64, sig = token[len(self.PREFIX) :].rsplit(".", 1)
        try:
            body_bytes = _unb64(raw_b64)
        except Exception as exc:
            raise ValueError("malformed token encoding") from exc
        expected = hmac.new(self._secret, body_bytes, hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(sig, expected):
            raise ValueError("invalid token signature")
        subject, scope_str, expiry_s, _nonce = body_bytes.decode("utf-8").split("|")
        if time.time() > int(expiry_s):
            raise ValueError("token expired")
        return {"subject": subject, "scopes": scope_str.split(",") if scope_str else []}

    @staticmethod
    def fingerprint(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()


def _b64(b: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
