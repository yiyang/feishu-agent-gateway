from __future__ import annotations

import pytest
from pydantic import SecretStr

from im_gateway.config.keyring import (
    EnvelopeCipher,
    KeyringError,
    StaticKeyProvider,
    UnknownKeyVersionError,
    decode_key_material,
)
from im_gateway.config.redaction import RedactStyle, Redactor
from im_gateway.config.settings import Settings, SettingsError
from im_gateway.config.snapshots import SnapshotStore, deep_diff
from im_gateway.config.validation import validate_deep
from im_gateway.security.integrity import (
    TokenIssuer,
    compute_entry_hash,
    sign_checkpoint,
    verify_chain,
    verify_checkpoint,
)

import secrets


def test_envelope_roundtrip_and_aad() -> None:
    p = StaticKeyProvider({1: secrets.token_bytes(32)})
    c = EnvelopeCipher(p)
    tok = c.encrypt("机密数据", aad=b"user-1")
    assert tok.startswith("imgwenv1:")
    assert "机密" not in tok
    assert c.decrypt(tok, aad=b"user-1") == "机密数据"
    with pytest.raises(KeyringError):
        c.decrypt(tok, aad=b"wrong-user")


def test_envelope_rotation_rewraps_without_breaking_ciphertext() -> None:
    p = StaticKeyProvider({1: secrets.token_bytes(32)})
    c = EnvelopeCipher(p)
    tok1 = c.encrypt("hello", aad=b"ctx")
    p.rotate(secrets.token_bytes(32))
    assert p.active_version() == 2
    tok2, rotated = c.rotate_token(tok1)
    assert rotated and c.key_version_of(tok2) == 2
    assert c.decrypt(tok2, aad=b"ctx") == "hello"
    # Old key version still decrypts non-rotated tokens
    assert c.decrypt(tok1, aad=b"ctx") == "hello"


def test_unknown_key_version_raises() -> None:
    p1 = StaticKeyProvider({1: secrets.token_bytes(32)})
    tok = EnvelopeCipher(p1).encrypt("secret")
    p2 = StaticKeyProvider({2: secrets.token_bytes(32)})
    with pytest.raises(UnknownKeyVersionError):
        EnvelopeCipher(p2).decrypt(tok)


@pytest.mark.parametrize("bad", ["short", "a" * 40, "zzzz"])
def test_decode_key_material_rejects_bad_keys(bad: str) -> None:
    with pytest.raises(KeyringError):
        decode_key_material(bad)


def test_decode_key_material_hex_and_b64() -> None:
    k = bytes(range(32))
    assert decode_key_material(k.hex()) == k
    assert decode_key_material(SecretStr(k.hex()).get_secret_value()) == k


@pytest.mark.parametrize(
    ("text", "expected_rule"),
    [
        ("key is sk-AbCdEfGhIjKlMnOpQrStUvWx123456", "openai_key"),
        ("token=ghp_abcdefghijklmnopqrstuvwxyz0123456789", "github_pat"),
        ("Bearer abcdefghijklmnopqrstuvwxyz123456", "bearer_token"),
        ("联系 13812345678 或 test@example.com", "cn_mobile"),
        ("AKIAIOSFODNN7EXAMPLE", "aws_access_key"),
    ],
)
def test_redactor_catches_secrets(text: str, expected_rule: str) -> None:
    out, report = Redactor().redact_with_report(text)
    assert report["count"] >= 1
    assert expected_rule in report["by_rule"] or "email" in report["by_rule"]
    assert "[REDACTED:" in out


def test_redactor_styles_and_pii_toggle() -> None:
    t = "手机号 13812345678"
    assert Redactor(redact_pii=False).redact(t) == t
    masked = Redactor(style=RedactStyle.MASK).redact("sk-abcdefghijklmnopqrstuvwxyz123456")
    assert "*" in masked and masked.startswith("sk-a")
    h1 = Redactor(style=RedactStyle.HASH).redact("13812345678")
    h2 = Redactor(style=RedactStyle.HASH).redact("13812345678")
    assert h1 == h2 and h1.startswith("sha256:")


def test_redactor_obj_recursive() -> None:
    obj = {"auth": "Bearer abcdefghijklmnopqrstuvwxyz123456", "nested": [{"s": "ghp_" + "a" * 36}]}
    red = Redactor().redact_obj(obj)
    assert "[REDACTED:" in red["auth"] and "abcdefghijklmnopqrstuvwxyz" not in red["auth"]
    assert "a" * 36 not in str(red)


def test_deep_validation_catches_unknown_profile_and_prod_cors() -> None:
    cfg = Settings(
        environment="production",
        feishu_app_id="cli_abc123",
        feishu_app_secret=SecretStr("s"),
        feishu_verification_token=SecretStr("vt"),
        master_key=SecretStr("00" * 32),
        agent_provider="does-not-exist",
        allowed_origins=("*",),
    )
    report = validate_deep(cfg, check_agent_binary=False, check_fs=False)
    assert not report.ok
    codes = {d.code for d in report.errors}
    assert "AGENT_PROFILE_UNKNOWN" in codes and "CORS_WILDCARD_PROD" in codes
    with pytest.raises(SettingsError):
        report.raise_if_invalid()


def test_snapshots_save_diff_rollback(tmp_path) -> None:
    store = SnapshotStore(tmp_path / "snaps")
    s1 = store.save({"a": 1, "b": {"c": "x"}}, note="initial")
    s2 = store.save({"a": 2, "b": {"c": "x", "d": True}})
    diff = store.diff(s1.version, s2.version)
    assert diff["a"]["after"] == 2
    assert diff["b.d"]["change"] == "added"
    rb = store.rollback(s1.version, author="ops")
    assert rb.data == s1.data
    assert store.get(s2.version).verify()
    assert deep_diff({"x": 1}, {"x": 1}) == {}


def test_audit_chain_and_tamper_detection() -> None:
    key = b"k" * 32
    rows = []
    prev = "0" * 64
    for i in range(5):
        r = {"seq": i + 1, "event": "test", "actor": "u", "ts": f"t{i}"}
        h = compute_entry_hash(prev, {k: v for k, v in r.items() if k != "seq"}, key)
        rows.append({**r, "prev_hash": prev, "hash": h})
        prev = h
    v = verify_chain(rows, hmac_key=key)
    assert v.ok and v.checked == 5
    assert verify_checkpoint(v.head_hash, 5, sign_checkpoint(v.head_hash, 5, key), key)
    rows[2]["actor"] = "mallory"
    bad = verify_chain(rows, hmac_key=key)
    assert not bad.ok and bad.first_bad_seq == 3


def test_token_issuer_scopes_expiry_and_signature() -> None:
    issuer = TokenIssuer(b"secret" * 8)
    tok = issuer.issue(scopes=["admin:read"], subject="ops", ttl_seconds=60)
    claims = issuer.verify(tok)
    assert claims == {"subject": "ops", "scopes": ["admin:read"]}
    with pytest.raises(ValueError):
        issuer.verify(tok[:-2] + "xx")
    expired = TokenIssuer.issue(issuer, scopes=[], subject="s", ttl_seconds=-10)
    with pytest.raises(ValueError, match="expired"):
        issuer.verify(expired)
