"""Tests for configuration and secrets."""

from __future__ import annotations

import pytest
from pydantic import SecretStr, ValidationError

from im_gateway.config.secrets import (
    CryptoBox,
    CryptoError,
    SecretCipher,
    redact,
    redact_mapping,
)
from im_gateway.config.settings import Settings, SettingsError


def test_settings_defaults_are_valid() -> None:
    s = Settings()
    assert s.app_name == "im-gateway"
    assert s.port == 8000
    assert s.storage_backend.value == "sqlite"


def test_production_requires_secrets() -> None:
    with pytest.raises(ValidationError, match="FEISHU_APP_ID"):
        Settings(environment="production")

    with pytest.raises(ValidationError, match="IMGW_MASTER_KEY"):
        Settings(
            environment="production",
            feishu_app_id="cli_abc12345",
            feishu_app_secret=SecretStr("s"),
        )


def test_production_valid_settings() -> None:
    s = Settings(
        environment="production",
        feishu_app_id="cli_abc12345",
        feishu_app_secret=SecretStr("super-secret-value"),
        master_key=SecretStr("00" * 32),
    )
    assert s.environment == "production"
    assert "sha256:" in s.secret_fingerprint()["app_secret"]
    assert "super-secret-value" not in str(s.secret_fingerprint())


def test_secret_str_not_leaked_in_repr() -> None:
    s = Settings(feishu_app_secret=SecretStr("super-secret-value"))
    assert "super-secret-value" not in repr(s)


def test_cipher_roundtrip_and_aad(master_key: str) -> None:
    c = SecretCipher(master_key)
    token = c.encrypt("hello", aad=b"ctx")
    assert c.decrypt(token) == "hello"
    # tamper detection
    bad = token[:-2] + ("AA" if not token.endswith("AA") else "BB")
    with pytest.raises(CryptoError):
        c.decrypt(bad)


def test_cipher_aad_mismatch(master_key: str) -> None:
    c = SecretCipher(master_key, context=b"a")
    token = c.encrypt("data", aad=b"x")
    other = SecretCipher(master_key, context=b"b")
    with pytest.raises(CryptoError):
        other.decrypt(token)


def test_crypto_box_rotation(master_key: str) -> None:
    box = CryptoBox(master_key)
    old = box.encrypt("v1-secret")
    box.rotate_to(2)
    new = box.encrypt("v2-secret")
    assert box.decrypt(old) == "v1-secret"
    assert box.decrypt(new) == "v2-secret"
    assert box.sign(b"payload") == box.sign(b"payload")
    assert box.verify(b"payload", box.sign(b"payload"))
    assert not box.verify(b"evil", box.sign(b"payload"))


def test_invalid_master_key() -> None:
    with pytest.raises(CryptoError):
        SecretCipher("not-a-key")


def test_redaction() -> None:
    data = {
        "feishu_app_secret": "cli_abcdefgh123456",
        "nested": {"access_token": "tok_live_abcdefghijklmnopqrstuvwxyz1234"},
        "message": "hello",
        "items": [{"password": "p"}],
    }
    out = redact_mapping(data)
    assert out["feishu_app_secret"] == "***REDACTED***"
    assert out["nested"]["access_token"] == "***REDACTED***"
    assert out["items"][0]["password"] == "***REDACTED***"
    assert out["message"] == "hello"
    assert "cli_abcdefgh123456" not in redact("token is cli_abcdefgh123456")
