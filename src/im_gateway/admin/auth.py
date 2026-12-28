"""Admin authentication, brute-force lockout and permission-point authorization.

Token sources accepted by the management API:
  1. Bootstrap admin token (``IMGW_ADMIN_TOKEN``): full superadmin rights. If it
     is not configured, requests using bootstrap tokens are rejected — the admin
     surface never opens unauthenticated by default.
  2. Per-operator API tokens from ``IMGW_ADMIN_API_TOKENS`` (JSON map token -> subject):
     rights come from that subject's RBAC role assignments.
  3. Short-lived HMAC tokens (``imgw_...``) minted by ``TokenIssuer`` via
     ``POST /admin/api/v1/auth/token`` for an already-authorized subject. Role
     revocation takes effect after the RBAC cache TTL because authorization is
     evaluated live on each request.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from im_gateway.observability.logging import get_logger
from im_gateway.security.integrity import TokenIssuer

logger = get_logger("admin.auth")

_bearer = HTTPBearer(auto_error=False)


class AdminAuthError(Exception):
    def __init__(self, status_code: int, message: str, *, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.retry_after = retry_after


@dataclass(frozen=True)
class Principal:
    subject: str
    via: str = "api_token"          # bootstrap | api_token | hmac
    scopes: tuple[str, ...] = ()
    client_ip: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"subject": self.subject, "via": self.via, "scopes": list(self.scopes)}


@dataclass
class _BruteForceState:
    failures: list[float] = field(default_factory=list)
    locked_until: float = 0.0


class AdminAuthManager:
    def __init__(
        self,
        settings: Any,
        *,
        token_issuer: TokenIssuer | None = None,
        clock: Callable[[], float] = time.monotonic,
        max_failures: int = 10,
        window_seconds: float = 60.0,
        lockout_seconds: float = 60.0,
    ) -> None:
        self.settings = settings
        self.token_issuer = token_issuer or TokenIssuer(secret=self._derive_secret())
        self.clock = clock
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.lockout_seconds = lockout_seconds
        self._bf: dict[str, _BruteForceState] = {}

    def _derive_secret(self) -> bytes:
        import hashlib

        raw = self.settings.master_key.get_secret_value() or "imgw-dev-insecure-fallback-key"
        return hashlib.sha256(b"imgw-admin-token:" + raw.encode()).digest()

    def _bootstrap_token(self) -> str:
        return self.settings.admin_token.get_secret_value()

    def check_lockout(self, client_ip: str) -> None:
        if not client_ip:
            return
        st = self._bf.get(client_ip)
        now = self.clock()
        if st and st.locked_until > now:
            raise AdminAuthError(429, "登录失败次数过多，请稍后再试", retry_after=st.locked_until - now)

    def _record_failure(self, client_ip: str) -> None:
        if not client_ip:
            return
        now = self.clock()
        st = self._bf.setdefault(client_ip, _BruteForceState())
        st.failures = [t for t in st.failures if now - t < self.window_seconds]
        st.failures.append(now)
        if len(st.failures) >= self.max_failures:
            st.locked_until = now + self.lockout_seconds
            st.failures.clear()
            logger.warning("admin_login_lockout", extra={"ip": client_ip})

    def authenticate(self, token: str | None, *, client_ip: str = "") -> Principal:
        self.check_lockout(client_ip)
        token = (token or "").strip()
        if token.lower().startswith("bearer "):
            token = token[7:].strip()
        if not token:
            raise AdminAuthError(401, "缺少管理令牌（Authorization: Bearer 或 X-Admin-Token）")

        import hmac

        boot = self._bootstrap_token()
        if boot and hmac.compare_digest(token, boot):
            self._clear_failures(client_ip)
            return Principal(subject="admin:bootstrap", via="bootstrap", scopes=("*",), client_ip=client_ip)

        api_tokens: dict[str, str] = getattr(self.settings, "admin_api_tokens", {}) or {}
        for tok, subject in api_tokens.items():
            if hmac.compare_digest(token, tok):
                self._clear_failures(client_ip)
                return Principal(subject=subject, via="api_token", scopes=(), client_ip=client_ip)

        if token.startswith(TokenIssuer.PREFIX):
            try:
                claims = self.token_issuer.verify(token)
            except ValueError as exc:
                self._record_failure(client_ip)
                raise AdminAuthError(401, f"令牌无效：{exc}") from exc
            self._clear_failures(client_ip)
            return Principal(
                subject=str(claims.get("subject") or ""), via="hmac",
                scopes=tuple(claims.get("scopes") or ()), client_ip=client_ip,
            )

        self._record_failure(client_ip)
        raise AdminAuthError(401, "令牌无效")

    def _clear_failures(self, client_ip: str) -> None:
        self._bf.pop(client_ip, None)

    def issue_token(self, subject: str, *, scopes: list[str] | None = None, ttl_seconds: int = 3600) -> str:
        return self.token_issuer.issue(subject=subject, scopes=scopes or [], ttl_seconds=ttl_seconds)


class TokenIssueRequest(BaseModel):
    subject: str
    ttl_seconds: int = 3600
    scopes: list[str] = []


class AdminGuard:
    """FastAPI dependency factory enforcing a specific RBAC permission point."""

    def __init__(
        self,
        manager: AdminAuthManager,
        *,
        rbac_engine: Any = None,
        audit_chain: Any = None,
    ) -> None:
        self.manager = manager
        self.rbac = rbac_engine
        self.audit_chain = audit_chain

    def require(self, permission: str | None = None):
        async def _dep(
            request: Request,
            creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
        ) -> Principal:
            client_ip = request.client.host if request.client else ""
            raw_token = creds.credentials if creds else request.headers.get("x-admin-token", "")
            try:
                principal = self.manager.authenticate(raw_token, client_ip=client_ip)
            except AdminAuthError as exc:
                from fastapi import HTTPException

                headers = {"Retry-After": str(int(exc.retry_after) + 1)} if exc.retry_after else None
                raise HTTPException(status_code=exc.status_code, detail=exc.message, headers=headers) from exc

            if permission is None:
                return principal
            if principal.via == "bootstrap":
                return principal

            allowed = True
            matched: list[str] = []
            reason = ""
            if self.rbac is not None:
                decision = self.rbac.explain(principal.subject, permission)
                allowed, matched, reason = decision.allowed, decision.matched_permissions, decision.reason
            else:
                allowed = permission in principal.scopes or "*" in principal.scopes
                reason = "未配置 RBAC 引擎，按 token scopes 校验"

            if not allowed:
                self._audit("admin.access_denied", principal.subject, {
                    "permission": permission, "ip": client_ip, "reason": reason,
                })
                from fastapi import HTTPException

                raise HTTPException(status_code=403, detail=f"权限不足：缺少 {permission}（{reason}）")
            _ = matched
            return principal

        return _dep

    def _audit(self, event: str, actor: str, detail: dict[str, Any]) -> None:
        if self.audit_chain is not None:
            try:
                self.audit_chain.append(event=event, actor=actor, action=event, outcome="deny", detail=detail)
            except Exception as exc:
                logger.warning("admin_audit_failed", extra={"error": str(exc)})
