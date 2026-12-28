"""Feishu API error classification and typed exception hierarchy.

Error codes reference Feishu Open Platform documented ranges. Retryable classes
(429 rate limit, 5xx server errors, specific token-expired codes) trigger token
refresh or exponential backoff; non-retryable codes fail fast into DLQ/audit.
"""

from __future__ import annotations

from dataclasses import dataclass


class FeishuError(RuntimeError):
    def __init__(self, message: str, *, code: int | None = None, retryable: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.retryable = retryable


class FeishuAuthError(FeishuError):
    """tenant_access_token or permission problem."""


class FeishuRateLimitError(FeishuError):
    """HTTP 429 / rate-limit business code; caller should back off."""

    def __init__(self, message: str, *, retry_after: float = 1.0, code: int | None = None) -> None:
        super().__init__(message, code=code, retryable=True)
        self.retry_after = retry_after


class FeishuNotFoundError(FeishuError):
    """Target message/chat/resource no longer exists."""


class FeishuPermissionError(FeishuError):
    """Bot lacks scope or is not in the target chat."""


class FeishuValidationError(FeishuError):
    """Invalid message payload or parameter."""


@dataclass(frozen=True)
class CodeInfo:
    code: int
    meaning: str
    category: str
    retryable: bool
    hint: str


# Curated from Feishu Open Platform common error codes.
FEISHU_ERROR_CATALOG: dict[int, CodeInfo] = {
    0: CodeInfo(0, "success", "ok", False, ""),
    99991661: CodeInfo(99991661, "invalid app_id or app_secret", "auth", False, "check FEISHU_APP_ID/SECRET"),
    99991663: CodeInfo(99991663, "invalid tenant_access_token", "auth", True, "refresh tenant token and retry once"),
    99991664: CodeInfo(99991664, "tenant_access_token expired", "auth", True, "force refresh token"),
    99991665: CodeInfo(99991665, "user_access_token invalid", "auth", False, "user re-authorization required"),
    99991668: CodeInfo(99991668, "app not installed in tenant", "auth", False, "install app in target tenant"),
    99991672: CodeInfo(99991672, "no permission scope for API", "permission", False, "grant required im:* scope and publish app version"),
    99991679: CodeInfo(99991679, "insufficient scope for resource", "permission", False, "apply for granular contact/im scope"),
    99991400: CodeInfo(99991400, "request rate limited", "rate_limit", True, "back off and retry; reduce burst concurrency"),
    99991401: CodeInfo(99991401, "IP rate limited", "rate_limit", True, "spread traffic across egress IPs"),
    99991403: CodeInfo(99991403, "API monthly quota exceeded", "rate_limit", False, "upgrade tenant quota or cache responses"),
    230001: CodeInfo(230001, "generic im parameter error", "validation", False, "inspect request body fields"),
    230002: CodeInfo(230002, "bot is not in the chat", "permission", False, "add bot to the target group chat"),
    230006: CodeInfo(230006, "bot has been removed or blocked by user", "permission", False, "cannot deliver to this user; mark unreachable"),
    230011: CodeInfo(230011, "target chat has been dissolved", "not_found", False, "skip delivery and archive session"),
    230013: CodeInfo(230013, "user not found / cross-tenant visibility", "not_found", False, "check open_id scope (per-app)"),
    230018: CodeInfo(230018, "message content is invalid JSON", "validation", False, "serialize card/content with json.dumps"),
    230020: CodeInfo(230020, "message size exceeds limit", "validation", False, "split message into <= 30KB chunks"),
    230025: CodeInfo(230025, "message too long for post", "validation", False, "use chunk_markdown before sending"),
    230034: CodeInfo(230034, "receive_id_type mismatch with id format", "validation", False, "match oc_ -> chat_id, ou_ -> open_id"),
    230050: CodeInfo(230050, "message not found for reply/update", "not_found", False, "fallback to create new message"),
    230075: CodeInfo(230075, "cannot reply to a deleted message", "not_found", False, "send standalone message instead"),
    220001: CodeInfo(220001, "card template or content invalid", "validation", False, "validate card against schema v2"),
    220002: CodeInfo(220002, "card update permission denied", "permission", False, "only message sender/bot can update card"),
    230100: CodeInfo(230100, "resource file_key invalid or expired", "not_found", False, "re-upload resource to obtain fresh file_key"),
    234001: CodeInfo(234001, "file size exceeds upload limit (30MB)", "validation", False, "compress or split file before uploading"),
}


def classify_code(code: int, msg: str = "") -> FeishuError:
    info = FEISHU_ERROR_CATALOG.get(code)
    if code in (99991663, 99991664):
        return FeishuAuthError(f"{msg} ({code})", code=code, retryable=True)
    if info is None:
        retryable = code >= 500000 or code == 99991400
        return FeishuError(f"feishu error {code}: {msg}", code=code, retryable=retryable)
    detail = f"feishu [{code}] {info.meaning}" + (f" — {msg}" if msg else "")
    if info.retryable and info.category == "rate_limit":
        return FeishuRateLimitError(detail, code=code)
    if info.category == "auth":
        return FeishuAuthError(detail, code=code, retryable=info.retryable)
    if info.category == "permission":
        return FeishuPermissionError(detail, code=code, retryable=False)
    if info.category == "not_found":
        return FeishuNotFoundError(detail, code=code, retryable=False)
    return FeishuValidationError(detail, code=code, retryable=info.retryable)
