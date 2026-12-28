"""Role-Based Access Control engine with inheritance and wildcard scopes.

Persisted via :class:`im_gateway.storage.repositories.RBACRepository` so roles
and assignments survive restarts and can be managed from the admin API. Role
inheritance is cycle-checked on write and bounded on read.
"""

from __future__ import annotations

import fnmatch
import re
import threading
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from im_gateway.observability.logging import get_logger

if TYPE_CHECKING:
    from im_gateway.storage.repositories import RBACRepository

logger = get_logger("security.rbac")

_ROLE_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_.-]{1,63}$")

# Canonical permission namespaces used by the admin API and gateway policy checks.
PERMISSIONS_CATALOG: dict[str, str] = {
    "overview:read": "查看仪表盘与系统概览",
    "sessions:read": "查看会话列表与历史消息",
    "sessions:write": "重置/修改会话模型与人设",
    "messages:read": "检索消息归档",
    "queue:read": "查看事件队列状态",
    "queue:write": "暂停/恢复队列与重投单条事件",
    "dlq:read": "查看死信队列",
    "dlq:write": "重放或清理死信",
    "replay:write": "从归档重放消息",
    "plugins:read": "查看插件与 Hook 状态",
    "plugins:write": "启停/重载/安装/回滚插件及修改配置",
    "agents:read": "查看模型后端与路由规则",
    "agents:write": "切换默认模型、修改路由规则与测试调用",
    "config:read": "查看脱敏配置与快照",
    "config:write": "保存配置快照、校验与回滚",
    "audit:read": "查看审计日志与链校验",
    "audit:write": "创建审计检查点",
    "metrics:read": "查看指标与追踪",
    "rbac:read": "查看角色与授权",
    "rbac:write": "创建/删除角色与分配权限",
    "memories:read": "查看长期记忆",
    "memories:write": "新增或删除长期记忆",
    "reminders:read": "查看定时提醒",
    "reminders:write": "创建或取消提醒",
    "alerts:read": "查看告警与健康状态",
    "alerts:write": "处理告警与触发评估",
    "compliance:read": "查看保留策略与擦除记录",
    "compliance:write": "导出/擦除数据主体与配置保留策略",
    "threat:read": "查看威胁检测记录与策略",
    "threat:write": "更新安全策略规则",
    "approvals:read": "查看人机审批单据",
    "approvals:write": "审批或拒绝高危操作申请",
    "cron:read": "查看定时任务与执行历史",
    "cron:write": "创建/修改/启停/立即触发定时任务",
    "abac:read": "查看数据级 ABAC 策略",
    "abac:write": "修改数据级 ABAC 策略",
}

BUILTIN_ROLES: dict[str, dict] = {
    "viewer": {
        "description": "只读访客：仅可查看概览、会话、队列与指标",
        "permissions": [
            "overview:read", "sessions:read", "messages:read", "queue:read",
            "plugins:read", "agents:read", "metrics:read", "alerts:read",
        ],
    },
    "operator": {
        "description": "运维值班员：可处理死信、插件、提醒与告警，不可改配置或权限",
        "parent_role": "viewer",
        "permissions": [
            "sessions:write", "queue:write", "dlq:read", "dlq:write", "replay:write",
            "plugins:write", "agents:write", "memories:read", "memories:write",
            "reminders:read", "reminders:write", "alerts:write",
        ],
    },
    "auditor": {
        "description": "审计员：可查看配置、审计链、权限与合规记录并导出数据",
        "parent_role": "viewer",
        "permissions": [
            "config:read", "audit:read", "audit:write", "rbac:read", "compliance:read",
            "dlq:read", "memories:read", "reminders:read",
        ],
    },
    "admin": {
        "description": "系统管理员：拥有除超级授权外全部管理与合规权限",
        "parent_role": "operator",
        "permissions": [
            "config:read", "config:write", "audit:read", "audit:write",
            "rbac:read", "rbac:write", "compliance:read", "compliance:write",
            "threat:read", "threat:write",
            "approvals:read", "approvals:write", "cron:read", "cron:write", "abac:read",
        ],
    },
    "superadmin": {
        "description": "超级管理员：通配全部权限",
        "permissions": ["*"],
    },
}


@dataclass(frozen=True)
class AuthzDecision:
    allowed: bool
    subject_id: str
    permission: str
    resource_scope: str = "*"
    matched_permissions: list[str] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "subject_id": self.subject_id,
            "permission": self.permission,
            "resource_scope": self.resource_scope,
            "matched_permissions": self.matched_permissions,
            "roles": self.roles,
            "reason": self.reason,
        }


def permission_matches(granted: str, required: str) -> bool:
    """Match a granted permission pattern against a concrete required permission.

    Supported wildcards: ``*`` (everything) and segment-level ``prefix:*`` (e.g.
    ``dlq:*`` matches ``dlq:read`` and ``dlq:write``). ``fnmatch`` also allows
    mid-string ``*`` such as ``*:read``.
    """
    if not granted or not required:
        return False
    if granted == "*" or granted == required:
        return True
    return fnmatch.fnmatchcase(required, granted)


class RBACEngine:
    """Evaluates effective permissions for subjects from persisted assignments."""

    def __init__(self, repo: "RBACRepository", *, cache_ttl: float = 3.0) -> None:
        self.repo = repo
        self.cache_ttl = max(0.0, cache_ttl)
        self._cache: dict[tuple[str, str], tuple[float, AuthzDecision]] = {}
        self._roles_cache: tuple[float, dict[str, dict]] | None = None
        self._lock = threading.Lock()

    def ensure_default_roles(self) -> None:
        existing = {r["name"] for r in self.repo.list_roles()}
        # Create parents before children so UI listings always show valid chains.
        for name in ("viewer", "operator", "auditor", "admin", "superadmin"):
            spec = BUILTIN_ROLES[name]
            if name not in existing:
                self.repo.upsert_role(
                    name,
                    list(spec["permissions"]),
                    description=spec.get("description", ""),
                    parent_role=spec.get("parent_role", ""),
                    builtin=True,
                )
        self.invalidate_cache()

    def invalidate_cache(self) -> None:
        with self._lock:
            self._cache.clear()
            self._roles_cache = None

    def _roles(self) -> dict[str, dict]:
        now = time.monotonic()
        with self._lock:
            if self._roles_cache and now - self._roles_cache[0] < self.cache_ttl:
                return self._roles_cache[1]
        roles = {r["name"]: r for r in self.repo.list_roles()}
        with self._lock:
            self._roles_cache = (now, roles)
        return roles

    def create_role(
        self,
        name: str,
        permissions: list[str],
        *,
        description: str = "",
        parent_role: str = "",
        replace: bool = False,
    ) -> dict:
        if not _ROLE_NAME_RE.match(name):
            raise ValueError("角色名须以字母开头，仅含字母/数字/_.-，长度 2-64")
        clean_perms = []
        for p in permissions:
            p = str(p).strip()
            if not p or not re.fullmatch(r"[a-zA-Z0-9_*:-]+", p):
                raise ValueError(f"非法权限标识: {p!r}")
            clean_perms.append(p)
        roles = self._roles()
        if name in roles and roles[name].get("builtin") and not replace:
            raise ValueError(f"内置角色 {name} 不可覆盖")
        if name in roles and not replace:
            raise ValueError(f"角色 {name} 已存在（如需覆盖请使用更新接口）")
        if parent_role:
            if parent_role not in roles and parent_role != name:
                # allow creating with parent existing check below
                raise ValueError(f"父角色 {parent_role} 不存在")
            if self._parent_chain_has(roles, start=name, target=parent_role, extra_new=parent_role):
                raise ValueError(f"角色继承存在循环: {name} -> {parent_role}")
        self.repo.upsert_role(
            name, sorted(set(clean_perms)), description=description, parent_role=parent_role, builtin=False
        )
        self.invalidate_cache()
        return self.repo.get_role(name) or {}

    def update_role_permissions(self, name: str, permissions: list[str]) -> dict:
        role = self.repo.get_role(name)
        if not role:
            raise KeyError(f"角色 {name} 不存在")
        if role.get("builtin"):
            raise ValueError(f"内置角色 {name} 的权限不可直接修改")
        for p in permissions:
            if not p or not re.fullmatch(r"[a-zA-Z0-9_*:-]+", p):
                raise ValueError(f"非法权限标识: {p!r}")
        self.repo.upsert_role(
            name,
            sorted(set(permissions)),
            description=role.get("description", ""),
            parent_role=role.get("parent_role", ""),
            builtin=False,
        )
        self.invalidate_cache()
        return self.repo.get_role(name) or {}

    def delete_role(self, name: str) -> None:
        role = self.repo.get_role(name)
        if not role:
            raise KeyError(f"角色 {name} 不存在")
        if role.get("builtin"):
            raise ValueError(f"内置角色 {name} 不可删除")
        # Reparent children to this role's parent to avoid dangling references.
        parent = role.get("parent_role", "")
        for child in self.repo.list_roles():
            if child.get("parent_role") == name:
                self.repo.upsert_role(
                    child["name"], child["permissions"],
                    description=child.get("description", ""),
                    parent_role=parent, builtin=bool(child.get("builtin")),
                )
        self.repo.delete_role(name)
        self.invalidate_cache()

    @staticmethod
    def _parent_chain_has(roles: dict[str, dict], *, start: str, target: str, extra_new: str = "") -> bool:
        cur = target
        seen: set[str] = set()
        while cur and cur not in seen:
            if cur == start:
                return True
            seen.add(cur)
            node = roles.get(cur)
            if node is None and cur == extra_new:
                return False
            cur = (node or {}).get("parent_role", "")
        return False

    def _effective_role_permissions(self, roles: dict[str, dict], role_name: str) -> tuple[set[str], set[str]]:
        perms: set[str] = set()
        visited_roles: set[str] = set()
        stack = [role_name]
        while stack:
            rn = stack.pop()
            if rn in visited_roles or rn not in roles:
                continue
            visited_roles.add(rn)
            r = roles[rn]
            perms.update(r.get("permissions") or [])
            if r.get("parent_role"):
                stack.append(r["parent_role"])
        return perms, visited_roles

    def explain(self, subject_id: str, permission: str, resource_scope: str = "*") -> AuthzDecision:
        cache_key = (subject_id, f"{resource_scope}\x00{permission}")
        now = time.monotonic()
        if self.cache_ttl > 0:
            with self._lock:
                hit = self._cache.get(cache_key)
                if hit and now - hit[0] < self.cache_ttl:
                    return hit[1]

        roles = self._roles()
        assignments = self.repo.assignments_for(subject_id)
        active_roles: set[str] = set()
        collected: set[str] = set()
        for a in assignments:
            scope = a.get("resource_scope", "*")
            scope_ok = (
                scope == "*"
                or resource_scope == "*"
                or scope == resource_scope
                or fnmatch.fnmatchcase(resource_scope, scope)
            )
            if not scope_ok:
                continue
            p, visited = self._effective_role_permissions(roles, a["role_name"])
            active_roles.update(visited)
            collected.update(p)

        matched = sorted(p for p in collected if permission_matches(p, permission))
        decision = AuthzDecision(
            allowed=bool(matched),
            subject_id=subject_id,
            permission=permission,
            resource_scope=resource_scope,
            matched_permissions=matched,
            roles=sorted(active_roles),
            reason="权限匹配" if matched else "无匹配权限或未授权",
        )
        if self.cache_ttl > 0:
            with self._lock:
                self._cache[cache_key] = (now, decision)
        return decision

    def authorize(self, subject_id: str, permission: str, resource_scope: str = "*") -> bool:
        return self.explain(subject_id, permission, resource_scope).allowed

    def assign(
        self, subject_id: str, role_name: str, *, scope: str = "*", granted_by: str = ""
    ) -> None:
        if not subject_id.strip():
            raise ValueError("subject_id 不能为空")
        if self.repo.get_role(role_name) is None:
            raise KeyError(f"角色 {role_name} 不存在")
        self.repo.assign(subject_id, role_name, scope=scope, granted_by=granted_by)
        self.invalidate_cache()

    def revoke(self, subject_id: str, role_name: str, *, scope: str = "*") -> bool:
        ok = self.repo.revoke(subject_id, role_name, scope=scope)
        self.invalidate_cache()
        return ok
