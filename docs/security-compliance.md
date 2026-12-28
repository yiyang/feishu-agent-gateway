# 安全与数据合规设计

## 1. 多层安全防护体系

### 1.1 入站层（Webhook 边界）

- **签名校验与防重放**：飞书 HMAC-SHA256（header 名统一小写兼容 Nginx/云 LB 小写转发）、Slack `v0:` 签名、钉钉加签 + 时间戳有效期（`sign_dingtalk`/`verify_dingtalk`）、企微 AES-CBC + SHA1 签名。
- **时间窗容忍度**：`webhook_tolerance_seconds`（默认 300s），超出窗口直接拒绝。
- **XXE 防护**：企微 XML 解析拒绝 `<!DOCTYPE` / 外部实体声明。
- **机器人消息过滤**：`sender_type` 为 `app`/`bot` 的事件直接忽略，防止机器人互相触发死循环。
- **限流与策略**：令牌桶限流（超限时返回 **429 + `Retry-After`**）→ 访问策略引擎（`PolicyEngine`）→ 威胁检测（`ThreatDetector`）。

### 1.2 访问策略引擎（`security/policy.py`）

`PolicyRule` 按 `priority` **降序**匹配，首个命中的规则生效；无命中则按 `default_allow` 决定。

可组合条件：
- `cidrs`：来源 IP 网段（自动校验网段合法性）；
- `chat_ids` / `sender_ids`：精确匹配或后缀 `*` 前缀通配（如 `ou_admin_*`）；
- `channels`：渠道限制；`slash_commands`：斜杠命令拦截（如 `/exec`）；
- `text_regex`：正则匹配；
- `max_text_chars`：**消息文本长度超过该上限才命中**（用于配合 `effect: deny` 拦截超长输入，不要把 `max_text_chars` 当成“只放行该长度以下”的 allow 条件）；
- `start_hour` / `end_hour`（支持跨夜窗口如 22→7）+ `timezone`（IANA 时区名）。

热更新：`PUT /admin/api/v1/policy/rules` 或修改 `policy.yaml` 后通过配置重载生效；离线校验用 `im-gateway policy validate policy.yaml`。

### 1.3 威胁检测（`security/threat.py`）

- **提示注入检测**：中英文指令覆盖（如 `ignore all previous instructions`、「忽略以上所有指令」支持可插入“所有/一切”等修饰词）、`system prompt` 窃取请求、`<|endoftext|>` 等特殊分隔符注入、Base64 编码隐藏指令、零宽字符混淆。按权重累计分数，输出 `allow` / `warn` / `sanitize` / `block` 四档动作。
- **危险命令检查**：`check_command(command) -> (allowed, matched_rule_names)` 拦截 `rm -rf /`、`mkfs`、`dd if=/dev/zero` 等破坏性命令。
- **出站密钥扫描**：`scan_outbound(text)` 基于 `Redactor` 高熵字符串与常见 API Key 模式检测泄露，返回脱敏文本与 `redacted_outbound_count`。
- **不可信上下文包裹**：`wrap_untrusted(text)` 给检索或外部内容加隔离标记，降低间接提示注入风险。

### 1.4 PII 识别与脱敏（`security/pii.py`）

`PIIDetector` 支持带**真实校验算法**的检测，降低误报：
- 中国大陆身份证：GB 11643 **MOD 11-2 校验位验证**（`valid_cn_id`）；
- 银行卡：Luhn 算法校验（`valid_luhn`）；
- 手机号、邮箱、护照号、IPv4；
- 多个规则命中重叠区间时做区间合并消解，支持 `placeholder`（如 `[ID_CARD]`）、`mask`（星号打码）、`hash`（哈希假名）三种替换风格。开启 `IMGW_ENABLE_PII_OUTBOUND_MASK=true` 可在出站时自动打码 PII。

### 1.5 密钥与机密保护

- 配置中的敏感字段均为 Pydantic `SecretStr`，`repr` 与日志不会泄露明文；`Settings.secret_fingerprint()` 只输出指纹或 `<unset>`。
- 日志脱敏（`observability/logging.py`）自动识别 token/密钥/手机号等模式并替换为 `***REDACTED***`。
- `SecretCipher`：基于 `master_key` + HKDF context 派生密钥的 AES-256-GCM 认证加密。
- `EnvelopeCipher`（`config/keyring.py`）：每条数据生成随机 256-bit DEK 加密载荷，DEK 由版本化 KEK 包裹（`imgwenv1:` 令牌），支持非停机 KEK 轮换与 `rotate_token` DEK 重封装，支持环境变量 `IMGW_KEK_V1/V2...`、0600 权限 JSON 文件或外部 KMS。

## 2. 不可篡改审计链（`audit_entries`）

每条审计记录包含 `seq`（自增）、`ts`、事件元数据、`prev_hash` 与 `hash`（`SHA256(prev_hash + canonical_json(entry))` 或可选 HMAC 密钥）。

- **只追加，绝不原地修改**：任何业务代码（包括合规擦除）都不会 UPDATE 或 DELETE `audit_entries` 中的行。
- 提供 `verify_all()` 全量重算校验（CLI：`im-gateway audit verify`）与 `sign_checkpoint` HMAC 链头签名检查点（用于异地存档，防止攻击者重算整条链后抵赖）。
- 传统可变审计表 `audit_log` 与用量表 `usage_ledger` 在主体擦除时执行确定性 **UUID5 假名化**（前缀 `pseudo:`），既保护用户身份又保留统计记录之间的可关联性。

## 3. 数据主体权利与合规（`security/compliance.py`）

### 数据导出（知情权 / 携带权）

`ComplianceService.export_subject(subject_id, scope="all", include_raw=True)`：
聚合会话消息归档、记忆库、用量、提醒、审计日志中属于该主体的记录。

调用方式：
- API：`POST /admin/api/v1/compliance/export`（body: `{"subject_id": "ou_xxx", "scope": "all"}`）
- CLI：`im-gateway compliance export ou_xxx --out export_ou_xxx.json`

### 数据擦除（被遗忘权）

`erase_subject(subject_id, requested_by=..., scope=..., reason=...)`：
1. 删除该主体私聊会话归档、清理群聊会话中属于该发送者的消息内容；
2. 删除/清理其长期记忆与相关提醒；
3. 对传统 `audit_log` 与 `usage_ledger` 做确定性假名化；
4. **不修改** `audit_entries` 哈希链的任何历史行，仅**追加一条 `compliance.erasure` 审计记录**（保证审计链 hash 验证依然通过）；
5. 在 `erasure_requests` 表登记请求与完成报告（含 `request_id` 可追踪）。

CLI 安全开关：必须显式加 `--confirm`，否则退出码 2 拒绝执行：

```bash
im-gateway compliance erase ou_xxx --confirm --reason "用户注销账号申请"
```

### 数据保留策略（Storage Limitation）

支持 6 类目标的 TTL 自动清理：`message_archive`、`outbound_messages`、`audit_log`、`usage_ledger`、`event_queue`（仅已完成项）、`traces`（纳秒时间戳特殊处理）。

通过 `set_policy(policy_name, target, ttl_days, enabled=True)` 配置，定期调用 `enforce_policies()`（或 CLI `im-gateway compliance retention-run`）清理过期数据。

## 4. 管理面与插件面加固

- **管理后台**：未配置 `IMGW_ADMIN_TOKEN` 时拒绝 bootstrap 登录；HMAC 令牌密钥派生自 `master_key`（重启不失效）；10 次/60s 失败触发 IP 60s 锁定（429）；所有写操作要求具体 RBAC 权限点并写入审计链。
- **安全 SQL 构造器**（`storage/query.py`）：表名与列名严格白名单正则 + schema 列集合校验，过滤值一律使用绑定参数（杜绝 SQL 注入）。
- **插件安全**：声明式 `permissions` 校验、进程内受限 `builtins`、Hook 超时与连续错误熔断、安装包 zip-slip/大小/文件数限制与版本回滚。生产建议保持 `IMGW_PLUGIN_SANDBOX_MODE` 默认 `inprocess`（已加固）或评估 `subprocess` 隔离。

## 5. 高危操作人机审批与数据级 ABAC

- **人机审批**：高危命令默认拦截进入人工审批，批准凭据为绑定 `(request_id, event_id, chat_id)` 的 HMAC-SHA256 令牌，配合 `status='pending'` CAS 状态迁移与 `consumed` 单次原子消费，杜绝伪造批准、并发重批和重放执行。审批全过程写入哈希链审计（`approval.created/approved/rejected/expired`）。
- **ABAC 数据权限**：在 RBAC 之上提供资源行级访问控制（属主比对、部门属性、来源 CIDR、跨夜时间窗口），拦截返回 HTTP 403 并写 `abac.denied` 审计。`bootstrap` 令牌保留豁免作为紧急恢复通道。详见 [高级自动化](advanced-automation.md)。
