# 管理后台与 Admin API

## 1. 入口与认证

- Web 运维控制台：`GET /admin`（零外部 CDN 依赖的原生 HTML/CSS/JS 单页应用，深色主题，11 个视图）
- REST API 前缀：`/admin/api/v1`
- OpenAPI 文档（若开启）：`/docs`

支持三种凭证（`Authorization: Bearer <token>` 或登录签发后的令牌）：

1. **Bootstrap 静态令牌**：环境变量 `IMGW_ADMIN_TOKEN`。未配置该值时，任何 bootstrap 登录都会被拒绝（防止无密码裸奔）。
2. **静态映射令牌**：`IMGW_ADMIN_API_TOKENS`（`{"<token>": "<rbac_subject>"}` 形式的 JSON）。
3. **HMAC 自包含令牌**（`imgw_` 前缀）：通过 `POST /admin/api/v1/auth/token` 签发，内部使用 `TokenIssuer`（密钥由 `master_key` SHA256 派生，重启后仍有效）。

### 防暴力破解锁定

同一来源 IP 在 60 秒窗口内认证失败 10 次，锁定 60 秒；锁定期间所有请求（包括正确令牌）返回 **HTTP 429** 并携带 `Retry-After` 响应头。

### 权限与 RBAC

`AdminGuard.require(permission)` 检查 `Principal` 的权限点：

- Bootstrap 令牌默认拥有超级管理员权限（`*`）。
- 非 bootstrap 令牌通过 `admin_api_tokens` 或 HMAC 令牌绑定的 subject 到 `RBACEngine` 查询角色权限。
- 非 bootstrap 用户调用 `POST /auth/token` 只能为自己（或明确指定自身 subject）签发令牌，为他人签发返回 **403**。
- 权限匹配支持 `*` 与 `dlq:*` 前缀通配。

常用权限点示例：`overview:read`、`sessions:read`、`sessions:write`、`queue:read`、`queue:write`、`dlq:read`、`dlq:write`、`plugins:read`、`plugins:write`、`agents:read`、`agents:write`、`config:read`、`config:write`、`audit:read`、`rbac:write`、`compliance:write` 等（完整目录见 `PERMISSIONS_CATALOG`）。

内置角色：`viewer`、`operator`、`auditor`、`admin`、`superadmin`（支持角色继承与循环继承防护）。

### 状态码约定

路由装饰器统一将异常映射为 HTTP 状态码：
- `KeyError` → **404**
- `ValueError` → **400**（含参数校验失败、危险命令拦截等）
- `TimeoutError` → **504**
- `RuntimeError` → **503**
- 业务未预期错误由 FastAPI 返回 **500**

## 2. API 端点速查

所有未特别标注的路径均需有效 Bearer Token。请求/响应 JSON 字段定义见 `im_gateway/admin/schemas.py`。

### 认证与概览

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/auth/token` | 签发 HMAC 访问令牌（`subject`、`scopes`、`ttl_seconds`） |
| GET | `/auth/me` | 返回当前 `Principal` 信息 |
| GET | `/overview` | 队列统计、worker 状态、会话/消息计数、插件统计、模型配置等 |
| GET | `/health` | 聚合健康检查（含探针明细） |
| GET | `/report` | 运维报告（可指定窗口小时数） |
| GET | `/adapters` | 已启用渠道适配器及配置状态 |

### 会话、消息与事件

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/sessions` | 分页/筛选查询会话 |
| GET | `/sessions/{channel}/{chat_id}` | 会话详情及 `message_count` |
| PATCH | `/sessions/{channel}/{chat_id}` | 修改会话状态/配置（如暂停自动回复） |
| DELETE | `/sessions/{channel}/{chat_id}` | 删除会话上下文 |
| GET | `/messages` | 查询归档消息（`chat_id`、`channel`、`search`、`direction`、`limit` 等） |
| GET | `/events` | 查询近期事件队列记录 |
| POST | `/chat/simulate` | 在沙盒内模拟一条用户消息（完整走策略、威胁检测与运行时链路） |

### 队列与死信

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/queue/pause` | 暂停 worker 领取新消息（状态持久化，重启后保持） |
| POST | `/queue/resume` | 恢复领取 |
| POST | `/queue/retry` | 重试队列中的失败项（重置 `attempts` 为 0） |
| GET | `/dlq` | 死信列表 |
| POST | `/dlq/replay` | 批量重投死信（支持 `ids`、`dry_run`） |
| POST | `/dlq/delete` | 删除指定死信 ID |
| POST | `/replay/archive` | 按时间窗/会话重放归档消息（异步执行） |

### 插件

`GET /plugins`、`GET /plugins/hooks`、`POST /plugins/reload-all`、`POST /plugins/install`、`POST /plugins/{name}/enabled`、`POST /plugins/{name}/reload`、`PUT /plugins/{name}/config`、`POST /plugins/{name}/rollback`。

### 模型与路由规则

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/agents` | 当前默认 profile、降级链、全部可用 profiles |
| POST | `/agents/switch` | 热切换 `default_profile`（立即作用于运行时编排器） |
| POST | `/agents/fallback-chain` | 热更新 `fallback_chain` |
| POST | `/agents/test` | 用指定 profile 实测一段 prompt |
| GET | `/rules` | 当前路由规则 |
| PUT | `/rules` | 全量替换路由规则（`rules` 数组） |

### 配置、快照与审计

- `GET /config`：脱敏后的运行时配置与近期快照列表。
- `POST /config/validate`：校验配置补丁（`patch`）。仅 `_RUNTIME_MUTABLE_FIELDS` 中的字段（如 `agent_provider`、`enable_builtin_plugins`、`enable_pii_outbound_mask` 等）可立即热生效，其余字段仅持久化供下次启动读取并在返回中注明。
- `GET /config/snapshots`、`POST /config/snapshots`：列出/创建配置快照。
- `GET /config/snapshots/diff?a=...&b=...`：对比快照差异。
- `POST /config/snapshots/rollback`：回滚到指定快照。
- `GET /audit`：查询不可变审计链（`limit`、`before_seq`、`actor`、`event`）。
- `GET /audit/verify`：全量重算哈希链并校验完整性。
- `POST /audit/checkpoint`：对当前链头（`seq` + `hash`）生成 HMAC 签名检查点。

### 可观测性、告警、RBAC、记忆与提醒

- 指标与 Trace：`GET /metrics`、`GET /traces`、`GET /traces/{trace_id}`（返回 span 瀑布图数据：`offset_ms`、`duration_ms`、父子关系）。
- 告警：`GET /alerts`、`POST /alerts/{alert_id}/resolve`、`POST /alerts/evaluate`（手动触发一次规则评估与通知）。
- RBAC：`GET/POST /rbac/roles`、`PUT/DELETE /rbac/roles/{name}`、`GET /rbac/assignments`、`POST /rbac/assign`、`POST /rbac/revoke`、`GET /rbac/explain`。
- 记忆：`GET /memories`、`POST /memories`、`POST /memories/delete`。
- 提醒：`GET /reminders`、`POST /reminders`（支持 `when` 自然时间字符串）、`POST /reminders/{reminder_id}/cancel`。

### 合规与安全

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/compliance/export` | 导出某 `subject_id` 的全部个人数据 |
| POST | `/compliance/erase` | 擦除/假名化主体数据（**必须 `confirm: true`**） |
| GET / POST | `/compliance/policies` | 查询/设置数据保留 TTL 策略 |
| PUT | `/policy/rules` | 热更新访问策略规则（PolicyEngine） |
| POST | `/security/threat/inspect` | 提示注入/危险命令/出站密钥检测沙盒 |

## 3. curl 调用示例

```bash
export BASE=http://127.0.0.1:8000
export TOKEN=$IMGW_ADMIN_TOKEN

curl -s -H "Authorization: Bearer $TOKEN" $BASE/admin/api/v1/overview | python -m json.tool

# 热切换默认模型到 codex，并把 gemini-cli 加入降级链
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"profile": "codex"}' $BASE/admin/api/v1/agents/switch

# 重放未重投的死信（先 dry-run）
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"ids": [12, 15], "dry_run": true}' $BASE/admin/api/v1/dlq/replay
```

在浏览器中打开 `http://127.0.0.1:8000/admin`，输入令牌即可进入交互式控制台（令牌仅保存在当前标签页的 `sessionStorage`，导出的文件通过带认证的 Blob URL 下载）。

## 新增平台运维接口（审批 / Cron / ABAC）

以下接口均受 RBAC 权限点保护（非 bootstrap 调用方需显式授权；`superadmin` 与 bootstrap 默认具备）：

| 方法 & 路径 | RBAC 权限 | 说明 |
| --- | --- | --- |
| `GET /admin/api/v1/approvals` | `approvals:read` | 审批单列表（`status` / `limit` 过滤） |
| `POST /admin/api/v1/approvals/{id}/decide` | `approvals:write` | `{"action":"approve|reject","reason":"..."}`，批准后通过 worker pool 重入执行队列 |
| `GET /admin/api/v1/cron/jobs` / `POST /admin/api/v1/cron/jobs` | `cron:read` / `cron:write` | 定时任务列表 / 创建（创建时校验 cron 表达式、时区与策略） |
| `PATCH /admin/api/v1/cron/jobs/{id}` / `DELETE /admin/api/v1/cron/jobs/{id}` | `cron:write` | 更新（启停、改表达式/prompt 等）/ 删除任务及其历史 |
| `GET /admin/api/v1/cron/jobs/{id}/runs` | `cron:read` | 最近执行历史 |
| `POST /admin/api/v1/cron/jobs/{id}/run` | `cron:write` | 立即同步执行一次并记录 `cron_job_runs` |
| `GET` / `PUT /admin/api/v1/abac/rules` | `abac:read` / `abac:write` | 读取/热更新 ABAC 策略（非法规则自动回滚） |
| `POST /admin/api/v1/abac/test` | `abac:read` | 模拟一次 ABAC 判定并返回命中规则解释 |
| `GET /admin/api/v1/tools` | `agents:read` | 查看已注册网关工具、风险等级、权限点与当前治理策略（`allow`/`approve`/`deny`）及治理器配置 |
| `GET` / `POST /admin/api/v1/kb/collections` | `kb:read` / `kb:write` | 知识库集合列表（含文档/块计数）/ 创建集合（校验名称唯一与 ACL 结构） |
| `GET` / `PATCH` / `DELETE /admin/api/v1/kb/collections/{ref}` | `kb:read` / `kb:write` | 集合详情 / 更新可见性、ACL、分块参数、启停 / 级联删除集合及全部文档块 |
| `GET /admin/api/v1/kb/collections/{ref}/documents` | `kb:read` | 集合内文档列表（分页，含状态与块数） |
| `POST /admin/api/v1/kb/ingest` | `kb:write` | 文本导入（内容哈希幂等：相同跳过、不同版本替换），入库文本过注入扫描 |
| `POST /admin/api/v1/kb/ingest/attachment` | `kb:write` | 从已处理附件导入（复用附件管线安全文档解析） |
| `POST /admin/api/v1/kb/search` | `kb:read` | 混合检索（MMR 开关、top_k、集合过滤），按调用者身份 ACL 过滤 |
| `DELETE /admin/api/v1/kb/documents/{id}` | `kb:write` | 删除单文档及其全部块 |
| `GET /admin/api/v1/kb/documents/{id}/chunks` | `kb:read` | 查看文档全部块（含标题路径与原文偏移） |

此外 `GET /sessions`、`GET /sessions/{channel}/{chat_id}`、`GET /messages`、`POST /compliance/export` 在传入非 bootstrap 调用方时会自动应用当前 ABAC 引擎进行行级过滤或 403 拒绝。详见 [高级自动化](advanced-automation.md)。
