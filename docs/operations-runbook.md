# 运维运行手册（Operations Runbook）

> **适用范围**：本文档中的渠道相关章节以**飞书**为例（飞书是当前唯一深度实现的渠道）。
> 企业微信 / 钉钉 / Slack 的接入差异见 README 的「渠道能力矩阵」；未实现的能力走通用回退路径。
> 与渠道无关的部分（队列、存储、观测、备份、扩缩容）对四个渠道同样适用。

## 1. 快速部署

### 本地 / 裸机

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[postgres]"
im-gateway init --dir .
# 编辑 .env 填入真实 IMGW_FEISHU_APP_ID / IMGW_FEISHU_APP_SECRET / IMGW_MASTER_KEY / IMGW_ADMIN_TOKEN
im-gateway check
im-gateway serve
```

### Docker / Compose

```bash
export IMGW_MASTER_KEY=$(docker run --rm im-gateway:1.0.0 keygen | tail -n1)  # 或本地 im-gateway keygen
export IMGW_ADMIN_TOKEN=$(openssl rand -hex 24)
export IMGW_FEISHU_APP_ID=cli_xxx IMGW_FEISHU_APP_SECRET=xxx

docker compose up -d gateway
# 同时启动 PostgreSQL（profile=postgres）与 Prometheus/Grafana（profile=observability）：
docker compose --profile postgres --profile observability up -d
```

Dockerfile 特性：多阶段构建、内置 `ffmpeg`/`git`/`curl`/`tini`、非 root `imgw`（UID 10001）运行、`/app/data` 数据卷、`/healthz` HEALTHCHECK。

### Kubernetes（Kustomize）

```bash
# 1. 先创建命名空间与真实 Secret（secret.example.yaml 不会自动被 kustomization 引用）
kubectl apply -f deploy/k8s/namespace.yaml
kubectl -n im-gateway create secret generic im-gateway-secrets \
  --from-literal=IMGW_MASTER_KEY="$(im-gateway keygen)" \
  --from-literal=IMGW_FEISHU_APP_ID="cli_xxx" \
  --from-literal=IMGW_FEISHU_APP_SECRET="xxx" \
  --from-literal=IMGW_FEISHU_ENCRYPT_KEY="xxx" \
  --from-literal=IMGW_FEISHU_VERIFICATION_TOKEN="xxx" \
  --from-literal=IMGW_ADMIN_TOKEN="$(openssl rand -hex 24)"

# 2. 修改 deployment.yaml 镜像地址或 ingress.yaml 域名后渲染/部署
kubectl apply -k deploy/k8s/
```

> **多副本注意**：默认配置使用本地 SQLite（`RWO` PVC + 单副本滚动更新 `maxSurge: 0`）。若启用 HPA 多副本或需要多 Pod 并发消费队列，请改用 PostgreSQL 后端（`IMGW_STORAGE_BACKEND=postgres`、`IMGW_POSTGRES_DSN`）与共享对象存储。PostgreSQL 模式下队列通过 `PGQueueRepository` 的 `SELECT ... FOR UPDATE SKIP LOCKED` 在多副本间安全领取任务；全部平台能力（类型化仓储、HITL 审批、Cron 定时调度、RBAC/ABAC、合规导出擦除、审计哈希链）均已启用，跨副本共享同一数据库状态。多副本部署建议将 Cron/审批等后台扫描任务保持短 tick（`IMGW_CRON_TICK_SECONDS`），`cron_jobs.next_run_at` 先推进再派发避免同一周期重复触发。

## 2. 健康检查与就绪探针

| 路径 | 语义 |
| --- | --- |
| `/healthz`、`/health/live` | Liveness：进程存活即返回 200 |
| `/readyz`、`/health/ready`、`/health` | Readiness：critical 探针（SQLite 读写、队列）失败返回 **503**；非 critical 探针失败返回 **200 + `status: degraded`** |

探针内置 `sqlite_probe`、`queue_probe`、`disk_probe`、`agents_probe`、`memory_probe`，带超时保护，单个慢探针不会拖垮整个就绪检查。

## 3. 常见故障处置 SOP

### 3.1 飞书收不到回复 / 验签失败

1. 确认反向代理未篡改请求体（验签对原始字节做 HMAC-SHA256），header 大小写不敏感（客户端已统一转小写处理）。
2. 检查服务器时钟与飞书时间戳偏差是否超过 `webhook_tolerance_seconds`（默认 300s），同步 NTP。
3. 确认飞书后台订阅的是消息接收事件且应用已发布、机器人已拉进群。
4. 查看 `/admin/api/v1/dlq` 或执行 `im-gateway dlq list --db data/im_gateway.db` 是否有大量死信。

### 3.2 模型后端不可用（子进程超时/退出码非 0）

1. 在管理后台「模型与测试台」或 CLI 直接探活：
   ```bash
   im-gateway test-agent "ping" --profile claude-code --timeout 60
   ```
2. 临时热切换主模型与降级链（立即生效并持久化）：
   ```bash
   curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     -d '{"profile": "gemini-cli"}' http://127.0.0.1:8000/admin/api/v1/agents/switch
   curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     -d '{"chain": ["codex", "custom-stdio"]}' http://127.0.0.1:8000/admin/api/v1/agents/fallback-chain
   ```
   请求体字段：`agents/switch` 使用 `{"profile": "<name>"}`，`agents/fallback-chain` 使用 `{"chain": ["<p1>", "<p2>"]}`（完整 DTO 定义见 `schemas.py` 或 `/docs`）。
3. 后端恢复后把 `default_profile` 切回原主模型；熔断器在 `reset_timeout`（默认 60s）后自动半开恢复。

### 3.3 队列积压或 worker 卡死

1. 查看 `/admin/api/v1/overview` 中队列 `pending`/`processing` 数量及 worker 是否处于 `paused` 状态。
2. 若之前执行过暂停，调用 `POST /admin/api/v1/queue/resume`（暂停标记跨重启持久化在 `admin_runtime_state.json`）。
3. 积压严重时可临时水平扩容 `worker_count`（`IMGW_WORKER_COUNT`）或开更多 Pod（需 PG 队列）。
4. 若模型服务抖动恢复后出现大量死信，先 dry-run 确认再重投：
   ```bash
   im-gateway dlq retry --all --dry-run --db data/im_gateway.db
   im-gateway dlq retry --all --db data/im_gateway.db
   ```
5. 清理已完成历史队列项或调整保留策略，避免磁盘膨胀。

### 3.4 进程崩溃后消息重复或卡在 processing

- worker 租约默认 120s（`lease_seconds`），崩溃实例持有的 `processing` 记录会在租约到期后被 `recover_expired_leases()` 自动收回为 `pending`。
- 入队有 `event_id` 唯一去重表（`processed_events`，默认 24h TTL），飞书重复推送同一事件返回 `"duplicate"`，不会重复执行。

## 4. 备份与密钥管理

### 数据备份

```bash
# SQLite 在线备份（WAL 下推荐 .backup，不要直接 cp db 文件）
sqlite3 data/im_gateway.db ".backup '/backup/im_gateway-$(date +%Y%m%d).db'"
# 会话与审计导出
im-gateway sessions export --out /backup/sessions.json --db data/im_gateway.db
im-gateway audit export --out /backup/audit.jsonl --limit 1000 --db data/im_gateway.db
```

### 密钥轮换

- `IMGW_MASTER_KEY`（`SecretCipher`）：对称主密钥，更换前先用 `secrets decrypt` 导出旧密文或用新密钥重加密：
  ```bash
  im-gateway secrets decrypt "<token>" --master-key "$OLD_KEY" --context cli | xargs -0 -I{} im-gateway secrets encrypt "{}" --master-key "$NEW_KEY" --context cli
  ```
- 信封密钥环（`EnvelopeCipher` + `FileKeyProvider`）支持**无停机 DEK 重封装**：
  ```bash
  im-gateway keyring init --file data/keyring.json
  im-gateway keyring rotate --file data/keyring.json
  im-gateway keyring rewrap --keyring data/keyring.json --file tokens.txt > tokens_new.txt
  ```
  旧 KEK 版本仍保留在 keyring 中用于解封旧 DEK，因此旧数据解密不中断。

## 5. 告警响应

默认内置 5 条告警规则（`default_alert_rules()`），支持 `for_seconds` 持续期判定和 `cooldown_seconds` 冷却抑制，触发与恢复（FIRING → RESOLVED）均可通过 webhook（generic / 飞书 / 钉钉格式）推送。配置 `IMGW_ALERT_WEBHOOK_URL` 与 `IMGW_ALERT_WEBHOOK_KIND` 即可启用外部通知。

Prometheus 告警规则位于 `deploy/prometheus/alerts.yml`（实例宕机、死信增长、队列积压、P95 处理延迟超阈）。

## 6. 附件与文档理解排障

- **用户反馈“发了 PDF/文件但 AI 看不到内容”**：先 `im-gateway attachments list --chat-id <oc_xxx>` 或 Admin API `GET /admin/api/v1/attachments?chat_id=...` 查看该附件 `status` 与 `error`。
  - `status=error` 且错误含权限/230100（`file_key` 无效或过期）：确认飞书应用已开通 `im:resource`（获取消息中的资源文件）权限且 `file_key` 未过期；飞书图片必须走 `type=image`（网关已按消息类型自动传参）。
  - `status=blocked`：附件正文命中提示词注入拦截规则（`security.attachment_threat_blocked` 指标与审计链均有记录）。正文和本地路径都不会下发给模型，属于预期安全行为，切勿简单放宽拦截。
  - 扫描件 PDF：无文本层时网关会如实告知模型该 PDF 为扫描页，建议用户截图关键页以图片消息发送（模型可读本地图片路径；配置 `IMGW_VISION_CAPTION_ENABLED=true` 后也会附带文字描述）。
  - 密码保护的 Office/PDF：返回明确的中文提示要求用户解密后再发，不会以乱码内容污染上下文。
- **磁盘配额与清理**：媒体 blob 存于 `data/media`（内容寻址去重），达到 `IMGW_ATTACHMENT_STORAGE_QUOTA_MB` 时会自动清理过期文件；也可手动清理较久未访问的文件而无需停服。合规主体擦除（`erase_subject`）会在删除附件元数据后同步删除不再被其他记录引用的原始 blob 与提取文本 sidecar。
- **多副本文件预览**：模型读取附件发生在领取任务的 worker Pod 本地，天然一致；若 Admin API 跨 Pod 预览看不到 `extracted_text_preview`，为 `data/media` 挂载 RWX 共享卷即可。详见 `docs/attachments-and-documents.md`。

## 7. 工具调用与工具级审批排障

- **开启 `IMGW_ENABLE_AGENT_TOOLS=true` 后模型从不调用工具**：先用 `im-gateway tools list` 确认工具目录与策略；若后端本身具备强文件/命令能力且习惯输出纯文本，可在 `IMGW_TOOL_REQUIRE_APPROVAL` 或 `agent_profiles` 检查 prompt 兼容性。用 `GET /admin/api/v1/tools` 核对运行中实际注册的工具（`memory_search` 需要记忆仓储；`create_reminder` 需要提醒仓储；`http_fetch` 需要配置 `IMGW_TOOL_ALLOWED_HTTP_HOSTS`）。
- **工具调用返回“需要人工审批，但未配置审批服务”**：仅出现在绕开 `build_app` 手工组装 `ToolGovernor` 而未注入 `approval_handler` 的场景；标准网关装配始终已接线 `ApprovalService`。
- **审批通过后工具没有重复执行（符合预期）**：审批重放 envelope 的 HMAC 令牌只能被 `consume_once` 消费一次。重放执行日志可在审计链查 `agent.preapproved_tools_executed` 与 `agent.tool_approval_pending`；重复重放同一 envelope 会被投递“审批单已被消费”提示，不会再创建第二条提醒。
- **工具结果返回“触发安全策略（疑似间接提示词注入）已拦截”**：`status=filtered`，说明工具抓取的网页/外部文本命中了指令覆盖/外泄/越狱特征（分数线 `IMGW_TOOL_OUTPUT_BLOCK_SCORE`，默认 2.5，比用户入站消息更严格）。可审计链事件 `security.tool.output_filtered` 查看工具名与命中信号，不建议对不可信网页源放宽该阈值。
- **用户工具权限被拒（`status=denied`）**：检查 `IMGW_TOOL_GRANTED_PERMISSIONS` 是否遗漏对应权限点（支持 `tool:*` 通配），以及模型是否尝试在无用户身份上下文（如 cron 无人会话）中调用 `memory_search`。

## 8. 知识库与检索排障

- **检索结果不相关或漏召回**：知识库检索使用 CJK bigram + 非停用字单字混合词项（单字查询如「熵」也可命中）；若为 HTTP 嵌入模式，检查 `IMGW_KB_EMBEDDING_BASE_URL/_API_KEY`，嵌入调用失败会自动降级本地哈希嵌入并告警（新旧向量不可混用，重新入库即可）。用 `POST /admin/api/v1/kb/search` 观察 `score/cosine/bm25` 三项分量定位是词项层还是向量层问题。
- **搜索明明有内容却返回 0 条**：先确认调用者身份可见性——`private` 集合仅 owner/Admin 可见，`scoped` 集合需 ACL `chat_ids/sender_ids/roles` 命中；再确认文档状态为 `ready`（解析/分块失败会停在 `failed`，`GET .../documents` 可见）。Agent 工具 `kb_search` 按当前消息发送者过滤，cron 等无用户身份场景只可见 `public` 集合。
- **重导同一文档块数翻倍**：属正常版本替换前旧块清理时序问题或内容有改动（内容哈希不同触发 `updated` 动作）；如需彻底重建，删除文档后重导。相同内容哈希重复导入会跳过（`action=skipped`）不产生重复块。
- **`/kb add` 命令无响应**：正文需在下一条消息中发送（含多段/代码块均可）；集合不存在时命令会直接提示；写权限不足（非 owner/Admin 且不在 `editors` ACL）返回 403。
- **自动召回改变回答风格/长度**：`IMGW_KB_AUTO_RECALL=true` 会注入带引用编号的知识块（预算 `IMGW_KB_MAX_CONTEXT_CHARS`，默认 4500 字符），并附加来源页脚；回答中无效 `[S*]` 引用会被自动清洗。不需要溯源页脚时关掉该开关或只保留 `kb_search` 工具模式。
