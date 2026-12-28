# 运维运行手册（Operations Runbook）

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
