# 系统架构（im-gateway 1.0）

## 1. 设计目标与边界

im-gateway 是一个自包含的多渠道 IM → AI Agent 网关。它不绑定某一家大模型 SDK，也不依赖任何特定的 LLM 服务：所有 AI 后端都通过**声明式 headless CLI profile** 接入（Claude Code、Codex、Gemini CLI、OpenCode、Aider 或任意自定义可执行文件）。原 iFlow 后端仅保留为 `deprecated` 标记的兼容 profile。

核心设计约束：

1. **至少一次投递 + 幂等入队**：webhook 事件先持久化到 SQLite/PostgreSQL 队列，由 worker 租约领取执行；进程崩溃后通过租约过期恢复（`recover_expired_leases`）保证不丢消息。
2. **同会话串行**：队列 `per_chat_serial=True` 且 worker 维护会话级 `asyncio.Lock`，保证同一个 `chat_id` 的多轮上下文不乱序。
3. **会话跨后端可续接**：`AgentRuntime` 为每个会话维护 `session_id`，切换后端时写入降级链上下文摘要（`context_for_new_backend`）。
4. **安全默认**：webhook 验签与时间窗防重放、出站脱敏、不可变哈希链审计、RBAC 最小权限、插件沙箱与声明式权限清单。

## 2. 分层架构

```
飞书 / 企微 / 钉钉 / Slack
        │ HTTPS webhook
        ▼
┌──────────────────────────── FastAPI (app.py) ────────────────────────────┐
│  签名校验/解密 → 归一化 EventEnvelope → 规则(RuleEngine) → 限流/策略/威胁  │
│                                   │                                      │
│                                   ▼                                      │
│                     QueueRepository.enqueue (去重)                       │
│                                   │                                      │
│                                   ▼                                      │
│              PersistentWorkerPool (N workers, per-chat serial)          │
│                    │                            │                        │
│                    ▼                            ▼                        │
│              PluginLoader (命令/拦截)      AgentRuntime (prompt 组装)     │
│                    │                     · 长期记忆 MemoryManager (BM25+向量)│
│                    │                     · 历史会话与 token 预算          │
│                    │                     · Slash 命令与 FSM               │
│                    ▼                            │                        │
│              直接回复                     MultiAgentOrchestrator          │
│                                         (default_profile + fallback_chain)│
│                                                │                         │
│                                                ▼                         │
│                                  HeadlessAgentProvider (asyncio 子进程)   │
│                                                │                         │
│                                                ▼                         │
│                         出站脱敏(Redactor/Threat) → 分段(chunking) → 适配器 send│
│                                                                          │
│  管理面：/admin（SPA）+ /admin/api/v1/*（HMAC Token + RBAC + 审计链）      │
│  观测面：/healthz /readyz /metrics/prometheus /metrics OTLP Tracer       │
└──────────────────────────────────────────────────────────────────────────┘
```

## 3. 关键模块职责

| 包 | 关键模块 | 职责 |
| --- | --- | --- |
| `app.py` | `build_app` / `GatewayContainer` | 组装全部组件、lifespan 启停、挂载 webhook 与健康/指标路由 |
| `agent/` | `profiles.py`, `provider.py`, `orchestrator.py`, `runtime.py`, `memory.py`, `tokenizer.py`, `tools.py`, `tool_governance.py`, `context.py` | Profile 注册表、子进程驱动、降级链与熔断、运行时记忆/预算/FSM、BM25+哈希向量召回、网关级工具协议与权限/风险/HITL 审批/去重/输出防注入治理、token 精确预算与滚动压缩 |
| `kb/` | `chunking.py`, `embeddings.py`, `repository.py`, `retrieval.py`, `service.py` | 结构感知分块（原文偏移不变量）、哈希/HTTP 嵌入、双后端知识仓储与 ACL 可见性过滤、BM25+向量 RRF 混合检索与引用溯源、知识库高层服务 |
| `gateway/` | `worker.py`, `rules.py`, `ratelimit.py`, `replay.py`, `circuit.py`, `ingress.py`, `scheduler.py` | 持久队列 worker、路由规则、令牌桶限流、死信/归档重放、熔断器、提醒调度 |
| `im/` | `feishu/`, `wecom/`, `dingtalk/`, `slack/` | 各平台签名/加解密/消息解析/回复投递与分段 |
| `media/` | `attachments.py`, `documents.py`, `storage.py`, `pipeline.py`, `image.py`, `transcode.py`, `asr.py`, `tts.py` | 附件发现与跨端下载（SSRF 防护）、OOXML/PDF/文本/HTML/CSV 安全解析、CAS 媒体配额与 TTL、图片缩放、语音转写与合成 |
| `storage/` | `sqlite.py`, `migrations.py`, `repositories.py`, `attachments.py`, `query.py`, `postgres.py`, `dialect.py` | WAL + 连接池、v1→v6 迁移（含知识库 4 表）、双后端类型化仓储（含附件元数据）、参数化安全 SQL 构造器、PG 方言桥与 `SKIP LOCKED` 队列 |
| `plugins/` | `loader.py`, `hooks.py`, `sandbox.py`, `market.py`, `permissions.py`, `builtin_catalog.py` | 插件加载、9 种 Hook 总线、进程内受限 builtins 沙箱与子进程沙箱、版本化安装/回滚、8 个内置插件 |
| `security/` | `rbac.py`, `policy.py`, `pii.py`, `compliance.py`, `threat.py`, `integrity.py` | RBAC、访问策略、PII 校验检测、合规导出/擦除/保留、提示注入与密钥扫描、哈希链与 HMAC 令牌 |
| `observability/` | `metrics.py`, `prom.py`, `otel.py`, `health.py`, `alerts.py`, `tracing.py` | Counter/Histogram/Timer/Gauge、Prometheus 导出、W3C traceparent + OTLP 导出、健康探针、告警引擎与运维报告 |
| `admin/` | `auth.py`, `service.py`, `api.py`, `ui.py` | 令牌签发与防爆破锁定、RBAC Guard、约 80 个管理方法、70+ REST 路由、零 CDN 单页运维控制台 |
| `testing/` | `contract.py`, `loadgen.py`, `chaos.py`, `benchmark.py` | 可复用适配器/profile 契约套件、异步压测器、确定性混沌注入与真实队列恢复场景、微基准 |

## 4. 持久化队列状态机

```
enqueue (INSERT event_queue status='pending')
   │
   ▼
claim (BEGIN IMMEDIATE, status='processing', lease_until=now+lease_seconds)
   ├── 处理成功 ──► ack (DELETE/状态完成) + archive_repo 记录入站归档
   ├── 可重试失败 (attempts < max_attempts) ──► release_to_pending (指数退避 next_run_at)
   └── 达到 max_attempts ──► move_to_dlq (写入 dead_letters 并从 event_queue 删除)
                                  │
                                  └── ReplayService.replay_dlq ──► 重新入队 (record_dedup=False)

进程崩溃：lease_until < now 的 processing 行由 recover_expired_leases() 重置为 pending。
```

## 5. 存储后端说明

- **SQLite（默认）**：单文件 WAL 模式、连接池、`BEGIN IMMEDIATE` 事务；`storage/repositories.py` 中全部 typed 子仓储（会话、归档、用量、记忆、提醒、RBAC、插件状态、合规、审计链）开箱即用且事务一致。
- **PostgreSQL（可选，全平台能力双后端等价）**：`storage/postgres.py` 提供 `PostgresRepository`（psycopg v3、`dict_row`）与 `PGQueueRepository`（`FOR UPDATE SKIP LOCKED` 多实例并发领取）。当 `IMGW_STORAGE_BACKEND=postgres` 时，typed 仓储、HITL 审批、Cron 调度、RBAC、ABAC、合规导出/擦除、审计链哈希校验、队列健康探针与后台调度器**全部启用**，不再退化为受限模式。
  - **方言桥 `storage/dialect.py`**：typed 仓储与合规 SQL 统一以 SQLite 方言编写，经 `translate_pg_sql` 自动翻译为 psycopg 3 `pyformat`：
    - `?` → `%s`（跳过单双引号字符串与 `--`/`/* */` 注释，字面量 `%` 转义为 `%%`；已含 `%s` 的原生 PG SQL 原样透传）；
    - `BEGIN IMMEDIATE` → `SELECT pg_advisory_xact_lock(1298025543)`（事务级咨询锁，保留单写者读-改-写串行语义，随外层 `connection()` 提交/回滚自动释放，无需维护锁表）；
    - `INSERT OR IGNORE` → `INSERT ... ON CONFLICT DO NOTHING`；`INSERT OR REPLACE` 依据静态主键表 `TABLE_PK_COLUMNS` 生成 `ON CONFLICT (<pks>) DO UPDATE SET col=EXCLUDED.col`；
    - `instr(` → `strpos(`；内层 `COMMIT`/`ROLLBACK`/PRAGMA 映射为 no-op（事务边界统一由连接上下文管理）。
  - **行与游标兼容**：`PGRow` 继承 `dict` 同时支持列名与整数/切片索引（兼容 `.fetchone()[0]` 计数写法）；`lastrowid` 通过同会话 `SELECT lastval()` 回退获取；临时游标析构自动关闭防泄漏；`ROUND(CAST(SUM(cost_usd) AS NUMERIC), 6)` 等数值写法在两种后端语义一致。
  - **队列与重放一致性**：`PGQueueRepository.move_to_dlq` 与 SQLite 实现一致地 `DELETE` 原队列行、仅写入 `dead_letters`，避免重放（`ReplayService.replay_dlq` 沿用原 `event_id`）时因 `ON CONFLICT (event_id) DO NOTHING` 静默丢消息；`ArchiveRepository.record` 按 `rowcount == 1` 返回真实归档去重结果。
  - **CI 集成门禁**：`.github/workflows/ci.yml` 的 `postgres-integration` job 启动 `postgres:16-alpine` service，执行 `tests/test_postgres_dual_backend.py`、`tests/test_attachments_documents.py` 与 `tests/test_tool_governance.py`（校验 25 张表与 SQLite v5 的表/列/主键零漂移、多线程审计链并发追加、审批 CAS 并发唯一成功、DLQ 重放、合规擦除事务回滚、附件 PG `ILIKE` 检索与文件级擦除、PG 下工具审批令牌单次消费与提醒副作用、全链路 webhook→PG 队列→Agent→审批→Cron e2e）。本地复现：
    `IMGW_TEST_PG_DSN=postgresql://... PYTHONPATH=src pytest tests/test_postgres_dual_backend.py`（未设置 `IMGW_TEST_PG_DSN` 时自动 skip）。

## 6. 扩展点

- **新模型后端**：在 `agent_profiles.yaml` 声明一份 `AgentProfile` 即可，无需改代码；见 `docs/headless-profiles.md`。
- **新 IM 渠道**：实现 `ChannelAdapter` 契约（`verify_and_parse` / `send`），并用 `im_gateway.testing.contract` 验证。
- **插件**：继承 `PluginBase` 或在 `hooks` 中声明 Hook（`PluginLoader` 自动注册到 `HookBus` 并在禁用/重载时解绑）；通过 `PluginPackageManager` 进行版本化安装与回滚。

## 7. 平台自动化与安全子系统（迁移版本 v4）

在核心消息管道之外，网关还包含四个深度集成子系统（详见 [advanced-automation.md](advanced-automation.md)）：

- **流式执行链路**：`HeadlessAgentProvider.stream`（增量 UTF-8 / JSONL 差分 / 进程组回收）→ `MultiAgentOrchestrator.complete_streaming`（仅未产出首字符前允许降级）→ `AgentRuntime.handle(stream_delta_cb=...)`（支持 `prompt_hook` 改写 prompt）→ 飞书 `StreamingCardSession`（句界分段 + 节流原地更新卡片 + 失败纯文本回退）。`BackgroundScheduler` 统一驱动提醒、cron 触发、审批过期与数据保留清理。
- **人机审批闭环**：`security/approval.py`（`approval_requests` 表）在主链路策略检查后拦截高危命令，三路审批共用 CAS 状态机，HMAC 单次令牌重入持久队列。
- **Cron 调度**：`gateway/cron.py`（`cron_jobs` / `cron_job_runs` 表）支持 5/6 字段、时区/DST、Vixie DOM/DOW 并集、misfire 与 overlap 策略及连续失败自动禁用。
- **ABAC 数据权限**：`security/abac.py` 与 RBAC 叠加，在 `AdminService` 层对会话、消息和合规导出做行级过滤与 403 拦截（bootstrap 豁免）。
