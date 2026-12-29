# IM Agent Gateway（多后端 Headless Agent 网关）

> **iFlow 已下线，本项目已完成平台级重写**：AI 引擎抽象为**可插拔的声明式 headless CLI profile**，开箱支持 Claude Code、Codex、Gemini CLI、OpenCode、Aider 以及任意自定义命令行程序，新增模型后端只需一份 YAML，零代码改动。当前版本 **1.0.0**。

## 核心能力一览

- **多后端可插拔与降级链**：支持 `stdin` / `arg` / `file` 三种 prompt 输入模式，`text` / `json` / `jsonl` 三种输出解析格式，`{session}` 会话续接；`MultiAgentOrchestrator` 支持运行时热切换默认模型、降级链和熔断恢复。
- **全渠道接入**：飞书原生（签名/加解密/消息卡片/代码围栏安全分段）、企业微信（AES-CBC + SHA1 + XXE 防护）、钉钉（加签 webhook）、Slack（v0 签名防篡改）。各渠道的能力深度不同，详见下方[渠道能力矩阵](#渠道能力矩阵)。
- **生产级持久队列与完整双后端**：默认 SQLite WAL 队列；可选 PostgreSQL 16 完整双后端（`FOR UPDATE SKIP LOCKED` 多副本并发领取 + 方言桥翻译全部 typed SQL，审批/Cron/RBAC/ABAC/合规/审计链在 PG 下全部可用，CI 真实 Postgres 16 集成测试门禁）。支持租约领取与同会话串行、崩溃租约回收、指数退避重试、死信队列（DLQ）与 dry-run/批量重放。
- **完整运维管理面**：`/admin` 内置零 CDN 依赖单页控制台（14 个视图，含附件与文档、审批中心、定时任务）+ `/admin/api/v1` 70+ REST 接口，支持 HMAC 令牌签发、防爆破 IP 锁定、RBAC 角色继承与细粒度权限点、配置快照 diff/回滚。
- **安全与数据合规**：不可篡改哈希链审计（含 HMAC 检查点）、访问策略引擎（CIDR/时段/正则/斜杠命令/长度）、带 MOD 11-2 与 Luhn 校验的 PII 检测、提示词注入检测与出站密钥扫描、主体数据导出/假名化擦除与 TTL 保留策略。
- **插件与扩展**：8 个内置插件、受限 `builtins` 进程内沙箱与子进程沙箱、9 种生命周期 Hook 总线（进程内与**子进程 HookBus IPC 桥**双模式一致支持，含优先级交错、超时进程回收、连续错误熔断），配置热更新实时下发（`ctx.config` + `on_config_update`）、版本化安装/回滚。
- **可观测性**：Prometheus 指标导出、W3C `traceparent` + OTLP/HTTP trace 导出与瀑布图、分级健康探针（live/ready）、内置告警引擎与运维报告。
- **工程化验证工具链**：多渠道与 profile 契约测试套件、支持 RPS 限速的异步压测器、确定性混沌注入与真实队列恢复场景、微基准套件。
- **流式输出与渐进卡片（飞书）**：`provider.stream` 增量 UTF-8 解码与 JSONL delta/快照差分，进程组超时回收；`complete_streaming` 未产出首字符前才降级防重复拼接；飞书卡片节流原地更新并自动回退纯文本分段。其他渠道为纯文本分段回退。
- **人机审批闭环（HITL）**：高危命令正则拦截 → 飞书审批卡片按钮（其他渠道走 `/approve` 斜杠命令）/ `/approve` 斜杠 / Admin API 三路决策（CAS 防并发重批 + 审批人白名单）→ HMAC 签名绑定会话的单次消费令牌重入队列，恰好执行一次。
- **Cron 持久化调度与数据级 ABAC**：支持时区/DST、5/6 字段、英文别名与 Vixie 日/周并集语义的 cron 解析；misfire/overlap 策略、运行历史与连续失败自动停用；ABAC 递归条件树、`value_from` 属主比对、CIDR 与跨夜时段窗口接入会话/消息/合规接口。
- **多模态附件与文档理解管线**：飞书文件/图片/富文本内嵌图片与文件、Slack 文件自动下载与 CAS 存储；安全解析 DOCX（标题/列表/表格）、XLSX（多工作表/共享字符串/公式/稀疏列）、PPTX（页序排序）、PDF（`pypdf` 主引擎 + ASCII85/Flate 纯 Python 兜底）、GB18030/BOM 文本、HTML/CSV/JSON/代码；防 zip 炸弹/XXE/路径穿越/加密文件/SSRF；附件正文提示词注入拦截时正文与本地路径双重隔离；自动向具备读文件能力的 headless CLI 下发本地图片/提取文本路径，并可选接入视觉模型描述。
- **企业知识库与混合检索 RAG**：命名空间化集合 + ACL（private/public/scoped + chat/用户/角色）严格隔离；结构感知分块保证 `text[start:end] == chunk.text` 原文偏移不变量；BM25 + 向量 RRF 混合检索 + MMR 去冗余（CJK bigram+单字混合词项，本地哈希嵌入零依赖、可切换 OpenAI 兼容 HTTP 嵌入）；`kb_search` 工具走治理器按调用者身份过滤、可选自动知识召回与 `[S*]` 引用溯源（无效引用自动清洗防幻觉）；入库文本过注入扫描；`/kb` 斜杠命令与 Admin API/CLI 全套管理。
- **Agent 工具治理与工具级 HITL**：全后端通用的 JSON 工具协议 + 权限白名单/自定义权限检查、三级风险策略（`allow`/`approve`/`deny`，无审批通道 fail-closed）、同轮参数指纹幂等去重与每轮调用预算、跨用户记忆检索身份隔离；高风险工具暂停当轮并经审批单 + HMAC 单次令牌重放**确定性恰好执行一次**（绑定参数指纹防篡改）；工具输出防间接提示词注入（收紧分数线拦截 + `<tool_output untrusted>` 标签转义隔离）；上下文摘要按真实 token 二分截断、历史超长消息跳过不饿死旧小消息、滚动压缩按 user 边界对齐并带迟滞。

## 架构图

```
飞书 / 企微 / 钉钉 / Slack
          │ webhook (验签/解密)
          ▼
  Ingress：限流 → 访问策略 PolicyEngine → 威胁检测 ThreatDetector → 规则路由 RuleEngine
          │
          ▼
  持久化队列 QueueRepository (event_id 幂等去重, 租约领取, per-chat 串行)
          │
          ▼
  PersistentWorkerPool ──► 插件拦截/Hook ──► AgentRuntime（记忆 BM25+向量召回 / token 预算 / 会话 FSM）
                                               │
                                               ▼
                                     MultiAgentOrchestrator（主后端 + 降级链 + 熔断）
                                               │  asyncio 子进程 (stdin/arg/file)
                                               ▼
                           出站脱敏（Redactor / PII / 密钥扫描）→ 分段 → ChannelAdapter.send

  运维面：/admin (SPA) + /admin/api/v1/*   |   观测面：/healthz /readyz /metrics/prometheus OTLP
```

更多细节见 [docs/architecture.md](docs/architecture.md)。

## 渠道能力矩阵

四个渠道共用同一套 Ingress / 队列 / Agent 编排 / 管理面，差异只在下图的接入与出站层。**飞书是当前唯一深度实现的渠道**，其余三家为互操作级支持：

| 能力 | 飞书 | 企业微信 | 钉钉 | Slack |
| --- | :---: | :---: | :---: | :---: |
| 回调验签 / 解密 | ✅ 签名 + 加解密 | ✅ AES-CBC + SHA1 | ✅ 加签 | ✅ v0 签名 |
| 文本收发 | ✅ | ✅ | ✅ | ✅ |
| Markdown / 卡片发送 | ✅ 消息卡片 | ✅ 文本卡片 | ✅ ActionCard | ✅ Block Kit |
| 卡片**原地更新**（流式渐进） | ✅ | — | — | ✅ |
| 文件 / 图片**上传** | ✅ | — | — | — |
| 文件 / 图片**下载**（入 CAS） | ✅ | — | — | ✅ |
| 表情回应 / 消息撤回 / 置顶 | ✅ | — | — | 部分（仅回应） |
| 富文本内嵌图片解析 | ✅ | — | — | — |
| 审批卡片按钮（HITL） | ✅ | — | — | — |

「—」表示该渠道适配器未实现，走通用回退路径：审批改用 `/approve` 斜杠命令或 Admin API，长回复退化为纯文本分段，附件需由用户另行提供路径。若你需要某个渠道补齐上述能力，`ChannelAdapter` 的接口是稳定的，可参照 `src/im_gateway/im/feishu/` 实现。

## 5 分钟快速开始（零外部模型依赖）

用内置 `custom-stdio`（即 `cat`）作为冒烟模型后端，不需要任何真实大模型账号即可跑通端到端链路：

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,postgres]"

im-gateway init --dir . --feishu-app-id cli_your_app_id --feishu-app-secret your_secret
# init 默认已把 IMGW_AGENT_PROVIDER 设为 custom-stdio，开箱可回显测试
im-gateway check
im-gateway serve
```

> 上面以飞书为例。其他渠道改配对应的环境变量即可（企业微信 / 钉钉 / Slack 的回调都走 `POST /webhooks/{channel_name}`），各自的验签密钥字段见 [docs/operations-runbook.md](docs/operations-runbook.md)。

打开浏览器访问 `http://127.0.0.1:8000/admin`，输入 `.env` 中的 `IMGW_ADMIN_TOKEN` 即可进入运维控制台。

### 切换到真实 Agent 后端

确保宿主机已安装对应 CLI 并完成认证登录（例如 `claude`、`codex` 或 `gemini`）：

```bash
export IMGW_AGENT_PROVIDER=claude-code
export IMGW_AGENT_FALLBACK_CHAIN='["codex","gemini-cli","custom-stdio"]'
im-gateway test-agent "你好，介绍一下你自己" --profile claude-code
im-gateway serve
```

自定义后端请编写 `agent_profiles.yaml` 并设置 `IMGW_AGENT_PROFILES_FILE` 指向它，详见 [docs/headless-profiles.md](docs/headless-profiles.md)。

## Docker 与 Kubernetes 部署

```bash
# Docker Compose（SQLite 默认栈）
export IMGW_MASTER_KEY=$(python -c "from im_gateway.config.secrets import generate_master_key; print(generate_master_key())")
export IMGW_ADMIN_TOKEN=$(openssl rand -hex 24)
docker compose up -d --build gateway

# 加上 PostgreSQL 与 Prometheus + Grafana 观测栈：
docker compose --profile postgres --profile observability up -d

# Kubernetes（Kustomize）
kubectl apply -f deploy/k8s/namespace.yaml
kubectl -n im-gateway create secret generic im-gateway-secrets --from-env-file=.env
kubectl apply -k deploy/k8s/
```

生产部署细节、多副本注意事项与故障 SOP 见 [docs/operations-runbook.md](docs/operations-runbook.md)。

## CLI 命令速查

| 命令 | 说明 |
| --- | --- |
| `im-gateway serve [--host --port]` | 启动 FastAPI 网关 |
| `im-gateway init --dir .` | 初始化 `.env`（0600）、示例 profiles/policy/routing 配置 |
| `im-gateway check` / `profiles --details` / `keygen` | 校验配置 / 查看 profile / 生成主密钥 |
| `im-gateway test-agent "prompt" --profile ... --fallback ...` | 终端直连测试模型后端与降级链 |
| `im-gateway keyring init/rotate/rewrap/status` | 信封密钥环初始化、KEK 轮换与 DEK 重封装 |
| `im-gateway secrets encrypt/decrypt` | 用 `IMGW_MASTER_KEY` 加解密字符串 |
| `im-gateway audit verify/export/checkpoint` | 审计链完整性校验、导出、HMAC 检查点签名 |
| `im-gateway dlq list/retry/purge` | 死信查询、重投（支持 `--dry-run`）与清理 |
| `im-gateway sessions list/export` | 会话列表与归档消息导出 |
| `im-gateway plugins list/builtins/install-builtins/install/rollback` | 插件安装与版本回滚 |
| `im-gateway rules validate` / `policy validate` / `policy test` | 路由规则与访问策略离线校验 |
| `im-gateway compliance export/erase/retention-run` | 主体数据导出、擦除（需 `--confirm`）与保留清理 |
| `im-gateway threat scan "text"` | 提示注入与出站密钥扫描 |
| `im-gateway approvals list/approve/reject` | 本地审批单查询与决策（批准可选自动重入队） |
| `im-gateway cron add/list/update/remove` | 本地定时任务增删查与启停/表达式修改 |
| `im-gateway contract-test` / `chaos-test` / `benchmark` / `loadtest` | 契约测试、队列混沌恢复测试、微基准与 HTTP 压测 |

## HTTP 路由概览

| 路径 | 说明 |
| --- | --- |
| `GET /` / `GET /profiles` | 网关基本信息与可用模型 profile |
| `POST /webhook` | 飞书事件回调（支持 url_verification challenge） |
| `POST /webhooks/{channel_name}` | 企微 / 钉钉 / Slack 等渠道回调入口（与「渠道能力矩阵」一节对应） |
| `GET /healthz`、`GET /readyz` | 存活探针与分级就绪探针 |
| `GET /metrics` / `GET /metrics/prometheus` | JSON 指标快照与 Prometheus 文本格式指标 |
| `GET /admin`、`/admin/api/v1/*` | 管理控制台与 REST API（Bearer Token + RBAC） |

## 测试与工程指标

```bash
# 运行全量测试（含 70% 覆盖率门禁）
PYTHONPATH=src python -m pytest -p no:pylama --cov=src/im_gateway --cov-fail-under=70

# 可选：对真实 PostgreSQL 16 跑双后端集成测试（未设置该变量时自动 skip）
IMGW_TEST_PG_DSN="postgresql://imgw:imgw_test_pw@127.0.0.1:5432/imgw_test" \
  PYTHONPATH=src python -m pytest -p no:pylama tests/test_postgres_dual_backend.py

# 或者使用 Makefile
make test-cov
make contract
make chaos
make bench
```

仓库 CI（`.github/workflows/ci.yml`）在 Python 3.11 / 3.12 双矩阵上执行 Ruff、契约测试与带覆盖率门禁的 pytest，并由独立的 `postgres-integration` job 启动 `postgres:16-alpine` 服务运行 PostgreSQL 双后端集成测试，全部通过后再执行 Docker 镜像构建冒烟。

## 文档导航

- [架构设计](docs/architecture.md)
- [Headless Agent Profile 开发指南](docs/headless-profiles.md)
- [插件开发与发布](docs/plugin-development.md)
- [管理后台与 Admin API](docs/admin-api.md)
- [运维运行手册](docs/operations-runbook.md)
- [从旧 iFlow 项目迁移](docs/migration-from-iflow.md)
- [安全与数据合规](docs/security-compliance.md)
- [可观测性指南](docs/observability.md)
- [高级自动化：流式卡片、人机审批、Cron 与 ABAC](docs/advanced-automation.md)
- [附件与多模态文档理解](docs/attachments-and-documents.md)
- [企业知识库与混合检索 RAG](docs/knowledge-base.md)
- [工具治理与上下文预算](docs/tool-governance-and-context.md)
- [Agent 工具治理与上下文预算](docs/tool-governance-and-context.md)
