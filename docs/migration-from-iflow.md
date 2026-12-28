# 从旧 iFlow 项目迁移指南

## 1. 为什么重写与迁移

原项目（`feishu_proxy_release` 旧版）深度耦合 iFlow CLI，且包含早期环境变量与单进程内存队列假设。由于 **iFlow 已正式下线**，新版本做了以下根本调整：

- 用声明式 `AgentProfile` 替代硬编码 CLI 调用，后端可自由插拔、热切换并配置降级链；
- 内存队列升级为 **SQLite/PostgreSQL 持久化租约队列**，支持崩溃恢复、死信与重放；
- 飞书 webhook 验签 header 统一小写兼容反代，并扩展支持企微、钉钉、Slack；
- 新增完整 Admin RBAC 控制台、审计哈希链、合规与威胁防护体系。

## 2. 环境变量映射

| 旧变量 | 新变量 | 说明 |
| --- | --- | --- |
| `FEISHU_APP_ID` / `IMGW_FEISHU_APP_ID` | `IMGW_FEISHU_APP_ID`（兼容读取旧别名） | `cli_` 开头校验 |
| `FEISHU_APP_SECRET` | `IMGW_FEISHU_APP_SECRET` | 启动时包装为 `SecretStr` |
| `FEISHU_VERIFICATION_TOKEN` | `IMGW_FEISHU_VERIFICATION_TOKEN` | 验签 token |
| `FEISHU_ENCRYPT_KEY` | `IMGW_FEISHU_ENCRYPT_KEY` | 加密事件 AES 解密 |
| `IMGW_AGENT_PROFILE` / 旧 `IFLOW_*` | **`IMGW_AGENT_PROVIDER`** | profile 名称（如 `claude-code`、`codex`），不再使用 `IFLOW_MODEL` 等 |
| `IFLOW_CLI_PATH` | `agent_profiles.yaml` 中的 `command[0]` | 在 YAML 里声明可执行文件路径 |
| `IFLOW_TIMEOUT` | `IMGW_AGENT_TIMEOUT_SECONDS` | 单次模型调用超时（秒） |
| 无 | `IMGW_AGENT_FALLBACK_CHAIN` | JSON 数组或列表，配置降级后端 |
| 无 | `IMGW_ADMIN_TOKEN` | 开启管理后台与 API 的强凭证（生产强烈建议配置） |
| `SQLITE_PATH` / 旧 `DB_PATH` | `IMGW_SQLITE_PATH` | 默认 `data/im_gateway.db` |
| 无 | `IMGW_MASTER_KEY` | 生产环境强制要求，用 `im-gateway keygen` 生成 |

> 启动时 `config/loader.py` 的 `_migrate_legacy_env()` 会自动迁移常见旧环境变量名，便于平滑过渡。

## 3. 数据迁移步骤

1. **停旧服务**：先停止旧进程写入，备份旧 SQLite 数据库文件。
2. **安装新版本**：`pip install -e ".[postgres]"`（当前版本 `1.0.0`）。
3. **准备新配置目录**：运行 `im-gateway init --dir /opt/im-gateway` 生成 `.env`、示例 profiles/policy/routing 文件。
4. **数据库隔离**：新网关使用独立的 `IMGW_SQLITE_PATH`（不要直接指向旧生产库），首次启动会自动执行 v1→v3 迁移建表（`sessions`、`event_queue`、`dead_letters`、`message_archive`、`audit_entries` 等）。
5. **迁移会话/历史数据（可选）**：如果只需要保留历史对话归档用于检索，可从旧库导出 JSONL，再逐条调用归档接口；不建议直接二进制拼接 SQLite 文件，因为新 schema 含 `user_version` 迁移版本控制与哈希链审计表。
6. **灰度切换飞书回调**：先将飞书事件订阅地址指向新网关（或按 path `/webhook` 灰度），观察 `/readyz`、`/metrics/prometheus` 和管理后台「队列与死信」视图。

## 4. 行为差异注意事项

- **回复格式**：headless CLI 返回 Markdown 时，飞书适配器会按代码围栏完整性自动分段（`split_markdown`），避免单条消息超过平台长度限制。
- **超时与重试**：模型子进程超时会触发编排器重试/降级与队列重试（指数退避），重试耗尽后进入 `dead_letters` 表而非静默丢弃。
- **多轮会话**：`claude-code` profile 通过 `--resume {session}` 续接会话；切换到不支持 session 的后端（纯 text profile）时，`AgentRuntime` 会把历史对话摘要拼入 prompt 保证上下文连续。
