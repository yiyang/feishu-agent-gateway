# Headless Agent Profile 开发指南

iFlow CLI 已下线，im-gateway 将 AI 能力抽象为**声明式命令行 profile**（`im_gateway.agent.profiles.AgentProfile`）。只要一个 CLI 能从标准输入/参数/文件读取 prompt 并输出文本、JSON 或 JSONL，就能接入网关。

## 1. 字段说明

| 字段 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `name` | str | 必填 | profile 唯一名称 |
| `command` | list[str] | 必填 | argv 数组（不经过 shell，避免命令注入） |
| `prompt_mode` | `stdin` \| `arg` \| `file` | `stdin` | prompt 传递方式：`stdin` 写标准输入；`arg` 替换 `{prompt}`；`file` 写入临时文件并替换 `{prompt_file}` |
| `output_format` | `text` \| `json` \| `jsonl` | `text` | 标准输出解析方式 |
| `reply_key` | str | `""` | `json` 模式的回复字段点路径（如 `result`、`data.text`）；留空返回原文 |
| `session_key` | str | `""` | 会话 ID 字段点路径（如 `session_id`），用于 `--resume` 续接多轮对话 |
| `reply_event` | str | `""` | `jsonl` 模式下匹配的事件 `type`（如 `item.completed`） |
| `reply_event_key` | str | `""` | 匹配事件的文本字段点路径（如 `item.text`），为空时回退 `text`/`result` |
| `session_flag` | str | `""` | 非空会话 ID 时追加的参数模板，如 `"--resume {session}"`（按空格拆分） |
| `model_flag` | str | `""` | 指定模型时追加的参数模板，如 `"--model {model}"` |
| `cwd` | str | `""` | 子进程工作目录覆盖 |
| `env` | dict | `{}` | 追加给子进程的环境变量 |
| `timeout_seconds` | int | 由网关配置 | 单次调用超时 |
| `deprecated` | bool | `False` | 标记已弃用后端（如 `iflow-legacy`），列表中显示 `[DEPRECATED]` |

**占位符白名单**：`command`、`session_flag`、`model_flag` 中只允许 `{prompt}`、`{prompt_file}`、`{session}`、`{model}`、`{cwd}`。其他占位符会被契约测试判为非法。

## 2. 内置 Profile

| 名称 | 命令要点 | 格式 |
| --- | --- | --- |
| `claude-code` | `claude -p {prompt} --output-format json` | `json`（`reply_key=result`, `session_key=session_id`） |
| `claude-code-plain` | 纯文本输出 | `text` |
| `codex` | `codex exec --json` | `jsonl`（`reply_event=item.completed`, `reply_event_key=item.text`） |
| `codex-plain` | 纯文本输出 | `text` |
| `gemini-cli` | `gemini -p ...` | `json`（`reply_key=response`） |
| `opencode` | `opencode run` | `json` |
| `aider` | `aider --message ...` | `text` |
| `custom-stdio` | `cat`（零依赖冒烟后端，原样回显 stdin） | `text` |
| `iflow-legacy` | 旧 iFlow CLI | `text`（已标记 `deprecated`） |

运行 `im-gateway profiles --details` 查看当前环境实际注册的全部 profile（含自定义 YAML）。

## 3. 自定义 YAML 示例

创建 `agent_profiles.yaml`：

```yaml
profiles:
  - name: my-local-agent
    command: ["/usr/local/bin/my-agent", "--prompt-file", "{prompt_file}", "--json"]
    prompt_mode: file
    prompt_file_suffix: .md
    output_format: json
    reply_key: data.answer
    session_key: data.session_id
    session_flag: "--session {session}"
    model_flag: "--model {model}"
    timeout_seconds: 180

  - name: streaming-wrapper
    command: ["/usr/local/bin/my-agent-stream", "{prompt}"]
    prompt_mode: arg
    output_format: jsonl
    reply_event: message.delta_done
    reply_event_key: payload.text
```

`.env` 中配置：

```bash
IMGW_AGENT_PROFILES_FILE=/abs/path/agent_profiles.yaml
IMGW_AGENT_PROVIDER=my-local-agent
# 主后端不可用时按顺序降级
IMGW_AGENT_FALLBACK_CHAIN='["claude-code","gemini-cli","custom-stdio"]'
```

也可以在运行时通过管理后台「模型与测试台」或 `POST /admin/api/v1/agents/switch`、`POST /admin/api/v1/agents/fallback-chain` 热切换，无需重启进程。

## 4. 解析与容错行为

`extract_reply_and_session(stdout, profile)` 的行为：

- **`text`**：返回 `(stdout.strip(), "")`。
- **`json`**：先尝试整体 `json.loads`；若 CLI 在 JSON 前打印了 banner 或日志行，则逐行从后往前找最后一个可解析的 JSON 对象；仍失败则返回原始文本兜底（不会让整条消息丢失）。
- **`jsonl`**：逐行解析 JSON；非 JSON 行也视为有效文本行收集；匹配 `reply_event` 的行提取 `reply_event_key` 并用换行拼接；`session_key` 在每行非空时持续更新为最新值。

## 5. 会话续接与降级

- `MultiAgentOrchestrator` 按 profile 分别维护熔断器（默认连续失败 3 次熔断 60s），主后端报错或超时时自动切换到 `fallback_chain` 中的下一个 profile，并在 `context_for_new_backend` 中附带上下文摘要。
- 管理接口 `GET /profiles` 返回当前 `active` profile 与全部可用名称；`POST /admin/api/v1/agents/test` 可在切换前做真实探活。

## 6. 上线前契约验证

```bash
# 校验全部内置 profile 的声明式 schema、JSON/JSONL 提取逻辑，并真实运行 custom-stdio 子进程
PYTHONPATH=src python -m im_gateway.cli contract-test

# 跳过 live 子进程（适合极简容器环境）
im-gateway contract-test --no-live

# 命令行直接测试某个后端（含降级链）
im-gateway test-agent "用一句话介绍你自己" --profile my-local-agent --fallback custom-stdio
```

## 流式输出补充（provider.stream）

支持 `text`（增量 UTF-8 解码）与 `jsonl`（`reply_key` 增量行或 `reply_event` + `reply_event_key` 匹配行；自动识别累计快照并差分）两种流式解析；`json` profile 则读取完整 JSON 后一次性回调。所有流式子进程以独立会话启动，超时或取消时清理整个进程组（含孙进程），防止管道悬挂。配合 `IMGW_ENABLE_STREAMING_CARDS=true` 可在飞书实现节流卡片更新，详见 [高级自动化](advanced-automation.md)。
