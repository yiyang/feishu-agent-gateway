# 高级自动化：流式卡片、人机审批、Cron 调度与数据级 ABAC

本文档描述网关平台深化模块的真实配置与行为约定，对应代码位置均位于 `src/im_gateway/` 下并有集成测试覆盖（`tests/test_platform_deepening.py`）。

> **渠道范围**：流式渐进卡片与审批卡片按钮目前仅**飞书**实现（Slack 支持消息原地更新，但不含审批按钮）。
> 其他渠道下审批退化为 `/approve` 斜杠命令或 Admin API，长回复退化为纯文本分段。见 README 的「渠道能力矩阵」。

## 1. 流式输出与飞书流式卡片

### 子进程流式接口

`HeadlessAgentProvider.stream(prompt, *, session_id="", model="", on_delta=None, cancel_event=None)`：

- **`text` 输出**：增量 UTF-8 解码器按字节流解码，多字节汉字被切分到两次 stdout 写入中也不会产生乱码（U+FFFD）。`on_delta` 收到的是**原始增量**（可能包含换行符），`AgentResult.reply` 为拼接后去除首尾空白的完整文本。
- **`jsonl` 输出**：逐行解析 JSON。支持 `reply_key`（纯增量行）与 `reply_event` + `reply_event_key`（按事件类型匹配）两种模式；若新文本以已累积文本为前缀则自动差分（兼容 Codex/部分 CLI 的累计快照行与 Claude Code `stream_event` 的 `content_block_delta` + 最终 `result` 快照组合），避免重复拼接。
- **`json` 输出**：读完整个 stdout 后按 `reply_key` 提取一次性回调（非流式 CLI 的兼容兜底）。
- **进程组回收**：子进程以 `start_new_session=True`（POSIX）启动。超时（`AgentTimeoutError`）、取消（`cancel_event` 置位抛 `AgentError`）或协程退出清理时，向整个进程组发送 `SIGTERM`，宽限期（默认 2s / 收尾 0.5s）后升级 `SIGKILL`，避免 CLI 派生的孙进程遗留持有 stdout 管道导致读取挂死。

`MultiAgentOrchestrator.complete_streaming(prompt, on_delta, *, preferred_profile=None, session_map=None, ...)` 遵循一条关键安全规则：

> **只有首字符尚未输出（`emitted_any=False`）时才允许降级切换下一个后端。** 一旦已经向用户推送了部分文本，后端失败会直接抛出 `AgentError`，绝不切换模型重新拼接，避免出现重复或前后矛盾的内容。

### 飞书渐进式卡片 `StreamingCardSession`

开启配置：

```dotenv
IMGW_ENABLE_STREAMING_CARDS=true
IMGW_STREAMING_CARD_INTERVAL_SECONDS=1.2
```

执行链路：

1. `start()` 发送占位交互卡片（`send_card`），拿到 `message_id`；若发送失败或返回空 ID，标记 `card_available=False` 并自动降级为纯文本分段投递。
2. `on_delta` 将原始 token 增量放入句子边界分段器（`min_chars` 起判，遇到 `。！？!?；;` 或换行切分，超过 `max_chars` 在标点/空白处软切分），再通过 `ProgressiveCardUpdater` 按 `min_interval_seconds` 节流调用 `update_card`（避免触发飞书编辑限频）。
3. `finish(final_text, footer=...)` 以**权威全文**覆盖更新卡片（附带模型/耗时页脚）。若全文超过 `card_max_chars`（默认 18000），卡片内展示截断部分并用 `split_markdown` 分段补发剩余内容。
4. 任何环节 `update_card` 失败，最终都会回退为纯 Markdown 分段消息（`feishu.send`）补发完整文本，保证用户一定收到答案。
5. 流式执行中途异常时调用 `fail(error_text, partial_text=...)`，在卡片上保留已生成部分并标注「已中断」，不再走 DLQ 重投（防止已展示的半篇内容重复执行副作用）。含工具循环（`tools`）的运行时轮次强制走非流式 `complete`，避免工具 JSON 协议文本泄露到卡片。

## 2. 高危操作人工审批（Human-in-the-Loop）

默认开启（`IMGW_ENABLE_APPROVAL_GUARD=true`，TTL `IMGW_APPROVAL_TTL_SECONDS=600`）。数据库迁移 v4 新增 `approval_requests` 表（含 `consumed` 单次消费标志）。

### 风险识别与生命周期

`ApprovalService.assess(text)` 内置 10 类正则风险模式（`rm -rf`、磁盘格式化/`dd`、`shutdown/reboot`、`git push --force`、`git reset --hard`、`DROP TABLE`/`TRUNCATE`、`kubectl delete`/`docker system prune`、`curl | sh`、自然语言删库意图、`/exec` 等斜杠执行命令），可通过 `IMGW_APPROVAL_EXTRA_PATTERNS` 追加自定义正则。

被拦截时主链路不会执行 Agent，而是：

1. 写入 `pending` 审批单，并追加审计链 `approval.created`。
2. 飞书渠道下发带「批准执行 / 拒绝」按钮的交互卡片（按钮 `value` 为 `{"type": "imgw_approval", "approval_id": ..., "action": ...}`），同时发送包含快捷指令的文本提示：
   - `/approve <单据号前8位>` 批准
   - `/reject <单据号或前缀> 原因` 拒绝

审批决策支持三个入口，全部走同一 `ApprovalService.decide`：

| 入口 | 说明 |
| --- | --- |
| 飞书卡片按钮回调 | `card.action.trigger` 解析为事件后由 `agent_handler` 第 0 步识别处理，原地更新原审批卡片状态 |
| 聊天文字指令 | `/approve <id或前缀>` / `/reject <id> [原因]`，支持唯一短前缀解析（`ApprovalStore.resolve`） |
| 管理 REST API / CLI | `POST /admin/api/v1/approvals/{id}/decide` 或 `im-gateway approvals approve/reject` |

**并发与权限语义**：

- **CAS 防重**：所有状态迁移执行 `UPDATE ... WHERE request_id=? AND status='pending'`，并发点击只有一个成功，其余返回 `conflict` 或提示当前状态。
- **审批人白名单**：配置 `IMGW_APPROVAL_APPROVER_IDS='["ou_boss"]'` 后，仅白名单用户、发起人本人（自我确认）或含 `"*"` 通配时允许批准；非白名单第三人返回 `forbidden`。
- **超时失效**：超过 `expires_at` 的单据不可批准（返回 `expired`），后台 `BackgroundScheduler` 定期调用 `expire_due()` 批量标记过期并写审计。

### HMAC 单次执行令牌与一次性语义

批准成功后不会直接内联执行，而是生成重放事件重新入队（`record_dedup=False`，新 `event_id`）：

- 令牌为 `HMAC-SHA256(key, "{request_id}:{event_id}:{chat_id}")`，`key` 取自网关 `master_key`。
- 重入事件 `metadata` 携带 `approval_id` 与 `approval_token`。用户手动发「已批准」或伪造 metadata 无效——主链路在策略与威胁检查前用 `verify_execution_envelope` 校验签名、审批状态和 `chat_id` 绑定。
- 校验通过后原子执行 `consume_once`（`UPDATE ... SET consumed=1 WHERE status='approved' AND consumed=0`）。**同一令牌第二次使用立即拒绝**（包括跨会话搬运、重放复制），因此「一次批准 = 一次执行准入」。若执行入队后因模型故障进入 DLQ 再次重投，也因令牌已消费而被拒绝——对已经产生过部分副作用的高危操作，这是有意的安全设计，需重新发起审批。

## 3. 时区感知 Cron 调度引擎

`gateway/cron.py` 实现纯 Python Cron 解析器与 SQLite 持久化调度（表 `cron_jobs` / `cron_job_runs`）。

### 表达式语法与求值规则

- **5 字段**（`分 时 日 月 周`，秒固定 0）或 **6 字段**（前导秒字段）。
- 支持 `*`、`?`（日月星期通配）、列表 `a,b`、范围 `a-b`、步长 `*/n` 与 `a-b/n`、英文月份 `JAN-DEC` 与星期 `MON-SUN`（大小写不敏感）、周日 `7` 归一化为 `0`。
- **Vixie DOM/DOW 规则**：当「日」和「周」**同时受限**（非 `*`/`?` 也非 `*/n`）时取**并集**（例如 `0 0 13 * FRI` 在每月 13 号和每个周五触发）；否则两者须同时满足。
- **时区与 DST**：`next_after(after, timezone=...)` 返回时区感知的下一触发时间。通过 UTC 往返比对剔除夏令时春季跳变中不存在的墙上时间（如纽约 03-08 02:30 自动顺延到 03-09 02:30）。最多向前搜索 8 年，永不存在的日期（如 2 月 30 日）抛 `ValueError`。

### Misfire、重叠与自动熔断策略

| 策略维度 | 可选值 | 行为 |
| --- | --- | --- |
| `misfire_policy`（宕机错过补偿） | `catchup_once`（默认） | 错过多次只立即补跑一次，然后推进到未来下一时点 |
| | `skip` | 错过多个时点直接跳过，置 `last_status='misfire_skipped'`，不更新 `last_run_at` |
| | `fire_all` | 补偿执行所有错过时点（单次 tick 上限 20 个），需配合 `overlap_policy='parallel'` 才会并发全部触发 |
| `overlap_policy`（上轮未跑完又到期） | `skip`（默认） | 上一轮任务仍在 inflight 集合时跳过本次触发，累计 `skipped_overlap` |
| | `parallel` | 允许并发执行 |

调度循环接入 `BackgroundScheduler.tick_once()`（周期受 `IMGW_CRON_TICK_SECONDS` 约束，默认不超过 5 秒），在队列 worker 事件循环中通过 `_cron_execute` 调用 `AgentRuntime.handle` 生成回复，再用对应渠道 adapter 投递到任务配置的 `channel` / `chat_id`。

- **原子推进**：派发前先推进 `next_run_at` 到未来时点，避免其他并发 tick 重复捞取同一任务。
- **运行历史与熔断**：每次真实执行写入 `cron_job_runs`（含耗时、`success`/`failed`、回复摘要或异常文本），维护 `consecutive_failures`；连续失败达到 `max_consecutive_failures`（默认 5）自动将任务 `enabled=0` 停用并记录错误日志。

管理接口（均需相应 RBAC 权限）：

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"morning-report","cron_expr":"0 8 * * MON-FRI","channel":"feishu","chat_id":"oc_xxx","prompt_text":"汇总昨晚CI结果","timezone":"Asia/Shanghai"}' \
  http://127.0.0.1:8000/admin/api/v1/cron/jobs

curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/admin/api/v1/cron/jobs/<job_id>/run   # 立即同步触发一次并写历史
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/admin/api/v1/cron/jobs/<job_id>/runs       # 查询执行历史
```

本地 CLI（直接读写 SQLite，适合离线运维）：

```bash
im-gateway cron add --name daily --expr "0 9 * * *" --chat-id oc_xxx --prompt "早安日报" --tz Asia/Shanghai
im-gateway cron list
im-gateway cron update <job_id> --disable
im-gateway cron remove <job_id>
```

## 4. 数据级 ABAC（属性基访问控制）

RBAC 回答「能否调用该接口」，ABAC 回答「能访问哪几行数据、在什么条件下」。引擎位于 `security/abac.py`，接入 `AdminService` 的会话列表、单会话详情、消息列表与合规导出。

配置方式：

- 启动加载：环境变量 `IMGW_ABAC_POLICY_FILE=/path/to/abac_policy.yaml`（示例见 `deploy/abac_policy.example.yaml`）。
- 运行时热更新：`PUT /admin/api/v1/abac/rules`（权限 `abac:write`，非法规则校验失败自动回滚旧规则并返回 400；配置了 `abac_policy_file` 时同步写盘持久化）。

### 条件语法

```yaml
default_allow: true          # 未命中任何规则时的兜底
rules:
  - name: own-chats-only
    effect: allow            # allow | deny
    priority: 150            # 数值越大越先匹配，命中即短路返回
    enabled: true
    actions: ["sessions:*"]  # 精确动作名、"*" 或前缀通配 "sessions:*"
    when:
      any:
        - {field: "resource.chat_id", op: "eq", value: "oc_shared"}
        - {field: "resource.owner_id", op: "eq", value_from: "principal.subject"}
```

- 逻辑节点：`all`（数组全为真）、`any`（任一真）、`not`（取反），叶节点必须含 `field`。
- `value_from` 从同一上下文取动态值（如 `principal.subject`、`principal.dept`），实现属主/部门自比对。
- 支持的 `op`：`eq`、`neq`、`in`、`not_in`、`contains`、`startswith`、`endswith`、`prefix`、`matches`（正则）、`gt/gte/lt/lte`（数值比较）、`in_cidr`（IPv4/IPv6 CIDR，支持 CIDR 列表）、`exists`。
- 规则级时段窗口：`start_hour` / `end_hour` + `timezone` 支持跨夜窗口（如 `22` 到 `6` 表示 22:00–次日 06:00 生效）。
- 运行时上下文包含 `principal`（`subject`、`roles`、`via`、`scopes`）、`action`、`resource`（会话含 `chat_id`/`channel`/`chat_type`；消息含 `sender_id`/`direction`；合规导出含 `subject_id`）、`environment`（`ip`、`now`）。规则求值异常按 fail-closed 记录日志并跳过该条规则。

**紧急逃生通道**：`bootstrap` 管理员令牌（`IMGW_ADMIN_TOKEN` 直接登录）豁免 ABAC 过滤与拦截，防止误配策略把超管锁死在门外；普通 RBAC 用户被拦截时返回 **HTTP 403** 并写审计 `abac.denied`。

## 5. 插件 Hook 声明到 HookBus 的自动绑定

此前 `plugin.yaml` 中的 `hooks` 列表只是元数据。现在 `PluginLoader` 在加载、重载、启用/禁用和 `set_hook_bus` 切换总线时自动完成注册与解绑：

1. 只绑定属于 `VALID_HOOKS` 且在 `manifest.hooks` 中声明的钩子，其余跳过并告警。
2. 处理函数查找优先级：模块级 `HOOK_HANDLERS` 字典 → 插件实例（`PluginBase` 子类实例）同名方法 → 模块级同名函数。三者都找不到时记录 `plugin_hook_handler_missing` 警告并跳过。
3. 执行优先级：模块级 `HOOK_PRIORITIES = {"transform_event": 20}` 字典，或函数属性 `hook_priority`，默认 100（数值小先执行）。
4. 同步函数通过 `asyncio.to_thread` 在线程池执行，因此 `HookBus` 的 `asyncio.wait_for(timeout_seconds)` 对阻塞型同步 Hook 同样真实生效（超时后协程立即返回并累计 `timeouts`/`errors`），不会卡死网关事件循环。
5. 插件禁用、`reload_plugin`、`reload_all` 与更换 HookBus 时先解绑旧注册并清理对应统计，保证重载后同一 Hook 只执行一次（`details()` 中 `hooks_active` 字段反映当前实际生效绑定数）。

主链路已真实触发以下 Hook：`transform_event`（可改 `text` 或 `cancel=True` 丢弃）、`pre_ingress`、`pre_agent_prompt`（在上下文组装后改写完整 prompt）、`on_command`（返回 `reply` 直接拦截回复）、`post_agent_reply`（非流式路径改写 `reply`）和 `on_reply_ready`（`deliver=False` 抑制投递，`text` 改写最终外发文本）。
