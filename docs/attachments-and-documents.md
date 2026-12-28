# 附件与多模态文档理解管线

在旧设计中，用户在飞书里发送 PDF、Word、Excel、PPT、图片或代码文件时，Agent 只能收到 `[文件:名称|file_key]` 或 `[图片:image_key]` 这样的占位字符串——模型既不知道文件里写了什么，也无法打开文件。Domain 12b 打通了从 IM 资源下载到模型可消费上下文的完整链路，同时保证提示词注入、压缩炸弹、SSRF 与数据擦除等安全边界不被绕过。

## 1. 整体数据流

```text
飞书 / Slack 附件消息（file / image / post 内嵌 img+file / Slack files）
    │
    ▼ extract_attachment_refs(event)     —— 去重、解析 message_id/file_key/image_key/resource_type
    ▼ make_downloader(adapters)          —— 飞书 type=file|image 资源接口 / Slack Bearer 流式下载 / 通用 URL SSRF 防护
    ▼ MediaStorage.save(bytes)           —— 内容寻址 CAS 落盘（SHA-256 目录分桶、单文件与总配额限制、TTL 清理）
    ├─ 图片：Pillow 尺寸读取与超限缩放副本（默认最长边 1568px）→ 本地图片路径下发给多模态 CLI
    │         └─ 可选 VisionCaptioner（OpenAI 兼容 /chat/completions）生成中文图片描述
    └─ 文档：extract_document()          —— DOCX / XLSX / PPTX / PDF / HTML / CSV / JSON / 代码 / 文本
              └─ ThreatDetector 正文注入扫描
                    ├─ 放行 / sanitize：写入 <sha256>.txt 提取全文 sidecar，按公平预算截取内联摘要
                    └─ block：status='blocked'，正文与本地路径均不下发给模型（防 Read 工具绕过）
    ▼ apply_to_event(event, bundle)      —— 保留用户原始 caption，拼接 XML 转义的 <attachment> 上下文块
    ▼ AgentRuntime.handle(event)         —— 本轮 prompt 使用完整附件上下文；会话历史仅写入精简 history_text
    ▼ 持久化与审计
         message_attachments（SQLite v5 / PG 双后端）+ 哈希链审计 attachment.processed / attachment.threat_blocked
```

## 2. 支持的格式与提取语义

| 格式 | 解析引擎 | 提取语义与元数据 |
| --- | --- | --- |
| `.docx` | stdlib `zipfile` + `ElementTree` | 按文档顺序遍历段落与表格；`Heading1..4`/`标题 1` → `#`~`####`，编号段落 → `- `；表格转 Markdown 管道表（单元格内 `\|` 替换为 `/`）；忽略 `w:delText` 修订删除文本 |
| `.xlsx` | stdlib + `openpyxl` 兼容验证 | 解析 `workbook.xml` + rels（支持相对路径规范化）+ `sharedStrings.xml`；支持共享字符串、`inlineStr`、布尔（`TRUE`/`FALSE`）、公式字符串与未缓存公式（`=<formula>`）、稀疏列对齐（按 `A1` 列引用补空列）；输出 TSV 并按工作表加标题，超行/列/表数上限时给出明确截断说明 |
| `.pptx` | stdlib | 按页码数值排序（`slide1, slide2, slide10` 而非字典序），按 `<a:p>` 段落拼接 `<a:t>`；无文本层页面明确标注「可能为纯图片幻灯片」 |
| `.pdf` | `pypdf`（主）+ 纯 Python 兜底 | 页数上限（默认 200 页）、分页标题 `--- 第 N 页 ---`；空密码加密 PDF 自动解锁，口令加密 PDF 抛 `EncryptedDocumentError`；扫描件无文本层时如实提示用户改发页面截图。pypdf 不可用时兜底支持 FlateDecode 与 ASCII85Decode（有界解压防炸弹）+ `Tj`/`TJ` 字符串提取 |
| 文本/代码/Markdown/日志 | `decode_text_bytes` | 编码探测顺序：UTF-8/UTF-16/UTF-32 BOM → UTF-8 → GB18030（兼容 Windows 中文 Excel 导出的 CSV）→ 替换解码；NUL 字节占比 >5% 拒绝为二进制 |
| `.html` / `.htm` | stdlib `HTMLParser` | 剔除 `script/style/noscript/svg/template/head` 内容与实体编码自动解码，块级标签换行、`<li>` 转列表 |
| `.csv` / `.tsv` | `csv` 模块 | 保留原文（对模型最紧凑），元数据记录行数、列数与表头字段 |
| `.json` | `json.loads` 校验 | 原文注入，元数据记录顶层类型与元素数（不合法 JSON 标记 `json_valid=False`） |

### 安全限制（`DocumentLimits`）

- **压缩炸弹防护**：成员数 ≤ 5000；累计解压后体积 ≤ 256MB（实际读取 XML 通过有界流 `read(cap+1)`，不信中央目录大小字段）；解压总量 ≥ 8MB 时压缩比 > 120:1 直接拒绝。
- **Zip Slip 与加密包**：成员名含 `..`、绝对路径、盘符前缀一律拒绝；ZIP 通用标志位加密位（`0x1`）直接抛 `EncryptedDocumentError`。
- **XML 实体防护**：拒绝任何包含 `<!DOCTYPE` 或 `<!ENTITY` 的 XML 部件，根除 XXE 与 Billion Laughs 攻击面。
- **SSRF 防护**：Slack/通用 URL 下载前强制 `http/https` 协议，并通过 `getaddrinfo` 解析后校验所有 IP 非私网/环回/链路本地/保留地址；通用 URL 禁止重定向（防跳转绕过）；Slack 下载检测 `text/html` 登录页响应并提示 token 权限问题。
- **提示词注入双重隔离**：文档提取文本逐份经 `ThreatDetector.inspect_inbound` 检查。判定 `block` 时不仅不内联正文，**也不向模型暴露原始 blob 路径或 sidecar 路径**（防止模型用 Read 工具把被拦截的恶意文档再读回来）。正常附件的本地路径会写入 `event.metadata["attachment_paths"]`（JSON 数组），claude-code / codex / gemini-cli 等 headless CLI 可通过 Read 工具直接查看原图或全文。

### 公平上下文预算

默认单条消息附件总内联预算 `24,000` 字符、单附件软上限 `12,000` 字符。预算采用**动态余量均摊**：第 i 个附件配额为 `min(single_cap, remaining // 剩余附件数)`——小文件用不完的额度自动留给后面的大文件。超长文本使用 `window_text` **首尾保留窗口**（前 70% + 后 30%，中间标记省略），保证标题/结论与日志最新行都不丢失；完整提取文本始终落盘在 `media/_extracted/<sha256>.txt`。

会话历史不会重复背负整篇文档：当前轮 prompt 包含完整附件上下文，但写入 `session.messages` 的用户消息使用精简标签（如 `请总结季度营收\n[附带 1 个附件：Q4.pdf]`，可通过 `metadata.original_text` 追溯原始 caption）；长期记忆提取同样只针对用户 caption 而非附件正文。

## 3. 配置项（`IMGW_` 环境变量前缀）

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `IMGW_ENABLE_ATTACHMENTS` | `true` | 是否启用附件下载与文档理解总开关 |
| `IMGW_ATTACHMENT_MAX_FILE_MB` | `30` | 单个附件最大下载/解析大小（MB），同时约束 `MediaStorage` 单文件上限 |
| `IMGW_ATTACHMENT_MAX_PER_MESSAGE` | `6` | 单条消息最多处理的附件数（超出部分在 prompt 中注明未展开） |
| `IMGW_ATTACHMENT_INLINE_CHARS` | `24000` | 单条消息所有文档附件的内联文本总预算（字符） |
| `IMGW_ATTACHMENT_SINGLE_INLINE_CHARS` | `12000` | 单个文档附件内联文本软上限（字符） |
| `IMGW_ATTACHMENT_IMAGE_MAX_DIM` | `1568` | 图片下发最长边像素（超过则用 Pillow 生成缩放 JPEG 副本） |
| `IMGW_ATTACHMENT_STORAGE_QUOTA_MB` | `1024` | 共享媒体存储总字节配额（超限时先触发 TTL 清理） |
| `IMGW_ATTACHMENT_TTL_HOURS` | `24` | 媒体 blob 默认保留小时数（按最近访问时间清理） |
| `IMGW_VISION_CAPTION_ENABLED` | `false` | 是否开启图片视觉描述（开启后图片额外附带文字描述） |
| `IMGW_VISION_BASE_URL` | `""` | OpenAI 兼容接口根地址，如 `https://api.openai.com/v1` |
| `IMGW_VISION_API_KEY` | `""` | 视觉接口密钥（`SecretStr` 存储，日志脱敏） |
| `IMGW_VISION_MODEL` | `gpt-4o-mini` | 视觉模型名称 |

## 4. 管理面、CLI 与运维能力

- **Admin REST API**（权限点复用 `messages:read`，支持 RBAC 与 ABAC 数据范围过滤）：
  - `GET /admin/api/v1/attachments`：支持 `channel`、`chat_id`、`sender_id`、`kind`、`status`、`search`（PG 下 `ILIKE`）、`limit`、`offset` 过滤分页。
  - `GET /admin/api/v1/attachments/{ref}`：支持完整 `attachment_id` 或唯一前缀（≥4 字符，歧义前缀返回 404）；返回元信息、`blob_exists` 与前 4000 字符 `extracted_text_preview`。
- **CLI**（本地 SQLite 模式）：
  - `im-gateway attachments list [--chat-id ...] [--status ok|partial|blocked|error] [--search 关键字]`
  - `im-gateway attachments show <id前缀> [--full]`（默认预览 4000 字符，`--full` 输出完整提取文本）
- **SPA 控制台新增视图**：`/admin` 新增「附件与文档」「审批中心」「定时任务」三个视图，支持在线查看附件详情、批准/拒绝待审批单据（批准后自动重入队）、新建/启停/立即执行/查看历史/删除 Cron 任务。
- **合规导出与文件级擦除**：`ComplianceService.export_subject` 在 `messages`/`all` 范围中包含 `attachments` 元数据段；`erase_subject` 在事务内删除主体附件元数据行，提交后**安全清理磁盘文件**：仅当同一 `sha256` 不再被其他附件记录引用时才删除原始 blob 与 sidecar 文本，且强制校验文件名以该 `sha256` 开头（即使数据库路径字段被篡改也绝不会误删主机其他文件）。

## 5. 多副本与对象存储注意事项

- 附件下载与文本提取发生在**领取任务的 worker 所在 Pod 本地磁盘**，随后 headless CLI 也在同一 Pod 上启动读取本地文件路径，因此多副本下模型读文件天然一致。
- 若 Admin REST 预览请求被负载均衡打到另一个未共享磁盘的 Pod，`metadata` 依然完整返回，但 `extracted_text_preview` 可能为空（`blob_exists=false`）。多副本部署若需要跨 Pod 后台预览，建议为 `data/media` 挂载 RWX 共享卷。
- CAS 内容寻址天然去重：多个用户发送同一文件只存一份磁盘 blob，删除某用户元数据不会误删其他用户仍在引用的内容。

## 6. 顺带修复的生产语音链路缺陷

本次接入时发现并修复了语音转写链路中两处协程未 await 的真实 bug：`FeishuClient.download_resource_bytes` 和 `VoicePipeline.transcribe_bytes` 均为 `async def`，此前代码却包在 `asyncio.to_thread(...)` 中调用且未对返回协程 `await`，导致生产语音消息必然抛错走降级分支。现已改为直接 `await`，并补充了 webhook→语音下载→转写→模型回复的全链路回归测试。
