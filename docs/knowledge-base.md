# 企业知识库与混合检索 RAG（Domain 13）

网关内置自包含的知识库平台：命名空间化集合、结构感知分块、BM25 + 向量 RRF 混合检索、引用溯源、ACL 访问控制，并深度接入 Agent 运行时（`kb_search` 工具走 12d 治理器）、`/kb` 斜杠命令、Admin API/CLI 与附件管线复用。

## 核心概念

| 概念 | 说明 |
| --- | --- |
| 集合（Collection） | 知识命名空间，`name` 全局唯一，带 `visibility`（`private`/`public`/`scoped`）与 ACL |
| 文档（Document） | 一次入库的标题 + 正文（Admin 文本导入或附件管线二进制解析），内容哈希幂等 |
| 块（Chunk） | 结构感知切分的检索单元，携带标题路径（如 `文档 > 一级标题 > 二级标题`）、关键词与嵌入向量 |
| 引用（Citation） | 检索结果快照（score/cosine/bm25/snippet），回答中的 `[S1]` 引用可回溯校验 |

## 分块与检索

- **结构感知分块**（`kb/chunking.py`）：识别 Markdown 标题层级与代码块边界；段落聚合到目标长度，硬切保证不超过 `chunk_chars`，相邻块带 `chunk_overlap` 字符重叠。**不变量：`text[start_char:end_char] == chunk.text`**，引用可精确定位原文。
- **嵌入**（`kb/embeddings.py`）：默认本地 256 维哈希嵌入（零依赖、离线可用）；配置 `IMGW_KB_EMBEDDING_BASE_URL/_API_KEY/_MODEL` 后切换 OpenAI 兼容 HTTP 嵌入（批量化、失败降级本地哈希并告警）。
- **混合检索**（`kb/retrieval.py`）：Lucene 正 IDF 的 BM25 + 向量余弦各归一化后按 `IMGW_KB_VECTOR_WEIGHT`（默认 0.45）加权 RRF 融合；MMR（λ 默认 0.7）去冗余；可选 reranker 回调二次精排。CJK 检索使用 bigram + 非停用字单字混合词项，单字查询（如「熵」）同样可命中。

## 访问控制

- `private`：仅 owner（或 Admin）；`public`：所有人；`scoped`：按 ACL `chat_ids`/`sender_ids`/`roles` 匹配。
- 每次检索按调用者身份（`sender_id` + `chat_id` + RBAC 角色）过滤可见集合，**跨用户知识严格隔离**。
- 写操作（创建/导入/删除）要求 owner/Admin，或集合 ACL `editors`/`editor_roles` 命中。

## Agent 集成

- **`kb_search` 工具**：`IMGW_ENABLE_AGENT_TOOLS=true` 且配置 KB 后自动注册，风险等级 `low`，走 `ToolGovernor` 权限/去重/输出防注入治理；工具 handler 注入当前会话上下文，自动按发送者身份过滤。
- **自动知识召回**（`IMGW_KB_AUTO_RECALL=true`）：Agent 回答前检索可见知识库，命中块以引用编号块注入上下文（预算 `IMGW_KB_MAX_CONTEXT_CHARS`），回答附带来源页脚；回答中出现无效 `[S*]` 引用会被清洗防幻觉。
- **`/kb` 斜杠命令**：群/私聊直接管理——`/kb search <查询>`、`/kb list`、`/kb add <集合> <标题>`（正文随命令下一条消息）、`/kb info <集合>`。

## Admin API（权限点 `kb:read` / `kb:write`）

```
GET    /admin/api/v1/kb/collections              列出集合（含文档/块计数）
POST   /admin/api/v1/kb/collections              创建集合
GET    /admin/api/v1/kb/collections/{ref}        集合详情
PATCH  /admin/api/v1/kb/collections/{ref}        更新可见性/ACL/分块参数/启停
DELETE /admin/api/v1/kb/collections/{ref}        级联删除集合及全部文档块
GET    /admin/api/v1/kb/collections/{ref}/documents   文档列表（分页）
POST   /admin/api/v1/kb/ingest                   文本导入（内容哈希幂等：相同内容跳过，不同内容版本替换）
POST   /admin/api/v1/kb/ingest/attachment        从已处理附件导入（复用 12b 文档解析）
POST   /admin/api/v1/kb/search                   检索（MMR 开关、top_k、集合过滤）
DELETE /admin/api/v1/kb/documents/{id}           删除单文档
GET    /admin/api/v1/kb/documents/{id}/chunks    查看文档全部块（含原文偏移）
```

CLI 等价命令：`im-gateway kb create|list|ingest|search|delete`。

## 存储与迁移

Schema v6 新增 4 张表：`kb_collections`、`kb_documents`、`kb_chunks`、`kb_citations`（SQLite `CREATE TABLE IF NOT EXISTS` 渐进迁移，PG `PG_DDL` 同步对齐，主键映射与查询 schema 注册同步更新）。Schema 对齐测试自动断言 PG DDL 与 SQLite 最新迁移零漂移（当前 **29 张表**）。

## 环境变量

```bash
IMGW_KB_AUTO_RECALL=false          # 自动知识召回（默认关，按需开）
IMGW_KB_DEFAULT_TOP_K=4
IMGW_KB_MAX_CONTEXT_CHARS=4500
IMGW_KB_MAX_DOCUMENT_CHARS=500000
IMGW_KB_DEFAULT_CHUNK_CHARS=700
IMGW_KB_DEFAULT_CHUNK_OVERLAP=100
IMGW_KB_THREAT_SCAN=true           # 入库文本过 ThreatDetector，注入样本拒绝入库
# 可选 HTTP 嵌入（OpenAI 兼容）
# IMGW_KB_EMBEDDING_BASE_URL=https://api.openai.com/v1
# IMGW_KB_EMBEDDING_API_KEY=
# IMGW_KB_EMBEDDING_MODEL=text-embedding-3-small
```

## 测试

`tests/test_kb_platform.py` 覆盖：分块不变量与代码块保护、CJK 单字+bigram 混合检索相关性、ACL 隔离（private/scoped/跨用户）、幂等重导与版本替换、引用校验防幻觉、Admin REST CRUD/RBAC/级联删除、`/kb` 斜杠命令、webhook 端到端（真实子进程 profile）、PG 双后端集成（自动 skip 无 DSN 环境）。
