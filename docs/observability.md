# 可观测性指南（指标、追踪、日志、告警）

## 1. 指标（Metrics）

### 内置指标接口

| 路径 | 格式 | 用途 |
| --- | --- | --- |
| `/metrics` | JSON | 快速查看 counters/gauges/histograms 快照（含 `counters` 字段） |
| `/metrics/prometheus` | Prometheus text 0.0.4 | Prometheus 抓取（`Content-Type: text/plain; version=0.0.4`） |

`MetricsRegistry`（`observability/metrics.py`）支持：
- `counter(name).inc(label)`：计数器（如 `gateway.enqueued`、`gateway.handled`、`gateway.retries`、`gateway.dead_letters`、`agent.turns`、`agent.errors`、`security.threat_blocked`、`security.outbound_secrets_redacted`）；
- `histogram(name).observe(val)`：分布直方图，默认 11 档延迟桶，`snapshot()` 返回 `count`/`sum`/`buckets`（如 `gateway.handle_seconds`）；
- `timer(name)` / `timed(name)`：计时器（导出为 p50/p95/max 摘要）；
- `gauge(name).set(val)`：瞬时值。

### Prometheus 命名映射规则

- 名字中的 `.` 和 `-` 转为 `_`，并加前缀 `imgw_`；
- 计数器后缀 `_total`，标签键为 `label`（如 `imgw_gateway_enqueued_total{label="agent"}`）；
- 直方图 `gateway.handle_seconds` 导出为 `imgw_gateway_handle_seconds_bucket{le="..."}`、`_count`、`_sum`；
- 额外实时队列 gauge 导出为 `imgw_queue_pending`、`imgw_queue_processing`、`imgw_queue_dead_letters`。

### Grafana 与 Prometheus 配置

仓库已提供可直接加载的配置（Compose 启动 `--profile observability` 自动挂载）：

- `deploy/prometheus/prometheus.yml`：抓取 `gateway:8000/metrics/prometheus`，加载 `alerts.yml`。
- `deploy/prometheus/alerts.yml`：内置 4 条告警（GatewayDown、DeadLetterGrowing、QueueBacklogHigh、AgentHandleLatencyP95High）。
- `deploy/grafana/dashboard.json`：6 个 Stat 卡片 + 4 个时序面板，全部使用上述真实指标名的 PromQL。
- `deploy/grafana/provisioning/`：自动注册 Prometheus 数据源与仪表盘目录。

## 2. 分布式追踪（Tracing / OpenTelemetry）

`observability/otel.py` 实现：

- **W3C Trace Context**：`parse_traceparent` 严格拒绝全零 `trace_id`、全零 `parent_id` 与版本 `ff`；`extract_trace_context(headers)` 提取 `(trace_id, parent_span_id, traceparent_str)`。
- **Tracer**：
  ```python
  tracer = Tracer(trace_repo=trace_repo, otlp_endpoint=cfg.otlp_endpoint)
  with tracer.span("agent.complete", kind="client", attributes={"profile": "codex"}):
      ...
  ```
  使用 `contextvars` 自动传播当前 span，子 span 自动继承 `trace_id` 与 `parent_span_id`；未显式指定 `trace_id` 时使用当前上下文或生成新 trace。
- **持久化与导出**：span 落库到 `trace_repo.save_spans`（管理 API `/admin/api/v1/traces/{trace_id}` 查询瀑布图）；若配置 `IMGW_OTLP_ENDPOINT`（如 `http://otel-collector:4318`），会 POST 到 `{endpoint}/v1/traces`（OTLP/HTTP JSON 格式）。
  **可靠性保证**：OTLP 导出失败只记录日志，绝不阻断业务请求。
- **瀑布图**：`waterfall(spans)` 自动解析 JSON 字符串形式的 `attrs`，计算每个 span 相对根 span 的 `offset_ms` 与 `duration_ms`。

## 3. 健康检查（Health）

`HealthService`（`observability/health.py`）：
- `liveness()` → `/healthz` / `/health/live`；
- `readiness(force=False, strict_degraded=False)` → 返回 `(http_status, payload)`：
  - 任一 `critical=True` 探针失败 → HTTP **503**（`status: "unhealthy"`）；
  - 仅非 critical 探针失败（如模型后端探活暂时失败）→ HTTP **200**（`status: "degraded"`），同时默认保留在 Service Endpoints 中；
  - 每个探针有独立超时保护，超时不挂死整个探针端点。

## 4. 告警引擎与运维报告（`observability/alerts.py`）

- `AlertRule`：支持阈值比较、`for_seconds`（条件需持续满足才触发，过滤瞬时毛刺）、`cooldown_seconds`（两次通知最小间隔，防告警风暴）。
- `AlertManager`：异步 `evaluate(values, notify=True)` 根据观测值产生状态迁移：正常 → `FIRING`（发送触发通知）→ 条件恢复 → `RESOLVED`（发送恢复通知）。支持手动 `resolve`（管理 API `POST /admin/api/v1/alerts/{alert_id}/resolve`）。
- Webhook 通知器：`register_http_notifier(url, kind="generic" | "feishu" | "dingtalk")`，分别适配自定义 JSON、飞书自定义机器人文本格式与钉钉机器人格式。
- 运维报告：`generate_operations_report(...)` 汇总指定时段的队列、处理量、模型用量/成本、死信、告警与健康状态，`render_report_markdown(...)` 渲染成可直接发周报/日报的中文 Markdown（管理 API：`GET /admin/api/v1/report`）。

## 5. 结构化日志（`observability/logging.py`）

- 支持 JSON 格式（`IMGW_LOG_FORMAT=json`，生产推荐，方便 ELK/Loki 采集）和彩色控制台格式（`console`，本地开发）。
- `TraceContext` 通过 `contextvars` 让日志自动带上 `trace_id` 字段，把一条消息从 webhook → 队列 → 模型 → 投递串成一条线。
- 自动脱敏：日志字段名含 `token`/`secret`/`password`/`key` 或文本匹配密钥/手机号/身份证正则时替换为 `***REDACTED***`（部分摘要展示如 `job_id` 前 8 位视具体脱敏规则）。
