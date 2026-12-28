# 插件开发与发布指南

im-gateway 的插件系统支持两种扩展形态：

1. **消息型插件（`PluginBase`）**：拦截或响应特定消息（如 `/quote`、`算一下 3*7`），返回字符串则直接回复，返回 `None` 则放行给 Agent。
2. **Hook 插件**：在消息生命周期的特定切面执行，参与入站变换、提示词改写、回复后处理等。

## 1. 目录结构与 Manifest

每个插件一个目录，最少包含 `plugin.yaml` 和入口文件（默认 `main.py`）：

```
my-plugin/
├── plugin.yaml
└── main.py
```

`plugin.yaml` 字段（由 `PluginManifest` 强类型校验）：

| 字段 | 说明 |
| --- | --- |
| `name` | 仅允许字母、数字、`-`、`_`，且不能以 `.` 开头 |
| `version` | 语义化版本（如 `1.0.0`），用于版本化安装与回滚 |
| `entry` | 入口文件名，默认 `main.py`（不允许路径穿越） |
| `permissions` | 声明式权限集合，见下表 |
| `triggers` | 触发关键词或斜杠前缀（信息展示与路由参考） |
| `hooks` | 声明要挂载的 Hook 名称，必须在 `VALID_HOOKS` 中 |
| `config_schema` | JSON Schema 片段，用于配置校验 |
| `default_config` | 默认配置字典 |
| `enabled` | 是否默认启用（`false` 的插件也会被 loader 记录清单，可通过管理 API 动态启用） |
| `resources` | 资源限额：`max_memory_mb`（默认 256）、`max_cpu_seconds`、`max_open_files`、`max_wall_seconds`（默认 10s） |

### 权限枚举（`Permission`）

| 值 | 用途 |
| --- | --- |
| `message:read` | 读取消息内容 |
| `message:send` | 发送回复 |
| `agent:call` | 调用模型后端 |
| `network:outbound` | 发起出站网络请求 |
| `storage:rw` | 读写插件存储 |
| `env:read` | 读取环境变量（沙箱中默认关闭） |
| `storage:read` | 只读存储 |
| `reminder:write` | 创建提醒 |
| `memory:read` | 读取记忆 |

未在 `permissions` 中声明就调用受保护能力的插件会触发 `plugins.permissions.PermissionError`。

## 2. 消息型插件示例

```python
# main.py
from im_gateway.plugins.sdk import PluginBase

class HelloPlugin(PluginBase):
    @property
    def name(self) -> str:
        return "hello"

    def can_handle(self, event) -> bool:
        return event.text.strip().startswith("/hello")

    def handle(self, event, ctx) -> str | None:
        return f"你好，{event.sender_id}！配置 greeting={ctx.config.get('greeting', '默认')}"
```

生命周期方法：`on_load(self, ctx: PluginContext)`、`on_unload(self)`、`on_config_update(self, config: dict)`（可选，配置热更新时回调）、`can_handle(self, event) -> bool`、`handle(self, event, ctx) -> str | None`。

`PluginContext.config` 是正式的 `dict[str, Any]` 字段（默认 `{}`），加载时以 `manifest.default_config` 初始化并叠加管理端已保存的配置覆盖。通过 Admin API `PUT /admin/api/v1/plugins/{name}/config` 修改配置时，网关会**立即热推送到运行中的插件实例**（更新 `ctx.config` 并回调 `on_config_update`），无需重启进程；`reload_plugin` 也会保留热更新后的配置覆盖，而不是回退到 manifest 默认值。

## 3. Hook 列表

`VALID_HOOKS`（见 `plugins/hooks.py`）：

- `pre_ingress`：事件进入管道前
- `transform_event`：变换事件字段/文本
- `pre_agent_prompt`：发送给模型前处理 prompt
- `post_agent_reply`：模型回复后处理文本
- `on_reply_ready`：回复即将投递时
- `on_command`：斜杠命令触发
- `on_startup` / `on_shutdown`：服务启停
- `on_schedule`：定时调度触发

Hook 函数签名：`def hook(payload: dict) -> dict | None`（支持同步或 `async def`），返回值会 `update` 合并进当前 payload 传给后续 Hook。

**自动绑定规则**（`PluginLoader` 自动完成，无需手动调用 `HookBus.register`）：

- `manifest.hooks` 中声明且在 `VALID_HOOKS` 内的名称才会绑定；未声明的函数不会自动挂载。
- 处理函数查找优先级：模块级 `HOOK_HANDLERS` 字典 → 插件实例同名方法（`def transform_event(self, payload)`）→ 模块级同名函数。
- 优先级：模块级 `HOOK_PRIORITIES = {"hook_name": 20}` 或函数属性 `hook_priority`，默认 100（数值小先执行）。
- 禁用插件、`reload_plugin` / `reload_all` 或 `set_hook_bus` 切换总线时自动解绑，重载后不会重复注册。

`HookBus` 特性：
- 单个插件默认超时 `5.0s`；同步函数通过 `asyncio.to_thread` 在独立线程执行，因此阻塞型同步 Hook 超时同样能按时返回、不阻塞事件循环；
- 连续出错达到 `max_consecutive_errors`（默认 5 次）会自动熔断停用该 Hook，可通过 `reenable(plugin, hook)` 恢复；
- `stop_on_cancel=True` 时遇到取消标记立即停止后续 Hook。

### 子进程沙箱 HookBus IPC 桥（`IMGW_PLUGIN_SANDBOX_MODE=subprocess`）

子进程沙箱模式下，`SandboxedPluginLoader` 与进程内加载器遵循**完全一致的 Hook 契约**（`manifest.hooks` 过滤、三种查找顺序、`HOOK_PRIORITIES` 优先级、`async def` 支持）：

- `load` RPC 阶段由子进程 worker 在本地解析 `manifest.hooks` 对应的处理函数及优先级，返回给宿主；宿主把每个有效 Hook 注册为 `HookBus` 上的异步 IPC 桥函数，因此沙箱 Hook 与宿主/进程内 Hook 按 `priority` 交错排序执行，payload 合并规则完全相同。
- 子进程内的 `async def` Hook 由 worker 事件循环执行；插件里的 `print(...)` 自动重定向到 stderr 日志，不会污染 stdout 上的 JSON-RPC 协议流。
- **超时与进程隔离**：桥接通过 `asyncio.to_thread` 调用子进程 RPC，RPC 超时时间略短于 `HookBus` 超时（预留 0.3s 余量）。子进程卡死时先触发 RPC 超时并立即 SIGKILL 回收子进程，`HookBus` 只记一次错误而不产生悬挂线程；下次调用通过 `ensure_started()` 自动拉起新子进程，桥接器动态查找当前 client 无需重新注册。
- **熔断联动**：子进程 Hook 抛异常或连续超时同样计入 `HookBus` 的 `consecutive_errors`，达到上限后自动熔断；也可通过 `hook_bus.reenable(...)` 恢复。
- **启停与生命周期对齐**：`set_enabled(name, False)` 同时停止 `dispatch` 和全部 Hook（桥接解绑）；`reload_plugin` 保留管理员设置的禁用状态，不会偷偷重新启用；`close_all` / `reload_all` 自动解绑旧桥接，杜绝重复注册。子进程收到 `shutdown` 时会先调用插件 `on_unload()` 再退出。
- `AdminService.list_plugins` / `GET /admin/api/v1/plugins` 中，子进程插件的 `stats` 包含 `hooks_bound` 与 `hooks_active` 列表。

## 4. 沙箱安全约束（重要）

进程内沙箱（`PluginSandbox`）在运行时从全局 `builtins` 中移除 `eval`、`exec`、`compile`、`__import__`、`open` 等危险内建函数。

**常见坑**：`ast.parse(...)` 内部会调用 `builtins.compile`，因此在沙箱内会报 `NameError: name 'compile' is not defined`。
本仓库内置 `math-helper` 插件特意使用**纯字符递归下降解析器**计算四则运算，就是为了规避这一点。编写插件时请遵循：

- 不要调用 `eval`/`exec`/`compile`/`ast.parse`/`pickle.loads`；
- 需要解析表达式/JSON/YAML 时用纯 Python 递归解析或受限的数据格式解析器（纯 Python 部分若内部不触发 `compile` 才可使用）；
- 网络访问、文件读写、子进程执行应通过声明了对应权限的 `ctx` 能力接口完成，而不是直接 import 绕过；
- 需要重隔离时设置 `IMGW_PLUGIN_SANDBOX_MODE=subprocess` 启用子进程沙箱宿主（`SandboxedPluginLoader`）。

## 5. 内置 8 个插件

`jinshentan`（金圣叹批注风格）、`keyword-autoreply`（关键词自动回复）、`text-toolbox`（文本处理工具箱）、`sensitive-guard`（敏感词守卫，默认 `enabled: false`）、`health-echo`（健康探活回复）、`local-summary`（本地文本摘要）、`math-helper`（纯 Python 安全四则运算）、`classic-quotes`（中华经典名言检索）。

安装到运行时目录：

```bash
im-gateway plugins builtins
im-gateway plugins install-builtins
im-gateway plugins list
```

## 6. 版本化打包、安装与回滚

使用 `PluginPackageManager`（存储于 `<data_dir>/plugin_store`）：

- `install_from_dir(source_dir)` / `install_from_archive(.zip|.tar)`：解压前校验 zip slip 路径穿越、文件数与包大小上限，校验 manifest 与源码安全；
- 每次安装记录为新版本目录，并原子更新 `active.json` 指向的版本，同时保留历史版本；
- `rollback(name)`：一键回滚到上一个激活版本；
- 管理后台「插件」页或 `POST /admin/api/v1/plugins/install`、`POST /admin/api/v1/plugins/{name}/rollback` 提供在线安装与回滚。

CLI 操作：

```bash
im-gateway plugins install ./my-plugin
im-gateway plugins rollback my-plugin
```

管理 API 还支持运行时热启停、单独重载与配置更新：

- `POST /admin/api/v1/plugins/{name}/enabled`（body: `{"enabled": true/false}`）
- `POST /admin/api/v1/plugins/{name}/reload`
- `PUT /admin/api/v1/plugins/{name}/config`
- `POST /admin/api/v1/plugins/reload-all`
