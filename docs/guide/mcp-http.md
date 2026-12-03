# MCP 服务与 HTTP 流式传输

XOps v2 内置符合 MCP 规范（优先协商 **`2025-03-26`**，向下兼容 **`2024-11-05`**）的协议运行时，暴露 **7 个强类型判别式工具**，支持 **`stdio`** 与 **Streamable HTTP** 两种传输，并内置最高 **10 GiB** 双代 WAL 可恢复流式文件传输端点。

## 1. 启动 MCP 服务（`xops mcp`）与顶层 `mcp:` 配置

所有 MCP 启动参数均支持在 `~/.xops/config.yaml` 顶层 **`mcp:`** 段持久配置，并遵循严格覆盖序：**`CLI 标志 > config.yaml mcp: > 内置默认值`**（完整字段见 [配置 Schema v2 参考](../reference/config)）。

```bash
# 1. 本地 stdio 模式（默认，适合 Claude Desktop / Cursor / Codex / Antigravity）
xops mcp serve --transfer-root ~/.xops/transfers --artifact-root ~/.xops/artifacts

# 2. 本地回环 Streamable HTTP 模式（默认监听 127.0.0.1:8080，可选启用 Bearer Token）
xops mcp serve --transport http --listen 127.0.0.1:8080 \
  --token-ref offline/mcp-bearer-token \
  --transfer-root ~/.xops/transfers --artifact-root ~/.xops/artifacts

# 3. 非回环地址绑定（必须同时开启 --allow-non-loopback、配置 Bearer Token 三选一及 Host/Origin 白名单；公网建议前置 TLS 反向代理）
xops mcp serve --transport http --listen 0.0.0.0:8080 \
  --allow-non-loopback \
  --token-file ~/.xops/mcp.token \
  --public-url https://mcp.internal.example \
  --allowed-host mcp.internal.example \
  --allowed-origin https://agent.internal.example \
  --transfer-root ~/.xops/transfers
```

### 客户端配置示例（`stdio`）

```json
{
  "mcpServers": {
    "xops": {
      "command": "/usr/local/bin/xops",
      "args": [
        "mcp", "serve",
        "--transfer-root", "/home/alice/.xops/transfers",
        "--artifact-root", "/home/alice/.xops/artifacts"
      ]
    }
  }
}
```

### `xops mcp` 启动标志

| 标志 | 说明 |
| --- | --- |
| `--transport <mode>` | 传输协议：`stdio`（默认）\| `http` |
| `--listen <addr>` | `--transport=http` 时的监听地址（默认 `127.0.0.1:8080`） |
| `--public-url <url>` | 对外通告的公共基础 URL（配合反向代理或远端客户端使用） |
| `--token-ref <store/item>` | 从 Vault 引用读取 HTTP Bearer Token（与 `--token-file`/`--token-env` 严格三选一互斥） |
| `--token-file <path>` | 从 Owner-Only 私密文件读取 HTTP Bearer Token（须位于 `transfer_root`/`artifact_root` 沙箱外） |
| `--token-env <VAR>` | 从环境变量名读取 HTTP Bearer Token（进程启动期转为 HMAC-SHA-256 零明文校验器） |
| `--transfer-root <dir>` | MCP 流式传输专用 `ScopedRootFS` 沙箱根目录 |
| `--artifact-root <dir>` | MCP GUI 截图与产物专用 `ScopedRootFS` 沙箱根目录（未设置时回退 `--transfer-root`） |
| `--allow-non-loopback` | 显式允许绑定非回环网卡（默认拒绝；开启时**强制要求**有效 Bearer Token） |
| `--allowed-origin <origin>` | 允许的非回环 HTTP `Origin` 白名单（可重复，支持逗号分隔） |
| `--allowed-host <host>` | 允许的非回环 HTTP `Host` 白名单（可重复，支持逗号分隔） |
| `--header-timeout` / `--shutdown-timeout` | HTTP 读请求头超时 / 优雅停机超时 |
| `--max-sessions` / `--max-tracked-handles` | 最大并发 HTTP 会话数（默认 `64`）/ 最大受管句柄数 |
| `--max-message-bytes` / `--http-chunk-size` | 单条 JSON-RPC 报文上限（默认 `4 MiB`）/ 流式分片大小（默认 `1 MiB`） |
| `--max-auth-concurrency <n>` | HTTP Bearer Token 鉴权最大并发度 |
| `--prune-superseded-journals` / `--fail-on-corrupt-journal` | 启动 WAL 恢复时清理过期代日志 / 遇损坏日志直接失败关闭 |
| `--policy <profile>` | 策略配置档（MCP 默认 **`strict_agent`**） |
| `--lang <en\|zh>` | 仅作用于 `xops mcp` CLI 帮助与启动报错；**不影响** MCP 协议线上工具描述与响应（恒为规范英文） |

## 2. 强制安全边界与 `ssh-agent` / Vault 说明

XOps v2 在组合根（`cmd/xops`）与核心引擎两层为 MCP 模式实施了**物理级安全隔离**：

1. **物理零 `OperatorReadFS`（仅 `ScopedRootFS`）与沙箱互斥**：MCP 运行时经 `InventoryService.ForMCPSandbox()` 绝不注入 `OperatorReadFS`、`InteractionPort` 与本地 `TerminalPort`，同时强制关闭 `adhoc_rules`（`AllowAdHocRules=false`）并剥离 `FileFormatImporter`（禁 `file_path`、`follow_includes`、`prune` 与非 `SymlinkReject`，禁改写只读 `sync_source`，禁修改被 `adhoc_rules` 引用的 `Profile`），本地文件 I/O 严格锁定在 `--transfer-root` / `--artifact-root` 的 `os.Root` 沙箱之内。启动期还会经 `osfs.IsPathWithinRoot` 强制校验 **`vault.*.key_file` 与 `mcp.auth.token_file` 绝不可位于 `transfer_root` 或 `artifact_root` 内部**，防止沙箱文件工具越权读取密钥或令牌文件。
2. **重要：`AuthPrivateKey` 与 `ssh-agent` / 只读 Vault 说明**：
   - 正因为 MCP 模式下 `OperatorReadFS == nil`，配置为直接读取本机磁盘私钥文件的 `kind: private_key`（`AuthPrivateKey`）身份在 MCP 中**无法从宿主机磁盘读取私钥文件**（会安全失败关闭返回 `ErrSignerUnavailable`）。
   - 在 MCP 中使用密钥认证的推荐做法：提前将私钥添加到本机 **`ssh-agent`**（Unix 通过 `SSH_AUTH_SOCK`，Windows 通过受安全 DACL 校验的 `\\.\pipe\openssh-ssh-agent` 命名管道），并为节点使用 `kind: agent` 身份（或在 `composite` 认证链中包含 `agent`）。
   - 若使用密码、TOTP 或提权凭据：MCP 运行时**强制将全部 Vault 存储设为 `read_only: true`**，且对采用 `unlock: key_file` 的 `offline_aead` 存储（未配置 TTL 时）自动注入 **`5m` 默认 `unlock_idle_ttl`**，从而在无交互环境下安全只读访问 `offline_aead`（`unlock: key_file`）、`os_keychain` 或 `external_helper`。
3. **默认 `strict_agent` 熔断**：任何 `AuditPostWriteError` 立即触发不可逆 `Halted` 熔断态，清空受管句柄并拒绝所有后续请求（HTTP 端点返回 `503 Service Unavailable`，`code: "gate_halted"`）。
4. **启动期自动 `Prepare` 对账**：服务在开始接收请求前自动执行 O(1) 跨进程审计崩溃对账与双代 WAL 传输日志恢复（遇 `TransferUncertainCommit` 零副作用隔离并报告，严禁自动覆盖或删除）。
5. **规范英文机器契约（不受 `--lang` / `XOPS_LANG` 影响）**：全部 **7 个 MCP 工具**（`nodes`、`terminal_exec`、`terminal_session`、`file`、`transfer`、`tunnel`、`gui`）的 `tools/list` 描述与 JSON Schema、JSON-RPC 2.0 错误响应与 `ToolErrorPayload`（`code`、`message`、`uncertain`、`halted`）、`approval_challenge` 信封字段（含 `reason`、`instructions`）以及 `OutcomeUnknown` 响应（`code: "uncertain_outcome"` / `"transfer_uncertain_commit"`、`"uncertain": true`，保留禁止自动重试警告）恒保持规范英文，确保跨语言与跨客户端的确定性机器解析。

## 3. Streamable HTTP 端点与内置 Bearer Token 鉴权

在 `--transport http` 模式下，服务端暴露三个受 Host/Origin（DNS Rebinding 与 CSRF 防护）、可选/强制 Bearer Token 鉴权及 `Halted` 门禁保护的端点：

| 端点 | 方法 | 用途 |
| --- | --- | --- |
| `/mcp` | `POST` / `GET` / `DELETE` | Streamable HTTP JSON-RPC 2.0 端点（受 Bearer Token 保护）：`POST initialize` 签发 `Mcp-Session-Id`（默认最多 64 并发会话、单报文上限 4 MiB）；后续请求必须携带 `Mcp-Session-Id`；`GET` 附带 `Accept: text/event-stream` 建立 SSE；`DELETE` 销毁会话 |
| `/transfers/{transfer_id}/stream` | `PUT` / `POST` / `GET` | 最高 **10 GiB** 零整包缓冲（默认 1 MiB 定长分片）流式上传与下载端点，受 Bearer Token 保护并要求有效 `Mcp-Session-Id` |
| `/healthz` | `GET` | 最小健康探针（免 Bearer Token），返回 `{"ready":true,"halted":false}`；未就绪、已关闭或熔断时返回 HTTP `503` |

### 内置 HTTP Bearer Token 鉴权机制

- **严格三选一互斥来源**：`token_ref`（从 Vault 读取并通过 `SecretBox.Equal` 常量时间校验）、`token_file`（Owner-Only 私密文件）或 `token_env`（环境变量名）。对于 `token_file` 与 `token_env`，服务端在启动期将其转换为基于临时随机密钥的 **HMAC-SHA-256 零明文校验器（`secret.Verifier`）**并立即零化原始令牌缓冲，进程堆内不常驻令牌明文。
- **非回环强制鉴权**：绑定回环地址（`127.0.0.1` / `::1`）时 Bearer Token 可选；一旦开启 `--allow-non-loopback` 绑定非回环网卡，若未配置三选一有效 Bearer Token，服务将在启动期直接失败关闭。
- **TLS 暴露建议**：Streamable HTTP 已内置应用层 Bearer Token 与 Host/Origin 校验，但不直接终止 HTTPS TLS；跨公网或不可信网络暴露时仍建议在前方部署 TLS 反向代理，并配合 `--public-url`、`--allowed-host` 与 `--allowed-origin` 精确收口。

## 4. 10 GiB 流式传输流程与两步审批

### 流式上传（`transfer` 工具 + `PUT /transfers/{id}/stream`）

1. 通过 `/mcp` 调用 `transfer` 工具（`action: "start"`, `direction: "upload"`, `target`, `remote_path`, `total_bytes`, 可选 `expected_digest`），获得 `transfer_id` 与句柄绑定。
2. 向 `PUT /transfers/{transfer_id}/stream?commit=true` 发送原始二进制流（携带 `Mcp-Session-Id`；断点续传可附 `X-Xops-Start-Offset: <bytes>`）。
3. 服务端按定长分片流式直写远端并记录双代 CRC32 WAL；若启用 `?commit=true` 且已达 `total_bytes`，自动完成校验与原子提交并返回实际 SHA-256 摘要。

### 流式下载（`transfer` 工具 + `GET /transfers/{id}/stream`）

1. 通过 `/mcp` 调用 `transfer` 工具（`action: "start"`, `direction: "download"`, `target`, `remote_path`, `local_dest`）。
2. 向 `GET /transfers/{transfer_id}/stream` 发起请求（携带 `Mcp-Session-Id`），服务端拉取分片、提交至 `--transfer-root` 沙箱，再以 `application/octet-stream` 流式回传，并在响应头附带 `X-Xops-Transfer-Id`、`X-Xops-Transfer-State` 与 `X-Xops-Transfer-Digest`。

### 一次性沙箱上传 / 下载（`transfer` `action: "upload" | "download"`）

除 10 GiB 双代 WAL 流式端点外，`transfer` 工具还提供面向 `--transfer-root` 沙箱内本地文件或目录的一次性 `upload` 与 `download` 动作（支持 `local_path`、`recursive: true/false`、`max_files`、`max_bytes`、`resume`、`no_clobber`；强制 `SymlinkReject`，未配置 `--transfer-root` 时立即失败关闭，绝不开放 `OperatorReadFS`）。

### 执行输出折叠与 `file` 细粒度检索 / 补丁

- **`terminal_exec` 输出折叠与双轨落盘**：支持 `max_inline_bytes`（`1024..262144`，默认 `16384`）与 `spill_mode`（`local_artifact` 默认写 `--artifact-root/exec-<artifact_id>.log` `0600`；`remote_cache` 在同一 `gate`+`lease` 单次审批作用域内写远端 `<$HOME>/.cache/xops-mcp/exec-<artifact_id>.log` `0600`；`truncate_only` 仅返回头尾折叠预览）。后置落盘失败降级为非致命 `spill_error` 并保留原始 `ExecutionOutcome`。
- **`file` 增强**：`read` 支持 `start_line`/`end_line`/`line_numbers`；`stat` 支持单租约目录树 `tree_depth`（`0..2`）、`max_entries`（`1..500`）与 `ignore_patterns`；`patch` 支持 `fuzzy_indent`（歧义严格失败关闭）并对 `.json` 文件提供纯内存非致命 `lint_warning`。

### 两步审批闭环（`no_elicit_fallback: challenge`）

当配置 `policy.guardrail.no_elicit_fallback: challenge` 且操作命中护栏审批阈值时：

- `/mcp` 工具返回 `code: "approval_required"` 及 `approval_challenge`（含 `envelope`、`envelope_digest`、`escalated`、`reason`、`instructions`）；HTTP 流端点返回 HTTP `428 Precondition Required`。
- 客户端将 `envelope` 展示给人工确认后，在同一调用中附带 `approval` 对象（或 HTTP 流请求头 `X-Xops-Approval: {"verdict":"allow","envelope_digest":"..."}`）重新提交即可通过校验；单次审批信封防重放且受 `approval_ttl` 约束。

## 相关参考

- [MCP 7 工具协议参考](../reference/mcp) — 查阅全部 7 个工具的 `action` 枚举与参数表
- [MCP 隧道与多路复用工具](./mcp-tunnels) — 深入使用 `tunnel` 工具管理转发与 ControlMaster
