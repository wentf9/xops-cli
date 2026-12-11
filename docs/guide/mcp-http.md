# MCP 服务与 HTTP 流式传输

XOps 内置 MCP 服务端，支持 **`stdio`** 与 **Streamable HTTP** 两种传输模式，并提供最高 **10 GiB**、可断点续传的流式文件传输端点。

服务端优先协商 MCP **`2025-11-25`**，向下兼容 `2025-06-18`、`2025-03-26` 和 `2024-11-05`，支持双向取消（`notifications/cancelled`）和服务端发起的人工审批（`elicitation/create`）。共提供 7 个工具：默认启用 6 个无头核心工具（`core`），`gui` 默认关闭，可通过 `--tools` 或 `mcp.enabled_tools` 按需启用或裁剪最小子集以减少上下文 Token 开销。

## 1. 启动 MCP 服务（`xops mcp`）与客户端配置

所有启动参数都可持久化在 `~/.xops/config.yaml` 的顶层 `mcp:` 段中，生效优先级为 **`CLI 标志 > config.yaml mcp: > 默认值`**（`serve` 子命令可省略，完整配置项见 [配置参考](../reference/config)）。

### 命令行启动

```bash
# 1. 本地 stdio 模式（默认使用 ~/.xops/transfers 与 ~/.xops/artifacts 沙箱，默认暴露 6 个无头核心工具，不含 gui）
xops mcp serve

# 1b. 按需启用全部 7 个工具（含 gui），或仅暴露最小工具子集以降低上下文开销
xops mcp serve --tools all
xops mcp serve --tools nodes,terminal_exec,file

# 2. 本地回环 Streamable HTTP 模式（默认监听 127.0.0.1:8080，Bearer 鉴权可选）
xops mcp serve --transport http --listen 127.0.0.1:8080 \
  --token-ref offline/mcp-bearer-token \
  --transfer-root ~/.xops/transfers --artifact-root ~/.xops/artifacts

# 3. 非回环监听（必须同时启用 --allow-non-loopback 并配置 Bearer Token；建议前置 TLS 反向代理）
#    --public-url 会自动加入 Host/Origin 白名单，额外来源可用 --allowed-host / --allowed-origin 补充
xops mcp serve --transport http --listen 0.0.0.0:8080 \
  --allow-non-loopback \
  --token-file ~/.xops/mcp.token \
  --public-url https://mcp.internal.example \
  --allowed-origin https://agent.internal.example \
  --transfer-root ~/.xops/transfers

# 4. 配合 passphrase 离线库启动持久化 MCP（启动期一次性进程内只读解锁，同时支持从口令库读取 --token-ref）
#    a) HTTP 交互终端自动提示（或 --unlock-vault 强制要求）
#    b) HTTP 管道 stdin（仅 HTTP）
#    c) 环境变量名（同时支持 HTTP 与 stdio）
printf '%s\n' "$VAULT_PASS" | xops mcp serve --transport http --listen 127.0.0.1:8080 \
  --token-ref offline/mcp-bearer-token --unlock-passphrase-stdin
XOPS_VAULT_PASS="$VAULT_PASS" xops mcp serve --transport stdio --unlock-passphrase-env XOPS_VAULT_PASS --unlock-store offline
```

### 持久化配置示例（`~/.xops/config.yaml`）

```yaml
mcp:
  transport: http
  listen: 127.0.0.1:8080
  enabled_tools: [core]          # 默认 6 个无头核心工具；可设为 [all]、[core, gui] 或自定义子集
  transfer_root: ~/.xops/transfers
  artifact_root: ~/.xops/artifacts
  auth:
    token_ref:
      store: offline
      item: mcp-bearer-token
```

### 常见客户端接入示例

**Claude Desktop / Cursor / Antigravity（`stdio`，JSON）**：

```json
{
  "mcpServers": {
    "xops": {
      "command": "xops",
      "args": ["mcp", "serve"],
      "env": {
        "XOPS_HOME": "/path/to/.xops"
      }
    }
  }
}
```

> 若客户端未继承你的 `PATH`，可将 `"command"` 改为 `which xops`（Windows 为 `where.exe xops`）输出的绝对路径；如需自定义沙箱目录，在 `args` 追加 `"--transfer-root"`、`"..."`。

**Codex（`~/.codex/config.toml`，`stdio`）**：

```toml
[mcp_servers.xops]
command = "xops"
args = ["mcp", "serve"]
```

**Streamable HTTP 客户端示例**：

```json
{
  "mcpServers": {
    "xops": {
      "url": "http://127.0.0.1:8080/mcp",
      "headers": {
        "Authorization": "Bearer <your-token>"
      }
    }
  }
}
```

### `xops mcp` 启动标志

| 标志 | 说明 |
| --- | --- |
| `--transport <mode>` | 传输模式：`stdio`（默认）\| `http` |
| `--listen <addr>` | HTTP 监听地址（默认 `127.0.0.1:8080`） |
| `--public-url <url>` | 对外通告的公共 origin（仅允许 `http(s)://host[:port]`，禁止子路径、凭据和查询串；自动将其 Host 与 Origin 加入白名单） |
| `--tools <list>` | 启用的 MCP 工具或预设（默认 `core`：6 个无头核心工具，`gui` 默认关闭；支持 `core`、`all`、`core,gui` 或逗号分隔子集如 `nodes,terminal_exec,file`；可重复指定，未知工具或空值失败关闭） |
| `--token-ref <store/item>` | 从 Vault 读取 HTTP Bearer Token（与 `--token-file`、`--token-env` 三选一互斥；支持启动期解锁的 `passphrase` 离线库） |
| `--token-file <path>` | 从仅属主可读的私密文件读取 Bearer Token（必须位于沙箱目录外） |
| `--token-env <VAR>` | 从环境变量读取 Bearer Token（启动后即转为无明文 HMAC 校验器并清零原缓冲） |
| `--unlock-vault` | 要求在启动期解锁锁定的 `passphrase` 离线库（仅当前进程内存、只读；无可用通道时立即失败；`stdio` 下经 `/dev/tty` 提示，不污染 JSON-RPC `stdin`/`stdout`） |
| `--unlock-store <store>` | 限定启动期解锁的 `passphrase` 离线库名称（可重复或逗号分隔；存在多个锁定口令库且使用单一秘密源时必填） |
| `--unlock-passphrase-stdin` | 启动期从管道 `stdin` 读取单行主口令（上限 `1024 B`，去尾 `\r\n` 后即刻清零；**仅限 `--transport http`**，与 `stdio` 及 `--unlock-passphrase-env` 互斥） |
| `--unlock-passphrase-env <VAR>` | 启动期从指定环境变量名读取离线库主口令（支持 `http` 与 `stdio`，与 `--unlock-passphrase-stdin` 互斥；不提供明文口令标志） |
| `--transfer-root <dir>` | MCP 文件传输沙箱根目录（支持 `~/` 与相对路径；默认 `$XOPS_HOME/transfers`，按需创建） |
| `--artifact-root <dir>` | MCP 命令折叠输出产物（上限 `16 MiB`）与 GUI 截图沙箱目录（默认 `$XOPS_HOME/artifacts`；嵌入模式下未配置时，仅 `gui` 截图回退至 `transfer_root`，`local_artifact` 降级为 `truncate_only`，`read_artifact` 返回 `sandbox_unconfigured`） |
| `--allow-non-loopback` | 允许监听非回环地址（默认拒绝；开启时**必须**配置 Bearer Token） |
| `--allowed-origin <origin>` | 额外允许的非回环 HTTP `Origin`（可重复，支持逗号分隔） |
| `--allowed-host <host>` | 额外允许的非回环 HTTP `Host`（可重复，支持逗号分隔） |
| `--header-timeout` / `--shutdown-timeout` | 读请求头超时（默认 `10s`）/ 优雅停机超时（默认 `5s`） |
| `--max-sessions` / `--max-tracked-handles` | 最大并发 HTTP 会话数（默认 `64`）/ 最大活跃句柄数（默认 `256`） |
| `--max-message-bytes` / `--http-chunk-size` | 单条 JSON-RPC 报文上限（默认 `4 MiB`，最高 `32 MiB`）/ HTTP 流分片大小（默认 `1 MiB`，范围 `4 KiB..64 MiB`） |
| `--max-auth-concurrency <n>` | HTTP Bearer Token 并发鉴权上限（默认 `64`，最大 `4096`） |
| `--prune-superseded-journals` / `--fail-on-corrupt-journal` | 启动恢复时清理旧世代传输日志（默认 `true`，可传 `=false` 关闭）/ 遇损坏日志直接中止启动（默认 `false`） |
| `--policy <profile>` | 安全策略档（MCP 默认 **`strict_agent`**） |
| `--lang <en\|zh>` | 仅影响 CLI 帮助与启动报错；MCP 协议工具描述与响应恒为**规范英文** |

## 2. 安全隔离边界、私钥白名单与只读 Vault

MCP 模式默认按最小权限隔离运行：

### 目录沙箱与敏感文件隔离

- MCP 禁止任意读取宿主机文件，也不弹出或回落到宿主机终端 TTY。常规本地 I/O 仅限 `--transfer-root` 与 `--artifact-root` 目录，符号链接策略锁定为 `reject`。
- 以下功能在 MCP 中永久禁用：顶层 `adhoc_rules`、默认 `~/.ssh/id_*` 探测、`vault.remember_prompted`（强制 `never`）、基于本地文件的导入（`file_path` / `follow_includes` / `prune`），以及修改被 `adhoc_rules` 引用的 Profile。
- 启动期强制校验：**`vault.stores.<name>.key_file`、已配置 SSH 私钥文件与 `mcp.auth.token_file` 均不得位于 `transfer_root` 或 `artifact_root` 内**，防止沙箱文件工具越权读取凭据。

### 私钥白名单、`ssh-agent` 与只读凭据库

- **启动期冻结私钥白名单**：启动前已在 `config.yaml` 中配置的私钥（含无密私钥、绑定 Vault `passphrase_ref` + `key_fingerprint` 的加密私钥及证书）构成不可变的启动期白名单。仅在授权 SSH 拨号时校验后只读加载：须为常规文件、非软链、上限 `1 MiB`，且满足仅属主可读权限（Unix 属主匹配且无 group/other 位如 `0600`/`0400`，或 Windows 仅当前用户 ACL）。
- **新增密钥需重启**：运行期通过 MCP `nodes` 工具动态新增的私钥路径会被拒绝且不触盘；在 `config.yaml` 中添加新私钥后重启 MCP 即可生效。
- **`ssh-agent` 支持**：未绑定 Vault 口令的加密私钥或硬件密钥，可提前加载至本机 `ssh-agent`（Unix `SSH_AUTH_SOCK` / Windows `\\.\pipe\openssh-ssh-agent`）。
- **只读 Vault（不依赖 CLI 解锁代理）**：MCP 强制将全部 Vault 设为 `read_only: true`、`non_interactive: true`，且 `SessionCache = nil`（不连接也不拉起 CLI 本地解锁代理 `run/va.sock`），支持只读访问 `offline_aead`（`key_file` 或启动期解锁的 `passphrase`）、`os_keychain` 与 `external_helper`。
- **启动期一次性口令解锁**：在绑定 HTTP/`stdio` 监听与加载 `--token-ref` **之前**完成进程内解锁，因此存放在 `passphrase` 离线库中的 `--token-ref` 可直接读取：
  - `--transport http`：在交互终端启动时自动经 `stderr`/TTY 提示主口令（隐藏回显、禁用 askpass、零 `stdout` 污染）；也支持显式传入 `--unlock-vault`、`--unlock-passphrase-stdin`（仅 HTTP）或 `--unlock-passphrase-env <VAR>`。
  - `--transport stdio`：不占用 JSON-RPC `stdin`/`stdout`，支持 `--unlock-passphrase-env <VAR>`，或在显式传入 `--unlock-vault` 时经控制终端 `/dev/tty` 提示。若无可用解锁通道且未传 `--unlock-vault`，服务不阻塞启动并在 `stderr` 打印告警；错误口令会在绑定端口前快速失败。
  - 启动解锁完成后立即丢弃临时引导交互器，MCP 运行期全程保持 `Interaction = nil`、`OperatorReadFS = nil` 与零运行期 TTY。
- **空闲自动锁 TTL 差异**：MCP 启动期解锁的 `passphrase` 离线库使用进程级生命周期 **`UnlockIdleTTL = 0`**（随 MCP 进程存活，进程退出时清零内存，避免长驻服务空闲 15 分钟后静默自锁）；`key_file` 离线库保持默认 **`5m`** 空闲自动锁 TTL（按需无头重解）。

### 默认 `strict_agent` 熔断与人工审批（`elicitation/create`）

- MCP 默认启用 `strict_agent`：任何终态审计日志写失败都会触发不可逆熔断（返回 `503` / `-32001 gate_halted`），自动吊销活跃句柄并取消客户端在途审批弹窗。
- 全部 7 个工具都不接受自签 `approval` 参数（传入报 `-32602`）；旧配置中若残留已移除的 `policy.guardrail.no_elicit_fallback`，启动时会直接报错。
- 操作命中审批阈值时，服务端通过 MCP `elicitation/create`（Form 模式）由客户端 UI 交由人工确认。若客户端不支持 MCP `2025-06-18`/`2025-11-25` Form Elicitation，或 HTTP 请求未声明支持 SSE，服务直接失败关闭（`-32002 elicitation_unsupported`）。
- 在可信开发或测试环境中，如需允许 `exec` 等中风险操作免审批执行，请在 `config.yaml` 中显式调整 `policy.guardrail.approval_threshold: dangerous` 或按节点配置 `policy.guardrail.node_overrides`（如 `"dev-*": dangerous`）。提权、`protected_paths` 与 `blocked_patterns` 仍全程生效。

### 启动期自动对账

服务接收请求前会自动完成审计崩溃锁对账与中断的传输 WAL 恢复，不确定提交的日志会被安全隔离并报告。

## 3. Streamable HTTP 端点与内置 Bearer 鉴权

启用 `--transport http` 后，服务端暴露三个受 Host/Origin 防护（防 DNS 重绑定与 CSRF）、Bearer 鉴权与熔断保护的端点：

| 端点 | 方法 | 作用 |
| --- | --- | --- |
| `/mcp` | `POST` / `GET` / `DELETE` | Streamable HTTP JSON-RPC 2.0 端点，负责会话初始化、工具调用、SSE 审批通道与会话关闭 |
| `/transfers/{transfer_id}/stream` | `PUT` / `POST` / `GET` | 最高 **10 GiB** 恒定内存（默认 1 MiB 分片）流式上传/下载端点，校验 Bearer Token 与 `Mcp-Session-Id` 归属；已移除旧头 `X-Xops-Approval`（传入返 `400 invalid_header`） |
| `/healthz` | `GET` | 轻量健康探针（免 Bearer 鉴权），正常返回 `{"ready":true,"halted":false}`，未就绪、已关闭或熔断时返回 HTTP `503` |

### `/mcp` 会话与请求头规则

- **会话初始化（`POST initialize`）**：协商并冻结协议版本与 Elicitation 能力，签发 `Mcp-Session-Id`。默认最多 64 并发会话，满额时优先驱逐空闲会话，全忙返回 `503 server_busy`。在同一活跃会话上重复 `initialize` 返回 `400`。
- **会话与协议头校验**：后续请求须携带 `Mcp-Session-Id`，并校验可选的 `MCP-Protocol-Version` 头（不支持的版本返回 `400 invalid_protocol_version`）。
  - 在 `POST /mcp` 上：缺失 `Mcp-Session-Id` 返回 **`400 Bad Request`**（`invalid_session`），未知或已关闭的 `Mcp-Session-Id` 返回 **`404 Not Found`**（`invalid_session`）。
  - 在 `GET` / `DELETE /mcp` 上：缺失或未知均返回 `404`。
- **审批流与惰性 SSE 升级**：触发审批的 `POST /mcp` 须显式携带 `Accept: application/json, text/event-stream`（`*/*` 与 `q=0` 不视为支持 SSE）。无需审批的调用直接返回 JSON；触发审批时惰性升级为 SSE 流并每 `15s` 发送 `: keepalive`。
- **审批响应与取消**：客户端通过并行 `POST /mcp` 回传审批响应或取消通知，正常返回 **`202 Accepted`**。在有效会话上提交未知、过期或重复的审批 ID 返回 **`400 Bad Request`**（`unknown_elicitation_response`）。
- **独立 SSE 与关闭会话**：`GET /mcp`（带 `Accept: text/event-stream`）建立 SSE 通道；`DELETE /mcp` 销毁会话并排空在途请求。

### Bearer Token 鉴权规则

- **三选一互斥**：配置 `token_ref`（从 Vault 读取并常量时间校验）、`token_file`（仅属主可读私密文件）或 `token_env`（环境变量名，启动后立即转为无明文 HMAC 校验器并清零原缓冲）之一。
- **非回环强制鉴权**：绑定 `127.0.0.1`/`::1` 时鉴权可选；开启 `--allow-non-loopback` 时必须配置上述三选一 Bearer Token。
- **TLS 建议**：服务端不直接终止 HTTPS TLS。跨不可信网络部署时请前置 TLS 反向代理，并配合 `--public-url`、`--allowed-host` 与 `--allowed-origin`。

## 4. 10 GiB 流式传输与一次性沙箱传输

### 流式上传（`transfer` 工具 + `PUT /transfers/{id}/stream`）

1. 通过 `/mcp` 调用 `transfer`（`action: "start"`, `direction: "upload"`, `target`, `remote_path`, `total_bytes`，可选 `expected_digest`、`perm`/`perm_octal`），获取 `transfer_id`、受管句柄与 `http_stream_path`（仅 HTTP 模式返回）。
2. 向 `PUT /transfers/{transfer_id}/stream?commit=true` 发送原始字节流，请求头携带 `Mcp-Session-Id`；断点续传可附加 `X-Xops-Start-Offset: <bytes>`。
3. 服务端按定长分片直写远端并记录双代 CRC32 WAL；带 `?commit=true` 且传满 `total_bytes` 时自动校验并原子提交，返回 SHA-256 摘要。

### 流式下载（`transfer` 工具 + `GET /transfers/{id}/stream`）

1. 通过 `/mcp` 调用 `transfer`（`action: "start"`, `direction: "download"`, `target`, `remote_path`, `local_dest` 或别名 `local_path`）。下载分片写入 `--transfer-root` 沙箱，不返回 Base64（小文件内联读取请直接使用 `file read`）。
2. 请求 `GET /transfers/{transfer_id}/stream`（携带 `Mcp-Session-Id`）。服务端拉取并提交至沙箱后以 `application/octet-stream` 流式回传，响应头附带 `X-Xops-Transfer-Id`、`X-Xops-Transfer-State` 与 `X-Xops-Transfer-Digest`。

### 审批边界、一次性沙箱传输与覆盖规则

- **单次审批与跨会话隔离**：默认策略下仅在 `start(direction="upload")` 或 `resume` 时审批一次；后续同一会话内的分片与提交在已获准句柄上按 `safe` 风险执行。其他会话访问会被拒绝（HTTP `403 session_mismatch` / JSON-RPC `-32003 authorization_denied`）。
- **一次性沙箱上传/下载（`transfer` `action: "upload" | "download"`）**：面向 `--transfer-root` 内的文件或目录，支持 `recursive`、`max_files`、`max_bytes`、`resume`、`overwrite`（默认 `false`，目标已存在时返回 `already_exists`）、`no_clobber`，符号链接锁定为 `reject`。
- **`expected_anchor` 乐观锁覆盖范围**：`expected_anchor` 仅适用于 `file`（`write`/`rename`）以及上传方向的流式 `transfer`（`start(direction="upload")` 与上传 `resume`）。下载和一次性 `upload`/`download` 均须显式传入 `overwrite: true`。

### `/transfers/{id}/stream` HTTP 状态码映射

| HTTP 状态码 | 错误码与原因 |
| --- | --- |
| `400 Bad Request` | 携带已废弃 `X-Xops-Approval`（`invalid_header`），或参数、方向、偏移无效（`invalid_params`、`direction_mismatch`、`invalid_offset`） |
| `401 Unauthorized` | Bearer 鉴权失败（`unauthorized`）或会话头无效（`invalid_session`） |
| `403 Forbidden` | Host/Origin 未在白名单（`forbidden_origin_or_host`）、跨会话访问（`session_mismatch`）或策略拒绝（`authorization_denied`） |
| `404 Not Found` | 路径无效（`not_found`）或传输句柄不存在/已结束（`transfer_not_found`） |
| `405 Method Not Allowed` | 非 `GET`/`PUT`/`POST` 方法（`method_not_allowed`） |
| `409 Conflict` | 句柄失效、沙箱未配置、锚点变化、目标已存在或状态非法（`handle_not_found`、`sandbox_unconfigured`、`anchor_mismatch`、`already_exists`、`not_found`、`invalid_state`） |
| `413 Request Entity Too Large` | 上传字节流超出声明的 `total_bytes`（`transfer_size_exceeded`） |
| `428 Precondition Required` | 极端策略要求数据面再次审批时无法在二进制流端点弹窗（`elicitation_unsupported`，可改经 `/mcp` `transfer` 工具操作） |
| `503 Service Unavailable` | 服务已熔断或遇到不确定提交（`gate_halted`、`uncertain_outcome`） |

## 5. 双向审批（`elicitation/create`）与并发要点

- **协议协商**：客户端须协商 MCP `2025-06-18` 或 `2025-11-25` 并声明 Form Elicitation 能力（`capabilities.elicitation: {}` 或 `{"form": {}}`）。服务端向客户端 UI 展示脱敏英文摘要与受限表单（`confirm: boolean` + 可选审计备注 `comment <= 256 B`）；仅当 `action: "accept"` 且 `confirm: true` 时经二次防漂移校验后放行。
- **并发与队列上限**：
  - `stdio` 读写分离，默认并发槽 `32`、上限 `256`，满额返回 `-32006 server_busy`。
  - 单会话审批串行排队默认上限 `8`、最大 `32`，满额返回 `-32003 approval_queue_full`。
  - HTTP 在无需审批时直接返回 JSON，触发审批时惰性升级为 POST SSE 并发送心跳。客户端取消、审批过期或服务熔断时，服务端均会主动下发 `notifications/cancelled` 关闭残留弹窗。

## 相关参考

- [MCP 协议参考](../reference/mcp)：全部 7 个工具的 `action` 列表、参数约束、输出折叠与错误码映射
- [MCP 隧道与多路复用工具](./mcp-tunnels)：使用 `tunnel` 工具管理端口转发与 ControlMaster
- [配置参考](../reference/config)：顶层 `mcp:` 与 `policy.guardrail` 完整字段说明
