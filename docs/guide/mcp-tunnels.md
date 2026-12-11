# MCP 隧道与多路复用工具

`tunnel` 是 XOps MCP 服务端默认启用的核心工具之一，在 **`stdio`** 与 **Streamable HTTP** 传输下均可用。它用于在护栏与审计约束下创建、查询和关闭 SSH 端口转发、动态 SOCKS5 代理、StreamLocal Unix 套接字、L3 TUN 隧道以及 ControlMaster 连接复用。

## 1. 支持的 9 个操作（`action`）

| 类别 | `action` | 功能 |
| --- | --- | --- |
| **转发管理** | `start_forward` | 建立受管转发并返回带世代校验的 `handle` / `handle_token`（支持 `request_id` 幂等与 `ttl_seconds` 自动回收） |
| | `inspect_forward` | 查询受管转发的实时绑定地址与状态 |
| | `stop_forward` | 停止并释放指定转发句柄 |
| **ControlMaster 复用** | `start_mux` | 启动受管 ControlMaster 多路复用主控（支持 `request_id` 幂等与 `ttl_seconds` 自动回收） |
| | `inspect_mux` | 查询受管 ControlMaster 会话状态 |
| | `stop_mux` | 停止并释放受管 ControlMaster 会话 |
| | `probe_mux` | 探测指定 `socket_path` / 目标的既有 ControlMaster 存活状态 |
| | `control_mux` | 向活跃 ControlMaster 发送控制命令（`mux_action`：`check` \| `conninfo` \| `channels` \| `forward` \| `cancel` \| `exit` \| `stop`；拒绝 `proxy`） |
| **全局列表** | `list` | 列出当前 MCP 服务端全部活跃的转发与 ControlMaster 句柄（含 `request_id`、`created_at` 与 `expires_at`） |

## 2. 转发类型与调用示例

`start_forward` 支持 4 种 `direction`（`local`、`remote`、`dynamic`、`tun`）以及 `tcp` 和 `unix`（StreamLocal）端点类型：

### 本地端口转发（`-L`）

```json
{
  "action": "start_forward",
  "target": "web-01",
  "direction": "local",
  "bind_kind": "tcp",
  "bind_addr": "127.0.0.1:18080",
  "target_kind": "tcp",
  "target_addr": "127.0.0.1:80"
}
```

### 远端端口转发（`-R`）

```json
{
  "action": "start_forward",
  "target": "worker-01",
  "direction": "remote",
  "bind_kind": "tcp",
  "bind_addr": "127.0.0.1:9000",
  "target_kind": "tcp",
  "target_addr": "127.0.0.1:3000"
}
```

### 动态 SOCKS5 代理（`-D`）、StreamLocal（`unix`）与 L3 TUN（`tun`）

```json
{
  "action": "start_forward",
  "target": "web-01",
  "direction": "dynamic",
  "bind_kind": "tcp",
  "bind_addr": "127.0.0.1:1080"
}
```

> 本地 Unix 套接字 `bind_addr` 支持相对路径，会自动锚定在 `--transfer-root`（或 `--artifact-root`）沙箱目录内：

```json
{
  "action": "start_forward",
  "target": "web-01",
  "direction": "local",
  "bind_kind": "unix",
  "bind_addr": "xops-local.sock",
  "target_kind": "unix",
  "target_addr": "/var/run/docker.sock"
}
```

```json
{
  "action": "start_forward",
  "target": "gateway-01",
  "direction": "tun",
  "tun_mode": "point_to_point",
  "tun_local_unit": 0,
  "tun_remote_unit": 0
}
```

### 列举、检查、幂等、TTL 与关闭转发

在 `start_forward` 或 `start_mux` 中传入可选的 `request_id`（`1..128` 字符，维护 256 条有界幂等表并检测参数漂移），可防止重试时重复建链。传入 `ttl_seconds`（`1..86400`）可在到期后自动回收句柄并记入审计日志：

```json
{
  "action": "start_forward",
  "target": "web-01",
  "direction": "local",
  "bind_kind": "tcp",
  "bind_addr": "127.0.0.1:18080",
  "target_kind": "tcp",
  "target_addr": "127.0.0.1:80",
  "request_id": "web01-http-preview-1",
  "ttl_seconds": 600
}
```

```json
{ "action": "list" }
```

```json
{ "action": "inspect_forward", "handle_token": "<token-from-start_forward>" }
```

```json
{ "action": "stop_forward", "handle_token": "<token-from-start_forward>" }
```

## 3. ControlMaster 多路复用示例

`start_mux` 会展开 `~` 与 `%C` 等 OpenSSH 路径令牌，并在结果中返回展开后的具体 `socket_path`。由于 MCP 下没有交互终端，`control_master` 请使用 `"yes"` 或 `"auto"`（不要使用 `"ask"` 或 `"autoask"`）：

```json
{
  "action": "start_mux",
  "target": "web-01",
  "socket_path": "~/.xops/mcp-mux-%C",
  "control_master": "yes",
  "control_persist": "10m"
}
```

后续调用 `probe_mux` 或 `control_mux` 时，**显式传入的 `socket_path` 按字面路径使用，不展开 `~` 或 `%C`**。请直接传入 `start_mux` 返回的展开路径；若已在 `config.yaml` 中配置 `options.control.path`，也可省略 `socket_path`：

```json
{
  "action": "control_mux",
  "target": "web-01",
  "socket_path": "<expanded-socket_path-returned-by-start_mux>",
  "mux_action": "check"
}
```

```json
{
  "action": "stop_mux",
  "handle_token": "<token-from-start_mux>"
}
```

## 4. 句柄生命周期与 MCP 安全限制

- **世代防串扰与自动清理**：每个活跃句柄都带有世代令牌，防止句柄复用时误关其他会话。MCP 服务正常关闭或进入 `strict_agent` 熔断态时，会自动关闭并吊销全部活跃受管句柄，不遗留孤儿监听端口。
- **`tunnel` 专属安全加固**：
  - **本地 Unix 套接字沙箱（`-L` / `-D`）**：严格限定在 `--transfer-root` 或 `--artifact-root` 沙箱目录内，强制不自动删除已有套接字（`StreamLocalBindUnlink=no`），并阻断目录穿越与软链逃逸。
  - **本地 TCP 仅限回环**：`tunnel` 的本地 TCP `bind_addr` 仅允许显式回环地址（如 `127.0.0.1:<port>`、`[::1]:<port>`），拒绝空主机、`*`、`0.0.0.0`、`::` 与非回环网卡。如需转发远程 X11/VNC 显示端口，可通过 `--tools all`、`--tools core,gui` 或 `mcp.enabled_tools` 开启 `gui` 工具后使用其 `open_session`。
  - **拒绝 `-R` 反向动态 SOCKS5**：仅允许指定目标地址的 `-R` 远端转发，拒绝省略目标地址的反向动态 SOCKS5。
  - **禁止经 `control_mux` 追加本地 Unix 转发**：本地 Unix 转发必须走受沙箱约束的 `start_forward`。
  - **禁用 Agent 转发与外部原生 Mux 入站**：MCP 隧道会话强制禁用 SSH Agent 转发与外部 `/usr/bin/ssh` 入站复用。
  - **TUN 限制**：仅支持 Linux 和 macOS 上的 L3 `point_to_point`；L2 `ethernet` 返回 `invalid_params`（`-32602`）。
- **认证前置提醒**：启动前已在 `config.yaml` 中配置的私钥节点可直接通过启动期冻结密钥白名单认证，未绑定 Vault 口令的加密私钥可配合本机 `ssh-agent` 使用（详见 [MCP 服务与 HTTP 流式传输](./mcp-http)）。

## 相关参考

- [MCP 服务与 HTTP 流式传输](./mcp-http)
- [MCP 协议参考](../reference/mcp)
- [SSH、隧道与多路复用](./ssh)
