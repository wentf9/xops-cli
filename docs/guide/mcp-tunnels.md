# MCP 隧道与多路复用工具

在 XOps v2 中，`tunnel` 是内置 MCP 服务端的 7 大标准判别式工具之一，在 **`stdio`** 与 **Streamable HTTP** 两种传输模式下均完整可用。通过 `tunnel` 工具，AI 助手可以在安全护栏和审计约束下创建、检查与关闭 SSH 端口转发、动态 SOCKS5、StreamLocal Unix 套接字、TUN 隧道以及 ControlMaster 多路复用会话。

## 1. 支持的 9 个操作（`action`）

| 类别 | `action` | 功能 |
| --- | --- | --- |
| **转发管理** | `start_forward` | 建立受管转发并返回带世代校验的 `handle` / `handle_token`（支持 `request_id` 幂等与 `ttl_seconds` 自动回收） |
| | `inspect_forward` | 查询受管转发的实时绑定地址与状态 |
| | `stop_forward` | 停止并释放指定受管转发句柄 |
| **ControlMaster 复用** | `start_mux` | 启动并托管 ControlMaster 多路复用主控会话（支持 `request_id` 幂等与 `ttl_seconds` 自动回收） |
| | `inspect_mux` | 查询受管 ControlMaster 主控会话状态 |
| | `stop_mux` | 停止并释放受管 ControlMaster 主控会话 |
| | `probe_mux` | 探测指定 `socket_path` / 目标的外部或既有 ControlMaster 存活状态 |
| | `control_mux` | 向活跃 ControlMaster 发送控制命令（`mux_action`: `check` \| `forward` \| `cancel` \| `exit` \| `stop`） |
| **全局检视** | `list` | 列出当前 MCP 服务端全部活跃的受管转发与 ControlMaster 句柄（含 `request_id`、`created_at` 与 `expires_at`） |

## 2. 转发类型与调用示例

`start_forward` 支持全部 4 类 `direction`（`local` / `remote` / `dynamic` / `tun`）及 `tcp` / `unix` 两种端点类型：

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

### 动态 SOCKS5 代理（`-D`）与 StreamLocal（`unix`）

```json
{
  "action": "start_forward",
  "target": "web-01",
  "direction": "dynamic",
  "bind_kind": "tcp",
  "bind_addr": "127.0.0.1:1080"
}
```

```json
{
  "action": "start_forward",
  "target": "web-01",
  "direction": "local",
  "bind_kind": "unix",
  "bind_addr": "<TransferRoot 或 ArtifactRoot 内的路径>/xops-local.sock",
  "target_kind": "unix",
  "target_addr": "/var/run/docker.sock"
}
```

### 检查、列举与关闭转发

使用 `action: "list"` 可随时盘点全部活跃受管隧道，或使用 `start_forward` 返回的 `handle` / `handle_token` 精确操作该世代会话；在 `start_forward` / `start_mux` 中传入可选 `request_id`（`1..128` 字符，256 条有界幂等表，绑定参数摘要防漂移）与 `ttl_seconds`（`1..86400`，托管 `conc.Nursery` 到期自动回收并记录审计与事件）可防重复建链并保障自动过期清理：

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
{
  "action": "list"
}
```

```json
{
  "action": "inspect_forward",
  "handle_token": "<token-from-start_forward>"
}
```

```json
{
  "action": "stop_forward",
  "handle_token": "<token-from-start_forward>"
}
```

## 3. ControlMaster 多路复用示例

`start_mux` 会通过 `ControlPath` 展开 `~` 与 `%C` 等 OpenSSH 令牌，并在结果中返回展开后的具体 `socket_path`：

```json
{
  "action": "start_mux",
  "target": "web-01",
  "socket_path": "~/.xops/mcp-mux-%C",
  "control_master": "yes",
  "control_persist": "10m"
}
```

后续调用 `probe_mux` 或 `control_mux` 时，**显式 `socket_path` 按字面路径使用，不会再展开 `~` 或 `%C`**——请直接传入 `start_mux` 返回的具体展开路径（或当 `~/.xops/config.yaml` 已配置 `options.control.path` 时省略 `socket_path`）：

```json
{
  "action": "control_mux",
  "target": "web-01",
  "socket_path": "<expanded-socket_path-returned-by-start_mux>",
  "mux_action": "check"
}
```

## 4. 受管句柄生命周期与安全边界

- **世代防串扰**：所有活跃转发与 Mux 会话均以不可伪造的世代句柄（`ManagedHandle`）追踪，防止句柄复用误关其他会话。
- **自动停机与熔断吊销**：
  - MCP 服务端正常关闭（`Close`）时会自动清理全部非持久化受管句柄（PTY、Forward、Mux、GUI），不会遗留孤儿监听端口。
  - 若在 `strict_agent` 下发生审计写失败进入 `Halted` 熔断态，引擎会立即吊销全部活跃受管句柄并拒绝后续调用。
- **MCP 隧道与复用强制隔离加固（ADR-019）**：
  - **本地 Unix 套接字沙箱（`-L` / `-D`）**：本地 Unix `bind_addr` 严格限制在已配置的 `TransferRoot` 或 `ArtifactRoot` 目录内，强制关闭 `StreamLocalBindUnlink`（`StreamLocalBindUnlink=no`），并结合 `ScopedRootFS` 预检与内核级防软链逃逸约束（`osfs.ConfineRoot`）阻断任意目录穿刺与悬空软链覆盖。
  - **禁止非回环本地 TCP 监听**：本地 TCP `bind_addr` 仅允许显式回环地址（如 `127.0.0.1:<port>`、`[::1]:<port>`），空主机、`*`、`0.0.0.0`、`::` 或非回环网卡地址均直接拒绝。
  - **禁止 `-R` 反向动态 SOCKS5**：允许指定目标地址的 `-R` 远端转发，但物理拒绝反向动态 SOCKS5（省略目标地址的 `-R`）。
  - **禁止 `control_mux` 本地 Unix 转发**：通过 `control_mux`（`mux_action=forward`）动态追加转发时拒绝本地 Unix 路径，Agent 侧本地 Unix 转发统一走受沙箱约束的 `start_forward`。
  - **禁用 Agent 转发与入站原生 Mux**：独立 `MCPSession` 强制 `DisallowForwardAgent=true`（配置继承裁剪为禁用，显式请求直接拒绝）与 `DisallowNativeMux=true`（拒绝外部 `/usr/bin/ssh` 入站 `SCM_RIGHTS` 会话）。
  - **L2 TUN 明确不支持**：`direction=tun` 仅支持 L3 `point_to_point`（含 OpenSSH 4 字节 AF 帧头），L2 `ethernet` 返回 `unsupported`。
  - **`adhoc_rules` 与只读 DNS 隔离**：MCP 下恒置 `AllowAdHocRules=false`（经 `InventoryService.ForMCPSandbox()` 物理清空 `adhoc_rules`）与 `AllowDNSResolve=false`（只读 `resolve` 零外发 DNS 探测）。
- **认证前置提醒**：与所有 MCP 工具一致，`tunnel` 在 `OperatorReadFS == nil` 沙箱下运行，使用密钥认证的节点请通过 **`ssh-agent`** 提供签名（参见 [MCP 服务安全边界](./mcp-http)）。
