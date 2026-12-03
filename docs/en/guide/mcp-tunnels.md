# MCP Tunnel and Mux Tools

In XOps v2, `tunnel` is one of the 7 first-class discriminated MCP tools and works identically over both **`stdio`** and **Streamable HTTP** transports. It enables AI assistants to create, inspect, and close local/remote/dynamic SOCKS5/StreamLocal/TUN forwards and ControlMaster multiplexers under full guardrail and audit enforcement.

## 1. Nine Supported Actions (`action`)

| Category | `action` | Purpose |
| --- | --- | --- |
| **Port & TUN Forwarding** | `start_forward` | Open a managed forward and return a generation-bound `handle` / `handle_token` (supports `request_id` idempotency and `ttl_seconds` auto-reclaim) |
| | `inspect_forward` | Inspect bound address and live state of a managed forward |
| | `stop_forward` | Stop and release a managed forward handle |
| **ControlMaster Mux** | `start_mux` | Start a managed ControlMaster multiplexer session (supports `request_id` idempotency and `ttl_seconds` auto-reclaim) |
| | `inspect_mux` | Inspect a managed ControlMaster session |
| | `stop_mux` | Stop and release a managed ControlMaster session |
| | `probe_mux` | Probe liveness of an existing ControlMaster socket |
| | `control_mux` | Send a control command (`mux_action`: `check` \| `forward` \| `cancel` \| `exit` \| `stop`) |
| **Inventory** | `list` | List all active managed forwards and ControlMaster sessions (including `request_id`, `created_at`, and `expires_at`) |

## 2. Forwarding Modes and Examples

`start_forward` supports all 4 `direction` values (`local`, `remote`, `dynamic`, `tun`) and both `tcp` and `unix` (StreamLocal) endpoint kinds:

### Local Port Forward (`-L`)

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

### Remote Port Forward (`-R`)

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

### Dynamic SOCKS5 (`-D`) and StreamLocal (`unix`)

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
  "bind_addr": "<path inside TransferRoot or ArtifactRoot>/xops-local.sock",
  "target_kind": "unix",
  "target_addr": "/var/run/docker.sock"
}
```

### List, Inspect, Idempotency, TTL, and Stop

Call `action: "list"` to enumerate all active managed tunnels, or pass the `handle` / `handle_token` returned by `start_forward`. On `start_forward` and `start_mux`, optional `request_id` (`1..128` chars, bounded 256-entry idempotency table with `specDigest` drift detection) prevents duplicate tunnels across retries, and `ttl_seconds` (`1..86400`) schedules automatic teardown via a managed `conc.Nursery` with audit and event logging:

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

## 3. ControlMaster Multiplexing Example

`start_mux` expands OpenSSH tokens such as `~` and `%C` through `ControlPath` and returns the concrete expanded `socket_path`:

```json
{
  "action": "start_mux",
  "target": "web-01",
  "socket_path": "~/.xops/mcp-mux-%C",
  "control_master": "yes",
  "control_persist": "10m"
}
```

For subsequent `probe_mux` or `control_mux` calls, **an explicit `socket_path` is used verbatim without expanding `~` or `%C`**—pass the exact expanded `socket_path` returned by `start_mux` (or omit `socket_path` when `options.control.path` is configured in `~/.xops/config.yaml`):

```json
{
  "action": "control_mux",
  "target": "web-01",
  "socket_path": "<expanded-socket_path-returned-by-start_mux>",
  "mux_action": "check"
}
```

## 4. Handle Lifecycle and Security Boundaries

- **Generation-Bound Handles**: Active forwards and mux masters are tracked by `ManagedHandle` with generation tokens to prevent ABA handle confusion.
- **Deterministic Cleanup & Circuit-Break Revocation**:
  - When the MCP server shuts down (`Close`), all ephemeral managed handles (PTY, Forward, Mux, GUI) are cleanly closed so no orphan listeners remain.
  - If the Engine enters `Halted` under `strict_agent`, all active handles are revoked immediately.
- **MCP Tunnel & Mux Hardening (ADR-019)**:
  - **Local Unix Socket Confinement (`-L` / `-D`)**: Local Unix `bind_addr` paths are strictly confined to configured `TransferRoot` or `ArtifactRoot` directories, enforce `StreamLocalBindUnlink=no`, and combine `ScopedRootFS` pre-checks with kernel-level anti-symlink confinement (`osfs.ConfineRoot`).
  - **Non-Loopback Local TCP Binds Denied**: Local TCP `bind_addr` must bind an explicit loopback address (such as `127.0.0.1:<port>` or `[::1]:<port>`); empty host, `*`, `0.0.0.0`, `::`, and non-loopback addresses are rejected.
  - **Reverse Dynamic SOCKS5 (`-R`) Denied**: Explicit-target remote forwards (`-R`) are allowed, while reverse dynamic SOCKS5 (targetless `-R`) is physically rejected.
  - **No Local Unix via `control_mux`**: Adding forwards via `control_mux` (`mux_action=forward`) denies local Unix sockets; agents must use sandbox-enforced `start_forward` for local Unix binds.
  - **Agent Forwarding & Inbound Native Mux Disabled**: Dedicated `MCPSession` enforces `DisallowForwardAgent=true` (inherited config values are trimmed to disabled; explicit requests are rejected) and `DisallowNativeMux=true` (blocks inbound `/usr/bin/ssh` `SCM_RIGHTS` sessions).
  - **L2 TUN Unsupported**: `direction=tun` supports L3 `point_to_point` (with OpenSSH 4-byte AF framing); L2 `ethernet` returns `unsupported`.
  - **`adhoc_rules` & Read-Only DNS Isolation**: MCP enforces `AllowAdHocRules=false` (empty `adhoc_rules` via `InventoryService.ForMCPSandbox()`) and `AllowDNSResolve=false` (zero outbound DNS probing in read-only `resolve`).
- **Auth Prerequisite**: Like all MCP tools, `tunnel` operates with `OperatorReadFS == nil`; preload private keys into **`ssh-agent`** (see [MCP Server Security Boundary](./mcp-http)).
