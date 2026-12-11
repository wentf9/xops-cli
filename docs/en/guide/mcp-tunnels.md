# MCP Tunnel and Mux Tools

`tunnel` is one of the default-enabled core tools in XOps's MCP server and works identically over **`stdio`** and **Streamable HTTP**. It creates, inspects, and closes SSH port forwards, dynamic SOCKS5 proxies, StreamLocal Unix sockets, L3 TUN tunnels, and ControlMaster sessions under guardrail and audit controls.

## 1. Nine Supported Actions (`action`)

| Category | `action` | Purpose |
| --- | --- | --- |
| **Port & TUN Forwarding** | `start_forward` | Open a managed forward and return a generation-bound `handle` / `handle_token` (supports `request_id` idempotency and `ttl_seconds` auto-reclaim) |
| | `inspect_forward` | Inspect bound address and live state of a managed forward |
| | `stop_forward` | Stop and release a managed forward handle |
| **ControlMaster Mux** | `start_mux` | Start a managed ControlMaster multiplexer session (supports `request_id` idempotency and `ttl_seconds` auto-reclaim) |
| | `inspect_mux` | Inspect a managed ControlMaster session |
| | `stop_mux` | Stop and release a managed ControlMaster session |
| | `probe_mux` | Probe liveness of an existing ControlMaster socket by `socket_path` / target |
| | `control_mux` | Send a control command (`mux_action`: `check` \| `conninfo` \| `channels` \| `forward` \| `cancel` \| `exit` \| `stop`; `proxy` is rejected) |
| **Inventory** | `list` | List all active managed forwards and ControlMaster sessions (including `request_id`, `created_at`, and `expires_at`) |

## 2. Forwarding Modes and Examples

`start_forward` supports 4 `direction` values (`local`, `remote`, `dynamic`, `tun`) and both `tcp` and `unix` (StreamLocal) endpoint kinds:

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

### Dynamic SOCKS5 (`-D`), StreamLocal (`unix`), and L3 TUN (`tun`)

```json
{
  "action": "start_forward",
  "target": "web-01",
  "direction": "dynamic",
  "bind_kind": "tcp",
  "bind_addr": "127.0.0.1:1080"
}
```

> Local Unix `bind_addr` accepts a relative path, which is automatically anchored inside `--transfer-root` (or `--artifact-root`):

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

### List, Inspect, Idempotency, TTL, and Stop

Pass optional `request_id` (`1..128` chars; tracked in a bounded 256-entry idempotency table with parameter-drift checks) on `start_forward` or `start_mux` to prevent duplicate tunnels across retries. Pass `ttl_seconds` (`1..86400`) to automatically reclaim the handle on expiry and record an audit entry:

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

## 3. ControlMaster Multiplexing Example

`start_mux` expands OpenSSH tokens such as `~` and `%C` and returns the concrete expanded `socket_path`. Because MCP has no interactive TTY prompt, set `control_master` to `"yes"` or `"auto"` (avoid `"ask"` or `"autoask"`):

```json
{
  "action": "start_mux",
  "target": "web-01",
  "socket_path": "~/.xops/mcp-mux-%C",
  "control_master": "yes",
  "control_persist": "10m"
}
```

For subsequent `probe_mux` or `control_mux` calls, **an explicit `socket_path` is used verbatim without expanding `~` or `%C`**. Pass the expanded `socket_path` returned by `start_mux`, or omit `socket_path` if `options.control.path` is set in `config.yaml`:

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

## 4. Handle Lifecycle and MCP Security Restrictions

- **Generation-bound handles and automatic cleanup**: Every active handle carries a generation token to prevent accidental reuse conflicts. Graceful MCP shutdown and `strict_agent` halts automatically close and revoke all active handles without leaving orphan listeners.
- **`tunnel` hardening constraints**:
  - **Local Unix socket sandboxing (`-L` / `-D`)**: Confined strictly inside `--transfer-root` or `--artifact-root`, forces `StreamLocalBindUnlink=no`, and blocks directory traversal and symlink escapes.
  - **Loopback-only local TCP binds**: Local TCP `bind_addr` on `tunnel` allows only explicit loopback addresses (e.g., `127.0.0.1:<port>`, `[::1]:<port>`), rejecting empty host, `*`, `0.0.0.0`, `::`, and non-loopback interfaces. For remote X11/VNC display forwarding, enable `gui` via `--tools all`, `--tools core,gui`, or `mcp.enabled_tools` and use `gui` `open_session`.
  - **No reverse dynamic SOCKS5 (`-R`)**: Explicit-target remote forwards are allowed; targetless `-R` reverse dynamic SOCKS5 is rejected.
  - **No local Unix forwards via `control_mux`**: Use sandbox-enforced `start_forward` for local Unix binds.
  - **No Agent forwarding or inbound native mux**: MCP tunnel sessions disable SSH Agent forwarding and block inbound `/usr/bin/ssh` sessions.
  - **TUN limits**: Supports L3 `point_to_point` on Linux and macOS; L2 `ethernet` returns `invalid_params` (`-32602`).
- **Auth note**: Private-key nodes configured in `config.yaml` before startup authenticate through the startup-frozen key allowlist; unbound encrypted keys can also use `ssh-agent` (see [MCP Server and HTTP Streaming](./mcp-http)).

## Related Documentation

- [MCP Server and HTTP Streaming](./mcp-http)
- [MCP Protocol Reference](../reference/mcp)
- [SSH, Tunnels, and Multiplexing](./ssh)
