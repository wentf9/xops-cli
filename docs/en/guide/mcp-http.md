# MCP Server and HTTP Streaming

XOps includes a built-in MCP server supporting **`stdio`** and **Streamable HTTP** transports, along with a resumable streaming file-transfer endpoint up to **10 GiB**.

The server negotiates MCP **`2025-11-25`** with fallback to `2025-06-18`, `2025-03-26`, and `2024-11-05`, supporting bidirectional `notifications/cancelled` and server-initiated `elicitation/create` human approvals. Seven tools are available in total: the 6 headless core tools (`core`) are enabled by default and `gui` is off by default. Use `--tools` or `mcp.enabled_tools` to opt into `gui` or restrict the server to a smaller tool subset to reduce context token usage.

## 1. Starting the MCP Server (`xops mcp`) and Client Configs

All MCP settings can be persisted under top-level `mcp:` in `~/.xops/config.yaml` with precedence **`CLI flags > config.yaml mcp: > defaults`** (`serve` is optional; see [Config Reference](../reference/config)).

### Command-Line Startup

```bash
# 1. Local stdio transport (uses ~/.xops/transfers and ~/.xops/artifacts sandboxes; enables 6 headless core tools, gui off)
xops mcp serve

# 1b. Opt into all 7 tools (including gui) or select a smaller subset to reduce context overhead
xops mcp serve --tools all
xops mcp serve --tools nodes,terminal_exec,file

# 2. Loopback Streamable HTTP transport (defaults to 127.0.0.1:8080; Bearer auth optional)
xops mcp serve --transport http --listen 127.0.0.1:8080 \
  --token-ref offline/mcp-bearer-token \
  --transfer-root ~/.xops/transfers --artifact-root ~/.xops/artifacts

# 3. Non-loopback bind (requires --allow-non-loopback and a Bearer token; place a TLS reverse proxy in front)
#    --public-url auto-adds its Host/Origin to allowlists; use --allowed-host / --allowed-origin for extra entries
xops mcp serve --transport http --listen 0.0.0.0:8080 \
  --allow-non-loopback \
  --token-file ~/.xops/mcp.token \
  --public-url https://mcp.internal.example \
  --allowed-origin https://agent.internal.example \
  --transfer-root ~/.xops/transfers

# 4. Persistent MCP with passphrase offline vaults (startup-only in-process read-only unlock; also enables --token-ref from passphrase vaults)
#    a) HTTP interactive TTY prompts automatically (or --unlock-vault to require)
#    b) HTTP piped stdin (HTTP only)
#    c) Environment variable name (HTTP and stdio)
printf '%s\n' "$VAULT_PASS" | xops mcp serve --transport http --listen 127.0.0.1:8080 \
  --token-ref offline/mcp-bearer-token --unlock-passphrase-stdin
XOPS_VAULT_PASS="$VAULT_PASS" xops mcp serve --transport stdio --unlock-passphrase-env XOPS_VAULT_PASS --unlock-store offline
```

### Persistent Config Example (`~/.xops/config.yaml`)

```yaml
mcp:
  transport: http
  listen: 127.0.0.1:8080
  enabled_tools: [core]          # default 6 headless core tools; use [all], [core, gui], or a custom subset
  transfer_root: ~/.xops/transfers
  artifact_root: ~/.xops/artifacts
  auth:
    token_ref:
      store: offline
      item: mcp-bearer-token
```

### Client Configuration Examples

**Claude Desktop / Cursor / Antigravity (`stdio`, JSON)**:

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

> If your MCP client does not inherit your shell `PATH`, set `"command"` to the absolute binary path from `which xops` (or `where.exe xops` on Windows). To customize sandboxes, append `"--transfer-root"`, `"..."` to `args`.

**Codex (`~/.codex/config.toml`, `stdio`)**:

```toml
[mcp_servers.xops]
command = "xops"
args = ["mcp", "serve"]
```

**Streamable HTTP Client Example**:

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

### `xops mcp` Launch Flags

| Flag | Description |
| --- | --- |
| `--transport <mode>` | Transport mode: `stdio` (default) \| `http` |
| `--listen <addr>` | HTTP listen address (default `127.0.0.1:8080`) |
| `--public-url <url>` | Public origin advertised behind a reverse proxy (strict `http(s)://host[:port]` only, no path/credentials/query; automatically adds its Host and Origin to allowlists) |
| `--tools <list>` | Enabled MCP tools or presets (default `core`: 6 headless tools with `gui` off; accepts `core`, `all`, `core,gui`, or comma-separated subsets such as `nodes,terminal_exec,file`; repeatable, fails closed on unknown or empty values) |
| `--token-ref <store/item>` | HTTP Bearer token from Vault (mutually exclusive with `--token-file` and `--token-env`; supports `passphrase` offline vaults unlocked at startup) |
| `--token-file <path>` | HTTP Bearer token from an owner-only file (must sit outside sandboxes) |
| `--token-env <VAR>` | HTTP Bearer token env var name (converted to a zero-plaintext HMAC verifier at startup and original buffer zeroed) |
| `--unlock-vault` | Require startup unlock of locked `passphrase` offline vaults (process-scoped, read-only; fails fast if no unlock channel exists; on `stdio` prompts via `/dev/tty` without touching JSON-RPC `stdin`/`stdout`) |
| `--unlock-store <store>` | Limit startup unlock to named `passphrase` offline store(s) (repeatable or comma-separated; required for single-secret sources when multiple locked `passphrase` stores exist) |
| `--unlock-passphrase-stdin` | Read a single-line passphrase from `stdin` on startup (max `1024 B`, trailing `\r\n` stripped, zeroed immediately; **`--transport http` only**, mutually exclusive with `stdio` and `--unlock-passphrase-env`) |
| `--unlock-passphrase-env <VAR>` | Read vault passphrase from the named environment variable on startup (works on both `http` and `stdio`, mutually exclusive with `--unlock-passphrase-stdin`; no plaintext passphrase flag exists) |
| `--transfer-root <dir>` | Sandbox root for MCP file transfers (expands `~/` and relative paths; defaults lazily to `$XOPS_HOME/transfers`) |
| `--artifact-root <dir>` | Sandbox root for spilled command outputs (`16 MiB` disk cap) and GUI screenshots (defaults lazily to `$XOPS_HOME/artifacts`; if unset in embedded mode, only `gui` screenshots fall back to `transfer_root`, `local_artifact` degrades to `truncate_only`, and `read_artifact` returns `sandbox_unconfigured`) |
| `--allow-non-loopback` | Allow non-loopback HTTP bind (denied by default; **requires** a Bearer token when enabled) |
| `--allowed-origin <origin>` | Additional allowed non-loopback HTTP `Origin` (repeatable, CSV supported) |
| `--allowed-host <host>` | Additional allowed non-loopback HTTP `Host` (repeatable, CSV supported) |
| `--header-timeout` / `--shutdown-timeout` | Read-header timeout (default `10s`) / graceful shutdown timeout (default `5s`) |
| `--max-sessions` / `--max-tracked-handles` | Max concurrent HTTP sessions (default `64`) / max tracked handles (default `256`) |
| `--max-message-bytes` / `--http-chunk-size` | Max JSON-RPC message (default `4 MiB`, cap `32 MiB`) / HTTP streaming chunk (default `1 MiB`, range `4 KiB..64 MiB`) |
| `--max-auth-concurrency <n>` | Max concurrent HTTP Bearer verifications (default `64`, cap `4096`) |
| `--prune-superseded-journals` / `--fail-on-corrupt-journal` | Prune superseded WAL journals on startup (default `true`; pass `=false` to disable) / fail startup on corrupt journal (default `false`) |
| `--policy <profile>` | Policy profile (MCP defaults to **`strict_agent`**) |
| `--lang <en\|zh>` | Applies only to CLI help and startup errors; MCP wire tool schemas and responses always stay **canonical English** |

## 2. Security Isolation, Key Allowlist, and Read-Only Vaults

MCP mode enforces least-privilege isolation by default:

### Directory Sandboxing and Secret Exclusion

- MCP cannot read arbitrary host files or prompt on a host TTY. General local I/O is confined to `--transfer-root` and `--artifact-root`, with symlinks locked to `reject`.
- The following features are permanently disabled in MCP mode: top-level `adhoc_rules`, default `~/.ssh/id_*` probing, `vault.remember_prompted` (forced `never`), file-based imports (`file_path`, `follow_includes`, `prune`), and edits to profiles referenced by `adhoc_rules`.
- Startup strictly verifies that **`vault.stores.<name>.key_file`, configured SSH private keys, and `mcp.auth.token_file` reside outside `transfer_root` and `artifact_root`**, preventing sandboxed file tools from reading secrets.

### Private-Key Allowlist, `ssh-agent`, and Read-Only Vaults

- **Startup-frozen private-key allowlist**: Private keys configured in `config.yaml` before startup (unencrypted keys, Vault-bound encrypted keys with `passphrase_ref` + `key_fingerprint`, and certificates) form an immutable allowlist. Keys are read only during authorized SSH dials after checking that each file is a regular non-symlink file, at most `1 MiB`, with owner-only permissions (Unix owner match with zero group/other bits such as `0600` or `0400`, or Windows current-user ACL).
- **Restart required for new keys**: Private-key paths added at runtime via MCP `nodes` calls are rejected without touching disk. Add new keys to `config.yaml` and restart MCP to load them.
- **`ssh-agent` support**: Preload unbound encrypted keys or hardware keys into `ssh-agent` (`SSH_AUTH_SOCK` on Unix or `\\.\pipe\openssh-ssh-agent` on Windows).
- **Read-only vaults (no CLI unlock agent dependency)**: MCP forces all Vault stores to `read_only: true`, `non_interactive: true`, and `SessionCache = nil` (never connects to or spawns the CLI local unlock agent `run/va.sock`). Read-only access is supported for `offline_aead` (`key_file` or startup-unlocked `passphrase`), `os_keychain`, and `external_helper`.
- **Startup-only passphrase unlock**: Runs during CLI bootstrap strictly **before** binding HTTP/`stdio` listeners and loading `--token-ref`, so `--token-ref` secrets stored in a `passphrase` offline vault work directly:
  - `--transport http`: On an interactive TTY, prompts automatically on `stderr`/TTY (no echo, askpass disabled, zero `stdout` output); also accepts `--unlock-vault`, `--unlock-passphrase-stdin` (HTTP only), or `--unlock-passphrase-env <VAR>`.
  - `--transport stdio`: Never touches JSON-RPC `stdin`/`stdout`. Supports `--unlock-passphrase-env <VAR>`, or `/dev/tty` when `--unlock-vault` is explicitly passed. When started headless without unlock flags while locked `passphrase` stores exist, MCP prints a non-blocking warning on `stderr`. Wrong passphrases always fail fast before binding.
  - Once startup unlock finishes, the temporary bootstrap interaction adapter is discarded immediately; MCP runtime keeps `Interaction = nil`, `OperatorReadFS = nil`, and zero runtime TTY access.
- **Idle TTL policy**: Startup-unlocked MCP `passphrase` stores run with process-lifetime **`UnlockIdleTTL = 0`** (staying unlocked until MCP exits and zeroing memory on shutdown, avoiding silent re-locking after 15 minutes idle). MCP `key_file` stores retain their **`5m` default idle auto-lock TTL** and re-unlock headlessly on demand.

### Default `strict_agent` Circuit Breaking and Human Approvals (`elicitation/create`)

- MCP defaults to `strict_agent`: any final audit post-write failure triggers an irreversible halt (`503` / `-32001 gate_halted`), revoking active handles and cancelling in-flight client approval dialogs.
- None of the 7 tools accept an `approval` argument (passing `"approval"` fails closed with `-32602`). Legacy `policy.guardrail.no_elicit_fallback` keys are rejected at startup.
- Gated operations request human confirmation via MCP `elicitation/create` (Form mode). If the client does not support MCP `2025-06-18`/`2025-11-25` Form Elicitation or the HTTP request lacks an SSE-capable channel, XOps fails closed (`-32002 elicitation_unsupported`).
- In trusted dev or lab setups where unprompted `moderate`-risk calls (such as `exec`) are desired, explicitly configure `policy.guardrail.approval_threshold: dangerous` or per-host `policy.guardrail.node_overrides` (e.g., `"dev-*": dangerous`). Privilege escalation, `protected_paths`, and `blocked_patterns` remain enforced.

### Automatic Startup Reconciliation

Before accepting traffic, the server reconciles audit crash locks and recovers dual-generation transfer WAL journals, safely quarantining uncertain commits.

## 3. Streamable HTTP Endpoints and Built-In Bearer Auth

Under `--transport http`, three endpoints are served behind Host/Origin protection (DNS rebinding and CSRF), Bearer auth, and halt checks:

| Endpoint | Methods | Purpose |
| --- | --- | --- |
| `/mcp` | `POST` / `GET` / `DELETE` | Streamable HTTP JSON-RPC 2.0 endpoint for session initialization, tool calls, SSE approval streaming, and session teardown |
| `/transfers/{transfer_id}/stream` | `PUT` / `POST` / `GET` | Constant-memory (default 1 MiB chunk) streaming upload/download up to **10 GiB**, enforcing Bearer auth and cross-session `Mcp-Session-Id` ownership; deprecated `X-Xops-Approval` returns `400 invalid_header` |
| `/healthz` | `GET` | Minimal health probe (exempt from Bearer auth) returning `{"ready":true,"halted":false}`, or HTTP `503` when unprepared, closed, or halted |

### `/mcp` Session and Header Rules

- **Session initialization (`POST initialize`)**: Negotiates and freezes the protocol version and Elicitation capabilities, then mints `Mcp-Session-Id`. Defaults to at most 64 concurrent sessions; evicts idle sessions first when full and returns `503 server_busy` if all are busy. Repeated `initialize` on an active session returns `400`.
- **Session and protocol headers**: Subsequent calls require `Mcp-Session-Id` and validate optional `MCP-Protocol-Version` headers (unsupported versions return `400 invalid_protocol_version`).
  - On `POST /mcp`: missing `Mcp-Session-Id` returns **`400 Bad Request`** (`invalid_session`), while unknown or closed `Mcp-Session-Id` returns **`404 Not Found`** (`invalid_session`).
  - On `GET` / `DELETE /mcp`: both missing and unknown sessions return `404`.
- **Approval streams and lazy SSE upgrade**: Approval-capable `POST /mcp` calls must send explicit `Accept: application/json, text/event-stream` (`*/*` and `q=0` do not count as SSE support). Non-gated calls return JSON immediately; gated calls lazily upgrade to SSE with `15s` `: keepalive` heartbeats.
- **Approval responses and cancellations**: Clients deliver approval responses or cancellations via parallel `POST /mcp` and receive **`202 Accepted`**. Unknown, expired, or duplicate elicitation IDs on a valid session return **`400 Bad Request`** (`unknown_elicitation_response`).
- **Standalone SSE and teardown**: `GET /mcp` (with `Accept: text/event-stream`) opens an SSE channel; `DELETE /mcp` closes the session and drains in-flight calls.

### Bearer Token Rules

- **1-of-3 mutual exclusion**: Configure one of `token_ref` (Vault-backed, constant-time verified), `token_file` (owner-only file), or `token_env` (env var, converted to a zero-plaintext HMAC verifier at startup and original buffer zeroed).
- **Mandatory for non-loopback**: Optional on `127.0.0.1`/`::1`; required whenever `--allow-non-loopback` is enabled.
- **TLS guidance**: The HTTP server does not terminate HTTPS TLS directly. Place a TLS reverse proxy in front on untrusted networks and set `--public-url`, `--allowed-host`, and `--allowed-origin`.

## 4. 10 GiB Streaming and One-Shot Sandboxed Transfers

### Streaming Upload (`transfer` tool + `PUT /transfers/{id}/stream`)

1. Call `transfer` over `/mcp` (`action: "start"`, `direction: "upload"`, `target`, `remote_path`, `total_bytes`, optional `expected_digest`, `perm`/`perm_octal`) to obtain `transfer_id`, a managed handle, and `http_stream_path` (HTTP transport only).
2. Stream raw bytes to `PUT /transfers/{transfer_id}/stream?commit=true` with `Mcp-Session-Id` (resume with `X-Xops-Start-Offset: <bytes>`).
3. Chunks write directly to the remote host with dual-generation CRC32 WAL persistence. When `?commit=true` reaches `total_bytes`, XOps verifies and commits atomically, returning the SHA-256 digest.

### Streaming Download (`transfer` tool + `GET /transfers/{id}/stream`)

1. Call `transfer` over `/mcp` (`action: "start"`, `direction: "download"`, `target`, `remote_path`, `local_dest` or alias `local_path`). Chunks stage into `--transfer-root` rather than inline Base64 (use `file read` for small inline files).
2. Request `GET /transfers/{transfer_id}/stream` with `Mcp-Session-Id`. XOps pulls and commits inside `--transfer-root`, then streams `application/octet-stream` with `X-Xops-Transfer-Id`, `X-Xops-Transfer-State`, and `X-Xops-Transfer-Digest` headers.

### Approval Scope, One-Shot Transfers, and Overwrite Rules

- **Single approval and session isolation**: Under default policy, streaming uploads require approval once at `start(direction="upload")` or `resume`. Subsequent handle-bound chunks and commits run at `safe` risk within the owning session while rejecting foreign sessions (`403 session_mismatch` / JSON-RPC `-32003 authorization_denied`).
- **One-shot sandboxed `upload` / `download`**: Operates strictly inside `--transfer-root`, supporting `recursive`, `max_files`, `max_bytes`, `resume`, `overwrite` (default `false`, failing with `already_exists`), and `no_clobber`, with symlinks locked to `reject`.
- **CAS `expected_anchor` overwrite scope**: `expected_anchor` unlocks overwrites **only on `file` (`write`/`rename`) and upload-direction streaming `transfer` (`start(direction="upload")` and upload `resume`)**. Downloads and one-shot `upload`/`download` require explicit `overwrite: true`.

### `/transfers/{id}/stream` HTTP Status Mapping

| HTTP Status | Codes and Meaning |
| --- | --- |
| `400 Bad Request` | Removed `X-Xops-Approval` (`invalid_header`), or invalid parameters, direction, or offset (`invalid_params`, `direction_mismatch`, `invalid_offset`) |
| `401 Unauthorized` | Bearer auth failure (`unauthorized`) or invalid session header (`invalid_session`) |
| `403 Forbidden` | Unlisted Host/Origin (`forbidden_origin_or_host`), cross-session access (`session_mismatch`), or policy denial (`authorization_denied`) |
| `404 Not Found` | Invalid path (`not_found`) or unknown/finalized transfer binding (`transfer_not_found`) |
| `405 Method Not Allowed` | Method other than `GET`/`PUT`/`POST` (`method_not_allowed`) |
| `409 Conflict` | Missing/expired handle, unconfigured sandbox, anchor mismatch, existing destination, or invalid state (`handle_not_found`, `sandbox_unconfigured`, `anchor_mismatch`, `already_exists`, `not_found`, `invalid_state`) |
| `413 Request Entity Too Large` | Upload stream exceeded declared `total_bytes` (`transfer_size_exceeded`) |
| `428 Precondition Required` | Extreme policy demanded re-approval on the binary stream endpoint (`elicitation_unsupported`; use `/mcp` `transfer` tool instead) |
| `503 Service Unavailable` | Server halted or uncertain commit (`gate_halted`, `uncertain_outcome`) |

## 5. Bidirectional Elicitation and Concurrency

- **Negotiation**: Clients negotiate MCP `2025-06-18` or `2025-11-25` and declare Form Elicitation (`capabilities.elicitation: {}` or `{"form": {}}`). The server sends a sanitized English summary and a restricted form (`confirm: boolean` + optional audit `comment <= 256 B`); only `action: "accept"` with `confirm: true` proceeds after Round-2 verification.
- **Concurrency and queue limits**:
  - `stdio` separates reader and worker execution (default `32` slots, cap `256`, returning `-32006 server_busy` when full).
  - Per-session approval queuing defaults to `8` (cap `32`, returning `-32003 approval_queue_full` on overflow).
  - HTTP returns JSON directly when no approval is needed and upgrades lazily to POST SSE with heartbeats otherwise. Client cancellations, approval expiry, and engine halts proactively send `notifications/cancelled` to dismiss stale dialogs.

## Related Documentation

- [MCP Protocol Reference](../reference/mcp): Complete action lists, parameter details, output spilling, and error codes
- [MCP Tunnel and Mux Tools](./mcp-tunnels): Managing SSH forwards and ControlMaster handles via MCP
- [Config Reference](../reference/config): Top-level `mcp:` and `policy.guardrail` schema details
