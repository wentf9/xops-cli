# MCP Protocol Reference

The XOps MCP runtime negotiates protocol version **`2025-11-25`** and remains compatible with **`2025-06-18`**, **`2025-03-26`**, and **`2024-11-05`**. It supports `RequestParams._meta` / `Result._meta`, extended `clientInfo`, bidirectional `notifications/cancelled`, and server-initiated `elicitation/create` human approvals on `2025-06-18` / `2025-11-25`. Streamable HTTP validates optional `MCP-Protocol-Version` headers (returning HTTP `400` on unsupported versions) and requires explicit `Accept: application/json, text/event-stream` on approval-capable `POST /mcp` requests.

All tool schemas enforce `"additionalProperties": false`, return both human-readable text blocks and deterministic JSON `structuredContent`, support monotonic `risk` elevation hints, and **omit any `approval` parameter** (passing `"approval"` fails closed with `-32602 invalid_params`). Tool descriptions, schemas, approval summaries, and error payloads always remain **canonical English** regardless of `--lang` or `XOPS_LANG`.

> **Security Boundaries**:
> - **Sandbox & local I/O**: Disables arbitrary host file reads and runtime host TTY prompts. General local I/O is confined to `--transfer-root` and `--artifact-root` with symlinks locked to `reject`.
> - **Policy & import limits**: Defaults to `strict_agent`, disables `adhoc_rules`, forces `vault.remember_prompted: never`, and blocks file-based import parameters (`file_path`, `follow_includes`, `prune`).
> - **Read-only vaults & startup unlock**: Forces all Vaults `read_only: true` with **`SessionCache = nil`** (never connecting to the CLI unlock agent). Offline vaults support headless `key_file` (`5m` default idle TTL) and **startup-only `passphrase` read-only unlock** (HTTP interactive TTY / `--unlock-vault` / `--unlock-passphrase-stdin` / `--unlock-passphrase-env <VAR>` / `--unlock-store <store>`, process-scoped `UnlockIdleTTL = 0`, running before `--token-ref` loading).
> - **Key allowlist & path isolation**: Keeps `key_file`, configured SSH private keys, and `token_file` outside sandbox directories. Private keys declared in `config.yaml` before startup load through a startup-frozen read-only allowlist (restart MCP after adding new keys); encrypted keys without a bound vault passphrase can use `ssh-agent`. See [MCP Server and HTTP Streaming](../guide/mcp-http).

## 1. Built-in Tools

> **Default Toolset & Custom Subsets**: `xops mcp` defaults to the **`core` preset** (6 headless core tools, with `gui` off by default to reduce context token usage for headless/SSH workflows). Enable `gui` via `--tools all`, `--tools core,gui`, or `mcp.enabled_tools` in `config.yaml`, or restrict to a smaller subset such as `--tools nodes,terminal_exec,file` (`CLI --tools > config.yaml mcp.enabled_tools > core`). Disabled tools are omitted from `tools/list` and fail closed on `tools/call` with `-32602` (`tool_disabled`).

| Tool Name | Responsibility | Supported `action` Values |
| --- | --- | --- |
| `nodes` | Inventory queries, Host/Identity/Profile/Node CRUD, default identity, jump-DAG validation, read-only doctor, target resolution, and sandboxed inline import/sync (29 actions) | `list_hosts`, `get_host`, `create_host`, `update_host`, `delete_host`, `list_identities`, `get_identity`, `create_identity`, `update_identity`, `delete_identity`, `set_default_identity`, `list_profiles`, `get_profile`, `create_profile`, `update_profile`, `upsert_profile`, `delete_profile`, `list_nodes`, `get_node`, `create_node`, `update_node`, `rename_node`, `delete_node`, `resolve`, `validate_dag`, `doctor`, `list_import_formats`, `plan_import`, `apply_import` |
| `terminal_exec` | Cross-OS single exec, privileged exec, shell probing, concurrent batch exec, and local spilled artifact reads (5 actions) | `exec`, `exec_privileged`, `probe_shell`, `batch_exec`, `read_artifact` |
| `terminal_session` | Persistent PTY session lifecycle with active listing, write-and-read, idle coalescing, bounded poll waits, and ANSI stripping (8 actions) | `open`, `read`, `write`, `resize`, `signal`, `inspect`, `close`, `list` |
| `file` | Remote SFTP atomic read/write (including Linux `/proc`/`/sys` reads & Windows forward-slash paths), anchored patching, directory trees, and mutations (9 actions) | `read`, `write`, `patch`, `stat`, `rename`, `list`, `mkdir`, `remove`, `removedir` |
| `transfer` | Resumable streaming transfer control plane up to 10 GiB (paired with HTTP `/transfers/{id}/stream`) and one-shot sandboxed `upload`/`download` (10 actions) | `start`, `chunk`, `pull`, `commit`, `abort`, `resume`, `recover`, `inspect`, `upload`, `download` |
| `tunnel` | SSH port/StreamLocal/TUN forwarding, ControlMaster multiplexing, and active tunnel listing (9 actions) | `start_forward`, `inspect_forward`, `stop_forward`, `start_mux`, `inspect_mux`, `stop_mux`, `probe_mux`, `control_mux`, `list` |
| `gui` *(opt-in, off by default)* | Remote POSIX GUI actions (`exec` POSIX-only), screenshots, and cross-platform managed X11/VNC tunnel sessions (5 actions; enable via `--tools all`, `--tools core,gui`, or `mcp.enabled_tools`) | `exec`, `open_session`, `list_sessions`, `inspect_session`, `close_session` |

### Basic `tools/call` Request & Response Example

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "nodes",
    "arguments": {
      "action": "list_nodes",
      "tag": "web",
      "include_resolved": true
    }
  }
}
```

Responses include both text `content` and structured `structuredContent` (on errors, `isError: true` and `structuredContent` carries `ToolErrorPayload` below):

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "content": [{ "type": "text", "text": "..." }],
    "structuredContent": {
      "revision": "v2-1-...",
      "nodes": [{ "id": "web-01", "endpoint": "192.0.2.10:22", "user": "deploy" }]
    },
    "isError": false
  }
}
```

## 2. Parameters & Behavior by Tool

### `nodes`

- **Entity CRUD & renaming**: `id`, `identity_id` / `clear` (mutually exclusive for `set_default_identity`), `old_id` / `new_id` / `keep_old_id_as_alias` (`rename_node`), `cascade_refs` (`rename_node` default `true`; `update_node` removed-alias cascade default `false`), `sync_derived_node_ids`, `target`, `host`, `identity`, `profile`, `node`, `expected_revision`, `scope_summary` (optional human-readable scope note for approvals/audit).
- **Secret cleanup on mutations**: `gc_unreferenced_old_secrets` (on `update_identity`, `update_node`, `update_profile`, `upsert_profile`), `delete_unused_secrets` and `require_secrets_unreferenced` (on `delete_identity`, `delete_node`, `delete_profile`).
- **Node filtering (`action: "list_nodes"`)**: Optional `tag` (exact effective tag match), `query` (case-insensitive substring over `id`/`aliases`/`host`/`endpoint`/`description`), `include_resolved` (default `false`; when `true`, attaches read-only `endpoint` and `user` without exposing secrets or refs).
- **Target resolution (`action: "resolve"`)**: Alongside `node_id`/`origin_kind`/`plan_digest`/`hop_count`/`endpoints`/`trace`, returns read-only last-hop `user`, `auth_kind`, `execution`, and `privilege` (zero secrets exposed, zero outbound DNS probing).
- **Read-only diagnostics (`action: "doctor"`)**: Accepts only `check_vault_secrets` and `check_private_keys`. In MCP sandbox mode, `check_private_keys: true` emits a `key_signer_unavailable` warning without failing `healthy`; `vault_locked` skip warnings emit only when `check_vault_secrets: true`.
- **Sandboxed inline import & sync**: `format` (`openssh` \| `csv`; `list_import_formats` also returns registered `xlsx`, while inline text `content` targets `openssh`/`csv`), `source_name`, `content` (inline payload, never reads host paths), `bundle`, `sync_mode` (`add_only` default \| `upsert`, `upsert` requires `sync_source`), `sync_source`, `merge_policy` (`preserve_manual` \| `sync_native_metadata`), `dry_run`.
- **MCP restrictions**: `sync_source` is read-only on manual CRUD (preserved automatically on updates); `file_path`, `follow_includes`, `sync_mode=prune`, editing/deleting profiles referenced by `adhoc_rules`, and `--enroll-passwords` / plaintext password-column batch enrollment are denied.

### `terminal_exec`

- **Targets & execution**: `target`, `targets`, `selector`, `exclude_nodes`, `exclude_tags`, `command`, `work_dir`, `env`, `stdin`, `timeout`, `max_output_bytes`, `pty`, `term`. `work_dir` and `env` work across Linux, BSD, and Windows (`raw` dialect rejects `work_dir`/`env`); strict profiles validate `work_dir` lexically and via remote canonicalization.
- **Cross-OS decoding, output folding & spilling**:
  - Valid UTF-8 passes through untouched; non-UTF-8 text such as Chinese Windows `cmd.exe` GBK is losslessly decoded via GB18030 with `stdout_encoding`/`stderr_encoding: "gb18030"`; binary data safely degrades to `\uFFFD` with `stdout_lossy`/`stderr_lossy: true`.
  - Single-target `exec`/`exec_privileged` accept `max_inline_bytes` (`1024..262144`, default `16384`) and `spill_mode`:
    - `local_artifact` (default): writes full output to `0600` `--artifact-root/exec-<artifact_id>.log` (**`16 MiB`** disk cap; degrades to `truncate_only` if `--artifact-root` is unset);
    - `remote_cache`: writes remote `<$HOME>/.cache/xops-mcp/exec-<artifact_id>.log` (`0600`) inside the same approval and session scope;
    - `truncate_only`: returns folded head+tail previews only.
  - Oversized outputs return folded previews, `folded`, `total_bytes`, `total_lines`, `artifact_id`, and `artifact_path` (spill I/O failures report non-fatal `spill_error`).
- **Read spilled local artifacts (`action: "read_artifact"`)**: Read-only (no `target` required), paging `exec-<artifact_id>.log` inside `--artifact-root`. Params: `artifact_id` (required, `^[A-Za-z0-9_-]{1,64}$`), `start_line` (`>= 1`), `end_line` (`>= start_line`), `line_numbers`, `max_bytes` (`1..8 MiB`, default `1 MiB`; disk file cap is fixed at `16 MiB`).
- **Privilege escalation (`exec_privileged` vs. `batch_exec`)**:
  - `exec_privileged` (single target): `privilege_method` (`sudo` \| `su` \| `doas` \| `auto`; omitting inherits node `privilege`), `target_user`, `non_interactive`, `password_ref` (omitting inherits node `privilege_password_ref`, with login-password fallback for `sudo`/`doas` only, never `su`), optional `paths`/`recursive_paths`; never prompts interactively and requires high-risk gating.
  - `batch_exec` (concurrent batch): **unprivileged by default** (omitting `privilege_method` never inherits node `privilege`; passing `target_user`/`password_ref`/`non_interactive` without `privilege_method` returns `invalid_params`).
- **Batch output budgets (`batch_exec`)**: Supports `concurrency`, `fail_fast`, and `max_inline_bytes` (default `4096`/node under a `256 KiB` fair aggregate budget). Partial failures (`batch_failed`) and uncertain outcomes (`uncertain_outcome`) set `isError: true` while preserving full per-node `results`.

### `terminal_session`

- **Lifecycle (8 actions)**: `open`, `read`, `write`, `resize`, `signal`, `inspect`, `close`, `list`; parameters include `target`, `handle`/`handle_token`, `term`, `cols` (`1..65535`), `rows` (`1..65535`), `max_buffer_bytes`. `list` enumerates active PTY handles and prunes closed ones.
- **I/O & output controls**: `max_bytes`, `wait`, `wait_ms` (`1..30000` ms), `idle_ms`, `strip_ansi`, `include_b64`, `data`/`data_b64`, `signal`.
  - `idle_ms` (`0..5000` ms, requires `wait_ms`): settle window after first output arrives; defaults to `min(100, wait_ms)` on `write(wait_ms)` and `0` on `read`; pass `0` to disable.
  - `strip_ansi`: strips ANSI/ConPTY escape sequences from `data` without altering `data_b64`.
  - `read` with `wait_ms` returns a **non-error** response (`timed_out: true`) when no data arrives in time; `write` with `wait_ms` writes and reads back in one round trip.
  - **Windows ConPTY note**: submit commands with carriage return **`\r`** (not bare `\n`).
  - **Compact encoding**: When output is valid UTF-8 (`is_utf8: true`) and `include_b64` is not `true`, `data_b64` is omitted to save tokens; non-UTF-8 output or `include_b64: true` always includes exact raw `data_b64`.

### `file`

- **Cross-OS paths & pseudo-files**: `target` (required), `path`, `old_path`, `new_path`, `content`/`content_b64`.
  - **Windows paths**: Use forward slashes (`C:/...` or `/C:/...`); backslashes `\`, UNC/device prefixes, drive-relative paths, and NTFS ADS return `invalid_params` with a forward-slash hint.
  - **Linux `/proc/*` & `/sys/*`**: Supported on `read`; `patch` is strictly regular-file-only and returns `anchor_mismatch` on virtual pseudo-files.
- **Line-sliced reads (`action: "read"`)**: `start_line` (`>= 1`), `end_line` (`>= start_line`), `line_numbers`, `max_bytes`, `include_b64` (`content_b64` omitted by default when `is_utf8: true`; pass `true` for raw bytes Base64). Returns `total_lines`, `returned_start_line`, `returned_end_line`, `truncated`.
- **Single-session directory trees & readable modes**: `stat` accepts `tree_depth` (`0..2`, default `0`), `max_entries` (`1..500`, default `100`), `ignore_patterns` (defaults to `.git`, `node_modules`, `__pycache__`, `.venv`, `dist`, `target`). All actions returning file stats (`read`, `write`, `patch`, `stat`, `list`) retain numeric `mode` and include `mode_octal` (e.g. `"0644"`) and `mode_str` (e.g. `"-rw-r--r--"`).
- **Anchored patching (`action: "patch"`)**: `edits` (`[{ old_text, new_text, replace_all?, fuzzy_indent? }]`; `fuzzy_indent` fails closed on ambiguity), `expected_anchor`, `expected_digest`; `.json` files receive a non-fatal syntax `lint_warning` when invalid.
- **Permissions & overwrite control**: `perm` (`1..511`) and `perm_octal` (`"001"`..`"777"` / `"0001"`..`"0777"`) are mutually exclusive on `write`/`mkdir`. **`write`/`rename` refuse overwrites by default** (`already_exists`); pass `overwrite: true` (mutually exclusive with `no_clobber`) or CAS `expected_anchor`. Also accepts `create_parents`, `follow_symlinks`.

### `transfer`

- **Streaming WAL control plane (8 actions: `start`, `chunk`, `pull`, `commit`, `abort`, `resume`, `recover`, `inspect`)**:
  - Params: `target`, `direction` (`upload` \| `download`), `transfer_id`, `handle`/`handle_token`, `remote_path`, `local_dest` / `local_path` (interchangeable relative path inside `--transfer-root` on downloads), `total_bytes`, `expected_digest`, `offset`, `data_b64`, `max_chunk_bytes` (`1..64 MiB`), `overwrite` (default `false`, mutually exclusive with `no_clobber`), `no_clobber`, `preserve_times`, `perm` / `perm_octal` (mutually exclusive, on `start`/`resume`), `expected_anchor` (**upload-direction `start(direction="upload")` and upload `resume` only**), `reason`, `start_next_gen`, `prune_superseded`, `all`, `active_only` (filters out terminal journals on `recover(all: true)` and returns `omitted_terminal_count`).
  - **`target` requirement & handle inference**: `target` is **required** for `start`, `resume`, single `recover`, `upload`, and `download`. Only active handle-bound actions (**`chunk`, `pull`, `commit`, `abort`, `inspect`**) may omit `target` to infer it from an active handle (conflicting `{target, transfer_id, handle_token, handle}` values return `invalid_params`; inspecting an inactive persisted journal by `transfer_id` still requires explicit `target`).
  - `start`/`resume` return `http_stream_path` only when Streamable HTTP is active (omitted on `stdio`); `start(direction="download")` and `pull` write into `--transfer-root` rather than returning inline Base64.
- **One-shot sandboxed transfers (2 actions: `upload` \| `download`)**: `target` (required), `local_path` / `local_dest` (inside `--transfer-root`; symlinks locked to `reject`), `remote_path`, `recursive`, `expand_into_dir` (**defaults to `false` in MCP**, unlike CLI `xops scp`), `preserve_mode`, `preserve_times`, `resume`, `overwrite` (default `false`; does not accept `expected_anchor`; mutually exclusive with `no_clobber`), `no_clobber`, `max_files` (`1..10000`, default `1000`), `max_bytes` (`1..2 GiB`, default `256 MiB`), `perm`/`perm_octal` (upload), `expected_digest`.

### `tunnel`

- **Forwards & mux (9 actions)**: `target`, `handle`/`handle_token`, `direction` (`local` \| `remote` \| `dynamic` \| `tun`), `bind_kind`/`target_kind` (`tcp` \| `unix`), `bind_addr`, `target_addr`, `tun_mode` (`point_to_point` only; `ethernet` returns `invalid_params`), `tun_local_unit`, `tun_remote_unit`, `socket_path`, `control_master` (use `"yes"` or `"auto"`), `control_persist`, `mux_action` (`check` \| `conninfo` \| `channels` \| `forward` \| `cancel` \| `exit` \| `stop`; `proxy` rejected).
- **Idempotency & TTL**: `start_forward` / `start_mux` accept `request_id` (`1..128` chars, 256-entry drift-checked table) and `ttl_seconds` (`1..86400`, auto-closing on expiry and returning `expires_at`); `list` returns all active tunnels. See [MCP Tunnel and Mux Tools](../guide/mcp-tunnels) for hardening details.

### `gui`

- **Opt-in enablement**: Off by default (excluded from the `core` preset). Enable explicitly via `--tools all`, `--tools core,gui`, or `mcp.enabled_tools` in `config.yaml`; calling it while disabled fails closed with `-32602` (`tool_disabled`).
- **Platform scope**: `action: "exec"` is **POSIX-only** (X11/Wayland via `xdotool`/`ydotool`; non-POSIX targets return `invalid_params`). `open_session`, `list_sessions`, `inspect_session`, and `close_session` work cross-platform (`use_unix_socket` is X11-only).
- **`exec` params**: `target`, `gui_action` (`screenshot` \| `click` \| `double_click` \| `right_click` \| `move` \| `drag` \| `scroll` \| `type` \| `key`), `display`, `wayland_display`, `x`/`y`/`start_x`/`start_y`/`end_x`/`end_y` (`0..1000`), `clicks` (`1..100`), `direction` (`up` \| `down` \| `left` \| `right`), `text`, `key`, `include_shot`, `artifact_file` (written under `--artifact-root`, falling back to `--transfer-root`), `timeout`.
- **Sessions & TTL**: `handle`/`handle_token`, `session_kind` (`x11` \| `vnc`), `display_num` (`0..99`), `use_unix_socket`, `allow_non_loopback_bind`, `local_bind_host`, `local_bind_port`, `ttl_seconds` (`1..86400`), `request_id` (`1..128`); `list_sessions` returns active sessions sorted by `handle_token`.

## 3. Bidirectional Elicitation Approval & Error Codes

### Server-Initiated `elicitation/create` (Form Mode)

When an operation hits the approval threshold, the server sends a reverse request to clients that negotiated MCP `2025-06-18` or `2025-11-25` Form Elicitation (`"mode": "form"` on `2025-11-25`; omitted on `2025-06-18`):

```json
{
  "jsonrpc": "2.0",
  "id": "xops-elicit-<32-hex>",
  "method": "elicitation/create",
  "params": {
    "mode": "form",
    "message": "<canonical-english-sanitized-envelope-summary>",
    "requestedSchema": {
      "type": "object",
      "properties": {
        "confirm": {
          "type": "boolean",
          "title": "Approve operation",
          "description": "Check to authorize this exact operation scope.",
          "default": false
        },
        "comment": {
          "type": "string",
          "title": "Audit comment (optional)",
          "description": "Optional operator note recorded in audit.jsonl (max 256 chars).",
          "maxLength": 256
        }
      },
      "required": ["confirm"]
    }
  }
}
```

After human confirmation, the client submits the response directly (on Streamable HTTP, via a parallel `POST /mcp` with the same `Mcp-Session-Id`, receiving `202 Accepted`):

```json
{
  "jsonrpc": "2.0",
  "id": "xops-elicit-<32-hex>",
  "result": {
    "action": "accept",
    "content": {
      "confirm": true,
      "comment": "Operator approved for maintenance window"
    }
  }
}
```

> Only `action == "accept"` with `content.confirm == true` (zero unknown fields, `comment <= 256 B`) proceeds. Caller-supplied `"risk"` (`safe` \| `moderate` \| `dangerous`) **can only elevate** effective risk and never lower an action's base risk.

### Standard Error Payload (`ToolErrorPayload`)

```json
{
  "code": "elicitation_unsupported",
  "message": "sanitized human-readable message",
  "retryable": false
}
```

> Optional boolean fields `"uncertain": true` (`-32004` only) and `"halted": true` (`-32001` only) are emitted only when `true` and omitted when `false`.

### Semantic Error Codes & JSON-RPC Mapping

| `code` | JSON-RPC Code | Meaning & Handling |
| --- | --- | --- |
| `gate_halted` / `audit_post_write_error` | `-32001` | Includes `"halted": true`; irreversible `strict_agent` halt—stop, repair local audit storage, and restart |
| `elicitation_unsupported` | `-32002` | Approval required but client lacks Form Elicitation or HTTP `POST /mcp` lacks `Accept: application/json, text/event-stream` (tune `approval_threshold` or `node_overrides` in trusted dev/lab) |
| `approval_rejected` / `approval_canceled` / `approval_expired` / `scope_escalated` / `approval_queue_full` / `authorization_denied` | `-32003` | Operator declined/canceled/timed out, Round-2 scope escalation, per-session queue full (default `8`), or guardrail/denylist/cross-session denial (also `symlink_policy_denied`, `sandbox_policy_denied`) |
| `uncertain_outcome` / `transfer_uncertain_commit` | `-32004` | Includes `"uncertain": true`, `"retryable": false`; remote/durability state unknown—**never auto-retry**, inspect state first |
| `already_exists` | `-32005` | Target already exists (pass `overwrite: true`, or `expected_anchor` on `file` `write`/`rename` and upload streaming `transfer` `start`/`resume`) |
| `handle_not_found` | `-32005` | Managed handle missing, closed, revoked, or expired |
| `sandbox_unconfigured` | `-32005` | Required local sandbox root (`--transfer-root` / `--artifact-root`) not configured |
| `anchor_mismatch` | `-32005` | Remote file anchor changed or `file patch` attempted on `/proc/*`/`/sys/*` |
| `not_found` | `-32005` | Inventory entity, remote file, or persisted transfer journal not found |
| `invalid_state` | `-32005` | Closed PTY, disabled `ControlMaster`, illegal state transition, or corrupt WAL (also `patch_conflict`, `digest_mismatch`) |
| `server_busy` | `-32006` | `"retryable": true`; worker slots or HTTP sessions full—safe to retry with backoff |
| *(Reserved)* URL Elicitation | `-32042` | Reserved for future out-of-band URL approval extensions |
| `invalid_request` / `message_too_large` / `unknown_elicitation_response` | `-32600` | Malformed request, forbidden JSON-RPC batch array, uninitialized/repeated `initialize`, message over limit (HTTP `413`), or unknown/expired elicitation response ID (HTTP `400`) |
| `invalid_params` / `tool_not_found` / `tool_disabled` | `-32602` | Schema/range/mutual-exclusion error (including passing `"approval"`), `\` in Windows path, `gui(exec)` on non-POSIX, handle conflict, unknown tool, or calling a disabled tool such as default-off `gui` (also `invalid_chunk_offset`, `transfer_size_exceeded`, `no_targets`) |
| `batch_failed` | `-32603` | Partial node failure in `batch_exec` (`isError: true` with full per-node `results` preserved) |
| `method_not_found` / `parse_error` / `execution_error` / `internal_error` | `-32601` / `-32700` / `-32603` | Unknown JSON-RPC method / invalid JSON / underlying execution or internal error |

## Related Documentation

- [MCP Server and HTTP Streaming](../guide/mcp-http)
- [MCP Tunnel and Mux Tools](../guide/mcp-tunnels)
- [Config Reference](./config)
