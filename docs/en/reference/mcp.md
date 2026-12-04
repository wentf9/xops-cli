# MCP 7-Tool Protocol Reference

The XOps v2 MCP runtime negotiates protocol version **`2025-03-26`** (with **`2024-11-05`** fallback). Every tool schema enforces `"additionalProperties": false`, returns both text blocks and canonical JSON `structuredContent`, and supports uniform `risk` hints and two-step `approval` submissions.

> **Security Boundary Reminder**: Via `InventoryService.ForMCPSandbox()`, MCP mode physically enforces `OperatorReadFS == nil` (`ScopedRootFS` only), `AllowAdHocRules=false` (top-level `adhoc_rules` disabled), and strips `FileFormatImporter`, wraps all Vault stores as `read_only=true` at runtime (injecting a `5m` default `unlock_idle_ttl` for `key_file` offline vaults when unset, while forbidding `key_file`/`token_file` inside `transfer_root`/`artifact_root`), and defaults to the `strict_agent` circuit-breaking profile. Use **`ssh-agent`** for private-key authentication (see [MCP Server Guide](../guide/mcp-http)).

## 1. Seven Discriminated Tools

| Tool Name | Responsibility | Supported `action` Values |
| --- | --- | --- |
| `nodes` | Inventory queries, Profile/Host/Identity/Node CAS CRUD, default identity management, Tarjan DAG check, read-only doctor, target resolution, and sandboxed stream import/sync (29 actions) | `list_hosts`, `get_host`, `create_host`, `update_host`, `delete_host`, `list_identities`, `get_identity`, `create_identity`, `update_identity`, `delete_identity`, `set_default_identity`, `list_profiles`, `get_profile`, `create_profile`, `update_profile`, `upsert_profile`, `delete_profile`, `list_nodes`, `get_node`, `create_node`, `update_node`, `rename_node`, `delete_node`, `resolve`, `validate_dag`, `doctor`, `list_import_formats`, `plan_import`, `apply_import` |
| `terminal_exec` | Single exec, privileged exec, two-stage shell probe, concurrent batch exec, and Playbook v2 runs | `exec`, `exec_privileged`, `probe_shell`, `batch_exec`, `run_playbook` |
| `terminal_session` | Cross-request persistent PTY managed session lifecycle | `open`, `read`, `write`, `resize`, `signal`, `inspect`, `close` |
| `file` | Remote SFTP atomic read/write, FSTAT-anchored patch, rename, and directory mutations (0 `OperatorReadFS`) | `read`, `write`, `patch`, `stat`, `rename`, `list`, `mkdir`, `remove`, `removedir` |
| `transfer` | Resumable streaming transfer control plane up to 10 GiB (paired with `/transfers/{id}/stream`) and one-shot sandboxed `upload`/`download` (10 actions) | `start`, `chunk`, `pull`, `commit`, `abort`, `resume`, `recover`, `inspect`, `upload`, `download` |
| `tunnel` | SSH port/StreamLocal/TUN forwarding, ControlMaster multiplexer management, and active tunnel listing (9 actions) | `start_forward`, `inspect_forward`, `stop_forward`, `start_mux`, `inspect_mux`, `stop_mux`, `probe_mux`, `control_mux`, `list` |
| `gui` | POSIX-validated remote GUI actions, pure-Go decompression-bomb-safe screenshots, and managed X11/VNC tunnels (0 `OperatorReadFS`) | `exec`, `open_session`, `inspect_session`, `close_session` |

## 2. Parameter Summary by Tool

### `nodes`

- Lookup, default identity & entity payloads: `id`, `identity_id` / `clear` (mutually exclusive for `set_default_identity`), `old_id` / `new_id` / `keep_old_id_as_alias` / `cascade_refs` (for `rename_node`), `sync_derived_node_ids`, `target`, `host`, `identity`, `profile`, `node`, `expected_revision`
- Cleanup & diagnostics: `gc_unreferenced_old_secrets`, `delete_unused_secrets`, `require_secrets_unreferenced`, `check_vault_secrets`, `check_private_keys`
- Sandboxed stream import & sync: `format` (`openssh` / `csv`), `source_name`, `content` (inline payload—never reads arbitrary host paths), `bundle`, `sync_mode` (`add_only` default \| `upsert`; `upsert` requires `sync_source`), `sync_source`, `merge_policy` (`preserve_manual` \| `sync_native_metadata`), `dry_run`
- **MCP Sandbox Prohibitions (ADR-021)**:
  - `sync_source` is **read-only metadata** on manual entity CRUD (`create/update host/identity/node` reject writable `sync_source` and preserve existing values on updates);
  - `file_path`, `follow_includes=true`, and `sync_mode=prune` (as well as non-`SymlinkReject` policies) are physically denied;
  - Top-level `adhoc_rules` are permanently disabled in MCP, and `strict_agent`/MCP deny modifying or deleting any `Profile` referenced by `adhoc_rules` (blocking cross-boundary poisoning of human CLI sessions).

### `terminal_exec`

- Targets: `target`, `targets`, `selector`, `exclude_nodes`, `exclude_tags`
- Execution: `command`, `work_dir`, `env`, `stdin`, `timeout`, `max_output_bytes`, `pty`, `term` (propagates managed node `Node.execution`, `Profiles.execution`, and top-level `execution:` across the 7-level inheritance chain)
- Output folding & dual-mode spill (ADR-020): `max_inline_bytes` (`1024..262144`, default `16384`), `spill_mode` (`local_artifact` (default, writes `0600` `exec-<artifact_id>.log` inside `--artifact-root` via `ScopedRootFS`; degrades to `truncate_only` if `--artifact-root` is unset) \| `remote_cache` (writes `<$HOME>/.cache/xops-mcp/exec-<artifact_id>.log` `0600` inside the same single-approval `gate`+`lease` scope) \| `truncate_only`); oversized outputs return a head+tail preview with `folded`, `total_bytes`, `total_lines`, `artifact_id`, `artifact_path`, and non-fatal `spill_error` on spill I/O failure while preserving `ExecutionOutcome`
- Escalation: `privilege_method` (`sudo` \| `su` \| `doas` \| `auto`; omitting it inherits the target node's persisted `Node.privilege`, including `auto`/`non_interactive`/`prompt_pattern`), `target_user`, `non_interactive`, `password_ref` (omitting it inherits `Node.privilege_password_ref`; MCP always enforces `PrivilegePromptDeny` with zero interactive prompts and `strict_agent` `RiskDangerous` gating)
- Batch & Playbook: `concurrency`, `fail_fast`, `playbook` (Playbook v2 JSON object supporting `settings`, step `privilege`, and safe `retries`/`retry_delay`), `extra_vars`, `paths`, `recursive_paths`

### `terminal_session`

- Session: `target`, `handle` / `handle_token`, `term`, `cols` (`1..65535`), `rows` (`1..65535`), `max_buffer_bytes`
- I/O & signals: `max_bytes`, `wait`, `data` / `data_b64`, `signal`

### `file`

- Paths & content: `target` (required), `path`, `old_path`, `new_path`, `content` / `content_b64`
- Line-range reads (`action: "read"`, ADR-020): `start_line` (`>= 1`), `end_line` (`>= start_line`), `line_numbers` (`bool`), returning `total_lines`, `returned_start_line`, `returned_end_line`, and `truncated`
- Single-lease directory trees (`action: "stat"`, ADR-020): `tree_depth` (`0..2`, default `0` returns single-entry `stat`), `max_entries` (`1..500`, default `100`), `ignore_patterns` (defaults to `.git`, `node_modules`, `__pycache__`, `.venv`, `dist`, `target`), scanned over one SFTP session with one audit entry
- Anchored patching (`action: "patch"`): `edits` (`[{ old_text, new_text, replace_all?, fuzzy_indent? }]`; `fuzzy_indent` fails closed on ambiguous matches), `expected_anchor`, `expected_digest`; `.json` files undergo pure in-memory JSON validation and return a non-fatal `lint_warning` when invalid
- Flags: `perm` (`1..511`), `no_clobber`, `create_parents`, `follow_symlinks`, `max_bytes`

### `transfer`

- Streaming WAL control plane (8 actions: `start`/`chunk`/`pull`/`commit`/`abort`/`resume`/`recover`/`inspect`): `target`, `direction` (`upload` \| `download`), `transfer_id`, `handle` / `handle_token`, `remote_path`, `local_dest` (relative inside `--transfer-root`), `total_bytes`, `expected_digest`, `offset`, `data_b64`, `max_chunk_bytes`, `no_clobber`, `preserve_times`, `perm`, `expected_anchor`, `reason`, `start_next_gen`, `prune_superseded`, `all`
- One-shot sandboxed transfers (ADR-020 adds 2 actions: `upload` \| `download`): `target`, `local_path` (confined inside `--transfer-root` with `SymlinkReject`; fails closed when `--transfer-root` is unset), `remote_path`, `recursive`, `expand_into_dir`, `preserve_mode`, `preserve_times`, `resume`, `no_clobber`, `max_files` (`1..10000`), `max_bytes` (`1..2147483648`), `perm`, `expected_digest`

### `tunnel`

- Forwards & listing (9 actions, adds `list`): `target`, `handle` / `handle_token`, `direction` (`local` \| `remote` \| `dynamic` \| `tun`), `bind_kind` / `target_kind` (`tcp` \| `unix`), `bind_addr`, `target_addr`, `tun_mode` (`point_to_point`; `ethernet` returns `unsupported`), `tun_local_unit`, `tun_remote_unit`
- Idempotency & managed TTL (ADR-020, for `start_forward` / `start_mux`): `request_id` (`1..128` chars, bounded 256-entry idempotency table with `specDigest` drift detection; active handles replay identically, closed handles error), `ttl_seconds` (`1..86400`, managed `conc.Nursery` auto-reclaim with audit & event logging, returning `expires_at`); `action: "list"` returns active `tunnels` (`kind`, `handle_token`, `target`, `bound_addr`, `socket_path`, `request_id`, `created_at`, `expires_at`)
- Multiplexing: `socket_path`, `control_master`, `control_persist`, `mux_action` (`check` \| `forward` \| `cancel` \| `exit` \| `stop`)
- **MCP Hardening Constraints (ADR-019 / ADR-021)**:
  - Enforces `DisallowForwardAgent=true`, `DisallowNativeMux=true` (blocks inbound `/usr/bin/ssh` `SCM_RIGHTS` sessions), `AllowAdHocRules=false` (via `InventoryService.ForMCPSandbox()` with empty `adhoc_rules` and stripped `FileFormatImporter`), and `AllowDNSResolve=false` (read-only `resolve` performs zero outbound DNS probing).
  - Physically denies targetless `-R` reverse dynamic SOCKS5, non-loopback local TCP binds (loopback only), and local Unix forwards via `control_mux` (`mux_action=forward`).
  - Confines `-L` / `-D` local Unix sockets strictly inside `TransferRoot`/`ArtifactRoot` with forced `StreamLocalBindUnlink=no`, `ScopedRootFS` pre-checks, and kernel-level anti-symlink confinement (`osfs.ConfineRoot`).

### `gui`

- Actions: `target`, `handle` / `handle_token`, `gui_action` (`screenshot` \| `click` \| `double_click` \| `right_click` \| `move` \| `drag` \| `scroll` \| `type` \| `key`), `display`, `wayland_display`
- Coordinates & input: `x`/`y`/`start_x`/`start_y`/`end_x`/`end_y` (`0..1000`), `clicks` (`1..100`), `direction` (`up` \| `down` \| `left` \| `right`), `text`, `key`, `include_shot`, `artifact_file` (written inside `--artifact-root`), `timeout`
- Tunnels: `session_kind` (`x11` \| `vnc`), `display_num` (`0..99`), `use_unix_socket`, `allow_non_loopback_bind`, `local_bind_host`, `local_bind_port`

## 3. Shared Approval Submission & Sanitized Error Payload

### Two-Step Approval Object (`approval`, supported by all 7 tools)

```json
{
  "verdict": "allow",
  "envelope_digest": "sha256:...",
  "envelope": { "...optional original approval envelope..." },
  "comment": "Operator approved for maintenance window"
}
```

### Standard Error Payload (`ToolErrorPayload`)

```json
{
  "code": "approval_required",
  "message": "sanitized human-readable message",
  "retryable": false,
  "uncertain": false,
  "halted": false,
  "approval_challenge": {
    "envelope": {},
    "envelope_digest": "sha256:...",
    "escalated": false,
    "reason": "...",
    "instructions": "..."
  }
}
```

- Never automatically retry when `uncertain: true`.
- When `halted: true` (`gate_halted`), stop all operations, inspect local audit storage/permissions, and restart the MCP server only after fixing the root cause.
