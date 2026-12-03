# MCP Server and HTTP Streaming

XOps v2 includes a standards-compliant MCP runtime (negotiating **`2025-03-26`** with **`2024-11-05`** fallback) that exposes **7 strongly-typed discriminated tools** over **`stdio`** and **Streamable HTTP**, plus a dedicated **10 GiB** dual-generation WAL streaming transfer endpoint.

## 1. Starting the MCP Server (`xops mcp`) & Top-Level `mcp:` Config

All MCP launch settings can be persisted under top-level **`mcp:`** in `~/.xops/config.yaml` with strict precedence **`CLI flags > config.yaml mcp: > built-in defaults`** (see [Config Schema v2 Reference](../reference/config)).

```bash
# 1. Local stdio transport (default; for Claude Desktop, Cursor, Codex, Antigravity)
xops mcp serve --transfer-root ~/.xops/transfers --artifact-root ~/.xops/artifacts

# 2. Loopback Streamable HTTP transport (defaults to 127.0.0.1:8080; optional Bearer token)
xops mcp serve --transport http --listen 127.0.0.1:8080 \
  --token-ref offline/mcp-bearer-token \
  --transfer-root ~/.xops/transfers --artifact-root ~/.xops/artifacts

# 3. Non-loopback bind (requires --allow-non-loopback, 1-of-3 Bearer token source, and Host/Origin allowlists; front with TLS proxy)
xops mcp serve --transport http --listen 0.0.0.0:8080 \
  --allow-non-loopback \
  --token-file ~/.xops/mcp.token \
  --public-url https://mcp.internal.example \
  --allowed-host mcp.internal.example \
  --allowed-origin https://agent.internal.example \
  --transfer-root ~/.xops/transfers
```

### Example Client Configuration (`stdio`)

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

### `xops mcp` Flags

| Flag | Description |
| --- | --- |
| `--transport <mode>` | Transport mode: `stdio` (default) \| `http` |
| `--listen <addr>` | Listen address for `--transport=http` (default `127.0.0.1:8080`) |
| `--public-url <url>` | Public base URL advertised behind a reverse proxy or remote endpoint |
| `--token-ref <store/item>` | HTTP Bearer token from Vault (strictly mutually exclusive with `--token-file` / `--token-env`) |
| `--token-file <path>` | HTTP Bearer token from an Owner-Only private file (must sit outside `transfer_root`/`artifact_root`) |
| `--token-env <VAR>` | HTTP Bearer token environment variable name (converted at startup into a zero-plaintext HMAC-SHA-256 verifier) |
| `--transfer-root <dir>` | `ScopedRootFS` sandbox directory for MCP file transfers |
| `--artifact-root <dir>` | `ScopedRootFS` sandbox directory for GUI/output artifacts (defaults to `--transfer-root`) |
| `--allow-non-loopback` | Explicitly allow non-loopback HTTP bind (denied by default; **requires** a valid Bearer token when enabled) |
| `--allowed-origin <origin>` | Allowed non-loopback HTTP `Origin` header (repeatable, CSV supported) |
| `--allowed-host <host>` | Allowed non-loopback HTTP `Host` header (repeatable, CSV supported) |
| `--header-timeout` / `--shutdown-timeout` | HTTP read-header timeout / graceful shutdown timeout |
| `--max-sessions` / `--max-tracked-handles` | Max concurrent HTTP sessions (default `64`) / max tracked handles |
| `--max-message-bytes` / `--http-chunk-size` | Max JSON-RPC message size (default `4 MiB`) / streaming chunk size (default `1 MiB`) |
| `--max-auth-concurrency <n>` | Maximum concurrent HTTP Bearer token verifications |
| `--prune-superseded-journals` / `--fail-on-corrupt-journal` | Prune superseded WAL journals / fail closed on corrupt journal at startup |
| `--policy <profile>` | Policy profile (MCP defaults to **`strict_agent`**) |
| `--lang <en\|zh>` | Applies only to `xops mcp` CLI help and startup errors; **never affects** MCP wire tool schemas or responses (always canonical English) |

## 2. Security Boundary and `ssh-agent` / Vault Note

In MCP mode, `cmd/xops` and `core/engine` physically enforce strict least-privilege isolation:

1. **Zero `OperatorReadFS` (`ScopedRootFS` Only) & Sandbox Exclusion**: Via `InventoryService.ForMCPSandbox()`, MCP mode sets `OperatorReadFS == nil`, `Interaction == nil`, and `Terminal == nil`, disables `adhoc_rules` (`AllowAdHocRules=false`), and strips `FileFormatImporter` (forbidding `file_path`, `follow_includes`, `prune`, non-`SymlinkReject`, writable `sync_source`, and modifying `adhoc_rules`-referenced profiles). All local I/O is confined inside the `os.Root` sandboxes given by `--transfer-root` / `--artifact-root`. Startup also verifies via `osfs.IsPathWithinRoot` that **`vault.*.key_file` and `mcp.auth.token_file` are strictly outside `transfer_root` and `artifact_root`**, preventing sandboxed file tools from reading key or token files.
2. **Important Note for `AuthPrivateKey`, `ssh-agent`, and Read-Only Vaults**:
   - Because `OperatorReadFS == nil`, identities configured with `kind: private_key` (`AuthPrivateKey`) **cannot load private key files directly from host disk** in MCP mode (they fail closed with `ErrSignerUnavailable`).
   - For key-based SSH authentication under MCP, load your keys into **`ssh-agent`** (`SSH_AUTH_SOCK` on Unix or the ACL-verified `\\.\pipe\openssh-ssh-agent` named pipe on Windows) and configure `kind: agent` (or include `agent` in a `composite` identity).
   - For password, TOTP, or privilege credentials: MCP mode **forces `read_only: true` on all Vault stores** and automatically injects a **`5m` default `unlock_idle_ttl`** on `offline_aead` stores with `unlock: key_file` when unset—allowing safe headless read-only access via `offline_aead` (`unlock: key_file`), `os_keychain`, or `external_helper`.
3. **Default `strict_agent` Circuit Breaking**: Any `AuditPostWriteError` immediately transitions the Engine into the irreversible `Halted` state, revoking active managed handles and rejecting subsequent requests (`503 Service Unavailable`, `code: "gate_halted"`).
4. **Automatic Startup `Prepare`**: Before serving requests, the server runs O(1) crash-audit reconciliation and dual-generation WAL transfer recovery (`TransferUncertainCommit` entries are quarantined with zero side effects).
5. **Canonical English Machine Contract (Unaffected by `--lang` / `XOPS_LANG`)**: All **7 MCP tool** names, `tools/list` descriptions, and JSON Schemas (`nodes`, `terminal_exec`, `terminal_session`, `file`, `transfer`, `tunnel`, `gui`), all JSON-RPC 2.0 error responses and `ToolErrorPayload` fields (`code`, `message`, `uncertain`, `halted`), `approval_challenge` payloads (`reason`, `instructions`, `envelope`, `envelope_digest`), and `OutcomeUnknown` responses (`code: "uncertain_outcome"` / `"transfer_uncertain_commit"`, `"uncertain": true`, preserving the automatic-retry-forbidden warning) always remain invariant canonical English for deterministic client parsing.

## 3. Streamable HTTP Endpoints and Built-In Bearer Token Auth

When running with `--transport http`, three endpoints are served behind Host/Origin (DNS Rebinding & CSRF), optional/required Bearer Token auth, and `Halted` checks:

| Endpoint | Methods | Behavior |
| --- | --- | --- |
| `/mcp` | `POST` / `GET` / `DELETE` | Streamable HTTP JSON-RPC 2.0 endpoint (Bearer-protected when configured): `POST initialize` mints `Mcp-Session-Id` (default max 64 sessions, 4 MiB body limit); subsequent calls require `Mcp-Session-Id`; `GET` with `Accept: text/event-stream` opens SSE; `DELETE` closes the session |
| `/transfers/{transfer_id}/stream` | `PUT` / `POST` / `GET` | Constant-memory (default 1 MiB chunk) streaming upload/download endpoint up to **10 GiB**, Bearer-protected and requiring a valid `Mcp-Session-Id` |
| `/healthz` | `GET` | Minimal health check (exempt from Bearer auth) returning `{"ready":true,"halted":false}` (or HTTP `503` when unprepared, closed, or `Halted`) |

### Built-In HTTP Bearer Token Authentication

- **Strict 1-of-3 Mutual Exclusion**: Configure exactly one of `token_ref` (verified against Vault via constant-time `SecretBox.Equal`), `token_file` (Owner-Only private file), or `token_env` (env var name). For `token_file` and `token_env`, startup derives an ephemeral-key **HMAC-SHA-256 zero-plaintext verifier (`secret.Verifier`)** and zeroes the raw token buffer immediately.
- **Fail-Closed Non-Loopback Enforcement**: Loopback binds (`127.0.0.1` / `::1`) allow optional Bearer auth; enabling `--allow-non-loopback` **requires** a valid Bearer token source and fails closed at startup without one.
- **TLS Guidance**: Streamable HTTP provides built-in Bearer auth and Host/Origin validation, but does not terminate HTTPS TLS directly. Terminate TLS in a reverse proxy for untrusted networks and tighten `--public-url`, `--allowed-host`, and `--allowed-origin`.

## 4. 10 GiB Streaming Transfers and Two-Step Approval

### Streaming Upload (`transfer` tool + `PUT /transfers/{id}/stream`)

1. Call `transfer` over `/mcp` (`action: "start"`, `direction: "upload"`, `target`, `remote_path`, `total_bytes`, optional `expected_digest`) to obtain `transfer_id` and its managed handle binding.
2. Stream raw bytes to `PUT /transfers/{transfer_id}/stream?commit=true` with `Mcp-Session-Id` (resume with `X-Xops-Start-Offset: <bytes>`).
3. Chunks stream straight to the remote host with dual-generation CRC32 WAL persistence; when `?commit=true` reaches `total_bytes`, XOps verifies and commits atomically, returning the actual SHA-256 digest.

### Streaming Download (`transfer` tool + `GET /transfers/{id}/stream`)

1. Call `transfer` over `/mcp` (`action: "start"`, `direction: "download"`, `target`, `remote_path`, `local_dest`).
2. Issue `GET /transfers/{transfer_id}/stream` with `Mcp-Session-Id`; XOps pulls chunks, commits atomically inside `--transfer-root`, and streams back `application/octet-stream` with `X-Xops-Transfer-Id`, `X-Xops-Transfer-State`, and `X-Xops-Transfer-Digest` headers.

### One-Shot Sandboxed Upload / Download (`transfer` `action: "upload" | "download"`)

In addition to the 10 GiB dual-generation WAL streaming endpoint, `transfer` provides one-shot `upload` and `download` actions scoped strictly inside `--transfer-root` (supporting `local_path`, `recursive: true/false`, `max_files`, `max_bytes`, `resume`, and `no_clobber`; enforces `SymlinkReject`, fails closed when `--transfer-root` is unset, and never exposes `OperatorReadFS`).

### Output Spill Folding & Fine-Grained `file` Inspection / Patching

- **`terminal_exec` output folding & spill modes**: Supports `max_inline_bytes` (`1024..262144`, default `16384`) and `spill_mode` (`local_artifact` default writes `0600` `--artifact-root/exec-<artifact_id>.log`; `remote_cache` writes remote `<$HOME>/.cache/xops-mcp/exec-<artifact_id>.log` `0600` inside the same single-approval `gate`+`lease` scope; `truncate_only` returns a folded head+tail preview only). Post-exec spill I/O errors degrade to non-fatal `spill_error` while preserving `ExecutionOutcome`.
- **`file` enhancements**: `read` supports `start_line`/`end_line`/`line_numbers`; `stat` supports single-lease directory trees via `tree_depth` (`0..2`), `max_entries` (`1..500`), and `ignore_patterns`; `patch` supports `fuzzy_indent` (fail-closed on ambiguity) and pure in-memory non-fatal `lint_warning` on `.json` files.

### Two-Step Approval (`no_elicit_fallback: challenge`)

When `policy.guardrail.no_elicit_fallback: challenge` is configured and an action hits the approval threshold:

- `/mcp` returns `code: "approval_required"` with `approval_challenge` (`envelope`, `envelope_digest`, `escalated`, `reason`, `instructions`); HTTP transfer streams return HTTP `428 Precondition Required`.
- Present `envelope` to the human operator and resubmit with the `approval` object (or `X-Xops-Approval: {"verdict":"allow","envelope_digest":"..."}` on `/transfers/{id}/stream`). Approvals are single-use, replay-protected, and bounded by `approval_ttl`.

## Related Documentation

- [MCP 7-Tool Protocol Reference](../reference/mcp) — Complete action enums and parameter schemas for all 7 tools
- [MCP Tunnel and Mux Tools](./mcp-tunnels) — Managing forwards and ControlMaster handles via MCP
