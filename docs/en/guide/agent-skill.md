# AI Integration and Safety Overview

XOps provides two self-documenting ways to connect AI assistants to remote hosts. All contracts are enforced directly by live JSON Schemas, CLI `--help`, and fail-closed security gates rather than static prompt files.

> **Legacy Agent Skill (`xops-agent`) Removed: Delete Previously Installed Skill Files**
>
> Starting in **`v0.17.0`**, XOps removed the bundled `skills/xops-agent/` files (`SKILL.md` and `references/`). If you previously installed `xops-agent` on `v0.16.0` or earlier via `npx skills add https://github.com/wentf9/xops-cli --skill xops-agent`, or manually copied `skills/xops-agent/` into an AI client's user-level or project-level skills directory (Claude Code, Codex, Cursor, Antigravity, etc.), uninstall or delete those old skill files after upgrading (for example, run `npx skills remove xops-agent` and remove any manually copied `xops-agent/` directory) so outdated legacy command guidance does not mislead your AI assistant. See [Upgrading from ≤ v0.16.0](./migration) for post-upgrade cleanup steps.

1. **Built-in MCP Server (`xops mcp serve`)**: For native MCP clients such as Claude Desktop, Cursor, Codex, and Antigravity. Exposes tool JSON Schemas via `tools/list`: 7 tools are available in total, with 6 headless core tools (`core`) enabled by default and `gui` opt-in via `--tools` or `mcp.enabled_tools`. Defaults to the `strict_agent` policy profile and local directory sandboxing.
2. **Self-Documenting CLI (`xops <command> --help` + `--json` + `--policy`)**: For terminal-capable agents. Inspect live flags via zero-disk `--help` and parse deterministic JSON outputs (`ok`, `exit_code`, `error_code`, `do_not_retry`, `reference_conflict`).

## 1. Quick Integration Examples

### Option A: MCP Client (`stdio`)

```json
{
  "mcpServers": {
    "xops": {
      "command": "xops",
      "args": ["mcp", "serve", "--transfer-root", "/path/to/xops-transfers"]
    }
  }
}
```

> For additional client configs (including Codex TOML and Streamable HTTP), see [MCP Server and HTTP Streaming](./mcp-http).

### Option B: Direct CLI for Terminal-Capable Agents

```bash
# Inspect live flags and policy boundaries (no disk writes)
xops exec --help
xops help policy

# Run read-only queries under strict_agent + --json
xops hosts list --policy strict_agent --json
xops sftp stat --policy strict_agent --json web-01 /etc/hostname
```

> Under `--policy strict_agent --json`, read-only queries return structured JSON immediately. Operations requiring approval (such as `xops exec` or remote writes) fail closed with `error_code: "approval_required"` (exit code `255`) because no interactive TTY is available.

## 2. MCP Server vs. Direct CLI

| Aspect | Built-in MCP Server (`xops mcp`) | Direct CLI (`xops --json`) |
| --- | --- | --- |
| Contract discovery | Native MCP `tools/list` JSON Schema (7 tools total; 6 headless `core` tools enabled by default, `gui` opt-in via `--tools` / `mcp.enabled_tools`) | `xops <command> --help` (no disk I/O) |
| Default policy profile | `strict_agent` (risk guardrails + irreversible halt on `audit.jsonl` post-write failure) | Defaults to `direct_operator`; automation can pass `--policy strict_agent` or `--policy strict_operator` |
| Local file sandbox | Cannot read arbitrary host files; general local I/O is confined to `--transfer-root` and `--artifact-root`; verifies `key_file`, configured SSH private keys, and `token_file` sit outside sandboxes | Uses the CLI user's file permissions (downloads and recursive uploads still enforce local sandboxing and symlink policies) |
| Human approval channel | Never prompts on a host TTY; high-risk approvals flow exclusively over MCP `elicitation/create` and fail closed if unsupported | `--policy strict_operator` / `strict_agent` approvals require a real controlling TTY and fail closed in non-TTY or `--json` mode |
| Keys and vaults | Private-key nodes configured in `config.yaml` before startup load through a **startup-frozen read-only allowlist** with owner-only/non-symlink verification (unencrypted keys, Vault-bound encrypted keys, and certs); unbound encrypted keys can use `ssh-agent`; all Vaults are forced `read_only: true` without connecting to the CLI unlock agent, supporting `offline_aead` (`key_file` with `5m` default idle lock, or startup-only `passphrase` unlock with process-scoped `UnlockIdleTTL=0`), `os_keychain`, and `external_helper`; HTTP supports built-in Bearer Token auth (including `--token-ref` from passphrase vaults) | Reads local private keys directly or uses `ssh-agent` / Vault |
| Long-lived sessions | Managed handles for persistent PTY (`terminal_session`), 10 GiB resumable streaming (`transfer`), tunnels/mux (`tunnel`), and opt-in GUI (`gui`) | One-shot `exec`/`scp`/`sftp`/`playbook` plus process-owned `tunnel`/`mux` |
| Audit log | Synchronous `~/.xops/audit.jsonl` with automatic startup crash reconciliation | Same gated synchronous `~/.xops/audit.jsonl` logging |

## 3. Core Safety Contracts for AI Automation

These rules are enforced directly by the XOps runtime:

1. **Canonical English machine contracts**: Use `--json` to parse deterministic fields (`error_code`, `do_not_retry`, `reference_conflict`). Regardless of `--lang` or `XOPS_LANG`, `--json` keys, `error_code` constants, `doctor --json` and `config import --json` diagnostics, and all 7 MCP tool schemas, `elicitation/create` prompts, and JSON-RPC responses always stay **canonical English**.
2. **Explicit policy profiles, zero-self-sign approvals, and footgun guardrails**:
   - Use `--policy strict_agent` or `--policy strict_operator` for guardrailed workflows. Approvals trust only a real controlling TTY (CLI) or server-initiated `elicitation/create` (MCP); there are no self-signed approval parameters.
   - `policy.guardrail.blocked_patterns` is a raw-string UTF-8 Glob **footgun guardrail** (denied without approval across all profiles), not a bypass-proof shell sandbox (quoting, encoded payloads, or indirect interpreters can evade text matching). Actual enforcement relies on `strict_agent` human approvals, audit fail-closed halts, and remote OS least privilege.
3. **Explicit privilege escalation and overwrites**: CLI commands never inherit persisted node `privilege` implicitly; pass `--priv`, `--sudo`, `--su`, or `--doas`. Non-interactive CLI (`--json`, non-TTY, batch) and MCP fail closed on existing targets (`already_exists`) unless `-f`/`--force`, `overwrite: true`, or CAS `expected_anchor` is explicitly provided.
4. **Never blindly retry uncertain outcomes**: When `outcome_unknown` (`do_not_retry: true`) or Vault `uncertain_durability` occurs, verify actual remote or disk state (`xops audit tail --json`, `xops creds doctor --json`) before taking corrective action. Never replay mutating actions blindly or delete credentials prematurely.
5. **Respect circuit breaks and preview before mutating**: Stop immediately on `engine_halted`, inspect audit log storage and permissions, and run `xops audit reconcile --json`. Preview repairs or upgrades with `xops doctor --fix --dry-run --json` or `xops-migrate plan --json` before applying changes.

## Related Documentation

- [MCP Server and HTTP Streaming](./mcp-http)
- [MCP Tunnel and Mux Tools](./mcp-tunnels)
- [MCP Protocol Reference](../reference/mcp)
- [CLI Command Reference](../reference/)
