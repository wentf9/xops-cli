# Playbooks, Guardrails, and Audit

XOps combines declarative multi-node orchestration (`xops playbook` / `xops play`), tiered security guardrails (`policy.guardrail`), and synchronous local audit logging (`xops audit`). Fleet changes can be validated offline, gated by policy, and traced in local audit logs.

## 1. Declarative Playbooks

Playbooks accept both **YAML** and strict **JSON** files, and every document must declare `version: 2`. Validation rejects unknown fields, duplicate keys, YAML aliases, JSON `null` actions, nested `ensure` blocks, and tampered digests.

### Complete Example (`deploy.yaml`)

```yaml
version: 2
id: deploy-web
name: "Deploy Web Application"
description: "Install nginx, render config, and reload service"
on_error: fail_fast # fail_fast | continue | abort
settings:
  concurrency: 4
  timeout: 10m
  execution:
    launch_dialect: posix
    interpreter: sh
    login: disabled
  privilege:
    method: sudo           # none | sudo | su | doas | auto (applies to shell / script actions only)
    non_interactive: true
target:
  tags: [web]
  exclude_nodes: [web-maint-01]
vars:
  app_port: "8080"
  env_name: "prod"
steps:
  - id: ensure-nginx
    name: "Ensure nginx package is installed"
    action:
      kind: ensure
      check:
        kind: shell
        command: "command -v nginx >/dev/null 2>&1"
      action:
        kind: shell
        command: "apt-get update && apt-get install -y nginx"
        timeout: 3m
      max_retries: 1       # range 0..10; retries only provably unstarted (not_started) attempts

  # Note: template / copy run over pure SFTP and do NOT inherit settings.privilege.
  # To update system directories like /etc, stage to a writable path (/tmp) and install via a privileged shell step.
  - id: stage-conf
    name: "Render nginx config to writable staging path"
    action:
      kind: template
      source: "./templates/nginx.conf.tmpl"
      dest: "/tmp/xops-app.conf"
      vars:
        listen_port: "8080"
      mode: "0644"
      overwrite: true
      atomic: true

  - id: install-and-reload
    name: "Install nginx config and reload service"
    action:
      kind: shell
      command: "install -m 0644 /tmp/xops-app.conf /etc/nginx/conf.d/app.conf && rm -f /tmp/xops-app.conf && nginx -t && systemctl reload nginx"
      timeout: 30s

  - id: copy-static
    name: "Copy release manifest"
    when_tags: [frontend]
    action:
      kind: copy
      source: "./manifest.json"
      dest: "/srv/www/manifest.json"
      mode: "0644"
      overwrite: true
      atomic: true

  - id: verify-script
    name: "Run post-deploy check script"
    on_error: continue
    retries: 2               # safe step retries (range 0..10; not allowed with ensure); never retries unknown outcomes
    retry_delay: 3s          # optional positive backoff (requires retries > 0; setting 0s fails validation)
    action:
      kind: script
      source: "./scripts/verify.sh"
      args: ["--strict"]
      privilege:
        method: none         # override settings.privilege to run unprivileged
      work_dir: "/srv/www"
      env:
        APP_ENV: "prod"
      timeout: 30s
```

### Top-Level `settings` and Safe Retry Rules

- **Top-level `settings`**: Sets playbook-wide defaults for `concurrency`, `timeout`, `execution`, and `privilege`.
  - `execution` participates in the 7-level hierarchy: `CLI > step > settings > Node > Profiles > Global execution: > server`.
  - `privilege` supports `method` (`none` / `sudo` / `su` / `doas` / `auto`), `non_interactive`, and `prompt_pattern` (`su`/`doas` only).
- **Step retries (`retries` / `retry_delay`)**:
  - `retries` accepts `0..10` and triggers only on deterministic failures (`not_started` or non-zero exit). Uncertain outcomes (`unknown` / `do_not_retry`) stop retries immediately.
  - `retry_delay` is optional (no wait when omitted). When set explicitly, it must be a positive duration (e.g., `3s`; `0s` fails validation) and requires `retries > 0`.
  - Step-level `retries` and `retry_delay` are forbidden on `ensure` steps.
- **`ensure` and `max_retries` semantics**: `ensure` runs a single pass (`check` → if non-zero, `action` once → `post_check`) and never loops when `action` or `post_check` fails. Its optional `max_retries` (`0..10`) retries only provably unstarted (`not_started`) attempts and stops immediately on `unknown`.
- **Privilege and template boundaries**:
  - Only `shell` and `script` support privilege escalation. `copy` and `template` use pure SFTP, reject `privilege`, and ignore `settings.privilege`.
  - `vars` and `--var` render `template` files only and never interpolate `shell`, `script`, `copy`, or `ensure` fields. This keeps static digests and `blocked_patterns` checks deterministic.

### Five Step Actions (`action.kind`)

| `kind` | Required Fields | Optional Fields | Purpose |
| --- | --- | --- | --- |
| `shell` | `command` | `profile`, `privilege`, `work_dir`, `env`, `timeout` | Run a remote command |
| `script` | `source` | `symlink_policy`, `args`, `profile`, `privilege`, `work_dir`, `env`, `timeout` | Read and run a local script remotely (`csh`/`tcsh` forbids non-empty `args`; specifying `profile` forbids `interpreter: server` or `cmd`) |
| `copy` | `source`, `dest` | `symlink_policy`, `mode` (3/4-digit octal e.g. `"0644"`), `overwrite`, `atomic` | Upload a local file (**rejects `privilege`**) |
| `template` | `source`, `dest` | `symlink_policy`, `vars`, `mode`, `overwrite`, `atomic` | Render a local template and upload it (**rejects `privilege`**) |
| `ensure` | `check`, `action` | `max_retries` (`0..10`) | Single-pass idempotent convergence: if `check` (`shell` \| `script`) fails, run `action` (`shell` \| `script` \| `copy` \| `template`) once and re-check (no nested `ensure`) |

### Error Policies (`on_error`)

- `fail_fast`: Stop remaining steps on the failing node while other nodes continue.
- `continue`: Record the failure and continue remaining steps on the same node.
- `abort`: Cancel all remaining playbook tasks across all nodes immediately on the first failure.

### Common Commands (Scaffold, Schema, Validate, and Run)

```bash
# 1. Scaffold a commented minimal Playbook template (omit path or '-' for stdout; never overwrites existing files)
xops playbook init deploy.yaml
xops playbook init -

# 2. Inspect human-readable schema summary or Draft 2020-12 JSON Schema (for editor autocompletion)
xops playbook schema
xops playbook schema --json

# 3. Pure offline validation (zero network, zero Engine init; reports exact line:col, missing fields, and canonical digest)
xops playbook validate deploy.yaml
xops playbook validate deploy.yaml --json

# 4. Run a playbook (aligned per-node/per-step tree)
#    Accepts OpenSSH long aliases plus --var, --target, --concurrency, --timeout, --local-root,
#    --dialect/--interpreter/--login, --priv/--sudo/--su/--doas/--privilege*, --password-ref, --prompt-password
xops playbook run deploy.yaml --var app_port=8081 --concurrency 3
xops playbook run deploy.yaml --priv --json   # opt into node/profile privilege (auto fallback if unset/none)
xops play run deploy.yaml --target web-01 --port 2222 --local-root ./release-bundle \
  --privilege auto --password-ref offline/web01-sudo --json
xops playbook run deploy.yaml --sudo --prompt-password

# 5. Read playbook from stdin (--stdin or '-')
cat deploy.yaml | xops playbook validate --stdin --json
cat deploy.yaml | xops playbook run --stdin --policy strict_operator
```

> To convert legacy `<= v0.16.0` playbooks into `version: 2` YAML, run `xops-migrate playbook` (see [Upgrading from ≤ v0.16.0](./migration)).

### Playbook Privilege Chain and Concurrent Prompting

- **Explicit privilege chain**: By default, `xops playbook run` does not inherit persisted node `privilege`. Resolution order is `CLI flags > step action.privilege > settings.privilege > none`. Pass `--priv` to fall back to node/profile privilege when steps and `settings` omit it, falling back to `auto` if unset or `none`.
- **Credential precedence**: When escalation is active without `non_interactive`, credentials resolve in order: `explicit --password-ref > explicit --prompt-password > node/profile privilege_password_ref > target node's Vault login password reuse (sudo/doas only; never su)`.
- **Serialized concurrent prompting**: Concurrent runs try passwordless escalation first. When multiple nodes require interactive input in a TTY, prompts are serialized one node at a time to prevent terminal contention. Non-TTY sessions and `BatchMode=yes` always fail closed without prompting. By contrast, batch `xops exec` finishes non-prompting workers first and retries prompted nodes grouped by `sudo`/`doas` vs. `su` (see [Command Execution](./exec)).

## 2. Security Guardrails (`policy.guardrail`)

Set defaults in `~/.xops/config.yaml` and override per invocation with `--policy`:

| Profile | Default Scope | Behavior |
| --- | --- | --- |
| `direct_operator` | CLI default | Full audit trail and denylist enforcement; skips routine risk-threshold prompts for direct CLI operators |
| `strict_operator` (alias `strict`) | Opt-in | Full risk thresholds, `node_overrides`, protected paths, and trusted human approvals (real TTY in CLI / `elicitation/create` in MCP); audit errors fail the call without permanently locking short-lived CLIs |
| `strict_agent` | MCP default | Full guardrails and irreversible halt (`engine_halted`) on any final audit post-write failure, revoking active handles and rejecting new requests |

### Guardrail Config Example (`~/.xops/config.yaml`)

```yaml
version: 2
policy:
  cli_default: direct_operator
  mcp_default: strict_agent
  guardrail:
    approval_threshold: moderate    # safe | moderate (default) | dangerous
    audit_log: ~/.xops/audit.jsonl
    audit_command_mode: redacted    # redacted (default) | full (complete command) | off (digest only)
    approval_ttl: 5m                # range (0, 24h]
    blocked_patterns:               # OS-independent UTF-8 Glob command denylist (not regex)
      - "*rm -rf /*"
      - "*mkfs.*"
    protected_paths:                # defaults to ["/etc/**", "C:/Windows/**"] when omitted; set [] to clear defaults
      - "/etc/**"
      - "C:/Windows/**"
    node_overrides:
      "prod-*":
        approval_threshold: safe
        decision_floor: need_approval # allow | need_approval | deny
      "staging-*": moderate         # scalar shorthand sets approval_threshold
```

- **`blocked_patterns` footgun guardrail**:
  - Uses UTF-8 Glob syntax (`?`, `*`, `[...]`, not regex). Matching commands are denied across all profiles (including `direct_operator`) and cannot be approved.
  - Because matching inspects the raw command string, it is a guardrail against accidental destructive commands rather than a bypass-proof shell sandbox (quoting, encoded payloads, or indirect interpreters can evade string matching). Real enforcement relies on `strict_agent` human approvals, audit fail-closed halts, and remote OS least privilege.
- **Risk tiers (see `xops help policy`)**:
  - **`safe`**: Structured read-only operations, such as `sftp ls/stat/read`, `hosts list/get/resolve/probe`, read-only `doctor`, and `audit` queries.
  - **`moderate`**: Arbitrary remote command execution (`exec`, `ssh`, `playbook`, including `hostname` or `uptime`) and remote writes, patches, or deletes. Under `strict_agent` with default `approval_threshold: moderate`, these require approval, and denials include structured `approval_context` in `--json`.
  - **`dangerous`**: Privilege escalation, paths matching `protected_paths`, `ssh -A`, non-loopback or TUN forwards, and destructive vault maintenance.
- **Strictest-wins and fail-closed approvals**: Multiple matching `node_overrides` always evaluate to the strictest rule regardless of order. When no trusted human approval channel is available (a real TTY or MCP `elicitation/create`), gated calls unconditionally fail closed; there are no self-signed approval parameters. For trusted dev or lab hosts, adjust `approval_threshold` or `node_overrides` explicitly.

## 3. Audit Log and Crash Reconciliation (`xops audit`)

Every gated operation writes stage records (`denied`, `authorized`, `finalized`) synchronously to `~/.xops/audit.jsonl`, protected by `audit.jsonl.lock`. Records are always canonical English JSON regardless of `--lang`. Each entry captures the node, action, risk, `command_digest`, operation `summary`, and executed `command` (capped at 4 KiB, including denylist rejections) according to `audit_command_mode`:

- **`redacted` (default)**: Masks inline credentials (`Bearer`/`Basic`, `user:pass@host`, `sshpass -p`, `mysql -p...`, `redis-cli -a`, `-u user:pass`, etc.) with `[REDACTED]` and PEM private-key blocks with `[REDACTED_PRIVATE_KEY]`. Logs env var keys only and never records vault or privilege passwords.
- **`full`**: Logs the full command while still sanitizing control characters, capping at 4 KiB, and excluding vault/privilege passwords and env var values.
- **`off`**: Omits command text and keeps `command_digest` only (non-command operations retain their summary).

### Automatic Crash Reconciliation

Each running XOps process holds an OS lock under `~/.xops/run/` tracking in-flight operations. Clean startups perform zero audit scanning. If a previous process crashed (`SIGKILL` or power loss), the next startup (or `xops audit reconcile`) detects the stale lock and appends `outcome: aborted_by_crash` to `audit.jsonl`.

### Querying Audit Records

```bash
# Inspect recent aggregated operations
# list takes earliest, tail takes latest; 1 final row per operation_id by default, --all-phases shows raw phase rows
xops audit tail --limit 20
xops audit tail --all-phases --limit 20
xops audit list --phase finalized --outcome outcome_unknown --json
xops audit list --node web-01 --trace-id <trace_id>
xops audit tail --search "systemctl" --limit 20

# Inspect full lifecycle detail card by full operation_id or 8+ char prefix (exits 1 if not found or ambiguous)
xops audit inspect <operation_id|prefix>
xops audit inspect <operation_id> --json

# Manually trigger crash-lock reconciliation
xops audit reconcile --json
```

## 4. Health Diagnostics and 5-Class Safe Repairs (`xops doctor --fix`)

Without `--fix`, `xops doctor` is strictly read-only and validates inventory topology, jump chains, key fingerprints, and all configured vaults. Opt into safe local repairs with `--fix`; you must pass `--dry-run` or `-y`/`--yes`, and every repair is logged to the audit trail:

```bash
# 1. Read-only health diagnostics
xops doctor --check-vault --check-keys --json

# 2. Preview the 4 default non-destructive whitelist repairs (zero writes)
xops doctor --fix --dry-run --json

# 3. Apply default 4 classes or explicit classes (--store applies only to vault_prune)
xops doctor --fix --yes
xops doctor --fix --yes --class permissions,vault_prune --store offline --json

# 4. Explicitly opt into the 5th class orphan_prune to clean unreferenced orphan assets
xops doctor --fix --dry-run --class orphan_prune --json
xops doctor --fix --yes --class orphan_prune
```

| `--class` Value | Safe Repair Action |
| --- | --- |
| `permissions` | Tightens permissions on `~/.xops`, `config.yaml`, and all configured offline vault directories and files (Unix `0700`/`0600`; Windows current-user ACL) |
| `audit_reconcile` | Reconciles dead-process crash locks under `~/.xops/run/`, writing `aborted_by_crash` and removing stale locks |
| `vault_prune` | Cleans leftover temp/superseded files in an offline vault (preserving active `.lock` files; filter with `--store <name>`) |
| `key_fingerprint` | Backfills missing or canonical SHA-256 fingerprints for local encrypted private keys |
| `orphan_prune` *(opt-in)* | Safely removes unreferenced orphan `Host`, `Identity`, and `Profile` entities while strictly protecting `default_identity` and any `Profile` referenced by `adhoc_rules` |

## Related Documentation

- [Command Execution and Batch Runs](./exec)
- [Config Reference](../reference/config)
- [Credential Routing and Vault](./credentials)
- [Troubleshooting](../troubleshooting/)
