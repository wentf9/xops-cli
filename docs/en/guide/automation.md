# Playbooks v2, Guardrails, and Audit

XOps v2 integrates declarative multi-node orchestration (`xops playbook` / `xops play`), capability-gated security guardrails (`PolicyProfile` + `policy.guardrail`), and synchronous fail-closed audit logging (`xops audit`) into one unified execution path.

## 1. Declarative Playbook v2

Playbook v2 accepts both **YAML** and strict **JSON** documents through the discriminated `core/domain/playbook` validator. Documents must declare `version: 2`; unknown fields, duplicate keys, YAML aliases, JSON `null` actions, nested `ensure`, and tampered digests are rejected fail-closed.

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
    method: sudo           # none | sudo | su | doas | auto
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
      max_retries: 1

  - id: upload-conf
    name: "Render and atomically publish nginx config"
    action:
      kind: template
      source: "./templates/nginx.conf.tmpl"
      dest: "/etc/nginx/conf.d/app.conf"
      vars:
        listen_port: "8080"
      mode: "0644"
      overwrite: true
      atomic: true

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
    retries: 2               # safe step retries (0..255); OutcomeUnknown is NEVER retried
    retry_delay: 3s          # cancellable clock-based backoff (zero time.Sleep)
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

### Top-Level `settings` & Safe Step Retries

- **Top-level `settings`**: Declares playbook-wide defaults for `concurrency`, `timeout`, `execution` (participating in the 7-level `LaunchProfile` precedence: `CLI > step > settings > Node > Profiles > Global execution: > server`), and `privilege` (`method: none|sudo|su|doas|auto`, `non_interactive`, and `su`/`doas`-only `prompt_pattern`).
- **Safe step retries (`retries` / `retry_delay`)**:
  - `retries` (`0..255`) and `retry_delay` (default `0s`, cancellable clock-based backoff) retry only deterministic failures (`not_started` or non-zero exit); **`OutcomeUnknown` is never retried** and immediately halts with `do_not_retry`.
  - `ensure` steps follow the idempotent `EnsureFSM` loop bounded by `max_retries` and halt immediately on `OutcomeUnknown`.
- **Action-level `privilege` & template interpolation boundaries**: `privilege` is supported on `shell` and `script` actions only (pure-SFTP `copy`/`template` reject `privilege`). `vars` and `extra_vars` permanently apply only when rendering `template` source files—never interpolating <code v-pre>{{ .Var }}</code> inside `shell`/`script`/`copy`/`ensure` fields—to keep static AST digests and `blocked_patterns` auditing deterministic.

### Five Sealed Step Actions (`action.kind`)

| `kind` | Required Fields | Optional Fields | Purpose |
| --- | --- | --- | --- |
| `shell` | `command` | `profile`, `privilege`, `work_dir`, `env`, `timeout` | Run a remote command |
| `script` | `source` | `symlink_policy`, `args`, `profile`, `privilege`, `work_dir`, `env`, `timeout` | Read a local script and run it remotely (`csh`/`tcsh` forbids non-empty `args`) |
| `copy` | `source`, `dest` | `symlink_policy`, `mode` (3/4-digit octal e.g. `"0644"`), `overwrite`, `atomic` | Upload a local file to a remote path (**rejects `privilege`**) |
| `template` | `source`, `dest` | `symlink_policy`, `vars`, `mode`, `overwrite`, `atomic` | Render a local template and upload it remotely (**rejects `privilege`**) |
| `ensure` | `check`, `action` | `max_retries` | Idempotent convergence: run `action` and re-verify only when `check` fails (nested `ensure` is forbidden) |

### Error Policies (`on_error`)

- `fail_fast`: Stop remaining steps on the failing node while other nodes continue.
- `continue`: Record the failure and continue with subsequent steps on the same node.
- `abort`: Cancel remaining playbook work across all nodes immediately on the first failure.

### Validate and Run

```bash
# 1. Pure offline AST & schema validation (zero Engine init, zero network, prints canonical digest)
xops playbook validate deploy.yaml
xops playbook validate deploy.yaml --json

# 2. Execute playbook (supports all 8 OpenSSH long aliases --port/--user/--identity/--proxy-jump/--cipher/--ipv4/--ipv6/--option, plus --var, --target, --concurrency, --timeout, --scoped-root, --dialect/--interpreter/--login, --privilege*, --privilege-password-ref, --prompt-privilege-password, and '--')
xops playbook run deploy.yaml --var app_port=8081 --concurrency 3
xops play run deploy.yaml --target web-01 --port 2222 --scoped-root ./release-bundle \
  --privilege auto --privilege-password-ref offline/web01-sudo --json
xops playbook run deploy.yaml --privilege sudo --prompt-privilege-password

# 3. Read playbook from stdin (--stdin or '-'; positional <file> is mutually exclusive with an active --file/--stdin, --file and --stdin use last-wins override, blank paths are rejected, and --stdin=false clears an earlier --stdin)
cat deploy.yaml | xops playbook validate --stdin --json
cat deploy.yaml | xops playbook run --stdin --policy strict
```

> If any step enters `OutcomeUnknown`, the CLI exits non-zero and warns you to inspect actual remote state rather than blindly retrying. To convert legacy v1 playbooks into v2 YAML, run `xops-migrate playbook` (see [Migrating from v1 to v2](./migration)).

### Privilege Credential Precedence & Concurrent Prompting

- **Single 4-Level Precedence (`xops playbook run`)**: Whenever step, `settings.privilege`, or CLI `--privilege` escalation is active without `non_interactive: true` / `--privilege-non-interactive`, credentials resolve strictly in order:
  `explicit --privilege-password-ref > explicit --prompt-privilege-password > node/profile privilege_password_ref > target-hop INV-E2-guarded Vault login password fallback (only for sudo, doas, and auto resolved to sudo/doas; never for su)`.
  Passing `--prompt-privilege-password` explicitly overrides a persisted node `privilege_password_ref`; failures on explicit or node refs—as well as policy/permission denials (e.g., not in `sudoers`) or missing-TTY rejections (`requiretty`)—fail closed immediately without falling back to a prompt.
- **Concurrent Per-Node Serialized Prompting (`PromptGuard`) & Non-Interactive Fail-Closed**: During concurrent multi-node playbook runs without a static secret, XOps attempts passwordless escalation first (`NOPASSWD`/root succeeds with zero prompts). In interactive terminals, if concurrent nodes require an on-demand password prompt (or the implicit login-password fallback is rejected), a shared **`PromptGuard`** serializes terminal prompts one node at a time to eliminate TTY contention while keeping all secret retrieval outside pool leases and upholding single-goroutine `SecretBox` isolation. In non-TTY sessions, `BatchMode=yes`, or MCP (`PrivilegePromptDeny` with `Interaction == nil`), prompting is strictly disabled and fails closed.
- **Comparison with Batch `xops exec` Deferred Prompt Grouping**: Unlike Playbook's per-node `PromptGuard` serialization, concurrent batch `xops exec` finishes non-prompting workers first and defers password-needing nodes to the main goroutine, grouping mixed methods separately (`sudo`/`doas` user-password group vs. `su` target-password group) with a single prompt per group (see [Command Execution and Batch Runs](./exec)).

## 2. Security Guardrails (`PolicyProfile` & `policy.guardrail`)

XOps v2 combines **policy profiles** (`PolicyProfile`) with declarative **guardrail rules** (`policy.guardrail`). Configure defaults in `~/.xops/config.yaml` and override per command with `--policy`:

| Profile | Default Scope | Behavior |
| --- | --- | --- |
| `direct_operator` | CLI default | Full audit trail + explicit `Deny` enforcement; skips risk-threshold approval prompts for direct human CLI runs |
| `strict` / `strict_operator` | Opt-in | Full risk thresholds, `node_overrides`, protected paths, and approval challenges; audit errors fail the call without permanently locking short-lived CLIs |
| `strict_agent` | MCP default | Full guardrails + irreversible **`Halted` circuit break** on any `AuditPostWriteError`, revoking all active managed handles and rejecting new calls |

### Guardrail Config Example (`~/.xops/config.yaml`)

```yaml
version: 2
policy:
  cli_default: direct_operator
  mcp_default: strict_agent
  guardrail:
    approval_threshold: moderate    # safe | moderate | dangerous (3-state)
    no_elicit_fallback: challenge   # deny (zero-value default) | challenge (two-step approval envelope)
    audit_log: ~/.xops/audit.jsonl
    approval_ttl: 5m                # range (0, 24h]
    blocked_patterns:               # OS-independent UTF-8 Glob command blacklist (not regex)
      - "*rm -rf /*"
      - "*mkfs.*"
    protected_paths:
      - "/etc/**"
      - "/root/**"
      - "C:/Windows/**"
    node_overrides:
      "prod-*":
        approval_threshold: safe
        decision_floor: need_approval # allow | need_approval | deny
      "staging-*": moderate         # scalar shorthand sets approval_threshold
```

- **`blocked_patterns` hard deny**: Uses OS-independent UTF-8 Glob syntax (`?`, `*`, `[...]`, not regex). Any matching remote command is denied across **all policy profiles** (including `direct_operator`, `strict_operator`, and `strict_agent`) and is hashed into `PolicyDigest` (changing the list invalidates existing approval envelopes).
- Matching `protected_paths` elevates operation risk to at least `dangerous`.
- Multiple matching `node_overrides` fold via a join-semilattice (strictest rule always wins regardless of ordering).
- `no_elicit_fallback: deny` rejects approval-required operations in non-interactive sessions; `challenge` issues a replay-protected, TTL-bound `ApprovalEnvelope` (`envelope_digest`) for human review and two-step resubmission.

## 3. Audit Log and O(1) Crash Reconciliation (`xops audit`)

Every gated operation writes canonical English JSON/v2 records (`denied`, `authorized`, `finalized`) to `~/.xops/audit.jsonl` (unaffected by `--lang` / `XOPS_LANG`), coordinated via sidecar lock `audit.jsonl.lock`.

### O(1) Process-Lock Crash Reconciliation

- Each live Engine holds an OS kernel lock on `~/.xops/run/<ProcessInstanceID>.lock` using an append-only `+<opID>` / `-<opID>` protocol for active operations.
- **O(1) Clean Startup**: When no dead-process `.lock` files exist under `run/`, startup does zero scanning of `audit.jsonl`.
- **Crash Recovery**: Any leftover `.lock` file is probed via non-blocking `TryLock`; once confirmed dead, unclosed operations are verified against `audit.jsonl`, finalized with `outcome: aborted_by_crash` under `audit.jsonl.lock`, and the dead lock file is truncated, closed, and removed safely across Unix and Windows.

### Querying and Reconciling Audit Records

```bash
# Inspect recent or filtered audit records (list takes earliest matches; tail takes latest)
xops audit tail --limit 20
xops audit list --phase finalized --outcome outcome_unknown --json
xops audit list --node web-01 --trace-id <trace_id>

# Inspect the full lifecycle of a single operation
xops audit inspect <operation_id> --json

# Manually trigger crash-lock reconciliation (also runs automatically at CLI Engine & MCP startup)
xops audit reconcile --json
```

## 4. Health Diagnostics & 4-Class Safe Whitelist Repairs (`xops doctor --fix`)

Without `--fix`, `xops doctor` is **strictly read-only with zero disk writes** (validating inventory graph, Tarjan DAG, private-key fingerprints, and all configured vaults). To apply deterministic local repairs, opt in explicitly with `--fix` (requires either `--dry-run` or `-y`/`--yes`, routed through `CapMutate` gating and full audit logging):

```bash
# 1. Default strictly read-only diagnostics
xops doctor --check-vault --check-keys --json

# 2. Preview deterministic whitelist repairs without touching disk
xops doctor --fix --dry-run --json

# 3. Apply all or selected repair classes
xops doctor --fix --yes
xops doctor --fix --yes --class permissions,audit_reconcile --store offline --json
```

`--fix` is strictly bounded to **4 deterministic safe whitelist classes** (no heuristic deletions or config rewrites):

| `--class` Value | Safe Repair Action |
| --- | --- |
| `permissions` | Tightens `~/.xops` directory and config permissions via `ports.PermissionTightener` (Unix `O_NOFOLLOW` + `uid == euid` `Fchmod` `0700`/`0600`; Windows Owner-Only DACL) |
| `audit_reconcile` | Reconciles dead-process crash locks under `~/.xops/run/`, writing `aborted_by_crash` records and removing stale locks |
| `vault_prune` | Runs offline vault `Prune` to remove interrupted maintenance temp files while strictly preserving active `.lock` files |
| `key_fingerprint` | Backfills canonical SHA-256 key fingerprints (`INV-F1`) via CAS update for local encrypted private keys |
