# Remote Execution, Playbook v2, Guardrails, and Audit (XOps v2)

## Single-Target Execution (`xops exec`)

```bash
# Default launch profile: interpreter=server, login=inherit (zero remote Bash prerequisite)
xops exec --json web-01 -- uname -a
xops exec --workdir /srv/app --env APP_ENV=prod --timeout 30s --max-output-bytes 1048576 --json web-01 -- ./check.sh

# Explicit LaunchProfile matrix (7-level precedence: CLI > Playbook step > Playbook settings > Node > Profiles > Global config.yaml execution: > server):
# --dialect:     posix | fish | csh | powershell | cmd | raw
# --interpreter: server | sh | bash | zsh | fish | csh | tcsh | powershell | pwsh | cmd
# --login:       disabled | login | inherit
xops exec --dialect posix --interpreter bash --login disabled --json web-01 -- 'printf "%s\n" "$PATH"'
xops exec --dialect fish --interpreter fish --json web-01 -- 'echo $PATH'
xops exec --dialect csh --interpreter tcsh --json bsd-01 -- 'echo $path'
xops exec --dialect powershell --interpreter pwsh --json win-01 -- 'Get-Service | Select-Object -First 5'
xops exec --dialect cmd --interpreter cmd --json win-01 -- 'ver'
```

Known XOps flags (`--json`, `--policy`, `--lang <en|zh>`, `-S`/`--control-path`/`--socket <ctl_path>`, and all 11 OpenSSH/diagnostic long aliases `--port`, `--user`, `--identity`/`--identity-file`, `--jump`/`--proxy-jump`, `--option`, `--cipher`, `--ipv4`, `--ipv6`, `--verbose`, `--quiet`, `--control-path`/`--socket`) work before or after `<target>` until the first remote command token or `--`; unknown `-` flags before the remote command fail closed with exit code `2`, while everything from the remote command or after `--` (e.g. `--lang=fr`) passes through untouched. Standalone `-h` cannot be combined in short clusters; boolean `--flag=val` accepts only `true|1|yes` or `false|0|no` (`--ipv4`/`--ipv6` reject `=value`). Default capture limit is 4 MiB (max 64 MiB); command length limit is 1 MiB. Note: `csh`/`tcsh` scripts (in both `xops exec --shell` and Playbook `script` actions) with non-empty arguments fail closed (`ErrUnsupportedExecutionCombination`).

### Privilege Escalation (Single Target & Batch)

```bash
# Non-interactive with Vault secret reference (or inherited Node.privilege / Node.privilege_password_ref)
xops exec --sudo --password-ref offline/web01-sudo --json web-01 -- systemctl status nginx
xops exec --tags web --concurrency 5 --sudo --password-ref offline/fleet-sudo --json -- systemctl reload nginx
xops exec --privilege auto --password-ref offline/web01-sudo --json web-01 -- id
xops exec --privilege su --privilege-prompt-pattern '(?i)password[:：]?' --password-ref offline/root-pass --json web-01 -- id
xops exec --sudo --privilege-user postgres --password-ref offline/web01-sudo --json web-01 -- id
xops exec --privilege none --json web-01 -- id   # explicitly disables node-persisted privilege

# Force interactive prompt (overrides node privilege_password_ref / login fallback; interactive TTYs also prompt on demand without --prompt-password; explicit batch --prompt-password runs sequentially with 0 concurrent goroutines)
xops exec --sudo --prompt-password web-01 -- id
xops exec --nodes web-01,web-02 --sudo --prompt-password -- id
xops exec --su --prompt-password web-01 -- id
xops exec --doas --prompt-password web-01 -- id
```

- `--privilege <none|sudo|su|doas|auto>`, `--privilege-non-interactive`, and `--privilege-prompt-pattern <re2>` (RE2 `<= 256B`, allowed **only** for `su`/`doas`, evaluated within bounded 4 KiB auth-header window) cannot be mixed with shortcut flags `--sudo`/`--su`/`--doas`.
- **Unified privilege credential precedence & error isolation**: Unless `--privilege-non-interactive` is set, credentials resolve in order `explicit --password-ref > explicit --prompt-password > node/profile privilege_password_ref > target-hop INV-E2-guarded Vault login password fallback` (only for `sudo`, `doas`, and `auto` resolved to `sudo`/`doas`; never for `su`). When no secret applies, XOps tries passwordless first (`NOPASSWD`/root zero-prompt) and prompts on demand only in interactive TTYs (reusing pooled connections). Non-TTY, `BatchMode=yes`, MCP (`PrivilegePromptDeny`), explicit/node ref failures, policy/permission denials (e.g., not in sudoers → `ErrPermissionDenied`, `not_started`), and missing-TTY errors (e.g., `requiretty` / `a tty is required` → `ErrUnsupported`) all fail closed immediately without spurious re-prompting.
- **Batch `xops exec` escalation & mixed-method grouping**: Full `--concurrency N` applies with `--password-ref`, persisted node `privilege_password_ref`, automatic target-hop Vault login-password fallback (`sudo`/`doas`), or `--privilege-non-interactive`. Explicit batch `--prompt-password` prompts once and runs sequentially in a single goroutine (`0 n.Go`). In interactive terminals without `--prompt-password`, concurrent workers finish non-prompting nodes first and defer password-needing nodes to the main goroutine grouped separately by credential domain (`sudo`/`doas` user-password group before `su` target-password group, one prompt per group) for sequential retry over pooled connections.
- **Raw-TTY privileged commands & clean stdin exit (`xops exec` & `xops ssh`)**: Interactive `xops ssh --sudo|--su|--doas|--privilege <method>` shells, `xops exec -t/-tt --sudo <target> -- <cmd>` (uses explicit `-t`/`-tt` flags only; does not inherit policy `RequestTTY`), and `xops ssh` privileged single commands with `-t`/`-tt`, `-o RequestTTY=yes|force`, or persisted `request_tty: yes|force` (`xops ssh -t --sudo <target> <cmd>`) run over a native Raw-TTY privileged stream (`PrivilegeStreamModeCommand` + 128-bit cryptographic `readyToken` bootstrap handshake, zero prompt guessing) with full keyboard input, resize, and `~.` escape support. Both non-TTY/piped stdin and interactive TTY commands (via cancellable stdin, even when `stdout` is piped) exit cleanly when the remote command finishes without hanging.

## Script Execution (`--shell <file|-> -- <args...>` & Piped Stdin)

```bash
# --shell <file|-> works before or after <target>, reads <= 1 MiB script (auto-detects #! shebang; mutually exclusive with positional command and PTY)
# Pass positional script args ($1..$N) strictly after '--'
xops exec --shell ./scripts/check.sh --json web-01
xops exec web-01 --shell ./scripts/deploy.sh --json -- "release v2" --dry-run
xops exec --tags web --concurrency 5 --shell ./scripts/deploy.sh --json -- prod canary
xops exec --shell ./scripts/link.sh --symlink-policy follow_operator_source --json web-01 -- arg1
cat ./scripts/deploy.sh | xops exec --shell - --json web-01 -- arg1 "arg 2"

# Empty positional command + no '--' + non-TTY piped stdin automatically enters zero-arg script mode
printf '#!/usr/bin/env bash\nuname -a\n' | xops exec --tags web --json

# Positional command ALWAYS preserves stdin passthrough (never treated as script)
cat ./data.txt | xops exec --json web-01 -- grep ERROR
```

- **Exclusive remote stdin (`R-B8`)**: `xops exec --shell <file>` reserves remote stdin exclusively for delivering the script body and **never forwards host `os.Stdin`** (preventing un-audited stdin injection and keeping CI/pipe loops safe). Pass inputs via `-- <args...>`; to forward host stdin to a remote command, omit `--shell`.
- **`--symlink-policy <reject|follow_operator_source>`**: Defaults strictly to `reject`; valid **only** with a local file `--shell <file>` (rejected with `--shell -` or non-script invocations).
- **Automatic outer dialect inheritance (`R-M6`)**: In `--shell` mode, omitting `--dialect` keeps the `#!` shebang interpreter and automatically inherits the target's outer launch dialect (`Node > Profiles > Global`); passing `--dialect` explicitly locks the outer dialect without discarding `#!`.
- **Target mutual exclusion & `--` safety**: Positional `<target>` is strictly mutually exclusive with `--all`/`--nodes`/`--tags`/`--target(s)`; `--exclude-*` without an inclusion selector never promotes `--`'s first token as a host; explicit `--` with empty command in non-script mode fails closed; `-I`/`--ifile` host list files are permanently unsupported.

## Concurrent Batch Execution (`xops exec`)

Passing `--all`, `--nodes`, `--tags`, or multiple `--target` values selects batch mode:

```bash
xops exec --tags web --exclude-nodes web-maint-01 --concurrency 5 --timeout 60s --json -- uptime
xops exec --nodes web-01,web-02 --concurrency 2 --stream --fail-fast -- df -h
xops exec --all --exclude-tags canary --out-dir ./batch-logs -- uname -r
xops exec --target web-01 --target deploy@192.0.2.20 --json -- hostname
```

`--out-dir` writes per-node stdout/stderr logs inside a `ScopedRootFS` sandbox directory.

## Three-State Outcomes, Exit Codes, and `do_not_retry`

- Exit codes: `0` success, `1` general/runtime error, `2` usage error, `128 + sig` remote POSIX signal, `255` SSH/auth/host-key/not-started/unknown/post-audit failure.
- `--json` returns `ExecOutcomeView` (all keys, `outcome_kind`, `exit_code`, `do_not_retry`, and `error_code` are invariant canonical English regardless of `--lang`/`XOPS_LANG`; only human-facing `diagnostic`/`error` text localizes):
  - `"outcome_kind": "completed"` — remote process finished with known exit status (`ok: true` only when exit code is 0 and no post-audit error occurred).
  - `"outcome_kind": "not_started"` — failed before remote execution started (safe to retry after fixing root cause).
  - `"outcome_kind": "unknown"` + `"do_not_retry": true` — **never blindly retry**; verify remote state with read-only checks and `xops audit tail` first.

## Playbook v2 (`xops playbook` / `xops play`)

Playbook v2 accepts strict YAML or JSON (`version: 2`, rejecting unknown keys, duplicate keys, YAML aliases, null actions, nested `ensure`, and tampered digests):

```yaml
version: 2
id: deploy-web
name: "Deploy Web"
on_error: fail_fast # fail_fast | continue | abort
settings:
  concurrency: 4
  timeout: 10m
  execution: { launch_dialect: posix, interpreter: sh, login: disabled }
  privilege: { method: sudo, non_interactive: true }
target:
  tags: [web]
  exclude_nodes: [web-maint-01]
vars:
  app_port: "8080"
steps:
  - id: ensure-nginx
    action:
      kind: ensure
      check: { kind: shell, command: "command -v nginx >/dev/null 2>&1" }
      action: { kind: shell, command: "apt-get update && apt-get install -y nginx" }
      max_retries: 1
  - id: render-conf
    action:
      kind: template
      source: "./nginx.conf.tmpl"
      dest: "/etc/nginx/conf.d/app.conf"
      mode: "0644"
      overwrite: true
      atomic: true
  - id: reload
    retries: 2         # uint8 safe retry; NEVER retries OutcomeUnknown
    retry_delay: 3s    # cancellable clock wait (zero time.Sleep)
    action:
      kind: shell
      command: "systemctl reload nginx"
      privilege: { method: auto } # allowed on shell/script ONLY; rejected on copy/template
```

Step action kinds: `shell`, `script`, `copy`, `template`, `ensure` (no nested `ensure`; action `privilege` is allowed only on `shell`/`script` and rejected on `copy`/`template`; `csh`/`tcsh` script actions reject non-empty `args`).

```bash
# Offline AST/schema validation (zero Engine init, zero network)
xops playbook validate deploy.yaml --json

# Run playbook (supports 8 OpenSSH long aliases --port/--user/--identity/--identity-file/--jump/--proxy-jump/--cipher/--ipv4/--ipv6/--option, plus --target, --var, --concurrency, --timeout, --scoped-root, --symlink-policy, --dialect/--interpreter/--login, --privilege*, --privilege-user, --privilege-password-ref, --prompt-privilege-password, --policy, and '--')
xops playbook run deploy.yaml --var app_port=8081 --concurrency 2 --privilege auto --privilege-password-ref offline/web01-sudo --json
cat deploy.yaml | xops playbook run --stdin --policy strict --json
```

Playbook privilege credential precedence (`xops playbook run`): `explicit --privilege-password-ref > explicit --prompt-privilege-password > node/profile privilege_password_ref > target-hop INV-E2-guarded Vault login password fallback` (only for `sudo`, `doas`, and `auto` resolved to `sudo`/`doas`; never `su`). When no secret applies, XOps tries passwordless first; in interactive terminals, concurrent per-node on-demand prompts are serialized via `PromptGuard` outside pool leases, while non-TTY, `BatchMode=yes`, and MCP (`PrivilegePromptDeny`) fail closed with zero prompts.

## Policy Profiles, Guardrails, and Audit (`xops audit`)

- `--policy direct_operator` (CLI default) | `strict` / `strict_operator` | `strict_agent` (MCP default; irreversible `Halted` circuit break on audit post-write failure).
- `policy.guardrail`: 3-state `approval_threshold` (`safe` | `moderate` | `dangerous`), `protected_paths`, `node_overrides`, and `blocked_patterns` (OS-independent UTF-8 Glob command denylist enforced across **all** profiles including `direct_operator` and bound into `PolicyDigest`).
- Query and reconcile `~/.xops/audit.jsonl` (always canonical English JSON/v2, unaffected by `--lang`/`XOPS_LANG`) and `~/.xops/run/*.lock`:

```bash
xops audit reconcile --json
xops audit tail --limit 20 --json
xops audit list --phase finalized --outcome outcome_unknown --node web-01 --json
xops audit inspect <operation_id> --json
```

## Interactive Interfaces & MCP Equivalents

- Interactive CLI tools (human terminal only, reject `--json`): `xops ssh [-t] [--sudo|--su|--doas] [--remember [--alias <name>]] <target> [cmd]` (supports both interactive escalated shells and Raw-TTY `-t --sudo <target> <cmd>` commands) and `xops tui [--node <id>] [--refresh 2s] [--no-alt-screen] [--lang <en|zh>]` (full Bubble Tea v2 workbench: 3-entity CRUD `n`/`e`/`d`/`Ctrl+T`, multi-select batch tags `Space`/`a`/`v`/`g`, pure `[]byte` Vault `Ctrl+U`/`Ctrl+L`, metrics bars `p`/`Space`/`s`/`o`, manual log path `l` & Docker container picker `c` with `/`/`f`/`h`/`n`/`N`, adaptive theme, uppercase `L` EN/ZH toggle).
- **MCP tools** (all tool descriptions, JSON Schemas, `approval_challenge` fields, JSON-RPC errors, and `OutcomeUnknown` automatic-retry-forbidden responses remain invariant canonical English regardless of `--lang`/`XOPS_LANG`):
  - `terminal_exec`: `exec`, `exec_privileged` (supports `privilege_method`: `sudo|su|doas|auto`; when omitted, inherits persisted `Node`/`Profiles` `privilege`, `privilege_password_ref`, `execution`, and top-level `execution:` across the 7-level chain; for `sudo`/`doas` or `auto` resolved to `sudo`/`doas` without an explicit/node `privilege_password_ref`, automatically falls back to the `INV-E2`-guarded target-hop Vault login password while never reusing login passwords for `su`; enforces `PrivilegePromptDeny` with `Interaction == nil` across `exec_privileged`, `batch_exec`, and `run_playbook` for zero interactive prompts, failing closed on missing/rejected credentials or policy/TTY denials under `strict_agent` `RiskDangerous` gating), `probe_shell`, `batch_exec`, `run_playbook`. Supports `max_inline_bytes` (`1024..262144`, default `16384`) and `spill_mode` (`local_artifact` default writing `0600` `exec-<artifact_id>.log` inside `--artifact-root`, `remote_cache` writing `<$HOME>/.cache/xops-mcp/exec-<artifact_id>.log` inside the same single-approval `gate`+`lease` scope, or `truncate_only`), returning folded head+tail preview, `artifact_id`, `artifact_path`, and non-fatal `spill_error` on spill I/O failure without losing `ExecutionOutcome`.
  - `terminal_session`: managed persistent PTY (`open`, `read`, `write`, `resize`, `signal`, `inspect`, `close`).
  - `gui`: POSIX-validated remote GUI actions (`exec`, `open_session`, `inspect_session`, `close_session`; screenshots written inside `--artifact-root`).
  - Start MCP server (when explicitly requested; reads top-level `config.yaml mcp:` with `CLI > YAML > defaults` precedence): `xops mcp serve [--transport stdio|http] [--listen 127.0.0.1:8080] [--public-url <url>] [--token-ref <ref>|--token-file <path>|--token-env <VAR>] [--allow-non-loopback] [--allowed-host <h>] [--allowed-origin <o>] [--max-auth-concurrency <n>] [--transfer-root <dir>] [--artifact-root <dir>]`. Remember MCP sets `OperatorReadFS == nil` (use `ssh-agent` for `AuthPrivateKey`), forces all Vaults `read_only: true` (`5m` default `unlock_idle_ttl` for `key_file`), forbids `key_file`/`token_file` inside sandboxes, and requires a Bearer token whenever `--allow-non-loopback` is set.
