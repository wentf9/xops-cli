# Command Execution and Batch Runs

`xops exec` handles single-target remote commands, single-target and batch privilege escalation (`sudo`/`su`/`doas`), script execution (`--shell <file|-> -- <args...>` and piped stdin scripts), and concurrent multi-node batch execution with strict launch-profile validation and 3-state execution outcome tracking.

## 1. Single-Target Execution

```bash
# Basic usage (known local flags and OpenSSH long aliases work before or after <target>; use -- to separate remote flags)
xops exec web-01 -- uname -a
xops exec web-01 -vvv uname -a
xops exec --port 2222 --user deploy --proxy-jump bastion 192.0.2.10 -- df -h

# Specify working directory, environment overrides, timeout, and output cap
xops exec --workdir /srv/app --env APP_ENV=prod --timeout 30s --max-output-bytes 1048576 web-01 -- ./healthcheck.sh

# Allocate (-t / -tt) or disable (-T) a pseudo-terminal (policy-level -o RequestTTY=yes and persisted request_tty: yes apply only to xops ssh)
xops exec -t web-01 -- top
xops exec -tt web-01 -- htop

# Emit canonical JSON/v2 output (exit_code, outcome_kind, stdout, stderr, do_not_retry)
xops exec web-01 --json -- hostname
```

> Captured output defaults to **4 MiB** (configurable up to **64 MiB**) and command text is capped at **1 MiB**. Truncated captures explicitly set `truncated: true`. Known local flags—including `--lang <en|zh>`, `--json`, `--shell`, and all 11 OpenSSH/diagnostic/control-socket long aliases (`--port`, `--user`, `--identity`/`--identity-file`, `--jump`/`--proxy-jump`, `--option`, `--cipher`, `--ipv4`, `--ipv6`, `--verbose`, `--quiet`, `--control-path`/`--socket`)—may appear before or after `<target>` until the first remote command token or `--`. Unknown `-` flags before the remote command fail closed with exit code `2`, while all tokens starting at the remote command or after `--` (e.g. `xops exec --lang zh web-01 -- echo --lang=fr`) pass through untouched; standalone `-h` cannot be combined in short clusters. `--json` keys, `outcome_kind`, `do_not_retry`, and `error_code` remain invariant canonical English.

## 2. Privilege Escalation (Single Target & Batch)

Both single-target and batch `xops exec` support shortcut flags `--sudo` / `--su` / `--doas` as well as full policy flags `--privilege <none|sudo|su|doas|auto>`, `--privilege-non-interactive`, and `--privilege-prompt-pattern <re2>` (shortcut flags cannot be mixed with `--privilege*` policy flags):

```bash
# Non-interactive escalation using a Vault secret reference (recommended; full concurrency in batch mode)
xops exec --sudo --password-ref offline/web01-sudo web-01 -- systemctl status nginx
xops exec --tags web --concurrency 5 --sudo --password-ref offline/fleet-sudo -- systemctl reload nginx

# Auto-detected escalation (auto) or custom su/doas password prompt regex
xops exec --privilege auto --password-ref offline/web01-sudo web-01 -- id
xops exec --privilege su --privilege-prompt-pattern '(?i)password[:：]?' --password-ref offline/root-pass web-01 -- id

# Escalate to a specific target user (defaults to root) or disable node escalation for one run
xops exec --sudo --privilege-user postgres --password-ref offline/web01-sudo web-01 -- id
xops exec --privilege none web-01 -- id

# Interactive privilege password (zero plaintext CLI flags; interactive terminals also prompt on demand without --prompt-password while keeping NOPASSWD zero-prompt)
xops exec --sudo web-01 -- cat /etc/shadow
xops exec --sudo --prompt-password web-01 -- cat /etc/shadow
xops exec --nodes web-01,web-02 --sudo --prompt-password -- systemctl status nginx
xops exec --su web-01 -- id
xops exec --doas web-01 -- id

# Interactive Raw-TTY privileged single command (-t / -tt support live keyboard input, resize, and ~. escapes; for policy-level RequestTTY use xops ssh)
xops exec -t --sudo web-01 -- top
xops exec -tt --sudo web-01 -- less /var/log/syslog
```

- **Automatic Login-Password Reuse & On-Demand Prompt**: Unless `--privilege-non-interactive` is set, privilege credentials resolve in order: `explicit --password-ref > explicit --prompt-password > node/profile privilege_password_ref > target-hop Vault login password fallback (only for sudo, doas, and auto resolved to sudo/doas, strictly guarded by INV-E2; never for su)`. When no Vault secret applies, XOps tries passwordless escalation first (zero prompts on `NOPASSWD`/root hosts) and automatically prompts interactively on demand (reusing the pooled SSH connection) only when the remote actually asks for a password or rejects the implicit login-password fallback in an interactive terminal (non-TTY, `BatchMode=yes`, and MCP always fail closed without prompting; explicit `--password-ref` / `privilege_password_ref` failures never fall back).
- **Strict Separation of Policy/Permission & Missing-TTY Denials**: Policy or permission rejections (such as not being in `sudoers`, `is not allowed to execute`, or `operation not permitted`, mapped to `ErrPermissionDenied` and classified as `not_started`) and missing-TTY errors (such as `a tty is required`, `must be run from a terminal`, or `requiretty`, mapped to `ErrUnsupported`) are strictly distinguished from password rejection—they fail closed immediately without triggering spurious re-prompts.
- **Native Raw-TTY Privileged Commands & Clean Cancellable Stdin**: Running `xops exec -t --sudo <target> -- <cmd>` (or with `-tt`) routes over a native Raw-TTY privileged stream (128-bit `readyToken` handshake) with full keyboard input, window resize synchronization, and `~.` escape handling (policy-level `-o RequestTTY=yes|force` and persisted `request_tty: yes|force` apply only to `xops ssh`, not `xops exec`). Both non-TTY/piped `stdin` forwarding and interactive TTY commands (via cancellable terminal stdin, even when `stdout` is redirected to a pipe) exit cleanly as soon as the remote command finishes without hanging.
- **Persisted Node Privilege Policy**: When a managed node configures `privilege` (`method` / `non_interactive` / `prompt_pattern`) and/or `privilege_password_ref` in `config.yaml` (via `xops hosts create-node`/`update-node --privilege ...` and `xops creds set-node-privilege --node <id> --store <store>`), `xops exec` inherits them automatically unless overridden; pass `--privilege none` to explicitly opt out for a single invocation.
- **`--privilege-prompt-pattern` Boundary**: Allowed **only** for `su` and `doas` (rejected on `sudo`/`none`/`auto`); must be a valid RE2 pattern (`<= 256` bytes), evaluated strictly within a bounded **4 KiB** auth-header window where `readyToken` takes precedence.
- **Batch Escalation Concurrency & Mixed-Method Grouping Contract**: Batch runs using `--password-ref`, persisted node `privilege_password_ref`, automatic login-password fallback (`sudo`/`doas`), or `--privilege-non-interactive` execute at full `--concurrency N`; explicit `--prompt-password` (without `--password-ref`) prompts once and runs sequentially in a single goroutine (`effective concurrency = 1`); in concurrent batches without `--prompt-password`, any password-less nodes requiring a password are deferred until concurrent workers finish and then prompted in the main goroutine grouped separately by credential domain (`sudo`/`doas` user-password group before `su` target-password group) for sequential retry over pooled connections—preventing user passwords from being fed to `su` while upholding the single-goroutine `SecretBox` invariant with zero TTY contention.

## 3. Script Execution (`--shell <file|-> -- <args...>` and Piped Stdin)

`xops exec` can run local script files or piped stdin scripts (capped at **1 MiB**, with automatic `#!` shebang interpreter detection, safe positional arguments `$1..$N` via `-- <args...>`, and full compatibility with batch selectors and privilege escalation):

```bash
# Run a local script file (--shell works before or after <target>; mutually exclusive with positional command and -t/-tt PTY; pass script args after '--')
xops exec --shell ./scripts/check.sh web-01
xops exec web-01 --shell ./scripts/deploy.sh -- "release v2" --dry-run
xops exec --tags web --concurrency 5 --shell ./scripts/deploy.sh -- prod canary

# Allow following an operator-owned local script symlink (default --symlink-policy is reject; valid only with --shell <file>)
xops exec --shell ./scripts/current.sh --symlink-policy follow_operator_source web-01 -- --check

# Explicitly read script text from stdin and pass script arguments (--shell - -- <args...>)
cat ./scripts/deploy.sh | xops exec --shell - web-01 -- arg1 "arg 2"

# Auto-enter zero-arg stdin script mode when positional command and '--' are omitted and stdin is piped (non-TTY)
printf '#!/usr/bin/env bash\nuname -a\n' | xops exec --tags web

# Preserve standard stdin passthrough whenever a positional command is given
cat ./data.txt | xops exec web-01 -- grep ERROR
```

| `--shell` Flag | `--` / Positional Command | `stdin` Is TTY? | Effective Behavior |
| --- | --- | --- | --- |
| `--shell <path>` | No positional command; optional `-- <args...>` | Any (**host `stdin` is NOT forwarded**) | Reads local script via `OperatorReadFS` (`<= 1 MiB`, default `--symlink-policy reject`) and uses remote `stdin` exclusively to stream the script body; arguments after `--` become `$1..$N` |
| `--shell -` | No positional command; optional `-- <args...>` | Any | Reads local `stdin` until EOF (`<= 1 MiB`) as the script body; arguments after `--` become `$1..$N` |
| Omitted | **Non-empty positional command** (including `-- <cmd>`) | Non-TTY (piped) | Preserves standard command mode and forwards host `stdin` to the remote command |
| Omitted | **Empty and no `--`** | Non-TTY (piped) | Auto-enters zero-arg `stdin` script mode (empty input or an empty trailing `--` returns exit code `2`) |
| Omitted | **Empty** | TTY | Fails closed with usage error (exit code `2`) |

> **Key Safety & Syntax Contracts**:
> - **Exclusive Remote Stdin (No Host `stdin` Forwarding)**: `xops exec --shell <file>` reserves remote `stdin` exclusively to deliver the script body and **never forwards host `os.Stdin`** to the remote interpreter (preventing un-audited stdin bytes from executing as script code while keeping CI/cron and `while read h; do xops exec --shell ...; done < hosts.txt` loops safe). Pass script inputs via `-- <args...>`; to pipe host data into a remote command's stdin, omit `--shell` and run a normal remote command (e.g. `cat ./data.txt | xops exec web-01 -- grep ERROR`).
> - **Target Mutual Exclusion & Safe `--` Handling**: A positional `<target>` cannot be combined with inclusion selectors (`--all`, `--nodes`, `--tags`, `--target`/`--targets`); when only `--exclude-nodes`/`--exclude-tags` are given without an inclusion target, the first token after `--` is never promoted to a host target.
> - **`--symlink-policy` Boundary**: Accepts only `reject` (default) or `follow_operator_source` and is valid only with a local file `--shell <file>` (rejected with `--shell -` or non-script invocations).
> - **`-I` / `--ifile` Permanently Unsupported**: Use `--all`/`--nodes`/`--tags`/`--exclude-*` or `xops config import`.

## 4. Concurrent Batch Execution

Passing `--all`, `--nodes`, `--tags`, or multiple `--target` values switches `xops exec` into concurrent batch mode:

```bash
# Fan out across a tag while excluding a maintenance node
xops exec --tags web --exclude-nodes web-maint-01 --concurrency 5 -- uptime

# Target explicit node IDs with live prefixed streaming (--stream) and --fail-fast
xops exec --nodes web-01,web-02,web-03 --concurrency 3 --stream --fail-fast -- df -h

# Target all managed nodes (excluding canary), writing per-node logs into a ScopedRootFS dir
xops exec --all --exclude-tags canary --out-dir ./batch-logs --timeout 1m -- uname -r

# Multiple explicit ad-hoc or alias targets
xops exec --target web-01 --target deploy@192.0.2.20 --json -- hostname
```

### Batch Selectors and Runtime Flags

| Flag | Description |
| --- | --- |
| `--all` | Select all managed nodes in inventory |
| `--nodes <id,...>` | Select managed nodes by ID (comma-separated, repeatable) |
| `--tags <tag,...>` | Select managed nodes by tag (comma-separated, repeatable) |
| `--target <spec,...>` | Explicit target specs (repeatable; >1 switches to batch mode) |
| `--exclude-nodes <id,...>` | Exclude specific node IDs in batch mode |
| `--exclude-tags <tag,...>` | Exclude nodes matching specific tags in batch mode |
| `--concurrency <n>` | Maximum concurrent nodes |
| `--fail-fast` | Cancel remaining pending nodes after the first failure |
| `--stream` | Stream live node-prefixed stdout/stderr lines |
| `--out-dir <dir>` | Write per-node stdout/stderr logs inside a `ScopedRootFS` directory |

## 5. Launch Profile Matrix (`LaunchProfile`) & 7-Level Inheritance

By default, `xops exec` runs in **`interpreter: server` + `login: inherit`** passthrough mode, sending the command directly to the remote SSH shell with **zero Bash prerequisite** (works cleanly on Alpine, zsh, fish, csh/tcsh, and Windows OpenSSH).

Launch profiles resolve across a uniform **7-level hierarchy**: `CLI flags > Playbook step > Playbook settings > Node.execution > Profiles.execution > Global config.yaml execution: > built-in default (server)`. Override explicitly with `--dialect`, `--interpreter`, and `--login`:

- `--dialect`: `posix` | `fish` | `csh` | `powershell` | `cmd` | `raw`
- `--interpreter`: `server` | `sh` | `bash` | `zsh` | `fish` | `csh` | `tcsh` | `powershell` | `pwsh` | `cmd`
- `--login`: `disabled` | `login` | `inherit`

```bash
# Explicit POSIX bash, fish, or csh/tcsh
xops exec --dialect posix --interpreter bash --login disabled web-01 -- 'echo "$PATH"'
xops exec --dialect fish --interpreter fish web-01 -- 'status is-login; echo $PATH'
xops exec --dialect csh --interpreter tcsh bsd-01 -- 'echo $path'

# Explicit PowerShell / pwsh / cmd on Windows OpenSSH targets
xops exec --dialect powershell --interpreter pwsh win-01 -- 'Get-Service | Select-Object -First 5'
xops exec --dialect cmd --interpreter cmd win-01 -- 'ver'
```

> Partially specified profiles are completed deterministically (e.g. `--interpreter bash` implies `dialect=posix, login=disabled`). Invalid combinations (such as `sh` with `login=login`, or `raw` with a non-`server` interpreter) fail closed with exit code `2` (`usage_error`).
>
> **Automatic Outer Dialect Inheritance in Script Mode**: In `xops exec --shell`, interpreter resolution follows `CLI --interpreter > #! shebang > sh` (or the dialect's default interpreter when only `--dialect` is passed). When `--dialect` is **omitted**, XOps keeps the `#!` interpreter and automatically re-projects the outer login-shell dialect from `Node.execution > Profiles.execution > Global execution:` (so `#!/bin/bash` scripts with `-- <args...>` run safely on `csh`/`fish` login-shell nodes without needing `--dialect`); passing `--dialect` explicitly locks the outer dialect without discarding `#!`. In both `xops exec --shell` and Playbook `script` actions, `csh` / `tcsh` with non-empty arguments fails closed (`ErrUnsupportedExecutionCombination`).

## 6. Three-State Execution Outcomes & Exit Codes

XOps v2 models every remote execution as a closed 3-state sum type (`ExecutionOutcome`):

| `outcome_kind` | Meaning | Safe to Auto-Retry? | Exit Code / `do_not_retry` |
| --- | --- | :---: | --- |
| `completed` | Remote process terminated with an explicit exit code or POSIX signal | Depends on command idempotency | Normalized remote exit code (`0..255`) or `128 + signal`; forced non-zero if post-audit write fails |
| `not_started` | Failed before remote execution started (dial, auth, guardrail deny) | **Yes** | `255` (`ExitSSHError`) |
| `unknown` | Command started, then disconnected/timed out/lost status; remote effect is uncertain | **NO** | `255`, JSON sets `"do_not_retry": true` |

> **Safety Rule**: Never blindly replay mutating commands after `outcome_unknown` (`do_not_retry: true`). Inspect actual remote state with read-only checks and `xops audit tail` first.
