# Command Execution and Batch Runs

`xops exec` covers single-host command execution, explicit opt-in privilege escalation (`sudo`/`su`/`doas`), local or piped script execution (`--shell <file|-> -- <args...>`), and concurrent multi-node batch runs with explicit three-state outcome tracking.

## 1. Single-Target Execution

```bash
# Basic usage (use -- to separate remote flags)
xops exec web-01 -- uname -a
xops exec web-01 -vvv uname -a
xops exec --port 2222 --user deploy --proxy-jump bastion 192.0.2.10 -- df -h

# Working directory, environment overrides, timeout, and output cap
xops exec --workdir /srv/app --env APP_ENV=prod --timeout 30s --max-output-bytes 1048576 web-01 -- ./healthcheck.sh

# Allocate or disable PTY (policy-level RequestTTY applies only to xops ssh)
xops exec -t web-01 -- top
xops exec -tt web-01 -- htop

# Structured JSON output (-t/-tt PTY rejects --json)
xops exec web-01 --json -- hostname
```

### Common Single-Target Flags

| Flag | Description |
| --- | --- |
| `--workdir <remote_path>` | Run the remote command inside a specific working directory |
| `--env <K=V>` | Set remote environment variables (repeatable) |
| `--timeout <duration>` | Command execution timeout |
| `--max-output-bytes <n>` | Maximum captured output (default **4 MiB**, max **64 MiB**; overflow sets `truncated: true`) |
| `--encoding <auto\|utf8\|raw>` | Remote output decoding: `auto` (default, decodes Windows `cmd` non-UTF-8/GBK text) \| `utf8` \| `raw` (pass raw binary bytes untouched) |
| `-t` / `-tt` / `-T` | Allocate PTY / force PTY / disable PTY (mutually exclusive with `--json` and `--shell`) |
| `-S` / `--control-path` / `--socket <path>` | Reuse an active ControlMaster socket |
| `-p`/`--port`, `-l`/`--user`, `-i`/`--identity`, `-J`/`--proxy-jump`, `-o`/`--option`, `-c`/`--cipher`, `-4`/`--ipv4`, `-6`/`--ipv6`, `-v`/`--verbose`, `-q`/`--quiet` | Standard OpenSSH connection and diagnostic flags |

- **Argument joining**: Positional command tokens are space-joined for the remote shell (matching OpenSSH). Pass compound logic or nested quotes as a single quoted string (e.g. `'cmd1 && cmd2'`) or use `--shell -`. Single command text is capped at **1 MiB**.
- **Flag parsing**: Known local flags (including `--lang` and `--color`) can appear before or after `<target>` until the first remote command token or `--`; remaining arguments pass through untouched (e.g. `xops exec --lang zh --color=never web-01 -- ls --color=always`).
- **Stream passthrough and JSON**: Single-target remote `stdout` and `stderr` bytes are forwarded untouched without ANSI wrapping. `--json` output includes `exit_code`, `outcome_kind`, `stdout`, `stderr`, and `do_not_retry`.

## 2. Privilege Escalation (Explicit Opt-In, Single Target & Batch)

`xops exec` uses explicit opt-in privilege escalation: unless a privilege flag is passed, persisted node or profile `privilege` settings are never inherited implicitly, keeping routine queries unprivileged. Opt in explicitly with `--priv`, `--sudo`, `--su`, `--doas`, or `--privilege <none|sudo|su|doas|auto>` (mutually exclusive):

```bash
# Use node/profile privilege config (falls back to auto probing if unset, none, or ad-hoc)
xops exec --priv web-01 -- id
xops exec --nodes web-01,web-02 --priv -- systemctl status nginx

# Escalate via Vault password reference (supports full batch concurrency)
xops exec --sudo --password-ref offline/web01-sudo web-01 -- systemctl status nginx
xops exec --tags web --concurrency 5 --sudo --password-ref offline/fleet-sudo -- systemctl reload nginx

# Auto-detect, target user, custom su/doas prompt regex, or handshake timeout (single-target only)
xops exec --privilege auto --password-ref offline/web01-sudo web-01 -- id
xops exec --sudo --privilege-user postgres --privilege-timeout 20s web-01 -- id
xops exec --privilege su --privilege-prompt-pattern '(?i)password[:：]?' --password-ref offline/root-pass web-01 -- id
xops exec --privilege none web-01 -- id

# Interactive privilege password (no plaintext CLI flags; NOPASSWD hosts succeed without prompting)
xops exec --sudo web-01 -- cat /etc/shadow
xops exec --sudo --prompt-password web-01 -- cat /etc/shadow
xops exec --nodes web-01,web-02 --sudo --prompt-password -- systemctl status nginx

# Interactive Raw-TTY privileged command (-t/-tt support keyboard input, resize, and ~. escapes)
xops exec -t --sudo web-01 -- top

# Per-call auto-remember override (single positional target only; rejected in batch mode and with --target)
xops exec --remember --alias edge-01 deploy@192.0.2.50 -- uname -a
xops exec --no-remember deploy@192.0.2.50 -- uname -a
```

### Escalation Precedence, Timeouts & Concurrency

- **Password precedence**:
  - Unless `--privilege-non-interactive` is set, credentials resolve in order: `explicit --password-ref > explicit --prompt-password > node/profile privilege_password_ref > target node's Vault login password reuse` (`sudo`/`doas` only; never `su`).
  - When no password source applies, passwordless escalation is tried first, and interactive terminals prompt on demand while reusing the pooled SSH connection. Non-TTY, `BatchMode=yes`, and MCP sessions fail closed.
  - Flag distinction: node-level inventory commands use `--priv-password-ref` (or `xops creds set-node-privilege`), while runtime `xops exec` uses `--password-ref`.
- **Failure separation**: Missing remote `sudo`/`doas`/`su` binaries, `sudoers` denials, and missing controlling TTY (`requiretty`) fail immediately as `not_started` without misleading password prompts.
- **`--privilege-non-interactive`**: Strictly enforces passwordless escalation (`sudo -n` / `doas -n`) with no Vault lookup and no prompts.
- **`--privilege-timeout <duration>`**: Supported on single-target executions only; rejected in batch mode.
- **`--privilege-prompt-pattern <regex>`**: Allowed only for `su` and `doas` (max 256 bytes, matched within the initial 4 KiB auth header window).
- **Batch concurrency**:
  - Runs at full `--concurrency N` with `--password-ref`, persisted node `privilege_password_ref`, login-password reuse, or `--privilege-non-interactive`.
  - Explicit `--prompt-password` prompts once and runs sequentially.
  - In concurrent batches without `--prompt-password`, nodes that unexpectedly need a password are retried sequentially on their pooled connections after concurrent workers finish, grouped separately by credential domain (`sudo`/`doas` vs. `su`).

## 3. Script Execution (`--shell <file|->` and Piped Stdin)

`xops exec` runs local script files or piped stdin scripts (up to **1 MiB**, with automatic `#!` shebang detection), passes positional arguments `$1..$N` safely via `-- <args...>`, and works with both batch mode and privilege escalation:

```bash
# Local script (--shell works before or after <target>; mutually exclusive with positional command and -t/-tt; script args follow --)
xops exec --shell ./scripts/check.sh web-01
xops exec web-01 --shell ./scripts/deploy.sh -- "release v2" --dry-run
xops exec --tags web --concurrency 5 --shell ./scripts/deploy.sh -- prod canary

# Follow an operator-specified local symlinked script (default --symlink-policy is reject; valid only with --shell <file>)
xops exec --shell ./scripts/current.sh --symlink-policy follow_operator_source web-01 -- --check

# Read script from stdin and pass arguments
cat ./scripts/deploy.sh | xops exec --shell - web-01 -- arg1 "arg 2"

# Auto-enter zero-arg stdin script mode when positional command and -- are omitted and stdin is piped
printf '#!/usr/bin/env bash\nuname -a\n' | xops exec --tags web

# Standard stdin passthrough is preserved when a positional command is supplied
cat ./data.txt | xops exec web-01 -- grep ERROR
```

| `--shell` Flag | `--` / Positional Command | `stdin` Type | Behavior |
| --- | --- | --- | --- |
| `--shell <path>` | No positional command; optional `-- <args...>` | Any (**host `stdin` is NOT forwarded**) | Reads local script (`<= 1 MiB`, symlinks rejected by default) and streams it exclusively over remote `stdin`; `--` args become `$1..$N` |
| `--shell -` | No positional command; optional `-- <args...>` | Any | Reads local `stdin` to EOF (`<= 1 MiB`) as the script body; `--` args become `$1..$N` |
| Omitted | **Non-empty positional command** (including `-- <cmd>`) | Non-TTY (piped) | Normal command mode; forwards host `stdin` to the remote command |
| Omitted | **Empty and no `--`** | Non-TTY (piped) | Auto-enters zero-arg `stdin` script mode (empty input returns exit code `2`) |
| Omitted | **Empty** | TTY | Usage error (exit code `2`) |

> **Note**: `--shell <file>` reserves remote `stdin` solely for the script body and **never forwards host `stdin`** (keeping `while read h; do xops exec --shell ...; done < hosts.txt` loops safe). Pass script inputs via `-- <args...>`, or use normal positional command mode to pipe local data into a remote command.

## 4. Concurrent Batch Execution

Passing `--all`, `--nodes`, `--tags`, or multiple `--target` values switches `xops exec` into concurrent batch mode (mutually exclusive with a positional `<target>`):

```bash
# Fan out by tag while excluding a maintenance node
xops exec --tags web --exclude-nodes web-maint-01 --concurrency 5 -- uptime

# Target explicit node IDs with live prefixed streaming (--stream) and --fail-fast
xops exec --nodes web-01,web-02,web-03 --concurrency 3 --stream --fail-fast -- df -h

# Target all managed nodes (excluding canary) and save per-node logs
xops exec --all --exclude-tags canary --out-dir ./batch-logs --timeout 1m -- uname -r

# Multiple explicit targets
xops exec --target web-01 --target deploy@192.0.2.20 --json -- hostname
```

### Batch Selectors and Runtime Flags

| Flag | Description |
| --- | --- |
| `--all` | Select all managed nodes |
| `--nodes <id,...>` | Select managed nodes by ID (comma-separated, repeatable) |
| `--tags <tag,...>` | Select managed nodes by tag (comma-separated, repeatable) |
| `--target` / `--targets <spec,...>` | Explicit target specs (repeatable; >1 switches to batch mode) |
| `--exclude-nodes <id,...>` | Exclude specific node IDs (supports `user@host`) |
| `--exclude-tags <tag,...>` | Exclude nodes matching specific tags |
| `--concurrency <n>` | Maximum concurrent nodes |
| `--fail-fast` | Cancel remaining pending nodes after the first failure |
| `--stream` | Stream live `[alias]`-prefixed stdout/stderr lines (deterministic 6-color ANSI prefixes per target label when color is enabled; remote payload bytes stay untouched) |
| `--out-dir <dir>` | Write per-node logs (`node-<alias>.std*.log`) into a sandboxed directory |
| `--encoding <mode>` | Output decoding: `auto` (default) \| `utf8` \| `raw` |

- **Alias preservation and target validation**: Headers, `--stream` prefixes, `--out-dir` filenames, and `--json` `display_target` fields preserve user-typed aliases. Passing comma-separated targets positionally (e.g. `xops exec a,b uname`) fails fast and suggests `--nodes a,b`.
- **Status badges and color**: Human output distinguishes `[ok]`, `[FAIL exit=N]`, `[KILLED SIG...]`, `[not_started]`, and `[UNKNOWN - DO NOT RETRY]`. `--color <auto|always|never>` (with `XOPS_COLOR` and `NO_COLOR`) controls badge/header styling and deterministic 6-color `[alias]` prefixes in `--stream` mode; each prefix resets cleanly before the untouched remote payload bytes.
- **Structured JSON fields**: Batch `--json` reports per-node `display_target`, `exit_code`, `signal`, `stdout`, `stderr`, `stdout_bytes`, `stderr_bytes`, and truncation flags.

## 5. Execution Profiles (Dialect, Interpreter & Cross-OS)

By default, `xops exec` runs in **`interpreter: server` + `login: inherit`** passthrough mode, sending commands directly to the remote default SSH shell with no Bash prerequisite (works across Linux/Alpine, macOS zsh, fish, BSD csh/tcsh, and Windows OpenSSH).

Settings resolve across a 7-level hierarchy: `CLI flags > Playbook step > Playbook settings > Node execution > Profile execution > Global execution > default (server)`. Override explicitly with:

- `--dialect`: `posix` | `fish` | `csh` | `powershell` | `cmd` | `raw`
- `--interpreter`: `server` | `sh` | `bash` | `zsh` | `fish` | `csh` | `tcsh` | `powershell` | `pwsh` | `cmd`
- `--login`: `disabled` | `login` | `inherit`

```bash
# Explicit POSIX bash, fish, or FreeBSD tcsh
xops exec --dialect posix --interpreter bash --login disabled web-01 -- 'echo "$PATH"'
xops exec --dialect fish --interpreter fish web-01 -- 'status is-login; echo $PATH'
xops exec --dialect csh --interpreter tcsh bsd-01 -- 'echo $path'

# Windows OpenSSH (PowerShell / pwsh / cmd)
xops exec --dialect powershell --interpreter pwsh win-01 -- 'Get-Service | Select-Object -First 5'
printf 'Write-Output "HELLO $args"; exit 42\n' | xops exec --dialect powershell --shell - win-01 -- world
xops exec --dialect cmd --interpreter cmd win-01 -- 'ver'
xops exec --encoding raw win-01 -- 'type data.bin' > data.bin
```

- **Windows encoding and output**: PowerShell automatically enables UTF-8 and silences progress noise; `cmd` defaults to `--encoding auto` to decode non-UTF-8/GBK text (pass `--encoding raw` when redirecting binary output).
- **Partial overrides and validation**: Partial flags fill compatible defaults automatically (e.g. `--interpreter bash` implies `dialect=posix, login=disabled`); invalid combinations (such as `sh` + `login=login`) return exit code `2`.
- **`--shell` interpreter resolution**:
  - Resolves as `CLI --interpreter > #! shebang > sh`; omitting `--dialect` inherits the node/profile/global outer login-shell dialect so `#!/bin/bash` scripts with arguments work on `csh`/`fish` hosts.
  - Windows `cmd` nodes without `--dialect`, `--interpreter`, or `#!` fail fast and suggest `--dialect powershell`; `csh`/`tcsh` script interpreters do not accept non-empty positional arguments.

## 6. Three-State Execution Outcomes & Exit Codes

XOps classifies every remote execution into three explicit outcomes so uncertain disconnects are never mistaken for clean failures or successes:

| `outcome_kind` (JSON) | Meaning | Auto-Retry | Single-Target Exit Code | Batch Exit Code |
| --- | --- | :---: | --- | --- |
| `completed` | Remote process finished with an explicit exit code or signal | Depends on idempotency | Remote exit code (`0..255`) or `128 + signal` (forced non-zero on audit write failure) | `0` if all nodes succeeded; **`1`** if any node failed, was `not_started`, or was `unknown` |
| `not_started` | Failed before remote execution started (dial, auth, guardrail deny) | **Yes** | `255` | **`1`** |
| `unknown` | Command started, then disconnected, timed out, or lost exit status | **No** | `255` (`130` on `Ctrl-C` in human text mode; `255` in `--json`); JSON sets `"do_not_retry": true` | **`1`** (per-node `"do_not_retry": true`) |

> **Retry Safety Rule**: Whenever JSON reports `"outcome_kind": "unknown"` (or error envelope `error_code: "outcome_unknown"`) or `"do_not_retry": true`, do not blindly replay mutating commands. Verify remote state with read-only checks and `xops audit tail` first.

## Related Documentation

- [SSH, Tunnels, and Multiplexing](./ssh)
- [Hosts, Profiles, and Offline Sync](./hosts)
- [Credential Routing and Vault](./credentials)
- [Playbooks, Guardrails, and Audit](./automation)
