# SFTP and SCP File Transfers

XOps v2 explicitly distinguishes **local `os.Root` sandboxed atomic semantics** from **remote SFTP v3 protocol semantics**, offering `xops scp` (single-target upload/download, batch multi-target upload, and zero-temp remote-to-remote streaming relay), 17 scriptable single-shot `xops sftp` subcommands, and an interactive SFTP shell with a pure-Go line editor.

## 1. Parallel Resumable Transfers (`xops scp`)

`xops scp` supports four transfer modes (single upload, single download, batch multi-target upload, and zero-temp-file remote-to-remote streaming relay), complete with a pure-Go ANSI progress bar rendered strictly to `stderr` (automatically silenced on `--json`, `-q`/`--quiet`, `--no-progress`, or non-TTY `stderr`):

```bash
# Upload a local file to a remote directory or exact file path
xops scp ./release.tar.gz web-01:/srv/releases/
xops scp --no-clobber --perm 0644 ./app.conf web-01:/etc/app/app.conf

# Recursive directory upload (parallel chunks + resume + preserve mode/times)
xops scp -r -p --resume --concurrency 4 --chunk-size 1048576 ./dist web-01:/srv/app/

# Batch multi-target upload (strongly-typed selectors; -I/--ifile is permanently unsupported)
xops scp --tags web --exclude-nodes web-maint-01 --concurrency 5 --fail-fast ./app.conf /etc/app/app.conf

# Remote-to-remote streaming relay with zero local temp files (optional --src-privilege / --dst-privilege)
xops scp web-01:/srv/backup.tar.gz web-02:/srv/restore/backup.tar.gz
xops scp --src-privilege sudo --dst-privilege sudo --password-ref offline/fleet-sudo web-01:/etc/app.conf web-02:/etc/app.conf

# Transfer via privileged sftp-server (non-PTY sudo or passwordless doas -n; 7-path auto-probe or --sftp-server)
# Without --password-ref, --sudo auto-reuses target-hop Vault login password, tries passwordless first, and prompts on demand in interactive TTYs
xops scp --sudo ./nginx.conf web-01:/etc/nginx/nginx.conf
xops scp --sudo --password-ref offline/web01-sudo ./nginx.conf web-01:/etc/nginx/nginx.conf

# Download a remote file or directory (anchored inside ScopedRootFS)
xops scp web-01:/var/log/app.log ./app.log
xops scp -r --local-root ./downloads --max-files 500 --max-bytes 1073741824 web-01:/srv/artifacts ./artifacts

# Remember a verified target after single-target transfer, or verify SHA-256 digest with JSON output
xops scp --remember --alias edge-01 ./probe.txt deploy@192.0.2.50:/tmp/probe.txt
xops scp --expected-digest sha256:<hex> --json web-01:/srv/release.bin ./release.bin
```

### `xops scp` Flags and Guarantees

| Flag | Description |
| --- | --- |
| `-P` / `--port <port>`, `-l` / `--user`, `-i` / `--identity` / `--identity-file`, `-J` / `--jump` / `--proxy-jump`, `-c` / `--cipher`, `-4` / `--ipv4`, `-6` / `--ipv6`, `-v` / `--verbose`, `-q` / `--quiet`, `-o` / `--option` | Standard OpenSSH connection & diagnostic options with readable long aliases (uppercase `-P` sets port; `-q`/`--quiet` silences both diagnostics and the progress bar; `--ipv4`/`--ipv6` reject `=value`) |
| `-p` / `--preserve` | Preserve modification times (and permissions on upload) |
| `-r` / `--recursive` | Recursive transfer (recursive upload requires `--symlink-policy=reject` and uses `ScopedRootFS`; remote relay rejects self-copy and overlapping subtrees) |
| `--all` / `--nodes` / `--tags` / `--target` / `--exclude-*` / `--fail-fast` | Batch multi-target upload selectors (positional args become `<local_src> <remote_dest>`; `-I`/`--ifile` permanently rejected) |
| `--resume` / `--no-clobber` / `--no-progress` | Resume with digest verification / refuse overwriting existing destination / disable `stderr` progress bar |
| `--expand-into-dir[=bool]` | Expand uploaded filename into an existing remote directory (default `true`) |
| `--symlink-policy <policy>` | `reject` (strict default) \| `contained_relative` \| `follow_operator_source` (downloads allow `reject` or `contained_relative` only) |
| `--local-root <dir>` / `--perm <octal>` | Explicit `ScopedRootFS` sandbox directory / remote file mode (`0001..0777`) |
| `--chunk-size` / `--concurrency` / `--max-files` / `--max-bytes` | Chunk size, parallel workers, file-count cap, and total-byte cap |
| `--expected-digest <sha256>` | Fail closed unless transferred content matches the expected SHA-256 digest |
| `--sudo` / `--doas` / `--privilege*` / `--sftp-server <abs_path>` | Non-PTY privileged `sftp-server` (`--password-ref`/`--prompt-password`/`--privilege-user`/`--privilege-non-interactive`; relay also supports `--src-privilege` / `--dst-privilege`) |
| `--remember [--alias <name>]` | Save verified target as a managed node after single-target transfer succeeds (zero plaintext password) |

### Privileged `sftp-server` Credential Resolution, Batch, and Relay Contracts

- **Unified Privilege Credential Precedence (Shared by Single `scp`, Single-Shot `sftp`, and SFTP Shell)**: Unless `--privilege-non-interactive` is set, credentials resolve in order: `explicit --password-ref > explicit --prompt-password > node/profile privilege_password_ref > target-hop INV-E2-guarded Vault login password reuse (for --sudo / --privilege auto)` (non-PTY SFTP escalation supports `sudo` and passwordless `doas -n` only; `su` is unsupported). When no Vault secret applies, XOps tries passwordless escalation first (`NOPASSWD` / root succeeds with zero prompts) and prompts on demand—reusing the pooled SSH connection—only when the remote requests a password or rejects the implicit login-password fallback in an interactive TTY (non-TTY, `BatchMode=yes`, and MCP always fail closed without prompting; explicit `--password-ref` / node `privilege_password_ref` failures and policy/permission denials such as not being in sudoers never fall back to prompting).
- **Batch Multi-Target Upload Escalation Contract**: Batch `xops scp` runs at full `--concurrency N` with `--password-ref`, persisted node `privilege_password_ref`, automatic login-password fallback, or `--privilege-non-interactive`. Explicit `--prompt-password` (without `--password-ref`) prompts once and uploads sequentially in a single goroutine. In concurrent batches without `--prompt-password`, worker goroutines finish passwordless and credentialed nodes first, then defer any nodes requiring an interactive password to a single main-goroutine prompt and sequential retry over pooled connections, upholding the single-goroutine `SecretBox` zero-escape invariant.
- **Deterministic `src -> dst` Resolution in Remote-to-Remote Relay**: When remote-to-remote `xops scp <src>:<path> <dst>:<path>` escalates either or both endpoints (including `--src-privilege` / `--dst-privilege`), privilege credentials resolve strictly outside pool leases in deterministic **`src -> dst`** order—even when `dst` requests `--prompt-password` while `src` is still probing, XOps probes `src` first before prompting `dst`, guaranteeing strict ordering, at most one prompt per endpoint, and no retries once data streaming begins.

## 2. Single-Shot Remote SFTP Operations (`xops sftp <op>`)

Perform 17 atomic remote filesystem operations without requiring a remote shell (`ls`, `stat`, `read`, `cat`, `get`, `put`, `write`, `patch`, `mkdir`, `mv`, `rename`, `rm`, `rmdir`, `chmod`, `realpath`, `readlink`, `recover`; all accept the 10 OpenSSH/diagnostic long aliases `-P`/`-p`/`--port`, `--user`, `--identity`/`--identity-file`, `--jump`/`--proxy-jump`, `--cipher`, `--ipv4`/`--ipv6`, `--option`, `--verbose`, `-q`/`--quiet` [also silencing progress bars], plus `--lang <en|zh>`, `--json`, `--policy`, `--sudo`/`--doas`/`--privilege*`/`--sftp-server`, and `--remember [--alias]` [except `recover`]). SSH, diagnostic, and common flags may precede optional subcommands (for example `xops sftp --port 2222 ls web-01 /srv/app`); subcommand matching happens at most once and is disabled after `--` (`xops sftp -- ls` connects to a host named `ls`):

```bash
# Listing, stat, realpath, and symlink inspection
xops sftp ls web-01 /srv/app --json
xops sftp stat web-01 /srv/app/app.ini
xops sftp stat --follow-symlinks web-01 /srv/app/current
xops sftp realpath web-01 /srv/app/current
xops sftp readlink web-01 /srv/app/current

# Bounded read (read / cat) and single-shot get / put (supports --no-progress)
xops sftp cat --max-bytes 65536 web-01 /srv/app/app.ini
xops sftp get --resume web-01 /srv/app/release.tar.gz ./release.tar.gz
xops sftp put --sudo --password-ref offline/web01-sudo web-01 ./nginx.conf /etc/nginx/nginx.conf

# Atomic write from local file or stdin ("-")
xops sftp write --file ./app.ini --perm 0644 --create-parents web-01 /srv/app/app.ini
printf 'mode=prod\n' | xops sftp write --file - --no-clobber web-01 /srv/app/mode.env

# FSTAT-anchored text patch (concurrent remote edits fail closed with remote_anchor_mismatch / patch_conflict)
xops sftp patch --old "debug=true" --new "debug=false" web-01 /srv/app/app.ini
xops sftp patch --old "v1" --new "v2" --all web-01 /srv/app/app.ini

# Directory and metadata operations
xops sftp mkdir --perm 0755 web-01 /srv/app/releases/v2
xops sftp mv --no-clobber web-01 /srv/app/app.ini.new /srv/app/app.ini
xops sftp chmod web-01 0640 /srv/app/app.ini
xops sftp rm web-01 /srv/app/tmp.bak
xops sftp rmdir web-01 /srv/app/empty-dir

# Recover interrupted dual-generation WAL transfers (omit target/id to scan all; --prune cleans superseded gens)
xops sftp recover --json
xops sftp recover --prune web-01 <transfer_id>
```

> Single-shot `xops sftp` subcommands with `--sudo` / `--doas` / `--privilege*` follow the exact same credential precedence as `xops scp`: automatic reuse of the target-hop `INV-E2`-guarded Vault login password when no explicit or node privilege secret is set, passwordless-first probing when no secret applies, and interactive TTY on-demand prompting reusing the pooled SSH connection (non-TTY, `BatchMode=yes`, and MCP always fail closed with zero prompts).

## 3. Interactive SFTP Shell (`xops sftp <target>`)

Start an interactive session by passing a target host (optionally with `--dir <remote_dir>`, `<target>:<remote_dir>`, `--no-history`, `--no-progress`, `--sudo`/`--doas`/`--privilege*`, `--sftp-server`, or `--remember [--alias]`):

```bash
xops sftp web-01
xops sftp --dir /srv/app web-01
xops sftp --sudo web-01:/etc/nginx
xops sftp --sudo --prompt-password --no-history web-01:/etc/nginx
```

### Pure-Go Line Editor & Interactive Ergonomics

- **Zero-Dependency Line Editor**: Native UTF-8 and CJK display-width editing, Bracketed Paste (pasted newlines never auto-execute commands), `Ctrl+R` incremental reverse history search, Tab completion for commands/remote/local paths, and a sanitized dynamic `sftp:<cwd>> ` prompt.
- **Privilege Reuse & Strict Zero-Prompt Tab Completion**: Under `--sudo`, normal remote file commands in SFTP Shell follow the unified credential precedence above (target-hop `INV-E2`-guarded Vault login-password reuse, passwordless-first probing, and interactive on-demand prompting). Remote path **Tab completion**, however, always runs in cooked mode after leaving raw line editing, **reuses the pooled SSH connection directly**, and enforces a strict `PrivilegePromptDeny` zero-prompt boundary (skipping remote completion under `--prompt-password` and never prompting even if an implicit login password is rejected or the Vault is locked), preventing line-editor disruption or connection-pool bypass.
- **Persistent History & Batch Mode**: Persists up to **500 lines** to `~/.xops_sftp_history` (`0600`; leading-space lines are excluded; disable with `--no-history`). Non-TTY piped input runs in batch mode and stops on first error.
- **Interrupt Handling & Localization**: Rejects `--json` (use single-shot subcommands for machine parsing) and inherits `--lang <en|zh>` / `XOPS_LANG`. Pressing `Ctrl+C` during a slow transfer cancels only that command and returns cleanly to the prompt, with built-in `stderr` progress bars and overwrite confirmation (`-f` skips confirmation).

### Interactive Shell Commands

| Group | Commands |
| --- | --- |
| **Navigation & Globbing** | `pwd`, `cd [remote-path]`, `ls [-l] [-a] [remote-path]`, `ll [-a] [remote-path]` (long-list alias), `glob <pattern>` (remote wildcard expansion, capped at 1,000), `lpwd`, `lcd <local-path>` (zero `os.Chdir`), `lls [-l] [-a] [local-path]` |
| **Transfer & Remote Ops** | `put [-r] [-n] [-f] [--resume] [-p] <local> [remote]`, `get [-r] [-n] [-f] [--resume] [-p] <remote> [local]`, `cp <src> <dst>` (remote file copy), `cat <remote>`, `write [-n] [-p] <remote> <text>`, `mv\|rename [-n] <old> <new>`, `mkdir [-m <octal>] <remote>`, `rm <remote>`, `rmdir <remote>` |
| **Metadata & Inspection** | `chmod <octal-mode> <remote>`, `chtimes <mtime> <remote>` (or `chtimes <atime> <mtime> <remote>`, RFC3339 or Unix epoch), `stat [-L] <remote>` (follows symlinks), `lstat <remote>` (no symlink follow), `realpath <remote>`, `readlink <remote>` |
| **Engine-Gated Local & Exec Ops** | `lmkdir <local>`, `lrm [-r] <local>` (post-order recursive remove), `lcp <src> <dst>`, `lmv <src> <dst>`, `!<cmd>` / `lexec <cmd>` (gated local command), `shell` (interactive remote SSH), `exec <cmd>` (remote command); **all routed 100% through `core/engine` capability gates, `ScopedRootFS`, and `blocked_patterns`** |
| **Control** | `help [command]` (`?`), `exit` / `quit` / `bye` |

## 4. Honest Security and Atomicity Boundaries

- **Local Side (`core/osfs` `*os.Root`)**: Downloads and recursive uploads operate strictly inside a non-escaping `os.Root` sandbox with temp-file staging, fsync, and sidecar-locked atomic replacement, blocking path traversal and symlink escapes.
- **Remote Side (SFTP v3 Protocol)**: Write and patch flows use non-truncating open + `SSH_FXP_FSTAT` file-type/`(dev, ino)` anchor verification, then stage to a sibling temp file and publish atomically via OpenSSH `posix-rename@openssh.com`. Concurrent remote mutations or unsupported extensions fail closed rather than silently corrupting data.
