# SFTP and SCP File Transfers

XOps offers three complementary file-transfer interfaces with strict local sandbox confinement and remote SFTP v3 atomic publish semantics:

| Use Case | Recommended Command | Highlights |
| --- | --- | --- |
| Upload/download files or directories, batch fleet distribution, or remote-to-remote relay | `xops scp` | Parallel chunks, resume, pre-write overwrite prompts, IEC units & progress bar |
| Scriptable single-shot atomic remote file operations | `xops sftp <subcmd>` | 15 atomic operations (including anchored `patch` and `--json`), no remote shell needed |
| Interactive browsing, multi-file transfers, and exploration | `xops sftp <target>` | Persistent-session pure-Go shell with Tab completion, Zsh-style history search & multi-level globs |

## 1. Parallel Resumable Transfers (`xops scp`)

`xops scp` supports single uploads, single downloads, batch multi-target uploads, and remote-to-remote streaming relay without local temporary files. Human output formats sizes in IEC units (`B`, `KiB`, `MiB`, `GiB`), while `--json` keeps exact integer byte fields and optional `files_skipped`. A dynamic-width progress bar renders only on `stderr` (colored via `--color`, `XOPS_COLOR`, and `NO_COLOR`, and disabled automatically on `--json`, `-q`/`--quiet`, `--no-progress`, `TERM=dumb`, or non-TTY):

```bash
# Upload a local file (interactive TTY confirms overwrites; -f overwrites, -n refuses/skips)
xops scp ./release.tar.gz web-01:/srv/releases/
xops scp -f ./release.tar.gz web-01:/srv/releases/release.tar.gz
xops scp -n --perm 0644 ./app.conf web-01:/etc/app/app.conf

# Recursive directory upload (parallel chunks, resume, preserve mode/times, or skip symlinks)
xops scp -r -p --resume --concurrency 4 --chunk-size 1048576 ./dist web-01:/srv/app/
xops scp -r --symlink-policy skip ./dist web-01:/srv/app/

# Batch multi-target upload (refuses overwrites by default; pass -f to overwrite)
xops scp -f --tags web --exclude-nodes web-maint-01 --concurrency 5 --fail-fast ./app.conf /etc/app/app.conf

# Remote-to-remote streaming relay without local temp files (optional per-side privilege flags)
xops scp web-01:/srv/backup.tar.gz web-02:/srv/restore/backup.tar.gz
xops scp --src-privilege sudo --dst-privilege sudo --password-ref offline/fleet-sudo web-01:/etc/app.conf web-02:/etc/app.conf

# Privileged sftp-server for restricted paths (opt-in; --priv uses node/profile config or falls back to auto)
xops scp --priv ./nginx.conf web-01:/etc/nginx/nginx.conf
xops scp --sudo --password-ref offline/web01-sudo ./nginx.conf web-01:/etc/nginx/nginx.conf

# Download a remote file or directory (symlinks rejected by default; supports skip, follow, or contained_relative)
xops scp web-01:/var/log/app.log ./app.log
xops scp -r --symlink-policy follow --local-root ./downloads --max-files 500 --max-bytes 1073741824 web-01:/srv/artifacts ./artifacts

# Per-call auto-remember override, or verify SHA-256 digest with JSON output
xops scp --remember --alias edge-01 ./probe.txt deploy@192.0.2.50:/tmp/probe.txt
xops scp --expected-digest sha256:<hex> --json web-01:/srv/release.bin ./release.bin
```

> **Prerequisites**: `xops scp` expects the remote destination parent directory to already exist. Create it first with `xops sftp mkdir <target> <dir>` (or use `xops sftp write --create-parents`). Windows remote paths must use forward slashes (for example, `win:/C:/Users/admin/file.txt`).

### Common `xops scp` Flags

| Flag | Description |
| --- | --- |
| `-P`/`--port`, `-l`/`--user`, `-i`/`--identity`, `-J`/`--proxy-jump`, `-c`/`--cipher`, `-4`/`--ipv4`, `-6`/`--ipv6`, `-v`/`--verbose`, `-q`/`--quiet`, `-o`/`--option` | OpenSSH connection and diagnostic flags (note uppercase `-P` for port; `-q`/`--quiet` also silences the progress bar) |
| `-p` / `--preserve` | Preserve modification times (upload and remote-to-remote relay also preserve file permissions; download preserves modification times) |
| `-r` / `--recursive` | Recursive directory transfer (remote relay rejects self-copy and overlapping subtrees) |
| `-f` / `--force`, `-n` / `--no-clobber` | Force overwrite / refuse or skip existing destinations (mutually exclusive). When neither is set: interactive TTY prompts `[y/N]` (single file) or `[y]overwrite / [n]skip / [a]overwrite all / [s]skip all / [q]abort` (multi-file/recursive, `q` aborts with zero writes); non-TTY, `--json`, `BatchMode=yes`, and batch uploads fail closed (`already_exists`) |
| `--all` / `--nodes` / `--tags` / `--target` / `--exclude-*` / `--fail-fast` | Batch multi-target upload selectors (positional args: `<local_src> <remote_dest>`; `-I`/`--ifile` unsupported) |
| `--resume` / `--no-progress` | Resume interrupted transfer with digest check / disable progress bar |
| `--expand-into-dir[=bool]` | Append source filename when uploading into an existing remote directory (default `true`) |
| `--symlink-policy <policy>` | Symlink handling policy (default `reject`; see matrix below) |
| `--local-root <dir>` / `--perm <octal>` | Explicit local sandbox root / remote file octal mode (`0001..0777`) |
| `--chunk-size` / `--concurrency` / `--max-files` / `--max-bytes` | Chunk size, parallel workers, recursive file-count cap, and total-byte cap |
| `--expected-digest <sha256>` | Fail closed unless transferred content matches the expected SHA-256 digest |
| `--priv` / `--sudo` / `--doas` / `--privilege*` / `--sftp-server <abs_path>` | Explicit opt-in non-PTY privileged `sftp-server` (never inherits node privilege implicitly; supports `--sudo` and passwordless `--doas --privilege-non-interactive`; `--su` unsupported; relay also supports `--src-privilege` / `--dst-privilege`) |
| `--remember [--alias <name>]` / `--no-remember` | Save verified target/credentials after single-target transfer, or skip saving |

### Symlink Policy Matrix (`--symlink-policy`)

All transfer modes default to the strictest **`reject`** policy (human `stderr` prints an actionable hint with allowed options without polluting `--json`):

| Policy | Supported Modes | Behavior |
| --- | --- | --- |
| `reject` (default) | All modes (locked in remote relay & MCP) | Immediately rejects any symlink (`symlink_rejected`) |
| `skip` | Single & recursive upload and download | Safely skips symlinks and reports the skipped count |
| `follow` | **Downloads only** (`scp` download, `sftp get`, shell `get`) | Dereferences symlinks under a 40-hop limit, cycle checks, path-containment verification, and file/byte caps, always writing regular local files/directories (never creates local symlinks); dangling links or special device files error out |
| `contained_relative` | **Downloads only** (`scp` download, `sftp get`, shell `get`) | Preserves relative symlinks whose resolved targets stay strictly inside the local destination root (escaping links are rejected; uploads never follow `contained_relative`, and shell `put` rejects it explicitly) |
| `follow_operator_source` | **Single-file uploads & local file inputs only** (single-file `scp`, `sftp put`, `sftp write --file`) | Allows following a single operator-specified local symlink source (recursive uploads accept only `reject` \| `skip`) |

### Escalation & Batch Transfer Rules

- **Credential precedence**: Matches `xops exec` (`explicit --password-ref > explicit --prompt-password > node/profile privilege_password_ref > target node's Vault login password reuse`, trying passwordless first before interactive prompt). Non-PTY SFTP does not support `su`, and `--doas` requires `--privilege-non-interactive`.
- **Batch concurrency**: Runs at full `--concurrency N` with `--password-ref`, persisted `privilege_password_ref`, or passwordless auth. Explicit `--prompt-password` prompts once and uploads sequentially. In concurrent batches without `--prompt-password`, nodes requiring a password are retried sequentially after concurrent workers finish.
- **Deterministic relay ordering**: When escalating either or both sides of a remote-to-remote relay, credentials are resolved and verified in strict **`src → dst`** order before streaming begins, with no retry once streaming starts.

## 2. Single-Shot Remote SFTP Operations (`xops sftp <subcmd>`)

`xops sftp <subcmd>` provides 15 scriptable atomic remote file operations (17 names including aliases `cat` and `rename`: `ls`, `stat`, `read`/`cat`, `get`, `put`, `write`, `patch`, `mkdir`, `mv`/`rename`, `rm`, `rmdir`, `chmod`, `realpath`, `readlink`, `recover`) with no remote shell requirement.

All subcommands accept OpenSSH and diagnostic long aliases (port uses `-P`/`-p`/`--port`, preserve uses `--preserve`), `--json`, and explicit opt-in privilege flags (except `recover`). SSH and common flags may precede the subcommand (e.g. `xops sftp --port 2222 ls web-01 /srv/app`); subcommand matching stops after `--` (`xops sftp -- ls` connects to a host named `ls`):

```bash
# List directory, inspect stat (default no-follow; pass --follow-symlinks to follow) and symlinks
xops sftp ls web-01 /srv/app --json
xops sftp stat web-01 /srv/app/app.ini
xops sftp stat --follow-symlinks web-01 /srv/app/current
xops sftp realpath web-01 /srv/app/current
xops sftp readlink web-01 /srv/app/current

# Bounded read (read / cat, default 16 MiB cap) and single-shot get / put
xops sftp cat --max-bytes 65536 web-01 /srv/app/app.ini
xops sftp get --resume web-01 /srv/app/release.tar.gz ./release.tar.gz
xops sftp put --sudo --password-ref offline/web01-sudo web-01 ./nginx.conf /etc/nginx/nginx.conf

# Atomic write (omitting --file or passing --file - reads stdin, default 16 MiB cap; --file supports --symlink-policy)
xops sftp write --file ./app.ini --perm 0644 --create-parents web-01 /srv/app/app.ini
printf 'mode=prod\n' | xops sftp write --no-clobber web-01 /srv/app/mode.env

# Anchored text patch (concurrent remote edits fail closed with remote_anchor_mismatch / patch_conflict)
xops sftp patch --old "debug=true" --new "debug=false" web-01 /srv/app/app.ini
xops sftp patch --old "v1" --new "v2" --all web-01 /srv/app/app.ini

# Directory and metadata operations (get / put / write / mv / rename accept mutually exclusive -f / -n)
xops sftp mkdir --perm 0755 web-01 /srv/app/releases/v2
xops sftp mv --no-clobber web-01 /srv/app/app.ini.new /srv/app/app.ini
xops sftp chmod web-01 0640 /srv/app/app.ini
xops sftp rm web-01 /srv/app/tmp.bak
xops sftp rmdir web-01 /srv/app/empty-dir

# Recover interrupted streaming transfer journals (omit target/id to scan all; --prune cleans old generations)
xops sftp recover --json
xops sftp recover --prune web-01 <transfer_id>
```

> Every single-shot subcommand has dedicated offline help (e.g. `xops help sftp patch` or `xops sftp write --help`).

## 3. Interactive SFTP Shell (`xops sftp <target>`)

Pass a target host to start a persistent interactive SFTP shell (explicitly rejects `--json` with exit code `2`; supports `<target>:<remote_dir>` or `--dir <remote_dir>`):

```bash
xops sftp web-01
xops sftp --dir /srv/app -p 2222 --concurrency 8 --preserve --resume web-01
xops sftp -f --chunk-size 1048576 --sudo web-01:/etc/nginx
xops sftp -n --no-history --no-progress --sudo --prompt-password web-01:/etc/nginx
xops sftp web-01 | tee sftp-session.log
```

- **Session-default flags**: Startup flags `-r`/`--recursive`, `--preserve`, `--resume`, `--symlink-policy`, `--concurrency`, and `--chunk-size` set defaults for matching transfer and copy commands (never making `rm`/`lrm` recursive automatically). `-f`/`-n` (mutually exclusive) control default overwrite/delete behavior and can be overridden per command.
- **Persistent subsystem and keepalive**:
  - Reuses one SSH connection and persistent `sftp-server` for the entire session (default 30s × 3 SSH KeepAlive) without re-handshaking per command.
  - If the subsystem drops on an unprivileged or passwordless-escalated session while SSH stays alive, XOps rebuilds it automatically; password-escalated sessions clear their secret right after handshake and exit cleanly if the subsystem drops rather than re-prompting.
- **Signals, piping, and history**:
  - `Ctrl+C` cancels only the active transfer or prompt and returns to `sftp>` (forwarding normally to child processes during `shell`/`lshell`/`exec`/`!`).
  - Piping `stdout` (e.g. `| tee`) suppresses `stdout` ANSI control codes.
  - History (500-line cap, ignoring blank and leading-space lines) merges safely into `~/.xops_sftp_history` (`0600`; disable with `--no-history`).
- **Color output and `TERM=dumb` fallback (`--color`)**:
  - Supports `--color <auto|always|never>` alongside `XOPS_COLOR`, `NO_COLOR`, and `FORCE_COLOR` with independent `stdout`/`stderr` resolution, styling `ls`/`ll` file-kind colors (directories, symlinks, executables, special files), the `sftp>` prompt, the Tab completion menu, `Ctrl+R` history search highlights, and the `stderr` progress bar.
  - Under `TERM=dumb`, ANSI colors and animated overwrite progress bars fall back to plain text; remote file bytes from `cat` always pass through untouched.

### Interactive Editor & History Search Keybindings

| Shortcut | Mode | Action |
| --- | --- | --- |
| `Tab` / `Shift+Tab` | Edit / Completion | Trigger async remote/local completion (up to 6 rows/page) and cycle candidates; `PageUp`/`PageDown` pages, `Enter` accepts into edit buffer, `Esc` closes |
| `Up` / `Down` (`Ctrl+P` / `Ctrl+N`) | Edit | Zsh-style prefix history browsing: steps chronologically on empty buffer, or filters by typed prefix |
| `Ctrl+R` / `Ctrl+S` | Global | Open Zsh-style interactive history search: empty query shows the reverse-chronological history list (with 1-based numbers); typing filters live with smart-case & multi-token substring matching, match count `(selected/total)`, and highlighted matches (6 rows/page, responsive pagination) |
| `Down`/`Ctrl+R`/`Ctrl+N`, `Up`/`Ctrl+S`/`Ctrl+P`, `Tab`/`Shift+Tab`, `PageUp`/`PageDown` | History search | Move to older/newer candidate, cycle with wrap-around, or page |
| `Enter` / `Esc` / `Left` / `Right` / `Home` / `End` | History search | Accept the selected entry back into edit mode without executing (cursor keys also move immediately) |
| `Ctrl+G` / `Ctrl+C` | History search | Cancel search and restore the prior draft |
| `Backspace` / `Ctrl+W` / `Alt+Backspace` / `Ctrl+U` / `Ctrl+L` | Edit / Search | Delete char / word / clear line or query / redraw screen |

- Supports bracketed paste (64 KiB cap; pasted newlines never auto-execute, and pastes in search mode sanitize newlines into the query), UTF-8/CJK/Emoji horizontal viewport scrolling, and clean `SIGWINCH` reflow.
- POSIX hosts accept local filenames with `:` and similar characters; Windows preserves drive paths like `C:\Users\demo`, trailing `C:\`, and quoted `"C:\test\"`.

### Interactive Shell Commands

Navigation, listing, transfer, and batch commands support multi-level globs (capped at 1,000 matches / depth 16 / 256 directory listings; quoted or escaped wildcards stay literal). Directory transfers recurse automatically with a dual-line concurrent progress bar, and `put` checks remote free space via `statvfs@openssh.com` before uploading, warning if space is low.

#### Navigation & Listing
- `pwd`, `cd [remote|glob]`, `ls [-l] [-a] [-h] [-1] [remote|glob]...`, `ll [-a] [-h] [remote|glob]...`, `glob <pattern>...`
- `lpwd`, `lcd <local|glob>`, `lls [-l] [-a] [-h] [-1] [local|glob]...`, `lll [-a] [-h] [local|glob]...`

#### Transfers & Remote Operations
- `put [-r] [-f|-n] [--resume] [-p] [-L|--symlink-policy <mode>] <local|glob>... [remote]` (auto-recurses directories, appends filename into existing destination dirs, prompts `[y]overwrite / [n]skip / [a]all / [s]skip all / [q]abort` on multi-file conflicts; `put -L` = `follow_operator_source`)
- `get [-r] [-f|-n] [--resume] [-p] [-L|--symlink-policy <mode>] <remote|glob>... [local]` (`get -L` = `follow`)
- `cp [-r] [-f|-n] [-p] <src|glob>... <dst>`, `mv|rename [-f|-n] <old|glob>... <new>`
- `cat <remote>`, `write [-f|-n] [-p] <remote> <text>`, `mkdir [-p] [-m <octal>] <remote>`, `rm [-r] [-f] <remote|glob>...`, `rmdir <remote>`

#### Metadata & Inspection
- `chmod <octal-mode> <remote>`, `chtimes [atime] <mtime> <remote>` (RFC3339 or Unix epoch)
- `stat [-L] <remote>` (**Note**: follows symlinks by default in the shell, unlike single-shot `xops sftp stat`; use `lstat <remote>` for no-follow), `realpath <remote>`, `readlink <remote>`

#### Guardrailed Local & Remote Shell Extensions
- `lmkdir [-p] [-m <octal>] <local>`, `lrm [-r] [-f] <local|glob>...`, `lcp [-r] [-f|-n] <src|glob>... <dst>`, `lmv [-f|-n] <src|glob>... <dst>`
- `lshell` (interactive local shell in `lpwd`), `!<cmd>` / `lexec <cmd>` (run local command in `lpwd`), `shell` (interactive remote SSH shell), `exec <cmd>` (inherits current remote `cd` dir and privilege)
- Every extension routes through XOps policy guardrails and `blocked_patterns` (interactive SFTP shell and local shell execution are permanently disabled in MCP mode).

#### Session Control
- `set [symlink-policy <mode>]` (view or update session symlink policy), `help [command]` (`?`), `exit` / `quit` / `bye`

## 4. Security and Atomicity Boundaries

- **Local side**: Downloads and recursive uploads run strictly inside a non-escaping directory sandbox using temp-file staging, fsync, and sidecar-locked atomic replacement to prevent path traversal and symlink escapes.
- **Remote side**: Atomic writes and `patch` verify the target file type and identity anchor before staging a sibling temp file and publishing via OpenSSH `posix-rename@openssh.com`; concurrent remote edits or unsupported server extensions fail closed cleanly.

## Related Documentation

- [SSH, Tunnels, and Multiplexing](./ssh)
- [Command Execution and Batch Runs](./exec)
- [MCP Server and HTTP Streaming](./mcp-http)
- [Troubleshooting](../troubleshooting/)
