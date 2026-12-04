# Remote Files and Transfers (XOps v2)

XOps v2 provides scriptable atomic SFTP subcommands (`xops sftp <op>`), parallel resumable `xops scp`, an interactive SFTP shell (`xops sftp <target>`), and MCP `file` / `transfer` tools.

## Single-Shot Atomic SFTP Operations (`xops sftp <op>`)

Prefer single-shot `xops sftp` subcommands with `--json` over shelling out with `sed`/`cat`—they require no remote shell, verify FSTAT `(dev, ino)` anchors on writes/patches, and publish atomically via `posix-rename@openssh.com`:

```bash
# Inspect directory, metadata, and symlinks
xops sftp ls --json web-01 /srv/app
xops sftp stat --json web-01 /srv/app/app.ini
xops sftp stat --follow-symlinks --json web-01 /srv/app/current
xops sftp realpath --json web-01 /srv/app/current
xops sftp readlink --json web-01 /srv/app/current

# Bounded read (read / cat) and single-shot get / put
xops sftp cat --max-bytes 65536 web-01 /srv/app/app.ini
xops sftp get --resume --no-progress --json web-01 /srv/app/release.tar.gz ./release.tar.gz
xops sftp put --sudo --password-ref offline/web01-sudo --no-progress --json web-01 ./nginx.conf /etc/nginx/nginx.conf

# Atomic write from local file or stdin ("-")
xops sftp write --file ./app.ini --perm 0644 --create-parents --json web-01 /srv/app/app.ini
printf 'enabled=true\n' | xops sftp write --file - --no-clobber --json web-01 /srv/app/flag.env

# FSTAT-anchored text patch (fails closed with remote_anchor_mismatch / patch_conflict on concurrent edits)
xops sftp patch --old "debug=true" --new "debug=false" --json web-01 /srv/app/app.ini
xops sftp patch --old "v1" --new "v2" --all --json web-01 /srv/app/app.ini

# Directory & metadata mutations
xops sftp mkdir --perm 0755 --json web-01 /srv/app/releases/v2
xops sftp mv --no-clobber --json web-01 /srv/app/app.ini.new /srv/app/app.ini
xops sftp chmod --json web-01 0640 /srv/app/app.ini
xops sftp rm --json web-01 /srv/app/tmp.bak
xops sftp rmdir --json web-01 /srv/app/empty-dir

# Recover interrupted WAL transfer journals (--prune removes superseded generations)
xops sftp recover --json
xops sftp recover --local-root ./downloads --prune --json web-01 <transfer_id>
```

All `xops sftp` subcommands accept `-P/-p/--port`, `-l/--user`, `-i/--identity/--identity-file`, `-J/--jump/--proxy-jump`, `-c/--cipher`, `-4/--ipv4`, `-6/--ipv6`, `-v/--verbose`, `-q/--quiet` (silences both diagnostics and progress bars), `-o/--option`, `--sudo`/`--doas`/`--privilege*`/`--sftp-server <abs_path>` (non-PTY `sudo` or passwordless `doas -n`, 7-path auto-probe; `su` unsupported), `--no-progress`, `--remember [--alias <name>]` (except `recover`), `--policy`, `--lang <en|zh>` (valid before or after the subcommand verb before `--`, e.g. `xops sftp --lang zh --port 2222 ls web-01 /srv/app`), and `--json`. SSH/diagnostic/common flags may precede optional subcommands (single transition; disabled after `--`, so `xops sftp -- ls` connects to host `ls`); standalone `-h` cannot be combined in short clusters, and empty/whitespace targets fail closed with exit code `2` before engine init.
- **Privilege credential fallback (`xops sftp` / `xops scp`)**: Unless `--privilege-non-interactive` is set, credentials resolve in order `explicit --password-ref > explicit --prompt-password > node/profile privilege_password_ref > target-hop INV-E2-guarded Vault login password fallback` (for `--sudo` / `--privilege auto`). When no secret applies, XOps probes passwordless first (`NOPASSWD` zero-prompt) and prompts on demand only in interactive TTYs (reusing pooled connections); non-TTY, `BatchMode=yes`, MCP (`PrivilegePromptDeny`), explicit/node ref failures, and policy/permission denials (e.g., not in sudoers) fail closed with zero prompts.

## Parallel Resumable SCP (`xops scp`)

`xops scp` supports single upload/download, batch multi-target upload (`--all`/`--nodes`/`--tags`/`--target`/`--exclude-*`/`--concurrency`/`--fail-fast`; `-I`/`--ifile` permanently unsupported), and zero-temp-file remote-to-remote streaming relay (with self-copy & subtree-overlap protection and optional `--src-privilege`/`--dst-privilege`):

```bash
# Upload single file or recursive directory (supports --sudo / --sftp-server / --no-progress / --remember)
xops scp --no-clobber --perm 0644 --json ./app.conf web-01:/srv/app/app.conf
xops scp -r -p --resume --concurrency 4 --chunk-size 1048576 --json ./dist web-01:/srv/app/
xops scp --sudo --password-ref offline/web01-sudo --json ./nginx.conf web-01:/etc/nginx/nginx.conf

# Batch multi-target upload
xops scp --tags web --exclude-nodes web-maint-01 --concurrency 5 --fail-fast --json ./app.conf /etc/app/app.conf

# Remote-to-remote streaming relay (zero local temp files)
xops scp --json web-01:/srv/backup.tar.gz web-02:/srv/restore/backup.tar.gz
xops scp --src-privilege sudo --dst-privilege sudo --password-ref offline/fleet-sudo --json web-01:/etc/app.conf web-02:/etc/app.conf

# Download file or directory inside a sandboxed local root
xops scp --local-root ./downloads --expected-digest sha256:<hex> --json web-01:/srv/release.bin release.bin
xops scp -r --local-root ./downloads --max-files 500 --max-bytes 1073741824 --json web-01:/srv/artifacts artifacts
```

Key `xops scp` safety constraints:
- Port flag is uppercase **`-P` / `--port <port>`** (`-p` / `--preserve` preserves mtimes and modes); also accepts all other OpenSSH/diagnostic long aliases (`--user`, `--identity`/`--identity-file`, `--jump`/`--proxy-jump`, `--cipher`, `--ipv4`, `--ipv6`, `--option`, `--verbose`, `--quiet`), `--` option termination, standalone `-h`, and zero-touch fail-closed validation on empty/whitespace endpoints.
- **Progress bar**: pure-Go ANSI progress renders only to `stderr` and auto-silences on `--json`, `-q`/`--quiet`, `--no-progress`, or non-TTY.
- **Symlink policies** (`--symlink-policy`): `reject` (strict default), `contained_relative`, `follow_operator_source`.
  - Recursive upload (`-r`) requires `--symlink-policy=reject` and anchors inside `ScopedRootFS`.
  - Downloads permit only `reject` or `contained_relative`.
- `--expand-into-dir[=bool]` defaults to `true`; pass `--expand-into-dir=false` if uploading directly to an exact path.
- `--no-clobber` refuses overwriting an existing file. Always verify digests or read back critical files after transfer.
- **Batch & relay privilege semantics**:
  - Batch multi-target `xops scp` runs at full `--concurrency N` with `--password-ref`, node `privilege_password_ref`, login-password fallback, or `--privilege-non-interactive`; explicit `--prompt-password` runs sequentially in a single goroutine; without `--prompt-password`, concurrent workers finish passwordless/credentialed targets first and defer password-needing targets to a single main-goroutine prompt + sequential retry over pooled connections (zero `SecretBox` escape).
  - Remote-to-remote streaming relay (`src:path dst:path`, with optional `--src-privilege`/`--dst-privilege`) resolves privilege credentials outside pool leases in deterministic `src -> dst` order (probing `src` before prompting `dst` even when `dst` uses `--prompt-password`, at most 1 prompt per endpoint, unretryable once streaming starts).
- `-I`/`--ifile` is permanently rejected.

## Interactive SFTP Shell (`xops sftp <target>`)

For human interactive sessions only (rejects `--json`; inherits `--lang <en|zh>` / `XOPS_LANG`; pure-Go zero-dependency line editor with UTF-8/CJK width, Bracketed Paste, `Ctrl+R`, Tab completion, 500-line `~/.xops_sftp_history` disableable via `--no-history`, dynamic `sftp:<cwd>> ` prompt, and non-TTY batch stop-on-error):

```bash
xops sftp [--dir /srv/app] [--no-history] [--sudo] web-01
```

Built-in commands: `pwd`, `cd`, `ls [-l] [-a]`, `ll [-a]`, `glob <pat>`, `lpwd`, `lcd`, `lls [-l] [-a]`, `put [-r] [-n] [-f] [--resume] [-p]`, `get [-r] [-n] [-f] [--resume] [-p]`, `cp`, `cat`, `write [-n] [-p]`, `mv|rename [-n]`, `mkdir [-m <octal>]`, `rm`, `rmdir`, `chmod`, `chtimes`, `stat [-L]`, `lstat`, `realpath`, `readlink`, plus engine-gated `lmkdir`, `lrm [-r]`, `lcp`, `lmv`, `!`/`lexec`, `shell`, `exec`, and `help`/`exit`/`quit`/`bye`. Single-command `Ctrl+C` returns cleanly to the prompt. Under `--sudo`, normal commands reuse the unified credential fallback/on-demand prompt rules above, while remote path Tab completion reuses the pooled SSH connection directly under strict zero-prompt `PrivilegePromptDeny` (skipping remote completion when `--prompt-password` is active and never prompting on rejected login fallback or locked Vault).

## MCP Equivalents (`file` & `transfer` tools)

- **`file`**: `read` (supports `start_line`, `end_line`, `line_numbers`), `write`, `patch` (with `edits` supporting `fuzzy_indent` fail-closed on ambiguity, `expected_anchor`, `expected_digest`, and non-fatal `.json` `lint_warning`), `stat` (supports single-lease directory tree via `tree_depth` `0..2`, `max_entries` `1..500`, `ignore_patterns`), `rename`, `list`, `mkdir`, `remove`, `removedir`. Zero `OperatorReadFS` access.
- **`transfer`** (10 actions): 8 streaming WAL actions (`start`, `chunk`, `pull`, `commit`, `abort`, `resume`, `recover`, `inspect`) up to 10 GiB with Streamable HTTP `/transfers/{transfer_id}/stream`, **plus 2 one-shot sandboxed actions `upload` and `download`** (`local_path`, `recursive`, `max_files`, `max_bytes`, `resume`, `no_clobber` confined strictly to `--transfer-root` with `SymlinkReject`). Never touch `TransferUncertainCommit` entries without inspecting remote state first.
- **Zero-prompt MCP boundary**: Both `file` and `transfer` run under strict zero-prompt MCP isolation (`PrivilegePromptDeny` + `Interaction == nil`), failing closed on any missing credential or policy denial. Tool descriptions, JSON Schemas, `approval_challenge` payloads, and `OutcomeUnknown` / `transfer_uncertain_commit` error responses remain invariant canonical English regardless of `--lang` or `XOPS_LANG`.
