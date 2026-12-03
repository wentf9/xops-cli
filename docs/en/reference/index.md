# CLI Command Reference

Complete summary of **XOps v2** commands, aliases, core flags, exit codes, canonical JSON/v2 error envelopes, and environment variables. Run `xops <command> --help` or `xops help <command>` to confirm exact flags on your installed binary.

## Global Flags

Accepted before or inside subcommand arguments (`-V`/`--version` is root/prefix-only):

| Flag | Description |
| --- | --- |
| `--lang <en\|zh>` | Override the display language for this invocation (accepted before or after subcommands, last-wins, zero persistence, zero disk touch on `--help`/`version`); command-aware scanning stops at `--` and at the first positional argument of `ssh`/`exec` so remote arguments pass through untouched; invalid or missing values fail closed with exit code `2` (`usage_error`) |
| `--json` (accepts `=true\|false`) | Emit canonical deterministic JSON/v2 (`Deterministic(true)`) on `stdout`; rejected by interactive `tui` and interactive `sftp <target>` |
| `--policy <profile>` | Policy profile: `direct_operator` (CLI default) \| `strict` / `strict_operator` \| `strict_agent` (MCP default) |
| `--dns-server <spec,...>` | Override custom DNS servers (UDP/TCP/`tls://`/`https://`; overrides `XOPS_DNS_SERVERS` and `config.yaml` `dns:`) |
| `-h` / `--help` | Show root or subcommand help (never initializes Engine or touches disk) |
| `-V` / `--version` | Print build version metadata (root/prefix-only; never initializes Engine or touches disk) |

## Top-Level Commands

| Command | Aliases | Purpose |
| --- | --- | --- |
| `ssh` | — | Interactive SSH shell (with `--sudo`/`--su`/`--doas` escalation & `--remember`), single command, `-L/-R/-D/-w` forwarding, or `-M/-S/-O/-f` mux control |
| `exec` | — | Single-target or batch concurrent execution, batch privilege escalation (`--sudo`/`--su`/`--doas`), and `--shell <file\|->` / piped stdin scripts |
| `scp` | — | Resumable parallel chunked file/directory transfers: single upload/download, batch multi-target upload, and zero-temp remote-to-remote streaming relay (with `--sudo` and pure-Go progress bar) |
| `sftp` | — | Pure-Go line-editor interactive SFTP shell or 17 single-shot atomic remote SFTP subcommands (including `get`/`put` and `--sudo`) |
| `hosts` | `host`, `inventory` | Inventory queries, target resolution, active probing (`probe`), quick-add (`quick-add`), reusable profiles (`profiles`), default identity (`set-default-identity`), verify-before-save (`add-node --verify`), Tarjan DAG validation, secret ref checks, and CAS CRUD |
| `creds` | `cred`, `vault` | Vault lifecycle (`init`/`unlock`/`lock`/`status`), offline maintenance (`inspect`/`rewrap`/`reencrypt`/`clone`/`restore`/`prune`), interactive enrollment (`enroll-key`/`enroll-password`/`enroll-totp`/`enroll-challenge`/`set-node-privilege`), rotation, and safe GC |
| `tunnel` | `forward` | Dedicated local (`-L`), remote (`-R`), dynamic SOCKS5 (`-D`), StreamLocal, and TUN (`-w`) forwarding |
| `mux` | — | OpenSSH-compatible ControlMaster multiplexing and `muxdaemon` lifecycle |
| `playbook` | `play` | Offline validation (`validate`) and execution (`run`) of declarative Playbook v2 (YAML/JSON) |
| `doctor` | — | Combined inventory and vault health diagnostics (strictly read-only by default; opt-in `--fix [--dry-run] [--yes]` 4-class deterministic safe whitelist repairs) |
| `audit` | — | O(1) crash-lock reconciliation (`reconcile`) and local `audit.jsonl` queries (`list`/`tail`/`inspect`) |
| `config` | — | List registered import formats (`formats`) and offline import/sync external configs (`import --format openssh\|csv --follow-includes --sync --prune`) |
| `mcp` | — | Start the built-in 7-tool sandboxed MCP server (`stdio` or Streamable HTTP) |
| `tui` | — | Launch the full-featured Bubble Tea v2 terminal workbench (3-entity CRUD, batch tags, pure `[]byte` Vault unlock/lock, color metrics bars, Docker container logs, adaptive theme, uppercase `L` EN/ZH toggle) |
| `version` | `-V`, `--version` | Print version, commit, build time, and Go toolchain metadata without Engine init |
| `help` | `-h`, `--help` | Show root or topic help (`xops help <topic>`) |

## Quick Command Syntax Reference

### `ssh`, `tunnel`, `mux`

```text
xops ssh [flags] [user@]host [command [args...]]
  -p <port>  -l <user>  -i <key> (repeatable)  -J <jumps>  -o <K=V> (repeatable)
  -A / -a  -g  -n  -c <ciphers>  -4 / -6  -e <char|none>  -s  -W <host:port>
  -L/-R/-D/-w <spec> (repeatable)  --tun-mode point_to_point|ethernet
  -M (-MM)  -S <ctl_path>  -O check|forward|cancel|exit|stop|proxy|conninfo|channels
  -N  -f  -G  -v (-vv/-vvv)  -q  -t (-tt)  -T
  --sudo | --su | --doas | --privilege none|sudo|su|doas|auto
  --privilege-user <user>  --privilege-non-interactive  --privilege-prompt-pattern <regex>
  --privilege-timeout <dur>  --password-ref <s/i>  --prompt-password
  --remember [--alias <name>]  --policy <p>  --lang <zh|en>  --json

xops tunnel [start] [ssh-flags] (-L|-R|-D|-w <spec>)... <target>
xops tunnel local|remote|dynamic|tun [ssh-flags] <target> <spec>

xops mux start|check|info|channels|forward|cancel|exit|stop|proxy|daemon [ssh-flags] [-S <socket>] [-f|--daemon] [-L/-R/-D/-w ...] <target>
```

### `exec`

```text
xops exec [flags] <target> [--] <command [args...]>
xops exec [flags] --shell <file|-> <target>
xops exec [flags] (--all | --nodes <id,...> | --tags <tag,...> | --target <t>...) [--shell <file|-> | -- <command [args...]>]
  SSH:       -S <ctl_path>  -p <port>  -l <user>  -i <key>  -J <jumps>  -c  -4/-6  -o <K=V>  -v/-q  -t/-T
  Batch:     --exclude-nodes  --exclude-tags  --concurrency <n>  --fail-fast  --stream  --out-dir <dir>
  Script:    --shell <file|-> (pre-target flag, <= 1 MiB; empty positional args + non-TTY piped stdin auto-enters
             script mode; positional command preserves stdin passthrough; -I/--ifile permanently unsupported)
  Plan:      --timeout <dur>  --max-output-bytes <n>  --workdir <remote_path>  --env <K=V>
             --dialect posix|fish|csh|powershell|cmd|raw
             --interpreter server|sh|bash|zsh|fish|csh|tcsh|powershell|pwsh|cmd
             --login disabled|login|inherit
  Escalate:  --sudo | --su | --doas | --privilege none|sudo|su|doas|auto
             --privilege-non-interactive  --privilege-prompt-pattern <regex>
             --privilege-user <user>  --privilege-timeout <dur> (single-target only; rejected in batch mode)  --password-ref <s/i>  --prompt-password
             # In batch mode: full concurrency with --password-ref/NOPASSWD; sequential single-goroutine with --prompt-password
```

### `scp` and `sftp`

```text
xops scp [flags] <local_src> [user@]host:<remote_dest>
xops scp [flags] [user@]host:<remote_src> <local_dest>
xops scp [flags] (--all | --nodes <id,...> | --tags <tag,...> | --target <t>...) <local_src> <remote_dest>
xops scp [flags] [user@]host1:<src_path> [user@]host2:<dst_path>
  -P <port>  -p|--preserve  -r|--recursive  -l  -i  -J  -c  -4/-6  -v/-q  -o
  --all  --nodes <id,...>  --tags <t,...>  --target <t>  --exclude-nodes  --exclude-tags  --fail-fast (-I/--ifile permanently unsupported)
  --resume  --no-clobber  --no-progress  --expand-into-dir[=bool]
  --symlink-policy reject|contained_relative|follow_operator_source
  --local-root <dir>  --perm <octal>  --chunk-size <bytes>  --concurrency <n>
  --max-files <n>  --max-bytes <n>  --expected-digest <sha256>
  --sudo | --doas | --privilege <mode>  --privilege-user <user>  --privilege-non-interactive
  --password-ref <s/i>  --prompt-password  --sftp-server <remote_abs_path>
  --src-privilege <mode>  --dst-privilege <mode>  --remember [--alias <name>]

xops sftp [ssh-flags] [--dir <remote_dir>] [--no-history] [--no-progress] [--sudo|--doas|--privilege <mode>] [--sftp-server <path>] [--remember [--alias <name>]] <target>
xops sftp ls|stat|read|cat|get|put|write|patch|mkdir|mv|rename|rm|rmdir|chmod|realpath|readlink|recover [flags] ...
```

### `hosts`, `creds`, `config`

```text
xops hosts list [--kind nodes|hosts|identities|profiles|all] [--tag <tag>]
xops hosts get [--kind node|host|identity|profile] <id|alias>
xops hosts resolve [ssh-flags] [--no-dns | --resolve-dns] <target>
xops hosts probe [ssh-flags] (<target> | --all | --nodes <id,...> | --tags <t,...>) [--exclude-nodes <id,...>] [--exclude-tags <t,...>] [--privilege] [--save] [--concurrency N] [--timeout <dur>]
xops hosts validate-dag
xops hosts check-secret-refs (--ref <store/item> | --store <store_id>)
xops hosts quick-add [--id <id>] [--profile <id>...] [--profiles <id,...>] [--identity <id>] [--tag <t>...] [--alias <a>...] [--desc <d>] [--verify] [--expected-revision <rev>] [user@]host[:port]
xops hosts set-default-identity (<identity_id> | --clear) [--expected-revision <rev>]
xops hosts profiles list [--tag <tag>]
xops hosts profiles get <id>
xops hosts profiles add|create --id <id> [--identity <id>] [--jump <hops>] [--proxy-command <cmd>]
                               [--dialect <d>] [--interpreter <i>] [--login <m>]
                               [--privilege none|sudo|su|doas|auto] [--privilege-non-interactive] [--privilege-prompt-pattern <regex>] [--priv-password-ref <s/i>]
                               [--tag <t>...] [--desc <d>] [--expected-revision <rev>]
xops hosts profiles update     --id <id> [--identity <id>] [--jump <hops>] [--proxy-command <cmd>]
                               [--dialect <d>] [--interpreter <i>] [--login <m>]
                               [--privilege none|sudo|su|doas|auto] [--privilege-non-interactive] [--privilege-prompt-pattern <regex>] [--priv-password-ref <s/i>]
                               [--tag <t>...] [--desc <d>] [--gc-old-secrets] [--expected-revision <rev>]
xops hosts profiles delete [--delete-unused-secrets] [--require-unreferenced] [--expected-revision <rev>] <id>
xops hosts create-host|update-host --id <id> --address <host:port> [--alias <a>...] [--sync-node-ids] [--desc <d>] [--tag <t>] [--expected-revision <rev>]
xops hosts delete-host [--expected-revision <rev>] <id>
xops hosts create-identity|update-identity --id <id> --user <u> --auth-kind agent|password|private_key [--password-ref <s/i>] [auth-flags] [--sync-node-ids] [--gc-old-secrets]
xops hosts delete-identity [--delete-unused-secrets] [--require-unreferenced] [--expected-revision <rev>] <id>
xops hosts add-node|create-node --id <id> --host <h> [--identity <i>] [--profile <id>...] [--profiles <id,...>] [--verify] [--address <host:port> [--user <u>] [--auth-kind <k>] ...]
xops hosts update-node          --id <id> [--new-id <id> | --sync-id] [--keep-alias] [--cascade-refs] --host <h> [--identity <i>] [--profile <id>...] [--profiles <id,...>] [--address <host:port> [--user <u>] [--auth-kind <k>] ...]
                                [--alias <a>...] [--tag <t>] [--jump <hops>] [--proxy-command <cmd>]
                                [--dialect <d>] [--interpreter <i>] [--login <m>]
                                [--privilege none|sudo|su|doas|auto] [--privilege-non-interactive] [--privilege-prompt-pattern <regex>] [--priv-password-ref <s/i>] [--gc-old-secrets]
xops hosts rename-node [--keep-alias] [--cascade-refs=true|false] [--strict-policy-drift] [--expected-revision <rev>] <old-id> <new-id>
xops hosts delete-node [--delete-unused-secrets] [--require-unreferenced] [--expected-revision <rev>] <id>

xops creds status|init|unlock|lock [--store <store>]
xops creds doctor [--skip-probe]
xops creds refs|delete <store>/<item>
xops creds gc <store>/<item> [...]
xops creds enroll-key --id <id> --user <u> --key-path <path> --store <store> [--cert-path <p>] [--fingerprint <fp>] [--replace]
xops creds enroll-password --id <id> --user <u> (--store <store> | --ref <store>/<item>) [--replace] [--desc <d>] [--tag <tags>]
xops creds enroll-totp <identity> [--store <store> | --ref <store>/<item>] [--issuer <s>] [--account <s>] [--algorithm SHA1|SHA256|SHA512] [--digits N] [--period N] [--replace]
xops creds enroll-challenge <identity> --rule-kind secret_ref|command|login_password|totp --pattern <regex> [--name <n>] [--secret-ref <s/i>] [--command <path>] [--arg <a>...] [--timeout <dur>] [--replace]
xops creds set-node-privilege --node <node_id> (--store <store> | --ref <store>/<item>) [--expected-revision <rev>]
xops creds rotate <old_store>/<item> (--store <store> | --new-ref <store>/<item>) [--expected-revision <rev>]
xops creds inspect [--store <store>]
xops creds rewrap [--store <store>] [--mode passphrase|key_file] [--key-file <path>] [--kdf-time N --kdf-memory KiB --kdf-threads N]
xops creds reencrypt [--store <store>] [--dry-run] [--expected-generation N]
xops creds clone --dest <dir> [--store <store>] [--overwrite]
xops creds restore --src <dir> [--store <store>] [--force]
xops creds prune [--store <store>] [--dry-run]

xops config formats
xops config import --format openssh|csv [--file <path> | --stdin] [--follow-includes] [--sync] [--prune] [--sync-source <key>] [--plan] [--dry-run] [--expected-revision <rev>] [--source-name <name>] [--symlink-policy <policy>]
```

### `playbook`, `doctor`, `audit`, `mcp`, `tui`

```text
xops playbook validate (<file> | --file <file> | --stdin) [--json]
xops playbook run [flags] (<file> | --file <file> | --stdin)
  --target <spec,...>  --concurrency <n>  --timeout <dur>  --var <K=V>  --scoped-root <dir>
  --symlink-policy <p>  --dialect <d>  --interpreter <i>  --login <m>
  --privilege none|sudo|su|doas|auto  --privilege-non-interactive  --privilege-prompt-pattern <regex>
  --privilege-user <user>  --privilege-password-ref <s/i>  --prompt-privilege-password

xops doctor [--scope all|inventory|vault] [--check-vault] [--check-keys] [--skip-vault-probe]
            [--fix [--dry-run] [-y|--yes] [--store <store>] [--class permissions|audit_reconcile|vault_prune|key_fingerprint] [--expected-revision <rev>]] [--json]
  # Strictly read-only without --fix (probes legacy xops_config.yaml coexistence and per-store statuses); --fix restricts repairs to the 4 deterministic whitelist classes and requires --dry-run or --yes

xops audit reconcile [--json]
xops audit list|tail [--limit N] [--phase denied|authorized|finalized] [--outcome ...] [--node <id>] [--op-id <id>] [--trace-id <id>] [--json]
xops audit inspect <operation_id> [--json]

xops mcp [serve] [--transport stdio|http] [--listen <addr>] [--public-url <url>]
                 [--token-ref <store/item> | --token-file <path> | --token-env <var>]
                 [--transfer-root <dir>] [--artifact-root <dir>]
                 [--allow-non-loopback] [--allowed-origin <o>] [--allowed-host <h>]
                 [--header-timeout <dur>] [--shutdown-timeout <dur>]
                 [--max-sessions <n>] [--max-tracked-handles <n>] [--max-auth-concurrency <n>]
                 [--max-message-bytes <n>] [--http-chunk-size <n>]
                 [--prune-superseded-journals] [--fail-on-corrupt-journal]
  # Precedence: CLI flags > config.yaml mcp > defaults

xops tui [--node <id>] [--refresh <duration>] [--no-alt-screen] [--lang <en|zh>]
  # Full interactive workbench (rejects --json): n/e/d CRUD, Ctrl+T probe, Space/a/v/g batch tags, Ctrl+U/Ctrl+L Vault unlock/lock,
  # color metrics bars p/Space/s/o, manual log path & c Docker container picker (/ f h n N), adaptive theme, uppercase L EN/ZH toggle
```

### Standalone Migration Binary (`xops-migrate`)

To upgrade from legacy `xops_config.yaml` (legacy Schema v2) to XOps v2, use the standalone **`xops-migrate`** binary (`plan`, `apply`, `playbook`, `version`, `help`). See [Migrating from Legacy (v1) to XOps v2](../guide/migration) for complete flags and safety invariants.

## Exit Codes

| Code | Constant | Meaning |
| --- | --- | --- |
| `0` | `ExitOK` | Command succeeded |
| `1` | `ExitGeneral` | General runtime failure, unhealthy doctor report, inventory/vault error, or cleanup error |
| `2` | `ExitUsage` | Invalid subcommand, flag, or argument syntax |
| `128 + N` | `ExitSignalBase + sig` | Remote process terminated by POSIX signal (e.g. `137` = `SIGKILL`, `143` = `SIGTERM`) |
| `255` | `ExitSSHError` | SSH dial/auth failure, host-key rejection, `OutcomeNotStarted`, `OutcomeUnknown`, or post-audit failure |

## Canonical `--json` Error Envelope

When `--json` is enabled and a command fails, `stdout` always receives a deterministic JSON/v2 envelope:

```json
{
  "error": "detailed sanitized message",
  "error_code": "approval_required",
  "exit_code": 1,
  "ok": false,
  "approval_challenge": { "digest": "sha256:...", "escalated": false, "reason": "protected_path", "envelope": {} }
}
```

Standard `error_code` values: `usage_error`, `engine_halted`, `approval_required`, `approval_rejected`, `authorization_denied`, `not_found`, `already_exists`, `revision_conflict`, `still_referenced`, `import_conflict`, `uncertain_durability`, `outcome_unknown`, `vault_unavailable`, `vault_locked`, `secret_not_found`, `auth_failed`, `host_key_unknown`, `host_key_mismatch`, `host_key_revoked`, `dial_failed`, `remote_anchor_mismatch`, `patch_conflict`, `digest_mismatch`, `symlink_rejected`, `limit_exceeded`, `unsupported`, `canceled`, `timeout`.

> **Localization & Machine Contract Boundary**: Regardless of `--lang` or `XOPS_LANG`, all `--json` field names, `error_code` constants, enum values, `approval_challenge.reason`, `xops doctor --json` (`inventory.findings[].message`, `vault.findings[].message`, `vault_note`), `xops creds doctor --json` (`findings[].message`), and `xops config import --json` (`report.warnings[].message`) always remain canonical English; only human-facing `ErrorEnvelope.error` (and `diagnostic` in execution outcome views) localizes to the active language.

## Environment Variables

| Variable | Purpose |
| --- | --- |
| `XOPS_HOME` | Override default `~/.xops` state directory (`config.yaml`, `vault/`, `audit.jsonl`, `run/`, `journals/`) |
| `XOPS_DNS_SERVERS` | Override custom DNS server list (comma-separated; lower precedence than `--dns-server`, higher than `config.yaml` `dns:`) |
| `XOPS_LANG` | Override default display language (`en` \| `zh`; never persisted to `~/.xops/config.yaml`, zero disk touch on `--help`/`version`); lower precedence than `--lang`, higher than POSIX locale variables |
| `LC_ALL` / `LC_MESSAGES` / `LANG` | POSIX locale detection chain (evaluated in this order; GNU `LANGUAGE` is intentionally ignored); `LC_ALL=C` / `POSIX` (including `.UTF-8` suffixes) explicitly resolves to `en` and blocks lower-priority `LANG` |
| `HOME` / `USERPROFILE` | User home directory (resolves default `~/.xops` and `~/` path expansion) |
| `SSH_AUTH_SOCK` | Unix `ssh-agent` socket path (Windows automatically uses ACL-verified `\\.\pipe\openssh-ssh-agent`) |
| `DBUS_SESSION_BUS_ADDRESS` | D-Bus session bus address for Linux `os_keychain` (Secret Service) |

> **Locale Detection Precedence**: `--lang > XOPS_LANG > LC_ALL > LC_MESSAGES > LANG > OS Locale > en` (Windows queries `GetUserDefaultLocaleName` only when all locale env vars are blank; Unix/macOS perform zero subprocesses and zero disk I/O, relying solely on POSIX env vars; zero persistence and zero disk touch on `--help`/`version`; unrecognized non-empty env or OS tags safely fall back to `en` and stop fallthrough; all `zh*` variants normalize to Simplified Chinese `zh`).
