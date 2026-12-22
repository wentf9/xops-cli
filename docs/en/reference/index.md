# CLI Command Reference

Summary of all 18 XOps top-level commands, aliases, core flags, exit codes, canonical `--json` error envelopes, and environment variables. Run `xops <command> --help` or `xops help <command>` for the exact flags of your installed binary.

## Global Flags

Accepted before or inside subcommand arguments:

| Flag | Description |
| --- | --- |
| `--lang <en\|zh>` | Override display language for this invocation (before or after subcommands, last-wins, never persisted, zero disk touch on `--help`/`version`); scanning stops at `--` and the first remote command token of `ssh`/`exec` so remote arguments pass through untouched; invalid/missing values exit `2` |
| `--color <auto\|always\|never>` | Control ANSI color output for this invocation (before or after subcommands, last-wins, never persisted, zero disk touch on `--help`/`version`; integrates with `XOPS_COLOR` and standard color env vars); scanning stops at `--` and the first remote command token of `ssh`/`exec` so remote `--color` arguments pass through untouched; invalid/missing values exit `2` |
| `--json[=true\|1\|yes\|false\|0\|no]` | Emit deterministic JSON on `stdout`; blocks `/dev/tty` prompts (failing closed with `approval_required` when approval is needed); `exec`/`scp`/`sftp`/`playbook run` include audit-aligned `operation_id`/`trace_id`; rejected by interactive `tui`, interactive `ssh`, `exec -t`, and interactive `sftp <target>` |
| `--policy <profile>` | Policy profile: `direct_operator` (CLI default) \| `strict_operator` (alias `strict`) \| `strict_agent` (MCP default; under CLI never opens `/dev/tty` when `--json` or non-TTY `stdin`); not accepted after `help`, `version`, or `upgrade`; see `xops help policy` |
| `--dns-server <spec,...>` | Override custom DNS servers (UDP/TCP/`tls://`/`https://`; overrides `XOPS_DNS_SERVERS` and `config.yaml` `dns:`); not accepted after `help`, `version`, or `upgrade` |
| `-h` / `--help` | Show root or subcommand help (no engine init or disk touch); standalone `-h` cannot be combined in short clusters (e.g. `-vh`/`-hl` exit `2`), and `--help` rejects `=value` |
| `-V` / `--version` | Print build version metadata (**standalone root flag only**, optionally paired with `--lang`/`--color`/`--json`; cannot precede another subcommand; disabled after root `--`) |

### Uniform Parsing Rules

- **Post-target local flags (`ssh` / `exec`)**: Known local flags work before or after `<target>` (e.g. `xops ssh node1 -vvv`, `xops ssh node1 --port 2222 uname -a`, `xops exec node1 --shell ./check.sh -- arg1`); everything starting at the remote command or after `--` passes through untouched.
- **Readable OpenSSH long aliases**: Remote commands uniformly accept `--port` (`-p`; `-P` on `scp`, `-P`/`-p` on `sftp`), `--user` (`-l`), `--identity`/`--identity-file` (`-i`), `--jump`/`--proxy-jump` (`-J`), `--option` (`-o`), `--cipher` (`-c`), `--ipv4` (`-4`), and `--ipv6` (`-6`); `ssh`/`exec`/`scp`/`sftp`/`tunnel`/`mux` add `--verbose` (`-v`) and `--quiet` (`-q`, also silencing progress bars on `scp`/`sftp`); `ssh`/`exec`/`mux` add `--control-path`/`--socket` (`-S`).
- **Standalone `-h`, `--`, and strict booleans**: `-h` cannot be clustered; `--` terminates option parsing for the current level; long booleans accept only `true`/`1`/`yes` or `false`/`0`/`no`; `--help`/`--ipv4`/`--ipv6` reject `=value`.
- **Pre-subcommand flags (`tunnel` / `sftp` / `mcp`)**: SSH and common flags may precede optional subcommands (e.g. `xops sftp --port 2222 ls web-01 /etc`); `--` disables subcommand matching (`xops sftp -- ls` connects to host `ls`).

## Top-Level Commands

| Command | Aliases | Purpose |
| --- | --- | --- |
| [`ssh`](#ssh-tunnel-mux) | — | Interactive SSH (explicit privilege, `--remember`/`--no-remember`), single command, port/TUN forwards, or `-M/-S/-O/-f` mux control |
| [`exec`](#exec) | — | Single-target or batch concurrent commands, explicit opt-in privilege, and `--shell <file\|->` / piped stdin scripts |
| [`scp`](#scp-and-sftp) | — | Parallel resumable file/directory transfers (single upload/download, batch multi-target upload, remote-to-remote relay) |
| [`sftp`](#scp-and-sftp) | — | Persistent interactive SFTP shell (Zsh-style history search, Tab completion, multi-level globs) or 15 single-shot atomic remote file subcommands |
| [`init`](#init-hosts-creds-config) | — | Initialize `~/.xops/config.yaml` and the default credential store (shortcut for `config init`; runs without existing config) |
| [`hosts`](#init-hosts-creds-config) | `host`, `inventory` | Inventory management: daily shortcuts plus partial-update CRUD for `node`, `host`, `identity`, and `profile` |
| [`creds`](#init-hosts-creds-config) | `cred`, `vault` | Vault lifecycle (`status`/`init`/`unlock`/`lock`), offline maintenance (`inspect`/`rewrap`/`reencrypt`/`clone`/`restore`/`prune`), interactive enrollment, rotation, cross-store `migrate`, and safe GC |
| [`tunnel`](#ssh-tunnel-mux) | `forward` | Dedicated local (`-L`), remote (`-R`), dynamic SOCKS5 (`-D`), StreamLocal, and L3 TUN (`-w`) forwards |
| [`mux`](#ssh-tunnel-mux) | — | OpenSSH-compatible ControlMaster multiplexing (bilingual views, distinct from canonical English `ssh -O`) |
| [`playbook`](#playbook-doctor-audit-mcp-tui) | `play` | Declarative Playbooks (YAML/JSON): scaffold (`init`), schema (`schema`), offline `line:col` validation (`validate`), and step-tree execution (`run`) |
| [`doctor`](#playbook-doctor-audit-mcp-tui) | — | Inventory and vault health checks (read-only by default; opt-in `--fix [--dry-run] [--yes]` 5-class safe whitelist repairs) |
| [`audit`](#playbook-doctor-audit-mcp-tui) | — | Crash-lock reconciliation (`reconcile`) and local `audit.jsonl` queries (`list`/`tail` aggregated by default; `inspect <id\|8+prefix>`) |
| [`config`](#init-hosts-creds-config) | — | Initialize `config.yaml` (`init`), inspect import formats (`formats`) and schema (`schema`) offline, and import/sync inventories (`import`) |
| [`mcp`](#playbook-doctor-audit-mcp-tui) | — | Start the built-in sandboxed MCP server (`stdio` or Streamable HTTP; 7 tools total, 6 headless core tools enabled by default, `gui` opt-in) |
| [`tui`](#playbook-doctor-audit-mcp-tui) | — | Launch the real-time interactive terminal workbench (CRUD, metrics, file/Docker logs, Vault unlock, live `L` language toggle) |
| [`upgrade`](#upgrade) | `self-update` | Check for updates or safely self-upgrade script-installed binaries (refuses overwrite on package-manager installs and prints the upgrade command; no engine init, never exposed via MCP) |
| `version` | `-V`, `--version` | Print version, commit, build time, and Go toolchain info (no disk I/O) |
| `help` | `-h`, `--help` | Show root or detailed command/subcommand/topic help (e.g. `xops help policy`, `xops help sftp patch`) |

## Quick Command Syntax Reference

### `ssh`, `tunnel`, `mux`

```text
xops ssh [flags] [user@]host [local-flags] [--] [command [args...]]
  -p|--port <port>  -l|--user <user>  -i|--identity|--identity-file <key> (repeatable)
  -J|--jump|--proxy-jump <jumps>  -o|--option <K=V> (repeatable)  -c|--cipher <ciphers>  -4|--ipv4 / -6|--ipv6
  -A / -a  -X / -Y / -x  -g  -n  -e <char|none>  -s  -W <host:port>
  -L/-R/-D/-w <spec> (repeatable)  --tun-mode point_to_point|ethernet
  -M (-MM)  -S|--control-path|--socket <ctl_path>  -O check|forward|cancel|exit|stop|proxy|conninfo|channels
  -N  -f  -G (print resolved 56 options)  -v|--verbose (-vv/-vvv)  -q|--quiet  -t (-tt)  -T
  --priv | --sudo | --su | --doas | --privilege none|sudo|su|doas|auto
  --privilege-user <user>  --privilege-non-interactive  --privilege-prompt-pattern <regex>
  --privilege-timeout <dur>  --password-ref <s/i>  --prompt-password
  --remember [--alias <name>] | --no-remember  --policy <p>  --dns-server <spec,...>  --lang <zh|en>  --color <auto|always|never>  --json

xops tunnel [ssh-flags] [start] [ssh-flags] (-L|-R|-D|-w <spec>)... <target>
xops tunnel [ssh-flags] local|remote|dynamic|tun [ssh-flags] <target> <spec>
  # Supports OpenSSH/diagnostic long aliases and --remember [--alias <name>] / --no-remember

xops mux start|check|status|info|conninfo|channels|forward|cancel|exit|stop|proxy|daemon [ssh-flags] [-S|--control-path|--socket <socket>] [-f|--daemon] [-L/-R/-D/-w ...] <target>
  # mux start <target> runs in foreground (systemd/containers); mux start -f / --daemon detaches to background; daemon is the internal headless foreground entrypoint
  # Socket path limits: 107 bytes on Linux/Windows, 103 bytes on macOS/FreeBSD
```

### `exec`

```text
xops exec [flags] <target> [local-flags] [--] <command [args...]>
xops exec [flags] --shell <file|-> <target> [local-flags] [-- <args...>]
xops exec [flags] (--all | --nodes <id,...> | --tags <tag,...> | --target <t>...) [--] <command [args...]>
xops exec [flags] --shell <file|-> (--all | --nodes <id,...> | --tags <tag,...> | --target <t>...) [-- <args...>]
  SSH:       -S|--control-path|--socket <ctl_path>  -p|--port <port>  -l|--user <user>
             -i|--identity|--identity-file <key>  -J|--jump|--proxy-jump <jumps>
             -c|--cipher  -4|--ipv4 / -6|--ipv6  -o|--option <K=V>  -v|--verbose / -q|--quiet  -t/-tt/-T
  Batch:     --all  --nodes <id,...>  --tags <tag,...>  --target|--targets <t>  --exclude-nodes  --exclude-tags
             --concurrency <n>  --fail-fast  --stream  --out-dir <dir>
  Script:    --shell <file|-> (before or after <target>, <= 1 MiB; pass script args after '-- <args...>';
             --shell <file> does not forward host stdin; --symlink-policy reject|follow_operator_source applies to local --shell <file> only;
             omitting positional command and '--' with piped stdin auto-enters zero-arg stdin script mode)
  Plan:      --timeout <dur>  --max-output-bytes <n>  --workdir <remote_path>  --env <K=V>
             --encoding auto|utf8|raw (default auto)
             --dialect posix|fish|csh|powershell|cmd|raw
             --interpreter server|sh|bash|zsh|fish|csh|tcsh|powershell|pwsh|cmd
             --login disabled|login|inherit
  Escalate:  --priv | --sudo | --su | --doas | --privilege none|sudo|su|doas|auto
             --privilege-non-interactive  --privilege-prompt-pattern <regex>
             --privilege-user <user>  --privilege-timeout <dur> (single-target only)  --password-ref <s/i>  --prompt-password
  Remember:  --remember [--alias <name>] | --no-remember (single positional target only; rejected in batch/--target)
```

### `scp` and `sftp`

```text
xops scp [flags] <local_src> [user@]host:<remote_dest>
xops scp [flags] [user@]host:<remote_src> <local_dest>
xops scp [flags] (--all | --nodes <id,...> | --tags <tag,...> | --target <t>...) <local_src> <remote_dest>
xops scp [flags] [user@]host1:<src_path> [user@]host2:<dst_path>
  -P|--port <port>  -p|--preserve  -r|--recursive  -l|--user  -i|--identity|--identity-file
  -J|--jump|--proxy-jump  -c|--cipher  -4|--ipv4 / -6|--ipv6  -v|--verbose / -q|--quiet  -o|--option
  --all  --nodes <id,...>  --tags <t,...>  --target <t>  --exclude-nodes  --exclude-tags  --fail-fast (-I/--ifile permanently unsupported)
  -f|--force  -n|--no-clobber  --resume  --no-progress  --expand-into-dir[=bool]
  --symlink-policy reject|skip|follow|contained_relative|follow_operator_source
    # Default reject; single upload: reject|skip|follow_operator_source (recursive: reject|skip); download: reject|skip|follow|contained_relative; relay: reject only
  --local-root <dir>  --perm <octal>  --chunk-size <bytes>  --concurrency <n>
  --max-files <n>  --max-bytes <n>  --expected-digest <sha256>
  --priv | --sudo | --doas | --privilege <mode>  --privilege-user <user>  --privilege-non-interactive
  --password-ref <s/i>  --prompt-password  --sftp-server <remote_abs_path>
  --src-privilege <mode>  --dst-privilege <mode>  --remember [--alias <name>] | --no-remember
    # Non-PTY SFTP rejects --su; --doas requires --privilege-non-interactive; remote parent dir must already exist

xops sftp [ssh-flags] [--dir <remote_dir>] [-f|--force | -n|--no-clobber] [-r|--recursive]
          [--preserve] [--resume] [--symlink-policy <mode>] [--concurrency <n>] [--chunk-size <bytes>]
          [--no-history] [--no-progress]
          [--priv|--sudo|--doas|--privilege <mode>] [--privilege-user <user>] [--privilege-non-interactive]
          [--password-ref <s/i>|--prompt-password] [--sftp-server <path>]
          [--remember [--alias <name>] | --no-remember] <target>[:<remote_dir>]
xops sftp [ssh-flags] ls|stat|read|cat|get|put|write|patch|mkdir|mv|rename|rm|rmdir|chmod|realpath|readlink|recover [flags] ...
  # Port accepts -P/-p/--port (preserve uses --preserve); interactive shell rejects --json; --su unsupported, --doas requires --privilege-non-interactive
  # Single-shot subcommands also accept -f|--force / -n|--no-clobber / --follow-symlinks / --max-bytes / --file / --symlink-policy / --perm / --create-parents / --old / --new / --all / --local-root / --max-files / --expected-digest / --prune
```

### `init`, `hosts`, `creds`, `config`

```text
xops init        [--store auto|os_keychain|offline] [--unlock passphrase|key_file] [--key-file <path>] [--force] [--json]
xops config init [--store auto|os_keychain|offline] [--unlock passphrase|key_file] [--key-file <path>] [--force] [--json]
  # Initialize config.yaml and the default vault (interactive risk prompt on offline fallback; --json/non-TTY requires --unlock key_file; --force never destroys existing vault.meta.json)

xops hosts list|ls [--wide] [--kind nodes|hosts|identities|profiles|all] [--tag <tag>]
xops hosts get|show [--kind node|host|identity|profile] <id|alias>
xops hosts add [--id <id> | --name <id>] [--user <name>] [--auth-kind agent|password|private_key] [--key-path <p>...] [--cert-path <p>...]
               [--password-ref <s/i> | --prompt-only | [--enroll] [--store <store>]] [--passphrase-ref <s/i> --key-fingerprint <fp>] [--agent-spec <spec>]
               [--profile <id>...] [--profiles <id,...>] [--identity <id>] [--tag <t>...] [--alias <a>...] [--desc <d>] [--verify] [--expected-revision <rev>]
               [<name>] [user@]host[:port]
xops hosts resolve [ssh-flags] [--no-dns | --resolve-dns] <target>
xops hosts probe [ssh-flags] (<target>... | --all | --nodes <id,...> | --tags <t,...>) [--exclude-nodes <id,...>] [--exclude-tags <t,...>] [--privilege] [--save] [--concurrency N] [--timeout <dur>]
xops hosts validate-dag
xops hosts check-secret-refs (--ref <store/item> | --store <store_id>)
xops hosts default-identity (<identity_id> | --clear) [--expected-revision <rev>]

# Orthogonal resource groups (plural aliases: node|nodes, host|hosts, identity|identities, profile|profiles; add accepts positional [<id>] or --id; update performs partial updates)
xops hosts node list|ls [--wide] [--tag <tag>]
xops hosts node get|show <id|alias>
xops hosts node add|create [<id>] [--id <id>] (--host <h> | --address <host:port> [--user <u>] [--auth-kind <k>] [--password-ref <s/i> | --prompt-only | [--enroll] [--store <store>]] ...) [--identity <i>] [--profile <id>...] [--profiles <id,...>] [--verify] ...
xops hosts node update [<id|alias>] [--id <id>] [--new-id <id> | --sync-id] [--keep-alias] [--cascade-refs] [--host <h>] [--identity <i>] [--profile <id>...] [--profiles <id,...>] [--address <host:port> [--password-ref <s/i> | --prompt-only | [--enroll] [--store <store>]] ...]
                       [--alias <a>...] [--tag <t>] [--jump <hops>] [--proxy-command <cmd>]
                       [--dialect <d>] [--interpreter <i>] [--login <m>]
                       [--privilege none|sudo|su|doas|auto] [--privilege-non-interactive] [--privilege-prompt-pattern <regex>] [--priv-password-ref <s/i>] [--gc-old-secrets]
xops hosts node rename [--keep-alias] [--cascade-refs=true|false] [--strict-policy-drift] [--expected-revision <rev>] <old-id|alias> <new-id>
xops hosts node delete|rm [--delete-unused-secrets] [--require-unreferenced] [--expected-revision <rev>] <id|alias>

xops hosts host list|ls [--wide] [--tag <tag>]
xops hosts host get|show <id|alias>
xops hosts host add|create [<id>] [--id <id>] --address <host:port> [--alias <a>...] [--desc <d>] [--tag <t>] [--expected-revision <rev>]
xops hosts host update [<id|alias>] [--id <id>] [--address <host:port>] [--alias <a>...] [--sync-node-ids] [--desc <d>] [--tag <t>] [--expected-revision <rev>]
xops hosts host delete|rm [--expected-revision <rev>] <id|alias>

xops hosts identity list|ls [--wide] [--tag <tag>]
xops hosts identity get|show <id>
xops hosts identity add|create [<id>] [--id <id>] --user <u> [--auth-kind agent|password|private_key] [--password-ref <s/i> | --prompt-only | [--enroll] [--store <store>]] [auth-flags]   # --auth-kind defaults to agent
xops hosts identity update [<id>] [--id <id>] [--user <u>] [--auth-kind agent|password|private_key] [--password-ref <s/i> | --prompt-only | [--enroll] [--store <store>]] [auth-flags] [--sync-node-ids] [--gc-old-secrets]
xops hosts identity delete|rm [--delete-unused-secrets] [--require-unreferenced] [--expected-revision <rev>] <id>

xops hosts profile list|ls [--wide] [--tag <tag>]
xops hosts profile get|show <id>
xops hosts profile add|create [<id>] [--id <id>] [--identity <id>] [--jump <hops>] [--proxy-command <cmd>]
                              [--dialect <d>] [--interpreter <i>] [--login <m>]
                              [--privilege none|sudo|su|doas|auto] [--privilege-non-interactive] [--privilege-prompt-pattern <regex>] [--priv-password-ref <s/i>]
                              [--tag <t>...] [--desc <d>] [--expected-revision <rev>]
xops hosts profile update [<id>] [--id <id>] [--identity <id>] [--jump <hops>] [--proxy-command <cmd>]
                          [--dialect <d>] [--interpreter <i>] [--login <m>]
                          [--privilege none|sudo|su|doas|auto] [--privilege-non-interactive] [--privilege-prompt-pattern <regex>] [--priv-password-ref <s/i>]
                          [--tag <t>...] [--desc <d>] [--gc-old-secrets] [--expected-revision <rev>]
xops hosts profile delete|rm [--delete-unused-secrets] [--require-unreferenced] [--expected-revision <rev>] <id>
xops hosts profile attach <id> (--tag <t,...> | --nodes <n,...>) [--clear-identity] [--dry-run] [--expected-revision <rev>]
xops hosts profile detach <id> (--tag <t,...> | --nodes <n,...>) [--dry-run] [--expected-revision <rev>]

xops creds status|init|unlock|lock [--store <store>]
  # First-time setup uses 'xops init'; creds init is for extra custom offline stores; CLI passphrase unlock/lock uses/evicts the local same-user unlock agent (run/va.sock)
xops creds doctor [--skip-probe]
xops creds refs <store>/<item>
xops creds delete|rm <store>/<item>
xops creds gc <store>/<item> [...]
xops creds enroll-key --id <id> --user <u> --key-path <path> [--store <store>] [--cert-path <p>] [--fingerprint <fp>] [--replace]
xops creds enroll-password (--id <id> | --node <id|alias>) [--user <u>] [--store <store> | --ref <store>/<item>] [--replace] [--desc <d>] [--tag <tags>] [--expected-revision <rev>]
xops creds enroll-totp (<identity> | --id <id> | --identity-id <id>) [--store <store> | --ref <store>/<item>] [--issuer <s>] [--account <s>] [--algorithm SHA1|SHA256|SHA512] [--digits N] [--period N] [--replace] [--expected-revision <rev>] [--gc-old-secrets]
xops creds enroll-challenge (<identity> | --id <id> | --identity-id <id>) --rule-kind secret_ref|command|login_password|totp --pattern <regex> [--instruction-pattern <regex>] [--name <n>] [--secret-ref <s/i>] [--command <path>] [--arg <a>...] [--timeout <dur>] [--replace] [--expected-revision <rev>] [--gc-old-secrets]
  # --rule-kind secret_ref requires --name and --secret-ref
xops creds set-node-privilege --node <node_id> [--store <store> | --ref <store>/<item>] [--expected-revision <rev>]
xops creds rotate <old_store>/<item> (--store <store> | --new-ref <store>/<item>) [--expected-revision <rev>]
xops creds migrate --from <src> --to <dst> [--delete-source] [--set-default] [--dry-run] [--expected-revision <rev>] [--json]
xops creds inspect [--store <store>]
xops creds rewrap [--store <store>] [--mode passphrase|key_file] [--key-file <path>] [--kdf-time N --kdf-memory KiB --kdf-threads N]
xops creds reencrypt [--store <store>] [--dry-run] [--expected-generation N]
xops creds clone --dest <dir> [--store <store>] [--overwrite]
xops creds restore --src <dir> [--store <store>] [--force]
xops creds prune [--store <store>] [--dry-run]

xops config init [--store auto|os_keychain|offline] [--unlock passphrase|key_file] [--key-file <path>] [--force] [--json]
xops config formats [--json]   # Offline; does not require config.yaml
xops config schema [--format csv|xlsx|openssh] [--json]   # Offline; does not require config.yaml
xops config import [<file>] [--format openssh|csv|xlsx] [--file <path> | --stdin] [--sheet <name|index>]
                   [--profile <id,...>] [--identity <id>] [--auth-kind agent|password_prompt|private_key] [--default-user <u>]
                   [--ignore-unknown-columns] [--column-map <src=dst>] [--enroll-passwords [--store <store>]]
                   [--follow-includes] [--sync] [--prune] [--sync-source <key>] [--plan] [--dry-run] [--expected-revision <rev>] [--source-name <name>] [--symlink-policy <policy>]
```

### `playbook`, `doctor`, `audit`, `mcp`, `tui`

```text
xops playbook init [<file>|-] [--json]
xops playbook schema [--json]
xops playbook validate (<file> | --file <file> | --stdin) [--json]
xops playbook run [flags] (<file> | --file <file> | --stdin)
  -p|--port  -l|--user  -i|--identity|--identity-file  -J|--jump|--proxy-jump  -c|--cipher  -4|--ipv4 / -6|--ipv6  -o|--option
  --target <spec,...>  --concurrency <n>  --timeout <dur>  --var <K=V>  --local-root <dir>
  --symlink-policy <p>  --dialect <d>  --interpreter <i>  --login <m>
  --priv | --sudo | --su | --doas | --privilege none|sudo|su|doas|auto
  --privilege-non-interactive  --privilege-prompt-pattern <regex>
  --privilege-user <user>  --password-ref <s/i>  --prompt-password

xops doctor [--scope all|inventory|vault] [--check-vault] [--check-keys] [--skip-vault-probe]
            [--fix [--dry-run] [-y|--yes] [--store <store>] [--class permissions|audit_reconcile|vault_prune|key_fingerprint|orphan_prune] [--expected-revision <rev>]] [--json]

xops audit reconcile [--json]
xops audit list|tail [--limit N] [--all-phases] [--phase denied|authorized|finalized] [--outcome ...] [--node <id>] [--op-id <id>] [--trace-id <id>] [--search <text>] [--json]
xops audit inspect <operation_id|prefix> [--json]

xops mcp [serve] [--transport stdio|http] [--listen <addr>] [--public-url <url>]
                 [--tools <list>]
                 [--token-ref <store/item> | --token-file <path> | --token-env <var>]
                 [--unlock-vault] [--unlock-store <store>...]
                 [--unlock-passphrase-stdin | --unlock-passphrase-env <var>]
                 [--transfer-root <dir>] [--artifact-root <dir>]
                 [--allow-non-loopback] [--allowed-origin <o>] [--allowed-host <h>]
                 [--header-timeout <dur>] [--shutdown-timeout <dur>]
                 [--max-sessions <n>] [--max-tracked-handles <n>] [--max-auth-concurrency <n>]
                 [--max-message-bytes <n>] [--http-chunk-size <n>]
                 [--prune-superseded-journals] [--fail-on-corrupt-journal]
  # --tools defaults to core (6 headless core tools, gui off); accepts core|all|comma-separated tool names

xops tui [--node <id>] [--refresh <duration>] [--no-alt-screen] [--policy <profile>] [--dns-server <spec,...>] [--lang <en|zh>] [--color <auto|always|never>]
```

### `upgrade`

```text
xops upgrade [--check] [--version <tag>] [--repo <owner/repo>] [--force]
             [--lang <en|zh>] [--color <auto|always|never>] [--json] [-h|--help]
xops self-update ...   # Alias for upgrade; accepts only --lang/--color/--json/-h/--help; no engine init or config.yaml required
```

- **Flags**:
  - `--check`: Read-only update check across all install channels (including package-manager installs); never downloads or modifies binaries, exits `0`.
  - `--version <tag>`: Upgrade, downgrade, or pin to a specific release tag (e.g. `v0.17.0` or `0.17.0`, including prereleases; invalid tag syntax exits `2`).
  - `--repo <owner/repo>`: Override the release repository (defaults to `repo` in `~/.xops/install-receipt.json` or `wentf9/xops-cli`; invalid repository syntax exits `2`).
  - `--force`: Re-install even when already at the target version, allow upgrading a `dev` / `git describe` (e.g. `v0.17.0-4-g81f2dcb9`) / `-dirty` development build without `--version`, or confirm replacement of an unmanaged `unknown`-channel binary; **still strictly refuses package-manager-managed binaries**.
- **Channel Guardrail & Atomic Replacement**:
  - In-place replacement upgrades the main `xops` binary only and applies by default to script installations (determined from `~/.xops/install-receipt.json`, the resolved physical executable path, and `/usr/share/xops/install-channel`; an unmanaged `unknown`-channel binary requires explicit `--force` confirmation).
  - When **Homebrew, Scoop, Chocolatey, APT, RPM, APK, Winget, Nix, or FreeBSD `pkg`** is detected, non-`--check` upgrades refuse to overwrite (exit code `1`) and print the package-manager upgrade command.
  - Requests enforce HTTPS (TLS >= 1.2, stripping `Authorization` on cross-host redirects; supports `GITHUB_TOKEN`/`GH_TOKEN`) with mandatory SHA-256 and single-entry archive verification.
  - The archive is staged in the same directory, pre-checked with `<staged> version --json`, guarded by a non-blocking lock (`~/.xops/run/upgrade.lock`), and swapped atomically (atomic `rename` on Unix; rename-aside `.xops.exe.<rand>.old` with automatic rollback on Windows).
  - Normal commands never check the network; `upgrade` is never exposed over MCP.
- **Canonical English `--json` Output Fields**:

| Field | Type | Description |
| --- | --- | --- |
| `action` | `string` | Outcome action: `check` \| `up_to_date` \| `upgraded` \| `managed_externally` |
| `channel` | `string` | Detected install channel: `script` \| `homebrew` \| `scoop` \| `chocolatey` \| `apt` \| `rpm` \| `apk` \| `winget` \| `nix` \| `pkg` \| `unknown` |
| `current_version` | `string` | Version of the running `xops` binary |
| `target_version` | `string` | Resolved target release tag |
| `update_available` | `bool` | Whether a newer release is available |
| `repo` | `string` | GitHub `owner/repo` queried |
| `binary_path` | `string` | Resolved physical path of the `xops` binary |
| `asset_name` | `string` | Matched release archive asset name |
| `sha256` | `string` | Verified SHA-256 hex digest of the downloaded archive |
| `release_url` | `string` | GitHub Release HTML URL |
| `package_manager_command` | `string` | Package-manager upgrade command (present when externally managed; omitted otherwise) |

### Standalone Migration Binary (`xops-migrate`)

To upgrade from the previous configuration format (`v0.12.0` – `v0.16.0` `xops_config.yaml` with `schema_version: 2`) to the `v0.17.0+` `version: 2` format (`~/.xops/config.yaml`), download the standalone **`xops-migrate`** binary from [GitHub Releases](https://github.com/wentf9/xops-cli/releases) (or build via `make build-migrate`; subcommands: `plan`, `apply`, `playbook`, `version`, `help`; scheduled for removal after two releases in `v0.19.0`). Earlier `< v0.12.0` configs must upgrade to the `v0.12.0` – `v0.16.0` format first. See [Upgrading from ≤ v0.16.0](../guide/migration) for full flags, version history, and guarantees.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Command succeeded |
| `1` | General runtime failure, missing config (`not_configured`), unhealthy doctor report, inventory/vault error, cleanup failure, externally managed non-`--check` `upgrade`, or batch `exec` when any node failed/`not_started`/`unknown` |
| `2` | Invalid subcommand, flag, or argument syntax (including invalid `upgrade --version` / `--repo` syntax) |
| `1..254` | Propagated remote non-zero exit code on single-target `ssh` / `exec` |
| `128 + N` | Remote process terminated by POSIX signal (e.g. `137` = `SIGKILL`, `143` = `SIGTERM`) or user `Ctrl-C` cancel in human text mode (`130` = `SIGINT`; graceful `0` for `tunnel` / `mux start`) |
| `255` | SSH dial/auth failure, host-key rejection, policy/approval denial, `not_started`, `unknown`, or post-audit failure |

## Canonical `--json` Error Envelope

When `--json` is enabled and a command fails, `stdout` always receives a deterministic single-line JSON envelope:

```json
{
  "approval_context": {
    "capability": "execute",
    "reason": "operation risk meets or exceeds approval threshold",
    "risk": "moderate"
  },
  "error": "detailed sanitized message",
  "error_code": "approval_required",
  "exit_code": 255,
  "ok": false,
  "operation_id": "0123456789abcdef0123456789abcdef",
  "trace_id": "fedcba9876543210fedcba9876543210"
}
```

> `operation_id` and `trace_id` are unprefixed 32-character lowercase hex strings emitted whenever a call enters the gated audit chain (usable directly with `xops audit inspect <operation_id>`); pre-gate usage errors omit them. Policy approval blocks (`error_code: "approval_required"`) include `approval_context`. Never blindly retry results containing `"outcome_kind": "unknown"` and `"do_not_retry": true` (see `xops help policy`).

Standard `error_code` values: `usage_error`, `not_configured`, `engine_halted`, `approval_required`, `approval_canceled`, `approval_expired`, `approval_rejected`, `authorization_denied`, `scope_escalated`, `not_found`, `already_exists`, `revision_conflict`, `still_referenced` (with optional `reference_conflict`), `import_conflict`, `uncertain_durability`, `outcome_unknown`, `vault_unavailable`, `vault_locked`, `secret_not_found`, `auth_failed`, `host_key_unknown`, `host_key_mismatch`, `host_key_revoked`, `dial_failed`, `remote_anchor_mismatch`, `patch_conflict`, `digest_mismatch`, `symlink_rejected`, `limit_exceeded`, `unsupported`, `canceled`, `timeout`.

> **Localization & Machine Contract Boundary**: Regardless of `--lang` or `XOPS_LANG`, all `--json` field names, `error_code` constants, enum values, `xops doctor --json` (`inventory.findings[].message`, `vault.findings[].message`, `vault_note`), `xops creds doctor --json` (`findings[].message`), and `xops config import --json` (`report.warnings[].message`) stay canonical English. Only human-facing `error` and `diagnostic` messages localize.

## Environment Variables

| Variable | Purpose |
| --- | --- |
| `XOPS_HOME` | Override default `~/.xops` state directory (`config.yaml`, `vault/`, `audit.jsonl`, `run/`, `journals/`, `install-receipt.json`) |
| `XOPS_DNS_SERVERS` | Override custom DNS servers (comma-separated; lower precedence than `--dns-server`, higher than `config.yaml` `dns:`) |
| `XOPS_LANG` | Override default display language (`en` \| `zh`; never persisted); lower precedence than `--lang`, higher than POSIX locale env vars |
| `LC_ALL` / `LC_MESSAGES` / `LANG` | POSIX locale detection chain (evaluated in order; GNU `LANGUAGE` is ignored); `LC_ALL=C` / `POSIX` (including `.UTF-8` suffixes) explicitly resolves to `en` and blocks `LANG` |
| `XOPS_COLOR` | Override default ANSI color mode (`auto` \| `always` \| `never`; never persisted, mirrors `XOPS_LANG`); lower precedence than `--color` (explicit `--color=auto` overrides `XOPS_COLOR`), higher than `NO_COLOR`/`FORCE_COLOR`; invalid values fall back to `auto` |
| `NO_COLOR` | Follows [`no-color.org`](https://no-color.org/): disables color output whenever set to any non-empty value (takes precedence over `FORCE_COLOR`/`CLICOLOR_FORCE`; overridable by explicit `--color=always` or `XOPS_COLOR=always`) |
| `FORCE_COLOR` | Force color in non-TTY / CI environments (`0`=do not force, `1`=ANSI 16, `2`=256-color, `3`=TrueColor, other non-empty values force at least ANSI 16; constrained by `--json`, `--color=never`, `XOPS_COLOR=never`, `NO_COLOR`, and `TERM=dumb`) |
| `CLICOLOR` / `CLICOLOR_FORCE` | `CLICOLOR=0` disables color (unless an active `CLICOLOR_FORCE` is set); non-empty, non-`"0"` `CLICOLOR_FORCE` forces color (below `NO_COLOR` and `--color=never`) |
| `TERM` | `TERM=dumb` (case-insensitive) disables ANSI color and animated overwrite progress bars; values containing `256color`/`truecolor`/`24bit`/`direct` inform auto-detected color tiers |
| `COLORTERM` / `WT_SESSION` / `TERM_PROGRAM` | Terminal TrueColor capability hints (e.g. `COLORTERM=truecolor`\|`24bit`, Windows Terminal `WT_SESSION`, or `iTerm.app`/`WezTerm`/`ghostty`/`vscode`), used for auto-detection and TUI downsampling |
| `HOME` / `USERPROFILE` | User home directory (determines default `~/.xops` and `~/` expansion) |
| `SSH_AUTH_SOCK` | Unix `ssh-agent` socket path (Windows automatically uses ACL-verified `\\.\pipe\openssh-ssh-agent`) |
| `DISPLAY` / `XAUTHORITY` | Local X11 display address (Unix / Linux abstract / macOS XQuartz launchd / TCP) and optional `.Xauthority` path used by `xops ssh -X/-Y` X11 forwarding |
| `DBUS_SESSION_BUS_ADDRESS` | D-Bus session bus address for Linux `os_keychain` (Secret Service) |
| `GITHUB_TOKEN` / `GH_TOKEN` | Optional GitHub API token for `xops upgrade` and installer scripts (higher rate limits or private release repos; stripped on cross-host redirects) |

> **Locale Detection Precedence**: `--lang > XOPS_LANG > LC_ALL > LC_MESSAGES > LANG > OS Locale (Windows) > en` (unrecognized non-empty env/OS tags safely fall back to `en` and stop fallthrough; all `zh*` variants normalize to Simplified Chinese `zh`).

> **Unified Color Resolution (6-Level Precedence & Stream Purity)**:
> - **6-Level Deterministic Precedence**: `--json` / `xops mcp` / OpenSSH `-G`/`-O` (hard zero-ANSI, highest) > `--color` > `XOPS_COLOR` > `NO_COLOR` / `TERM=dumb` / `CLICOLOR=0` (without `CLICOLOR_FORCE`) > `FORCE_COLOR` / `CLICOLOR_FORCE` > per-stream independent TTY & Windows ConHost VT (`ENABLE_VIRTUAL_TERMINAL_PROCESSING | ENABLE_PROCESSED_OUTPUT`) auto-detection (non-TTY or legacy consoles without VT fail closed to plain text).
> - **Independent `stdout` / `stderr` Adjudication**: Each stream resolves its color profile independently (e.g. `xops hosts list > out.txt` emits ANSI-free plain text on `stdout` while keeping `stderr` diagnostics highlighted when attached to a TTY, and vice versa).
> - **Remote Byte Stream & Data Purity**: Remote command `stdout`/`stderr`, `xops sftp cat` file content, `xops playbook init` YAML written to `stdout`, and `SSH_ASKPASS` prompts are never altered or wrapped with ANSI sequences.
