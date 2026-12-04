# Installation and Quick Start

XOps v2 is a single-binary, zero-remote-dependency SSH/SFTP operations and guardrailed AI automation platform for Linux, macOS, and Windows (amd64 / arm64), built with pure Go 1.27+ (`CGO_ENABLED=0`).

## 1. Install

### Option A: Installer Scripts

**Linux / macOS**:

```bash
curl -fsSL https://raw.githubusercontent.com/wentf9/xops-cli/master/install.sh | bash
```

**Windows (PowerShell 5.1+, no administrator privileges required)**:

```powershell
irm https://raw.githubusercontent.com/wentf9/xops-cli/master/install.ps1 | iex
```

Prebuilt release archives are also available on [GitHub Releases](https://github.com/wentf9/xops-cli/releases).

### Option B: Build from Source

Requires **Go 1.27+** (the repository uses a Go Multi-Module Workspace with entry points at `./cmd/xops` and `./cmd/xops-migrate`):

```bash
git clone https://github.com/wentf9/xops-cli.git
cd xops-cli
make build
```

`make build` compiles both binaries for the current OS into `bin/xops` and `bin/xops-migrate` (`bin/xops.exe` and `bin/xops-migrate.exe` on Windows; build individually with `make build-cli` or `make build-migrate`). For cross-platform builds, use `make linux`, `make linux-arm64`, `make darwin`, `make windows`, `make windows-arm64`, `make freebsd`, or `make release`—all cross-compiled dual binaries and `checksums.txt` are isolated under `dist/` (for legacy upgrades, see [Migrating from v1 to v2](./migration)).

### Verify Installation

```bash
xops version
xops version --json
```

> `xops version` (or `-V`/`--version`) renders link-time build metadata only; it **never initializes the core Engine or creates state files**.

## 2. Local State Directory and Configuration

XOps v2 stores private state under `~/.xops/` by default. Override this location with the **`XOPS_HOME`** environment variable:

| Path | Purpose |
| --- | --- |
| `~/.xops/config.yaml` | YAML vNext (`version: 2`) configuration: vault stores, guardrail policy, unified `dns:`, `adhoc_rules`, global `execution:`/`mcp:`/OpenSSH options, and Host/Identity/Profile/Node inventory graph |
| `~/.xops/vault/` | Default offline AEAD vault directory (`vault.meta.json` + `items/<sha256>.enc`) |
| `~/.xops/vault.key` | Optional 32-byte Owner-Only key file used when an `offline_aead` store enables `unlock: key_file` (must sit outside MCP sandboxes) |
| `~/.xops/audit.jsonl` | Synchronous fail-closed JSONL audit log (configurable via `policy.guardrail.audit_log`) |
| `~/.xops/run/<process_id>.lock` | Process-lifetime active operation lock for O(1) startup crash reconciliation |
| `~/.xops/journals/` | Dual-generation CRC32 WAL directory for resumable transfers up to 10 GiB |

When `~/.xops/config.yaml` does not exist yet, read-only commands load an empty inventory graph with zero side effects. Mutating commands create private directories and files with `0700`/`0600` permissions (or a protected Owner-Only DACL on Windows).

> XOps v2 **accepts only `version: 2` YAML**, decodes with strict `KnownFields(true)`, and rejects unknown keys, trailing multi-document YAML, and any plaintext password fields. See [Config Schema v2 Reference](../reference/config).
>
> **Upgrading from v1?** The main `xops` binary never parses legacy `xops_config.yaml`, though read-only `Lstat` coexistence probing emits a migration hint when `config.yaml` is absent and reports `legacy_config_detected` in `xops doctor`. Use the standalone **`xops-migrate`** binary—see [Migrating from v1 to v2](./migration).

## 3. Import Existing Inventory

Import external definitions through the unified `xops config import` command (local parsing only, zero remote connections, with `--plan` conflict/DAG preview and `--dry-run`):

```bash
# List registered FormatImporter implementations (built-in: openssh, csv)
xops config formats

# 1. Preview ~/.ssh/config offline recursive import/sync plan and diagnostics without writing
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync --plan

# 2. Apply the sync once reviewed
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync

# Or import from CSV (strictly rejects plaintext password/passphrase/secret columns)
xops config import --format csv --file ./hosts.csv --plan
xops config import --format csv --file ./hosts.csv
```

Or onboard hosts in one line with `default_identity` + `quick-add`:

```bash
xops hosts create-identity --id id-deploy --user deploy --auth-kind private_key --key-path ~/.ssh/id_ed25519
xops hosts set-default-identity id-deploy
xops hosts quick-add --id web-01 --tag web 192.0.2.10
```

## 4. Initialize the Vault (Optional for Password / Encrypted Key Workflows)

If you authenticate purely via `ssh-agent` or unencrypted keys, you can skip vault initialization. To store login passwords, encrypted key passphrases, or `sudo`/`su`/`doas` privilege secrets:

```bash
# Interactively initialize the offline AEAD vault (Argon2id + XChaCha20-Poly1305)
xops creds init

# Inspect vault status and run full read-only diagnostics
xops creds status
xops doctor
```

See [Credential Routing and Vault](./credentials) and [Offline Encrypted Vault](./offline-store) for full lifecycle details.

## 5. First Connections and Daily Workflows

```bash
# 1. Inspect the resolved connection plan (3-tier resolution & 4-slot 52-option folding)
xops hosts resolve web-01

# 2. Interactive SSH session (standard OpenSSH flags supported)
xops ssh web-01
xops ssh -J bastion -i ~/.ssh/id_ed25519 deploy@192.0.2.10

# 3. Concurrent batch command with live prefixed streaming
xops exec --tags web --concurrency 4 --stream -- uptime

# 4. Transfer files and open the interactive SFTP shell
xops scp ./app.tar.gz web-01:/tmp/app.tar.gz
xops sftp web-01

# 5. Launch the Bubble Tea v2 interactive terminal workbench
xops tui
```

## 6. Global Flags

Almost every command supports these uniform global flags (either before or after the subcommand):

- `--lang <en|zh>`: Explicitly override the display language for this invocation (`en` English or `zh` Simplified Chinese; valid before or after the subcommand, before the remote command or `--`, last-wins; see §7 below).
- `--json[=true|1|yes|false|0|no]`: Emit canonical deterministic JSON/v2 on `stdout` (`Deterministic(true)`), including structured error envelopes on failure.
- `--policy <profile>`: Override the active security policy profile: `direct_operator` (CLI default), `strict` / `strict_operator`, or `strict_agent` (MCP default).
- `--dns-server <spec,...>`: Override custom DNS servers (UDP/TCP/`tls://`/`https://`; overrides `XOPS_DNS_SERVERS` and `config.yaml` `dns:`).
- `-h` / `--help`, `xops help <command>`: Print exact usage help for any command (like `version`, zero Engine initialization and zero disk touch; standalone `-h` cannot be combined in short flag clusters).

> **Uniform Parsing Rules**: `ssh` and `exec` accept known local flags before or after `<target>` (such as `xops ssh web-01 -vvv` or `xops exec web-01 --shell ./check.sh -- arg1`) until the first remote command token or `--`; remote commands support readable OpenSSH long aliases (`--port`, `--user`, `--identity`, `--proxy-jump`, `--option`, `--cipher`, `--ipv4`, `--ipv6`, `--verbose`, `--quiet`, `--control-path`); boolean `--flag=val` accepts only `true/1/yes` or `false/0/no`.

## 7. Language Settings and Localization (`--lang` / `XOPS_LANG`)

XOps v2 embeds pure in-memory **English (`en`)** and **Simplified Chinese (`zh`)** catalogs (`embed.FS`). Language selection is per-process and **never persisted to `~/.xops/config.yaml`** (all `zh*` tags such as `zh_CN`, `zh-Hans`, and `zh-TW` normalize to Simplified Chinese `zh`).

### Locale Detection Precedence

Startup performs zero subprocess calls (no `os/exec`) and zero disk I/O, resolving the active display language from highest to lowest priority:

```text
1. CLI flag --lang <en|zh> (or --lang=<en|zh>)
2. Environment variable XOPS_LANG
3. Environment variable LC_ALL
4. Environment variable LC_MESSAGES
5. Environment variable LANG
6. Platform OS locale (Windows queries kernel32 GetUserDefaultLocaleName; Unix/macOS return empty and rely solely on POSIX env vars)
7. Default fallback: en (English)
```

- **POSIX Override Semantics**: `LC_ALL=C` or `LC_ALL=POSIX` (including codeset/modifier suffixes such as `C.UTF-8`) explicitly resolves to `en` and **blocks** lower-priority `LANG` (for example, `LC_ALL=C LANG=zh_CN.UTF-8` resolves to `en`). The GNU `LANGUAGE` colon-separated list is intentionally ignored.
- **Fail-Closed CLI Flag vs. Safe Env Fallback**: An invalid or missing `--lang` value (such as `--lang fr` or `--lang C`) fails closed immediately with exit code `2` (`usage_error`), zero Engine init, and zero disk touch, rendering the error in the detected environment locale. By contrast, an unrecognized non-empty environment/OS locale tag safely falls back to `en` and stops fallthrough.
- **Command-Aware Scanning & Remote Passthrough**: `--lang` is accepted before or after a subcommand (including multi-level commands like `xops hosts --lang zh list` or `xops hosts list --lang zh`), uses **last-wins** semantics, and stops at `--` (a root-level `--` triggers a second-stage pre-scan over subcommand arguments). For `xops ssh` and `xops exec`, scanning continues recognizing known local flags after the target host (e.g. `xops ssh web-01 -G --json --lang zh`) and stops at the first remote command token or `--`, so remote command arguments such as `xops ssh web-01 mytool --lang=fr` are passed through untouched.

### Examples

```bash
# View localized help or version metadata (pure in-memory, zero Engine init or ~/.xops/ creation)
xops --lang zh --help
xops help ssh --lang zh
xops version --lang zh

# Enable Simplified Chinese for the current shell session
export XOPS_LANG=zh
xops hosts list
xops doctor

# Override back to English per command, or enforce POSIX LC_ALL=C
xops --lang en doctor
LC_ALL=C LANG=zh_CN.UTF-8 xops version

# Remote --lang flags pass through untouched without triggering XOps usage errors
xops ssh web-01 mytool --lang=fr
xops exec --lang zh web-01 -- echo --lang=fr
```

### Canonical English Machine Contracts

To guarantee stable parsing for scripts, CI pipelines, and AI agents, the following machine-facing outputs remain **invariant canonical English** regardless of `--lang` or `XOPS_LANG`:

- **CLI `--json` Output**: All JSON keys, enum values, `exit_code`, `do_not_retry`, and `error_code` constants remain canonical English. Only human-facing `error` and `diagnostic` strings localize to the active language, while `doctor --json` (diagnostic findings & `vault_note`), `config import --json` (import report & warnings), and `approval_challenge.reason` always stay canonical English.
- **MCP Server**: All 7 MCP tool names, descriptions, JSON Schemas, JSON-RPC error payloads, approval challenge envelopes, and `OutcomeUnknown` warnings stay canonical English.
- **Audit Log & OpenSSH Control Receipts**: `~/.xops/audit.jsonl` and OpenSSH `-O` / `xops mux` control text responses stay canonical English.
- **TUI Live Switching**: Inside `xops tui`, press uppercase **`L`** at any time to toggle between English and Simplified Chinese live (see [Terminal Workbench (TUI)](./tui)).

## Next Steps

- [Migrating from v1 to v2](./migration) — Upgrade legacy `xops_config.yaml`, offline vaults, OS keychains, and playbooks with standalone `xops-migrate`.
- [Hosts, Profiles, and Offline Sync](./hosts) — Learn the Host/Identity/Profile/Node graph model, Tarjan jump-DAG validation, offline `--follow-includes --sync`, and 4-slot 52-option OpenSSH precedence.
- [SSH, Tunnels, and Multiplexing](./ssh) — Configure ProxyJump, port/SOCKS5/TUN tunnels, and ControlMaster daemons.
- [Playbooks v2, Guardrails, and Audit](./automation) — Run declarative Playbook v2 deployments with audit logging.
- [MCP Server and HTTP Streaming](./mcp-http) or [Agent Skill Overview](./agent-skill) — Integrate XOps with AI assistants.
