# Installation and Quick Start

XOps is a pure-Go (Go 1.27+, zero CGO), single-binary SSH/SFTP operations CLI and sandboxed MCP server. It requires no remote agent and runs natively on Linux, macOS, Windows, and FreeBSD (`amd64` / `arm64`).

## 1. Quick Start

### Step 1: Install `xops`

```bash
# macOS / Linux (Homebrew)
brew install wentf9/tap/xops

# Linux / macOS / FreeBSD (installer script with SHA-256 verification; defaults to ~/.local/bin)
curl -fsSL https://raw.githubusercontent.com/wentf9/xops-cli/master/install.sh | bash
```

```powershell
# Windows (PowerShell 5.1+, no admin privileges required; defaults to %LOCALAPPDATA%\Programs\xops)
irm https://raw.githubusercontent.com/wentf9/xops-cli/master/install.ps1 | iex
```

### Step 2: Initialize and Connect

Before first use, run `xops init` to create `~/.xops/config.yaml` and your default credential store. Desktop environments prefer the OS keychain (`os_keychain`), while headless environments fall back to the offline AEAD vault (`offline`). Until initialized, operational commands fail closed with `not_configured`:

```bash
# Initialize local config and default vault, then connect over SSH
xops init && xops ssh user@host
```

## 2. More Installation Options, Verification, and Self-Upgrade

### Additional Package Managers

Every official system package installs only the main **`xops`** binary and leaves upgrades to your package manager:

<details>
<summary>Windows (Scoop), Debian & Ubuntu (APT), Fedora & RHEL (DNF), and Alpine (APK)</summary>

**Windows (Scoop)**:

```powershell
scoop bucket add wentf9 https://github.com/wentf9/scoop-bucket
scoop install xops
```

**Debian / Ubuntu (APT, hosted at `https://wentf9.github.io/xops-packages/`)**:

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://wentf9.github.io/xops-packages/gpg.key | sudo gpg --yes --dearmor -o /etc/apt/keyrings/xops-archive-keyring.gpg
sudo chmod 0644 /etc/apt/keyrings/xops-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/xops-archive-keyring.gpg] https://wentf9.github.io/xops-packages/apt stable main" | sudo tee /etc/apt/sources.list.d/xops.list >/dev/null
sudo apt-get update && sudo apt-get install -y xops
```

**Fedora / RHEL / Rocky / Alma / CentOS (DNF / YUM)**:

```bash
sudo curl -fsSL https://wentf9.github.io/xops-packages/rpm/xops.repo -o /etc/yum.repos.d/xops.repo
sudo dnf install xops
```

**Alpine Linux (APK)**:

```sh
# Run as root, or prefix with doas/sudo as needed
wget -qO /etc/apk/keys/xops-release.rsa.pub https://wentf9.github.io/xops-packages/xops-release.rsa.pub
grep -qxF 'https://wentf9.github.io/xops-packages/apk' /etc/apk/repositories || echo 'https://wentf9.github.io/xops-packages/apk' >> /etc/apk/repositories
apk update && apk add xops
```

| Channel | Platforms | Upgrade Command |
| --- | --- | --- |
| Homebrew | macOS / Linux | `brew upgrade wentf9/tap/xops` |
| Scoop | Windows | `scoop update xops` |
| APT | Debian / Ubuntu (`amd64`/`arm64`) | `sudo apt update && sudo apt upgrade xops` |
| DNF / YUM | Fedora / RHEL / Rocky / Alma / CentOS (`x86_64`/`aarch64`) | `sudo dnf upgrade xops` |
| APK | Alpine Linux (`x86_64`/`aarch64`) | `apk upgrade xops` (as root, or with `doas`/`sudo`) |

</details>

### Installer Script Options and Manual Downloads

The installer scripts install only the SHA-256-verified **`xops`** binary and write an owner-only (`0600`) install receipt at `~/.xops/install-receipt.json` (respecting `XOPS_HOME`) for `xops upgrade`:

```bash
# Linux / macOS / FreeBSD: supports --version <tag>, --install-dir <dir>, --no-path
curl -fsSL https://raw.githubusercontent.com/wentf9/xops-cli/master/install.sh | bash -s -- --version v0.17.0
```

> Minimal FreeBSD installations may not include `bash`, `curl`, or `jq`/`python3` by default. Install them first with `pkg install bash curl jq` (or use `python3` in place of `jq`).

```powershell
# Windows: supports -Version <tag>, -InstallDir <dir>, -NoPath
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/wentf9/xops-cli/master/install.ps1))) -Version v0.17.0
```

> You can also download platform archives for `xops` (`.tar.gz` / `.zip`), Linux native packages (`.deb` / `.rpm` / `.apk`), and `checksums.txt` directly from [GitHub Releases](https://github.com/wentf9/xops-cli/releases).

### Build from Source

Requires **Go 1.27+**:

```bash
git clone https://github.com/wentf9/xops-cli.git
cd xops-cli
make build
```

`make build` compiles the main binary for your current OS into `bin/xops` (`bin/xops.exe` on Windows). For cross-platform builds, use `make linux`, `make linux-arm64`, `make darwin`, `make windows`, `make windows-arm64`, or `make freebsd`. Run `make release` to package all platform archives (`.tar.gz` / `.zip`) and generate `dist/checksums.txt`.

### Verify Installation

```bash
xops version
xops version --json
```

> `xops version` (or standalone `-V`/`--version`) prints build metadata only and **never creates local files or directories**.

### Self-Upgrade (`xops upgrade` / `xops self-update`)

```bash
# Read-only version check on any install channel (makes no binary changes)
xops upgrade --check

# SHA-256-verified, pre-checked atomic in-place upgrade (script installs only)
xops upgrade

# Upgrade, downgrade, or pin to a specific release tag
xops upgrade --version v0.17.0
```

- **Package-manager guardrail**: `xops upgrade` identifies the install channel from `~/.xops/install-receipt.json`, the resolved physical binary path, and `/usr/share/xops/install-channel` (written by Linux packages). If Homebrew, Scoop, APT, RPM, APK, Winget, Nix, or FreeBSD `pkg` manages the binary, non-`--check` upgrades **strictly refuse to overwrite in place** (even with `--force`) and print the corresponding package-manager upgrade command.
- **Verification, pre-check, and atomic rollback**: Downloads require HTTPS (`TLS >= 1.2`) and enforce SHA-256 verification and single-entry archive validation. The staged binary in the target directory is tested with `<staged> version --json` before swapping (atomic `rename` on Unix; rename-aside `.xops.exe.<rand>.old` with automatic rollback on failure on Windows).
- **Network and MCP boundaries**: Normal commands never contact the network for update checks. `xops upgrade` does not touch `config.yaml`, does not initialize the SSH engine, and is never exposed via MCP. See [CLI Command Reference](../reference/#upgrade) for all flags and `--json` fields.

## 3. Config Initialization and Importing Hosts

### Initialize Config and Credential Store (`xops init`)

Run **`xops init`** (top-level shortcut for `xops config init`) first to create `~/.xops/config.yaml` and initialize your default credential store:

```bash
# Auto-detect vault backend (default --store auto): os_keychain on desktops; offline on headless/containers/FreeBSD
xops init

# Explicitly use the offline AEAD vault (interactive TTY compares passphrase vs. key_file trade-offs)
xops init --store offline

# Non-interactive / CI setup (--unlock key_file is required when --json or non-TTY resolves to offline)
xops init --store offline --unlock key_file
xops init --store offline --key-file ~/.xops/vault.key --json
```

- **Missing-config check (`not_configured`)**: Before `~/.xops/config.yaml` exists, only initialization and offline meta commands (`init`, `config init`/`formats`/`schema`, `help`, `version`, `upgrade`, and `--help`) can run. Every operational command (`ssh`, `exec`, `scp`, `sftp`, `tunnel`, `mux`, `hosts`, `creds`, `playbook`, `doctor`, `audit`, `mcp`, `tui`, `config import`) fails closed with exit code `1` (JSON `error_code: "not_configured"`) and directs you to run `xops init`.
- **Offline vault unlock modes**: When falling back to `offline` or passing `--store offline` on an interactive TTY, `xops init` compares the security trade-offs of both unlock modes, then initializes `vault.meta.json` and writes `config.yaml` atomically (no separate `xops creds init` step is required):
  - **`[1] passphrase`**: Derives the KEK with Argon2id so no secret key is stored on disk. Once initialized or unlocked, the DEK stays cached in the local same-UID unlock agent for `unlock_idle_ttl` (default `15m`) across CLI commands; persistent MCP supports startup-only unlock. **Risk**: losing the master passphrase permanently prevents recovering stored secrets.
  - **`[2] key_file`**: Generates a 32-byte owner-only (`0600` on Unix / current-user ACL on Windows) key file (default `~/.xops/vault.key`) for headless servers, cron jobs, and unattended MCP. **Risk**: the plaintext key stays on local disk, so protection relies on OS account isolation and full-disk encryption; compromising the local user account or leaking the key file exposes vault ciphertexts.
- **Safe re-initialization (`--force`)**: When `config.yaml` already exists, `--force` recreates `config.yaml` only and **never deletes or overwrites an existing `vault.meta.json`**. To switch between `passphrase` and `key_file` without re-entering secrets, run `xops creds rewrap`.

### Import Existing `~/.ssh/config`, CSV, or XLSX

`xops config import` parses local files offline without making remote connections, and supports `--plan` to preview changes and warnings before writing:

```bash
# List available import formats (built-in: openssh, csv, xlsx)
xops config formats

# Preview and sync ~/.ssh/config (format auto-detected; --plan makes no disk writes)
xops config import ~/.ssh/config --follow-includes --sync --plan
xops config import ~/.ssh/config --follow-includes --sync

# Import from CSV / XLSX (plaintext password columns rejected by default; local CLI accepts --enroll-passwords)
xops config import ./hosts.csv --plan
xops config import ./hosts.xlsx --enroll-passwords --store offline --plan
```

### Add Hosts Manually

You can also create a default identity and add hosts directly with `hosts add` (on an interactive TTY, `--auth-kind password` enrolls straight into the vault; use `xops hosts profile attach` to bind profiles in bulk):

```bash
xops hosts identity add --id id-deploy --user deploy --auth-kind private_key --key-path ~/.ssh/id_ed25519
xops hosts default-identity id-deploy
xops hosts add web-01 192.0.2.10 --tag web
```

Run a read-only health check to confirm the configuration and environment:

```bash
xops doctor
```

## 4. Daily Workflows

```bash
# Inspect the resolved connection plan (target resolution, DNS, and merged OpenSSH options)
xops hosts resolve web-01

# Interactive SSH login (standard OpenSSH flags supported)
xops ssh web-01
xops ssh -J bastion -i ~/.ssh/id_ed25519 deploy@192.0.2.10

# Run a command across tagged nodes concurrently with live streaming
xops exec --tags web --concurrency 4 --stream -- uptime

# Transfer files or launch the interactive SFTP shell
xops scp ./app.tar.gz web-01:/tmp/app.tar.gz
xops sftp web-01

# Launch the interactive TUI workbench (Hosts, Metrics, File & Docker Logs; press L to switch EN/ZH)
xops tui
```

## 5. Local State Directory (`~/.xops/` and `XOPS_HOME`)

By default, XOps stores configuration and runtime state under `~/.xops/`. Override this path with the **`XOPS_HOME`** environment variable:

| Path | Purpose |
| --- | --- |
| `~/.xops/config.yaml` | Main configuration file (`version: 2`; strictly rejects unknown keys and plaintext secrets) |
| `~/.xops/vault/` | Offline AEAD encrypted vault directory (created when using the `offline` store) |
| `~/.xops/vault.key` | Optional 32-byte owner-only key file (used when `offline_aead` uses `unlock: key_file`) |
| `~/.xops/audit.jsonl` | Local JSONL audit log (overridable via `policy.guardrail.audit_log`) |
| `~/.xops/run/<process_id>.lock` | Per-process active lock used for automatic startup reconciliation after crashes |
| `~/.xops/run/va.sock` | Runtime same-UID `AF_UNIX` socket for the CLI `passphrase` unlock agent (started on demand; removed on `xops creds lock` or `unlock_idle_ttl` expiry; never used by MCP) |
| `~/.xops/journals/` | Checksummed transfer journals for resumable transfers up to 10 GiB |
| `~/.xops/install-receipt.json` | Installation receipt written by installer scripts and `xops upgrade` (records install method, repo, binary path, version, and timestamp; owner-only `0600`) |

Offline meta commands (`xops version`, `xops --help`, `xops upgrade`, `xops config formats`, `xops config schema`) do not create files when no config exists yet. All operational commands fail closed with `not_configured` until `xops init` (or `xops-migrate apply`) creates `~/.xops/config.yaml` with owner-only permissions (Unix `0700`/`0600`, Windows current-user ACL). See [Config Reference](../reference/config) for full schema details.

## 6. Global Flags and Language Switching

Common global flags work before or after the subcommand:

- `--lang <en|zh>`: Override the display language for this invocation (`en` English or `zh` Simplified Chinese). Never persisted; last flag wins.
- `--color <auto|always|never>`: Control ANSI color output for this invocation. `auto` detects `stdout`/`stderr` TTY capabilities independently and honors standard env vars such as `NO_COLOR`; `always`/`never` force or disable color, overriding env vars. Never persisted, last-wins, takes precedence over `XOPS_COLOR`, and `--json` always stays ANSI-free.
- `--json[=true|1|yes|false|0|no]`: Emit deterministic structured JSON on `stdout`, including unified error envelopes on failure. Rejected by interactive `tui`, interactive `ssh`, interactive `sftp <target>`, and `exec -t`.
- `--policy <profile>`: Select the security policy profile: `direct_operator` (CLI default), `strict_operator` (alias `strict`), or `strict_agent` (MCP default). Not accepted after `help`, `version`, or `upgrade`.
- `--dns-server <spec,...>`: Override custom DNS servers (UDP/TCP/`tls://`/`https://`), taking precedence over `XOPS_DNS_SERVERS` and `config.yaml` `dns:`. Not accepted after `help`, `version`, or `upgrade`.
- `-h` / `--help`, `xops help <command> [subcommand...]`: Display help for any command or subcommand with no disk I/O. Standalone `-h` cannot be combined in short flag clusters.
- `-V` / `--version`: Standalone root flag (optionally paired with `--lang`/`--color`/`--json`); cannot precede another subcommand.

> **Argument Parsing Tip**: `ssh` and `exec` accept known local flags before or after `<target>` (for example, `xops ssh web-01 -vvv`) and stop scanning at the first remote command word or `--`, passing remote flags such as `xops ssh web-01 mytool --lang=fr` through untouched.

### Language Precedence and Machine Contract

Display language is resolved per process without touching disk:

```text
--lang > XOPS_LANG > LC_ALL > LC_MESSAGES > LANG > OS Locale (Windows) > en
```

```bash
# Override language per command or for the current shell session
xops --lang zh --help
export XOPS_LANG=zh
xops hosts list

# Override back to English (invalid --lang values such as --lang fr exit with code 2)
xops --lang en doctor
```

- Press uppercase **`L`** inside `xops tui` to switch between English and Simplified Chinese live (see [Terminal Workbench (TUI)](./tui)).
- For reliable scripting, CI, and AI parsing, `--json` field names and `error_code` constants (including `doctor --json` / `config import --json` diagnostics), all 7 MCP tool schemas and responses, `~/.xops/audit.jsonl`, and OpenSSH `xops ssh -O` control receipts always stay **canonical English** (see [CLI Command Reference](../reference/) for full POSIX locale precedence rules).

## Next Steps

- [Upgrading from ≤ v0.16.0](./migration): Upgrade `v0.12.0` – `v0.16.0` configs, vaults, keychains, and playbooks to `v0.17.0+` with `xops-migrate` (including the two-step upgrade path for `< v0.12.0` configs).
- [Hosts, Profiles, and Offline Sync](./hosts): Use the Host / Identity / Profile / Node inventory model, offline sync, and ad-hoc routing rules.
- [Credential Routing and Vault](./credentials) / [Offline Encrypted Vault (AEAD)](./offline-store): Store passwords, encrypted key passphrases, TOTP secrets, and privilege credentials.
- [SSH, Tunnels, and Multiplexing](./ssh): Configure jump hosts, port forwarding, SOCKS5, TUN, and ControlMaster multiplexing.
- [Command Execution](./exec) / [SFTP and SCP Transfers](./sftp): Run cross-OS batch commands, scripts, and resumable parallel transfers.
- [Playbooks, Guardrails, and Audit](./automation): Run declarative multi-node playbooks with policy guardrails and audit logs.
- [MCP Server and HTTP Streaming](./mcp-http) / [AI Integration and Safety Overview](./agent-skill): Connect AI assistants and review security boundaries.
