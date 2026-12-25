# XOps CLI

<div align="center">
  <img src="docs/public/logo.svg" width="88" alt="XOps CLI Logo" />
  <p><b>Single-binary, agentless SSH operations CLI and sandboxed MCP server</b></p>

  <p>
    <img alt="Go Version" src="https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go" />
    <img alt="Platform" src="https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20FreeBSD-4c8bf5?style=flat-square" />
    <img alt="MCP Server" src="https://img.shields.io/badge/MCP-Sandboxed%20Server-8A2BE2?style=flat-square" />
    <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/License-MIT-2ea44f?style=flat-square" /></a>
  </p>

  <p>
    <a href="https://wentf9.github.io/xops-cli/en/">Documentation</a> ·
    <a href="docs/en/guide/getting-started.md">Quick Start</a> ·
    <a href="docs/en/reference/index.md">CLI Reference</a> ·
    <a href="docs/en/guide/mcp-http.md">MCP Setup</a> ·
    <a href="docs/en/guide/migration.md">Upgrade Guide</a> ·
    <a href="README.md">简体中文</a>
  </p>
</div>

---

**XOps** is a pure-Go, single-binary SSH/SFTP tool for Linux, macOS, Windows, and FreeBSD. Nothing needs to be installed on remote hosts.

- Compatible with common OpenSSH flags (`-p`, `-i`, `-J`, `-X`/`-Y`, `-o`, and all 56 OpenSSH options) and ControlMaster multiplexing; imports and syncs existing `~/.ssh/config`, CSV, or XLSX inventories offline.
- Covers interactive SSH, concurrent batch execution (including Windows PowerShell), parallel resumable SCP, an interactive SFTP shell, port/SOCKS5/TUN tunnels, declarative Playbooks, and a terminal workbench (`xops tui`).
- Disallows plaintext passwords in config files and CLI flags; uses your OS keychain on desktops (macOS Keychain, Windows Credential Manager, Linux Secret Service), falls back to a built-in offline AEAD vault on headless hosts, and supports external credential helpers.
- Includes a sandboxed MCP server (`stdio` and Streamable HTTP) with directory confinement, read-only vault access, human approval for risky actions (fail-closed when unsupported), and local audit logging.

---

## Quick Start

### Install

```bash
# macOS / Linux (Homebrew)
brew install wentf9/tap/xops

# Linux / macOS / FreeBSD (installer script with SHA-256 verification)
curl -fsSL https://raw.githubusercontent.com/wentf9/xops-cli/master/install.sh | bash
```

```powershell
# Windows (PowerShell 5.1+, no admin privileges required)
irm https://raw.githubusercontent.com/wentf9/xops-cli/master/install.ps1 | iex
```

<details>
<summary>More install methods (APT / DNF / APK / Scoop), self-upgrade, and building from source</summary>

#### Package Managers

```bash
# Debian / Ubuntu (APT)
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://wentf9.github.io/xops-packages/gpg.key | sudo gpg --yes --dearmor -o /etc/apt/keyrings/xops-archive-keyring.gpg
sudo chmod 0644 /etc/apt/keyrings/xops-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/xops-archive-keyring.gpg] https://wentf9.github.io/xops-packages/apt stable main" | sudo tee /etc/apt/sources.list.d/xops.list >/dev/null
sudo apt-get update && sudo apt-get install -y xops

# Fedora / RHEL / Rocky / Alma / CentOS (DNF / YUM)
sudo curl -fsSL https://wentf9.github.io/xops-packages/rpm/xops.repo -o /etc/yum.repos.d/xops.repo
sudo dnf install xops

# Alpine Linux (APK — run as root, or prefix with doas/sudo as needed)
wget -qO /etc/apk/keys/xops-release.rsa.pub https://wentf9.github.io/xops-packages/xops-release.rsa.pub
grep -qxF 'https://wentf9.github.io/xops-packages/apk' /etc/apk/repositories || echo 'https://wentf9.github.io/xops-packages/apk' >> /etc/apk/repositories
apk update && apk add xops
```

```powershell
# Windows (Scoop)
scoop bucket add wentf9 https://github.com/wentf9/scoop-bucket
scoop install xops
```

#### Check for Updates & Self-Upgrade

```bash
xops upgrade --check   # Read-only version check on any install method
xops upgrade           # SHA-256 verified atomic in-place upgrade for script installs
```

If `xops` was installed through Homebrew, Scoop, APT, RPM, APK, Winget, Nix, or `pkg`, `xops upgrade` refuses to overwrite the binary and prints the package manager upgrade command instead. Normal commands never check the network. See [Installation and Quick Start](docs/en/guide/getting-started.md) and [GitHub Releases](https://github.com/wentf9/xops-cli/releases) for manual downloads.

#### Build from Source (Go 1.27+)

```bash
git clone https://github.com/wentf9/xops-cli.git && cd xops-cli && make build
./bin/xops version
```

</details>

### Initialize & Basic Usage

Run `xops init` before first use to create `~/.xops/config.yaml` and your default credential store (OS keychain on desktops, offline encrypted vault on headless hosts):

```bash
# Initialize and connect to any host
xops init && xops ssh user@host

# Preview and import ~/.ssh/config, CSV, or XLSX (does not modify the original file)
xops config import ~/.ssh/config --follow-includes --sync --plan
xops config import ~/.ssh/config --follow-includes --sync

# List nodes, connect by alias, or run commands across tagged hosts
xops hosts list
xops ssh web-01
xops exec --tags web --concurrency 5 --stream -- uptime

# Open the interactive terminal workbench
xops tui
```

---

## Features

### Terminal Workbench (`xops tui`)

Manage hosts, view system metrics, and tail logs in one terminal UI without remote agents:

- **`1:Hosts`**: Filter nodes (`/`), add/edit/delete entries (including masked `password` enrollment straight into the vault), bulk-tag (`g`), batch-attach profiles (`P`), and press `Enter` to open an interactive SSH session (returns to the TUI on exit).
- **`2:Metrics`**: Live CPU, memory, disk, load averages, and top processes (sortable by CPU, memory, or PID; pause/resume).
- **`3:Logs`**: Stream remote log files (`l`) or select a remote Docker container (`c`) to tail logs with search, filtering, and highlighting.
- Keys: `Ctrl+U` unlocks an offline vault, uppercase `L` toggles English/Chinese live, `?` shows all keybindings.

See [Terminal Workbench (TUI)](docs/en/guide/tui.md).

### SSH, Tunnels & File Transfers

Supports standard OpenSSH short flags alongside long aliases (`--port`, `--jump`, `--identity`). Privilege escalation is always explicit (`--priv`, `--sudo`, `--su`, `--doas`) and never triggered implicitly:

```bash
# Explicit privilege escalation and Windows PowerShell execution
xops exec --sudo web-01 -- systemctl status nginx
xops exec --dialect powershell --interpreter pwsh win-01 -- 'Get-Process | Select-Object -First 5'

# Local forwarding, dynamic SOCKS5 proxy, and background ControlMaster multiplexing
xops tunnel local web-01 127.0.0.1:18080:127.0.0.1:80
xops tunnel dynamic web-01 127.0.0.1:1080
xops mux start -f -S /tmp/xops-mux-web01.sock -o ControlPersist=10m web-01
xops mux check -S /tmp/xops-mux-web01.sock web-01

# Parallel resumable SCP, single-shot atomic file patch, and interactive SFTP shell
xops scp -r --resume --concurrency 4 ./dist web-01:/srv/app/
xops sftp patch --old "debug=true" --new "debug=false" web-01 /srv/app/app.ini
xops sftp web-01
```

See [SSH, Tunnels & Multiplexing](docs/en/guide/ssh.md) · [Command Execution](docs/en/guide/exec.md) · [SFTP & SCP Transfers](docs/en/guide/sftp.md).

### Inventory & Credentials

Inventory is split into Hosts, Identities, Profiles, and Nodes so jump chains, tags, and privilege settings can be reused across machines. Passwords and key passphrases stay in the credential store rather than YAML or CLI flags:

```bash
# Enroll credentials interactively and set a default identity
xops creds enroll-key --id id-deploy --user deploy --key-path ~/.ssh/id_ed25519
xops hosts default-identity id-deploy

# Create a reusable profile, add a node, or attach profiles in bulk
xops hosts profile add --id prod-bastion --jump bastion --privilege sudo --tag prod
xops hosts add web-01 192.0.2.10 --profile prod-bastion --tag web
xops hosts profile attach prod-bastion --tag prod --clear-identity --dry-run

# Probe connectivity and check config/vault health
xops hosts probe web-01 web-02
xops doctor && xops creds doctor
```

On headless servers or containers, run `xops init --store offline` to initialize config and the built-in offline AEAD vault in one step. See [Hosts, Profiles & Offline Sync](docs/en/guide/hosts.md) · [Credential Routing & Vault](docs/en/guide/credentials.md) · [Offline Encrypted Vault](docs/en/guide/offline-store.md) · [Minimal Config](config.minimal.yaml).

### Playbooks, Policy & Audit

Write declarative deployment and check workflows in YAML (`ensure`, `template`, `copy`, `shell`, `script`) with offline validation, policy profiles, and local `audit.jsonl` logging:

```bash
# Scaffold, validate offline, and run concurrently
xops playbook init deploy.yaml
xops playbook validate deploy.yaml
xops playbook run deploy.yaml --var app_port=8081 --concurrency 2

# Inspect policy profiles, audit logs, and dry-run safe fixes
xops help policy
xops audit tail --limit 20
xops doctor --fix --dry-run
```

See [Playbooks, Guardrails & Audit](docs/en/guide/automation.md) · [Example Playbook](examples/playbooks/deploy-web.yaml).

---

## MCP Server

`xops mcp serve` runs a built-in MCP server for clients such as Claude Desktop, Cursor, Codex, and Antigravity.

### Client Configuration (`stdio`)

Uses `~/.xops/transfers` and `~/.xops/artifacts` as local sandbox directories by default:

```json
{
  "mcpServers": {
    "xops": {
      "command": "xops",
      "args": ["mcp", "serve"]
    }
  }
}
```

<details>
<summary>Codex config, Streamable HTTP mode, and tool selection</summary>

**Codex (`~/.codex/config.toml`)**:

```toml
[mcp_servers.xops]
command = "xops"
args = ["mcp", "serve"]
```

**Streamable HTTP (listens on `127.0.0.1:8080` by default; supports Bearer auth and streaming transfers up to 10 GiB)**:

```bash
xops mcp serve --transport http --listen 127.0.0.1:8080 \
  --token-ref offline/mcp-token \
  --transfer-root ~/.xops/transfers
```

**Selecting enabled tools**:

```bash
# Enables 6 headless core tools by default; pass --tools all to include gui
xops mcp serve --tools all

# Or restrict to a smaller subset (also configurable via mcp.enabled_tools in config.yaml)
xops mcp serve --tools nodes,terminal_exec,file
```

</details>

### Built-in Tools

Seven tools are included. To keep context size down for headless server workflows, the `core` preset (first 6 tools) is enabled by default and `gui` is opt-in:

| Tool | Enabled by Default | Description |
| --- | :---: | --- |
| `nodes` | Yes | Query/manage hosts, identities, profiles & nodes, resolve plans, run read-only diagnostics, and inline import |
| `terminal_exec` | Yes | Single-host/batch execution, explicit privileged exec, shell probing, and spilled-output reading |
| `terminal_session` | Yes | Persistent PTY sessions across turns (open, read, write, resize, signal, list, close) |
| `file` | Yes | Atomic SFTP reads (with line slicing), anchored `patch`, writes, stats, and directory ops |
| `transfer` | Yes | One-shot sandboxed upload/download and resumable streaming transfers up to 10 GiB |
| `tunnel` | Yes | SSH port/Unix/TUN forwarding and ControlMaster multiplexing with TTL cleanup |
| `gui` | No | Remote POSIX GUI actions, screenshots, and managed X11/VNC sessions (`--tools all` or `--tools core,gui`) |

### Security Boundaries

- Local file I/O is restricted to `--transfer-root` and `--artifact-root`; symlinks are rejected.
- All vault stores are read-only in MCP mode. SSH private keys configured in `config.yaml` are loaded from a startup-frozen, owner-only allowlist (restart MCP after adding new keys).
- Runs under `strict_agent` by default. High-risk operations request human confirmation via MCP `elicitation/create` and fail closed if the client does not support approvals; there is no self-approval parameter.
- Every call is logged synchronously to `~/.xops/audit.jsonl`; audit write failures halt execution.

<details>
<summary>Direct CLI usage for terminal-capable agents</summary>

Agents with shell access can inspect flags via `xops <command> --help` (no disk access) and run read-only queries with `--policy strict_agent --json`:

```bash
xops version --json
xops hosts list --policy strict_agent --json
xops sftp stat --policy strict_agent --json web-01 /etc/hostname
```

Under `--policy strict_agent --json`, read-only queries return canonical English JSON; remote execution and write actions cannot prompt for approval and fail closed with `error_code: "approval_required"` (exit code `255`). See [AI Integration & Safety Overview](docs/en/guide/agent-skill.md).

</details>

---

## Common Options

- **Language & color**: `--lang en|zh` (`XOPS_LANG`) and `--color auto|always|never` (honors `NO_COLOR`/`FORCE_COLOR`) apply per invocation without modifying config; press uppercase `L` inside `xops tui` to switch English/Chinese live.
- **Structured output**: Most non-interactive commands accept `--json`. Regardless of display language, `--json` keys, `error_code` values, MCP payloads, and audit logs remain English and ANSI-free.
- **Offline help**: `xops <command> --help` and `xops help policy` never touch disk or network.

---

## Documentation

| Topic | Docs |
| --- | --- |
| Install & setup | [Installation & Quick Start](docs/en/guide/getting-started.md) · [Minimal Config](config.minimal.yaml) · [Full Config Example](config.example.yaml) |
| Inventory & sync | [Hosts, Profiles & Offline Sync](docs/en/guide/hosts.md) · [Config Reference](docs/en/reference/config.md) |
| Credentials & keys | [Credential Routing & Vault](docs/en/guide/credentials.md) · [Offline Encrypted Vault (AEAD)](docs/en/guide/offline-store.md) |
| SSH, exec & transfers | [SSH, Tunnels & Multiplexing](docs/en/guide/ssh.md) · [Command Execution](docs/en/guide/exec.md) · [SFTP & SCP Transfers](docs/en/guide/sftp.md) |
| Terminal workbench | [Terminal Workbench (TUI)](docs/en/guide/tui.md) |
| Playbooks & audit | [Playbooks, Guardrails & Audit](docs/en/guide/automation.md) · [Example Playbook](examples/playbooks/deploy-web.yaml) |
| MCP & AI integration | [MCP Server & HTTP Streaming](docs/en/guide/mcp-http.md) · [MCP Tunnel Tools](docs/en/guide/mcp-tunnels.md) · [MCP Protocol Reference](docs/en/reference/mcp.md) · [AI Integration Overview](docs/en/guide/agent-skill.md) |
| Reference & troubleshooting | [CLI Reference](docs/en/reference/index.md) · [Troubleshooting Guide](docs/en/troubleshooting/index.md) |

---

## Upgrading & License

- **Upgrading to `v0.17.0+` from `v0.16.0` or earlier**: See the [Upgrade & Migration Guide](docs/en/guide/migration.md) (covers `xops-migrate`; release notes are on [GitHub Releases](https://github.com/wentf9/xops-cli/releases)).
- **Legacy Agent Skill**: `v0.17.0` removed `skills/xops-agent/`; if you previously installed the legacy `xops-agent` skill, uninstall or delete it after upgrading (see [AI Integration & Safety Overview](docs/en/guide/agent-skill.md)).
- **License**: [MIT License](LICENSE).
