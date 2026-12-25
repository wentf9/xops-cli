# XOps CLI

<div align="center">
  <img src="docs/public/logo.svg" width="88" alt="XOps CLI Logo" />
  <p><b>单二进制、零远端依赖的跨平台 SSH 运维工具与沙箱 MCP 服务端</b></p>

  <p>
    <img alt="Go Version" src="https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go" />
    <img alt="Platform" src="https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20FreeBSD-4c8bf5?style=flat-square" />
    <img alt="MCP Server" src="https://img.shields.io/badge/MCP-Sandboxed%20Server-8A2BE2?style=flat-square" />
    <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/License-MIT-2ea44f?style=flat-square" /></a>
  </p>

  <p>
    <a href="https://wentf9.github.io/xops-cli/">在线文档</a> ·
    <a href="docs/guide/getting-started.md">快速开始</a> ·
    <a href="docs/reference/index.md">CLI 参考</a> ·
    <a href="docs/guide/mcp-http.md">MCP 配置</a> ·
    <a href="docs/guide/migration.md">旧版升级</a> ·
    <a href="README_en.md">English</a>
  </p>
</div>

---

**XOps** 是纯 Go 构建的单二进制 SSH/SFTP 运维工具，支持 Linux、macOS、Windows 和 FreeBSD，不需要在远端服务器安装任何 Agent。

- 兼容常用 OpenSSH 参数（`-p`、`-i`、`-J`、`-X`/`-Y`、`-o` 等 56 项选项）和 ControlMaster 连接复用，支持从 `~/.ssh/config`、CSV 或 XLSX 离线同步主机列表。
- 包含交互式 SSH、批量并发执行（支持 Linux / macOS / Windows PowerShell）、并行断点续传 SCP、交互式 SFTP Shell、端口/SOCKS5/TUN 隧道、Playbook 编排和终端工作台（`xops tui`）。
- 配置文件与命令行禁止明文密码；桌面默认使用系统钥匙串（macOS Keychain / Windows Credential Manager / Linux Secret Service），无头环境回退内置离线 AEAD 加密库，并支持外部凭据助手。
- 内置沙箱化 MCP 服务端（`stdio` / Streamable HTTP），默认在目录沙箱、只读凭据库、人工审批（无审批通道直接拒绝）和本地审计约束下运行。

---

## 快速开始

### 安装

```bash
# macOS / Linux (Homebrew)
brew install wentf9/tap/xops

# Linux / macOS / FreeBSD（安装脚本，含 SHA-256 校验）
curl -fsSL https://raw.githubusercontent.com/wentf9/xops-cli/master/install.sh | bash
```

```powershell
# Windows (PowerShell 5.1+，无需管理员权限)
irm https://raw.githubusercontent.com/wentf9/xops-cli/master/install.ps1 | iex
```

<details>
<summary>其他安装方式（APT / DNF / APK / Scoop）、升级与源码编译</summary>

#### 系统包管理器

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

# Alpine Linux (APK，以 root 或按需前置 doas/sudo 执行)
wget -qO /etc/apk/keys/xops-release.rsa.pub https://wentf9.github.io/xops-packages/xops-release.rsa.pub
grep -qxF 'https://wentf9.github.io/xops-packages/apk' /etc/apk/repositories || echo 'https://wentf9.github.io/xops-packages/apk' >> /etc/apk/repositories
apk update && apk add xops
```

```powershell
# Windows (Scoop)
scoop bucket add wentf9 https://github.com/wentf9/scoop-bucket
scoop install xops
```

#### 检查更新与自升级

```bash
xops upgrade --check   # 只读检查新版本（所有安装渠道可用）
xops upgrade           # 脚本安装可执行 SHA-256 校验与原子原地升级
```

若二进制由 Homebrew / Scoop / APT / RPM / APK / Winget / Nix / `pkg` 等包管理器安装，`xops upgrade` 会拒绝覆盖并提示对应包管理器的升级命令。常规命令不联网。更多下载方式见 [安装与快速开始](docs/guide/getting-started.md) 和 [GitHub Releases](https://github.com/wentf9/xops-cli/releases)。

#### 源码编译（需要 Go 1.27+）

```bash
git clone https://github.com/wentf9/xops-cli.git && cd xops-cli && make build
./bin/xops version
```

</details>

### 初始化与基本使用

首次使用前需运行 `xops init` 创建 `~/.xops/config.yaml` 和默认凭据库（桌面环境优先使用系统钥匙串，无头服务器回退至离线加密库）：

```bash
# 初始化并连接任意主机
xops init && xops ssh user@host

# 预览并导入现有 ~/.ssh/config、CSV 或 XLSX（不改动原文件，支持 --follow-includes / --enroll-passwords）
xops config import ~/.ssh/config --follow-includes --sync --plan
xops config import ~/.ssh/config --follow-includes --sync

# 列出托管节点、按别名登录、按标签并发执行
xops hosts list
xops ssh web-01
xops exec --tags web --concurrency 5 --stream -- uptime

# 启动交互式终端工作台
xops tui
```

---

## 常用功能

### 终端工作台（`xops tui`）

在一个终端界面中集中管理主机、查看监控与日志，无需远端 Agent：

- **`1:主机`**：搜索过滤（`/`）、增改删节点（支持 `password` 掩码直录凭据库）、多选批量打标（`g`）与批量挂载模板（`P`），按 `Enter` 直接进入交互式 SSH，退出后回到工作台。
- **`2:指标`**：实时展示远端 CPU、内存、磁盘、负载与 Top 进程（支持按 CPU / 内存 / PID 排序与暂停）。
- **`3:日志`**：按 `l` 追踪远端日志文件，或按 `c` 选择远端 Docker 容器查看日志流，支持搜索过滤和高亮。
- 常用键位：`Ctrl+U` 解锁离线凭据库，大写 `L` 实时切换中英文界面，`?` 查看完整快捷键。

详见 [终端工作台 (TUI)](docs/guide/tui.md)。

### SSH、隧道与文件传输

支持 OpenSSH 常用短参数与可读长别名（如 `--port`、`--jump`、`--identity`）。提权必须显式传入 `--priv` / `--sudo` / `--su` / `--doas`，不会隐式触发：

```bash
# 显式提权与 Windows PowerShell 执行
xops exec --sudo web-01 -- systemctl status nginx
xops exec --dialect powershell --interpreter pwsh win-01 -- 'Get-Process | Select-Object -First 5'

# 本地端口转发、动态 SOCKS5 代理与后台 ControlMaster 复用
xops tunnel local web-01 127.0.0.1:18080:127.0.0.1:80
xops tunnel dynamic web-01 127.0.0.1:1080
xops mux start -f -S /tmp/xops-mux-web01.sock -o ControlPersist=10m web-01
xops mux check -S /tmp/xops-mux-web01.sock web-01

# 并行断点续传 SCP、远端文件原子修补与交互式 SFTP Shell
xops scp -r --resume --concurrency 4 ./dist web-01:/srv/app/
xops sftp patch --old "debug=true" --new "debug=false" web-01 /srv/app/app.ini
xops sftp web-01
```

详见 [SSH、隧道与多路复用](docs/guide/ssh.md) · [命令执行与批量并发](docs/guide/exec.md) · [SFTP 与 SCP 文件传输](docs/guide/sftp.md)。

### 主机资产与凭据管理

资产按 Host、Identity、Profile、Node 拆分，跳板链、标签和提权方式可抽成 Profile 复用；密码和私钥口令统一存入凭据库，不写入 YAML 或命令行参数：

```bash
# 交互录入凭据并设为默认身份
xops creds enroll-key --id id-deploy --user deploy --key-path ~/.ssh/id_ed25519
xops hosts default-identity id-deploy

# 定义复用模板、快捷添加节点或批量挂载模板
xops hosts profile add --id prod-bastion --jump bastion --privilege sudo --tag prod
xops hosts add web-01 192.0.2.10 --profile prod-bastion --tag web
xops hosts profile attach prod-bastion --tag prod --clear-identity --dry-run

# 并发探测连通性与运行只读健康检查
xops hosts probe web-01 web-02
xops doctor && xops creds doctor
```

无头服务器或容器环境可直接执行 `xops init --store offline` 一步初始化配置与离线加密库。详见 [主机资产与配置同步](docs/guide/hosts.md) · [凭据路由与密钥管理](docs/guide/credentials.md) · [离线加密凭据库](docs/guide/offline-store.md) · [极简配置示例](config.minimal.yaml)。

### Playbook、安全策略与审计

支持以 YAML 编写声明式部署与巡检流程（`ensure` / `template` / `copy` / `shell` / `script`），提供离线校验、分级策略档与本地 `audit.jsonl` 审计日志：

```bash
# 生成模板、离线校验并并发运行
xops playbook init deploy.yaml
xops playbook validate deploy.yaml
xops playbook run deploy.yaml --var app_port=8081 --concurrency 2

# 查看安全策略档、审计日志与预览白名单修复
xops help policy
xops audit tail --limit 20
xops doctor --fix --dry-run
```

详见 [Playbook、护栏与审计](docs/guide/automation.md) · [示例 Playbook](examples/playbooks/deploy-web.yaml)。

---

## MCP 服务端

`xops mcp serve` 提供内置 MCP 服务端，可接入 Claude Desktop、Cursor、Codex、Antigravity 等客户端。

### 客户端配置（`stdio`）

默认使用 `~/.xops/transfers` 与 `~/.xops/artifacts` 作为本地沙箱目录：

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
<summary>Codex 配置、Streamable HTTP 模式与自定义工具集</summary>

**Codex（`~/.codex/config.toml`）**：

```toml
[mcp_servers.xops]
command = "xops"
args = ["mcp", "serve"]
```

**Streamable HTTP（默认监听 `127.0.0.1:8080`，支持 Bearer 鉴权与最高 10 GiB 流式传输）**：

```bash
xops mcp serve --transport http --listen 127.0.0.1:8080 \
  --token-ref offline/mcp-token \
  --transfer-root ~/.xops/transfers
```

**调整启用的工具**：

```bash
# 默认仅启用 6 个无头核心工具（core）；需要 gui 时传 --tools all
xops mcp serve --tools all

# 或仅暴露最小子集（也可在 config.yaml 中通过 mcp.enabled_tools 持久化）
xops mcp serve --tools nodes,terminal_exec,file
```

</details>

### 内置工具

共提供 7 个工具。为减少无头运维场景的上下文开销，默认启用 `core` 预设（前 6 个），`gui` 按需开启：

| 工具 | 默认启用 | 说明 |
| --- | :---: | --- |
| `nodes` | 是 | 查询与管理主机/身份/模板/节点、解析连接计划、只读诊断与内联导入 |
| `terminal_exec` | 是 | 单机/批量并发执行、显式提权、Shell 探测与折叠输出回读 |
| `terminal_session` | 是 | 跨请求持久 PTY 会话（打开、读写、缩放、发信号、列表、关闭） |
| `file` | 是 | 远端 SFTP 原子读写、行切片查看、锚定补丁（`patch`）与目录操作 |
| `transfer` | 是 | 沙箱内一次性上传/下载，以及最高 10 GiB 可断点续传流式传输 |
| `tunnel` | 是 | SSH 端口/Unix/TUN 隧道转发与 ControlMaster 复用（支持 TTL 自动清理） |
| `gui` | 否 | 远端 POSIX GUI 操作、截图与受管 X11/VNC 会话（`--tools all` 或 `--tools core,gui` 开启） |

### 安全边界

- 本地文件读写限制在 `--transfer-root` 与 `--artifact-root` 沙箱目录内，禁止跟随符号链接。
- 凭据库强制只读；`config.yaml` 中配置的 SSH 私钥在启动时冻结为只读白名单并校验属主权限，运行期新增私钥需重启生效。
- 默认启用 `strict_agent` 策略，高危操作经 MCP `elicitation/create` 交由人工确认；客户端不支持审批时直接拒绝，无模型可自签的审批参数。
- 所有操作同步写入 `~/.xops/audit.jsonl`，审计写入失败即熔断停止。

<details>
<summary>终端型 AI 直接调用 CLI</summary>

具备终端能力的助手可通过 `xops <command> --help`（不读写磁盘）查询参数，并配合 `--policy strict_agent --json` 执行只读命令：

```bash
xops version --json
xops hosts list --policy strict_agent --json
xops sftp stat --policy strict_agent --json web-01 /etc/hostname
```

在 `--policy strict_agent --json` 下，只读查询直接返回英文 JSON；涉及远端执行或写入的操作因无法打开终端审批，会失败关闭并返回 `error_code: "approval_required"`（退出码 `255`）。详见 [AI 集成与安全边界概览](docs/guide/agent-skill.md)。

</details>

---

## 常用选项

- **语言与色彩**：`--lang zh|en`（或 `XOPS_LANG`）与 `--color auto|always|never`（兼容 `NO_COLOR`/`FORCE_COLOR`）均仅当次生效，不写入配置；TUI 内按大写 `L` 可实时切换中英文。
- **结构化输出**：非交互命令普遍支持 `--json`。无论界面语言为何，`--json` 字段名、`error_code`、MCP 与审计日志始终为规范英文且不含 ANSI 转义码。
- **离线帮助**：`xops <command> --help` 与 `xops help policy` 不触盘、不联网。

---

## 文档

| 主题 | 文档 |
| --- | --- |
| 安装与初始化 | [安装与快速开始](docs/guide/getting-started.md) · [极简配置示例](config.minimal.yaml) · [完整配置示例](config.example.yaml) |
| 主机资产与导入 | [主机资产、复用模板与配置同步](docs/guide/hosts.md) · [配置参考](docs/reference/config.md) |
| 凭据与密钥 | [凭据路由与密钥管理](docs/guide/credentials.md) · [离线加密凭据库 (AEAD)](docs/guide/offline-store.md) |
| SSH、执行与传输 | [SSH、隧道与多路复用](docs/guide/ssh.md) · [命令执行与批量并发](docs/guide/exec.md) · [SFTP 与 SCP 传输](docs/guide/sftp.md) |
| 终端工作台 | [终端工作台 (TUI)](docs/guide/tui.md) |
| 编排与审计 | [Playbook、护栏与审计](docs/guide/automation.md) · [示例 Playbook](examples/playbooks/deploy-web.yaml) |
| MCP 与 AI 接入 | [MCP 服务与 HTTP 流式传输](docs/guide/mcp-http.md) · [MCP 隧道工具](docs/guide/mcp-tunnels.md) · [MCP 协议参考](docs/reference/mcp.md) · [AI 集成概览](docs/guide/agent-skill.md) |
| 命令参考与排障 | [CLI 命令参考](docs/reference/index.md) · [故障排查手册](docs/troubleshooting/index.md) |

---

## 升级与开源协议

- **从 `v0.16.0` 及更早版本升级至 `v0.17.0+`**：见 [旧版升级迁移指南](docs/guide/migration.md)（含 `xops-migrate` 迁移步骤，各版本变更见 [GitHub Releases](https://github.com/wentf9/xops-cli/releases)）。
- **清理旧版 Agent Skill**：`v0.17.0` 已移除仓库内置的 `skills/xops-agent/`，若此前安装过旧版 `xops-agent` Skill，升级后请卸载或删除（详见 [AI 集成与安全边界概览](docs/guide/agent-skill.md)）。
- **开源协议**：[MIT License](LICENSE)。
