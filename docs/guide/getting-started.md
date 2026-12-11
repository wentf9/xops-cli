# 安装与快速开始

XOps 是纯 Go 1.27+ 构建（无 CGO 依赖）的单二进制 SSH/SFTP 运维工具与沙箱 MCP 服务端，无需在远端服务器安装任何 Agent，原生支持 Linux、macOS、Windows 和 FreeBSD（`amd64` / `arm64`）。

## 1. 快速开始

### 步骤 1：安装 `xops`

```bash
# macOS / Linux (Homebrew)
brew install wentf9/tap/xops

# Linux / macOS / FreeBSD（安装脚本，含 SHA-256 校验，默认安装至 ~/.local/bin）
curl -fsSL https://raw.githubusercontent.com/wentf9/xops-cli/master/install.sh | bash
```

```powershell
# Windows (PowerShell 5.1+，无需管理员权限，默认安装至 %LOCALAPPDATA%\Programs\xops)
irm https://raw.githubusercontent.com/wentf9/xops-cli/master/install.ps1 | iex
```

### 步骤 2：初始化并首次连接

首次使用前请先运行 `xops init` 创建 `~/.xops/config.yaml` 和默认凭据库。桌面环境优先使用系统钥匙串（`os_keychain`），无头环境自动回退至离线加密库（`offline`）。配置文件创建前，业务命令默认拦截并返回 `not_configured`：

```bash
# 初始化本地配置与默认凭据库，然后连接主机
xops init && xops ssh user@host
```

## 2. 更多安装方式、验证与自升级

### 其他系统包管理器

所有官方系统包均仅安装主程序 **`xops`**，后续升级由对应包管理器负责：

<details>
<summary>Windows (Scoop) / Debian & Ubuntu (APT) / Fedora & RHEL (DNF) / Alpine (APK) / Arch (AUR)</summary>

**Windows（Scoop）**：

```powershell
scoop bucket add wentf9 https://github.com/wentf9/scoop-bucket
scoop install xops
```

**Debian / Ubuntu（APT，托管于 `https://wentf9.github.io/xops-packages/`）**：

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://wentf9.github.io/xops-packages/gpg.key | sudo gpg --yes --dearmor -o /etc/apt/keyrings/xops-archive-keyring.gpg
sudo chmod 0644 /etc/apt/keyrings/xops-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/xops-archive-keyring.gpg] https://wentf9.github.io/xops-packages/apt stable main" | sudo tee /etc/apt/sources.list.d/xops.list >/dev/null
sudo apt-get update && sudo apt-get install -y xops
```

**Fedora / RHEL / Rocky / Alma / CentOS（DNF / YUM）**：

```bash
sudo curl -fsSL https://wentf9.github.io/xops-packages/rpm/xops.repo -o /etc/yum.repos.d/xops.repo
sudo dnf install xops
```

**Alpine Linux（APK）**：

```sh
# 以 root 或按需前置 doas/sudo 执行
wget -qO /etc/apk/keys/xops-release.rsa.pub https://wentf9.github.io/xops-packages/xops-release.rsa.pub
grep -qxF 'https://wentf9.github.io/xops-packages/apk' /etc/apk/repositories || echo 'https://wentf9.github.io/xops-packages/apk' >> /etc/apk/repositories
apk update && apk add xops
```

**Arch Linux（AUR）**：

```bash
yay -S xops-bin
# 或使用 paru：
# paru -S xops-bin
```

| 渠道 | 适用系统 | 升级命令 |
| --- | --- | --- |
| Homebrew | macOS / Linux | `brew upgrade wentf9/tap/xops` |
| Scoop | Windows | `scoop update xops` |
| APT | Debian / Ubuntu (`amd64`/`arm64`) | `sudo apt update && sudo apt upgrade xops` |
| DNF / YUM | Fedora / RHEL / Rocky / Alma / CentOS (`x86_64`/`aarch64`) | `sudo dnf upgrade xops` |
| APK | Alpine Linux (`x86_64`/`aarch64`) | `apk upgrade xops`（以 root 或按需前置 `doas`/`sudo`） |
| AUR | Arch Linux (`x86_64`/`aarch64`) | `yay -S xops-bin`（或 `paru -S xops-bin`） |

</details>

### 安装脚本参数与手动下载

安装脚本仅安装经 SHA-256 校验的主程序 **`xops`**，并在 `~/.xops/install-receipt.json`（遵循 `XOPS_HOME`，权限 `0600`）写入安装来源回执，供 `xops upgrade` 判断安装渠道：

```bash
# Linux / macOS / FreeBSD：支持 --version <tag>、--install-dir <dir>、--no-path
curl -fsSL https://raw.githubusercontent.com/wentf9/xops-cli/master/install.sh | bash -s -- --version v0.17.0
```

> 最小化安装的 FreeBSD 基础系统可能未预装 `bash`、`curl` 与 `jq`/`python3`，运行安装脚本前请先执行 `pkg install bash curl jq`（或以 `python3` 替代 `jq`）。

```powershell
# Windows：支持 -Version <tag>、-InstallDir <dir>、-NoPath
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/wentf9/xops-cli/master/install.ps1))) -Version v0.17.0
```

> 也可直接从 [GitHub Releases](https://github.com/wentf9/xops-cli/releases) 手动下载各平台 `xops` 压缩归档（`.tar.gz` / `.zip`）、Linux 原生包（`.deb` / `.rpm` / `.apk`）与 `checksums.txt`。

### 从源码编译

需要 **Go 1.27+**：

```bash
git clone https://github.com/wentf9/xops-cli.git
cd xops-cli
make build
```

`make build` 默认仅编译当前系统的主程序至 `bin/xops`（Windows 为 `bin/xops.exe`）。交叉编译可使用 `make linux`、`make linux-arm64`、`make darwin`、`make windows`、`make windows-arm64`、`make freebsd`，或运行 `make release` 打包全部平台归档（POSIX `.tar.gz` / Windows `.zip`）并生成 `dist/checksums.txt`。

### 验证安装

```bash
xops version
xops version --json
```

> `xops version`（或独立的 `-V`/`--version`）仅输出构建版本信息，**不会创建任何本地文件或目录**。

### 自升级（`xops upgrade` / `xops self-update`）

```bash
# 只读检查新版本（所有安装渠道可用，不修改二进制）
xops upgrade --check

# 脚本安装执行 SHA-256 校验与原子原地升级
xops upgrade

# 升级、降级或固定至指定 Release 版本
xops upgrade --version v0.17.0
```

- **包管理器托管保护**：`xops upgrade` 结合 `~/.xops/install-receipt.json`、当前二进制真实物理路径以及 Linux 系统包写入的 `/usr/share/xops/install-channel` 判断安装渠道。检测到 Homebrew、Scoop、APT、RPM、APK、AUR、Winget、Nix 或 FreeBSD `pkg` 等包管理器托管时，非 `--check` 升级会**严格拒绝原地覆盖**（即使传入 `--force` 也不绕过），并打印对应的包管理器升级命令。
- **校验、预检与原子回滚**：下载强制使用 HTTPS（TLS >= 1.2），并校验资产的 SHA-256 与归档单条目完整性。新二进制写入目标目录临时文件后，先运行 `<staged> version --json` 预检，通过后再执行原子替换（Unix 使用原子 `rename`；Windows 先将旧映像改名为 `.xops.exe.<rand>.old`，替换失败时自动回滚）。
- **离线边界与 MCP 隔离**：常规命令不联网检查更新；`xops upgrade` 不读写 `config.yaml`、不初始化 SSH 引擎，也不会暴露给 MCP 服务端。完整标志与 `--json` 输出字段见 [CLI 命令参考](../reference/#upgrade)。

## 3. 初始化配置与导入主机

### 初始化配置与凭据后端（`xops init`）

首次使用前运行 **`xops init`**（`xops config init` 的顶层快捷命令），同时完成 `~/.xops/config.yaml` 与默认凭据库初始化：

```bash
# 自动选择凭据后端（默认 --store auto）：桌面优先 os_keychain，无头/容器/FreeBSD 回退 offline
xops init

# 显式使用离线加密库（交互终端会展示 passphrase 与 key_file 的安全对比）
xops init --store offline

# 非交互 / CI 初始化离线库（非 TTY 或 --json 回退到 offline 时须指定 --unlock key_file）
xops init --store offline --unlock key_file
xops init --store offline --key-file ~/.xops/vault.key --json
```

- **未初始化拦截（`not_configured`）**：在 `~/.xops/config.yaml` 创建前，仅初始化和离线元命令（`init`、`config init`/`formats`/`schema`、`help`、`version`、`upgrade` 及 `--help`）可直接运行。其余业务命令（`ssh`、`exec`、`scp`、`sftp`、`tunnel`、`mux`、`hosts`、`creds`、`playbook`、`doctor`、`audit`、`mcp`、`tui`、`config import`）均会拦截并以退出码 `1`（JSON `error_code: "not_configured"`）提示先运行 `xops init`。
- **离线库解锁模式选择**：当自动回退至 `offline` 或显式传入 `--store offline` 且处于交互终端时，`xops init` 会对比两种解锁模式的安全取舍并引导选择，随后直接初始化 `vault.meta.json` 并原子写入 `config.yaml`（无需另行运行 `xops creds init`）：
  - **`[1] passphrase`（主口令模式）**：使用 Argon2id 派生密钥，口令不落盘。初始化或解锁后，DEK 缓存在同 UID 本地解锁代理中，在 `unlock_idle_ttl`（默认 `15m`）内跨命令复用；持久 MCP 服务支持启动期一次性解锁。**风险**：遗忘主口令将无法恢复密文。
  - **`[2] key_file`（密钥文件自动解锁）**：自动生成仅属主可读（Unix `0600` / Windows 仅当前用户 ACL）的 32 字节密钥文件（默认 `~/.xops/vault.key`），适合无头服务器、定时任务与无人值守 MCP。**风险**：明文密钥保存在本机磁盘，安全性依赖操作系统账户隔离与全盘加密；当前用户账户被攻破或密钥文件泄漏将直接暴露离线库密文。
- **重复初始化与密文保护（`--force`）**：当 `config.yaml` 已存在时，传 `--force` 仅重建 `config.yaml`，**不会删除或覆盖已有的 `vault.meta.json`**。如需在 `passphrase` 与 `key_file` 间切换而不重新录入密文，请运行 `xops creds rewrap`。

### 导入现有 `~/.ssh/config` 或 CSV

`xops config import` 纯离线解析本地文件，不发起远端连接，并支持 `--plan` 先预览变更与告警再落盘：

```bash
# 查看支持的导入格式（内置 openssh、csv）
xops config formats

# 预览并同步 ~/.ssh/config（自动识别格式，--plan 不写盘）
xops config import ~/.ssh/config --follow-includes --sync --plan
xops config import ~/.ssh/config --follow-includes --sync

# 从 CSV 导入（自动识别格式，拒绝明文 password/passphrase/secret 列）
xops config import ./hosts.csv --plan
xops config import ./hosts.csv
```

### 手动添加主机

也可以先创建默认认证身份，再用 `hosts add` 添加节点：

```bash
xops hosts identity add --id id-deploy --user deploy --auth-kind private_key --key-path ~/.ssh/id_ed25519
xops hosts default-identity id-deploy
xops hosts add web-01 192.0.2.10 --tag web
```

完成后运行只读健康检查确认配置与环境正常：

```bash
xops doctor
```

## 4. 日常工作流

```bash
# 预览最终生效的连接计划（目标解析、DNS 与 OpenSSH 选项合并结果）
xops hosts resolve web-01

# 交互式 SSH 登录（兼容标准 OpenSSH 参数）
xops ssh web-01
xops ssh -J bastion -i ~/.ssh/id_ed25519 deploy@192.0.2.10

# 按标签并发执行命令并实时流式输出
xops exec --tags web --concurrency 4 --stream -- uptime

# 上传/下载文件或进入交互式 SFTP Shell
xops scp ./app.tar.gz web-01:/tmp/app.tar.gz
xops sftp web-01

# 打开交互式终端工作台（主机、指标、日志与 Docker 容器日志，按 L 切换中英文）
xops tui
```

## 5. 本地状态目录（`~/.xops/` 与 `XOPS_HOME`）

XOps 默认将配置与运行状态保存在 `~/.xops/`，可通过环境变量 **`XOPS_HOME`** 覆盖：

| 路径 | 用途 |
| --- | --- |
| `~/.xops/config.yaml` | 主配置文件（严格校验 `version: 2` 字段，禁止明文密码与未知字段） |
| `~/.xops/vault/` | 离线 AEAD 加密凭据库目录（启用 `offline` 存储时创建） |
| `~/.xops/vault.key` | 可选 32 字节仅属主可读密钥文件（离线库启用 `unlock: key_file` 时使用） |
| `~/.xops/audit.jsonl` | 本地 JSONL 操作审计日志（路径可在 `policy.guardrail.audit_log` 中自定义） |
| `~/.xops/run/<process_id>.lock` | 进程运行期操作锁，用于异常退出后的启动期自动对账 |
| `~/.xops/run/va.sock` | CLI `passphrase` 离线库同 UID 本地解锁代理套接字（按需拉起，空闲到期或 `xops creds lock` 后自动清理；MCP 永不连接） |
| `~/.xops/journals/` | 可断点续传大文件传输（最高 10 GiB）的校验日志目录 |
| `~/.xops/install-receipt.json` | 安装脚本与 `xops upgrade` 写入的安装来源回执（记录安装方式、仓库、路径、版本与时间，权限 `0600`） |

离线元命令（`xops version`、`xops --help`、`xops upgrade`、`xops config formats`、`xops config schema`）在未初始化时不产生任何磁盘副作用。其余命令在缺少 `config.yaml` 时统一拦截并报错（`not_configured`），直至运行 `xops init`（或 `xops-migrate apply`）以仅属主访问权限（Unix `0700`/`0600`、Windows 仅当前用户 ACL）创建目录与配置文件。完整配置项见 [配置参考](../reference/config)。

## 6. 全局选项与中英双语切换

常用全局选项可置于子命令前或子命令参数内：

- `--lang <en|zh>`：指定本次运行的界面语言（`en` 英文、`zh` 简体中文）。仅当次生效、不写入配置，重复传入时取末次值。
- `--color <auto|always|never>`：控制本次运行的 ANSI 色彩输出。`auto` 按 `stdout`/`stderr` 独立探测 TTY 及 `NO_COLOR` 等标准环境变量；`always`/`never` 强制开启或禁用并覆盖环境变量。仅当次生效、取末次值、优先于 `XOPS_COLOR`，且 `--json` 模式恒不含 ANSI 转义码。
- `--json[=true|1|yes|false|0|no]`：在 `stdout` 输出确定性结构化 JSON，失败时输出统一错误信封。交互式 `tui`、交互式 `ssh`、交互式 `sftp <target>` 与 `exec -t` 不支持 `--json`。
- `--policy <profile>`：指定安全策略档：`direct_operator`（CLI 默认）、`strict_operator`（别名 `strict`）或 `strict_agent`（MCP 默认）。`help`、`version` 与 `upgrade` 子命令之后不接受该标志。
- `--dns-server <spec,...>`：临时覆写自定义 DNS 服务器（支持 UDP/TCP/`tls://`/`https://`），优先于 `XOPS_DNS_SERVERS` 与 `config.yaml` 中的 `dns:`。`help`、`version` 与 `upgrade` 子命令之后不接受该标志。
- `-h` / `--help`、`xops help <command> [subcommand...]`：查看任意命令或子命令帮助，不触发磁盘读写；独立 `-h` 不可与其他短选项合并书写。
- `-V` / `--version`：独立根级版本开关，可配合 `--lang`/`--color`/`--json` 使用，不可置于其他子命令前。

> **参数解析提示**：`ssh` 与 `exec` 支持在目标主机之后继续书写本地选项（如 `xops ssh web-01 -vvv`），遇到首个远端命令词或 `--` 即停止扫描，远端参数（如 `xops ssh web-01 mytool --lang=fr`）原样透传。

### 语言切换与机器契约边界

显示语言按以下优先级探测，不写入配置文件：

```text
--lang > XOPS_LANG > LC_ALL > LC_MESSAGES > LANG > 系统区域（Windows）> en
```

```bash
# 单次切换语言，或为当前 Shell 会话默认启用中文
xops --lang zh --help
export XOPS_LANG=zh
xops hosts list

# 临时切回英文（非法 --lang 值如 --lang fr 以退出码 2 报错）
xops --lang en doctor
```

- 在 `xops tui` 中可随时按大写 **`L`** 实时切换中英文（详见 [终端工作台 (TUI)](./tui)）。
- 为保证脚本、CI 与 AI 解析稳定，`--json` 结构字段名与 `error_code`（含 `doctor --json` / `config import --json` 诊断字段）、全部 7 个 MCP 工具定义与响应、`~/.xops/audit.jsonl` 以及 OpenSSH `xops ssh -O` 控制回执恒保持**规范英文**（完整 POSIX 区域探测规则见 [CLI 命令参考](../reference/)）。

## 下一步

- [从旧版升级迁移](./migration)：使用独立 `xops-migrate` 工具将 `v0.12.0` – `v0.16.0` 升级至 `v0.17.0+`（含 `< v0.12.0` 最早配置的两步升级路径）。
- [主机资产、复用模板与配置同步](./hosts)：使用 Host / Identity / Profile / Node 资产模型、离线同步与临时主机路由规则。
- [凭据路由与密钥管理](./credentials) / [离线加密凭据库 (AEAD)](./offline-store)：录入登录密码、加密私钥口令、TOTP 与提权凭据。
- [SSH、隧道与多路复用](./ssh)：配置跳板机、端口转发、SOCKS5、TUN 与 ControlMaster 连接复用。
- [命令执行与批量并发](./exec) / [SFTP 与 SCP 文件传输](./sftp)：跨平台批量执行、脚本运行与断点续传文件传输。
- [Playbook、护栏与审计](./automation)：声明式多节点编排、安全策略与审计日志。
- [MCP 服务与 HTTP 流式传输](./mcp-http) / [AI 集成与安全边界概览](./agent-skill)：将 XOps 接入 AI 助手并了解安全边界。
