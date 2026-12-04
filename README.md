# XOps CLI (v2)

<div align="center">
  <img src="docs/public/logo.svg" width="88" alt="XOps CLI Logo" />
  <h3>单二进制、零远端依赖的现代 SSH 运维与安全受控 AI 自动化平台</h3>
  <p><b>OpenSSH 兼容 CLI · 并发执行与 Playbook v2 · 并行 SFTP/SCP · Bubble Tea v2 终端工作台 · AEAD 加密凭据库 · 7 工具沙箱 MCP 服务与 Agent Skill</b></p>

  <p>
    <img alt="Go Version" src="https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go" />
    <img alt="Platform" src="https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-4c8bf5?style=flat-square" />
    <img alt="MCP Ready" src="https://img.shields.io/badge/AI-MCP%20%26%20Agent%20Skill-8A2BE2?style=flat-square" />
    <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/License-MIT-2ea44f?style=flat-square" /></a>
  </p>

  <p>
    <a href="https://wentf9.github.io/xops-cli/"><b>📖 在线文档</b></a> ·
    <a href="docs/guide/getting-started.md"><b>🚀 快速开始</b></a> ·
    <a href="docs/guide/migration.md"><b>🔄 v1 升级指南</b></a> ·
    <a href="docs/reference/index.md"><b>⌨️ CLI 参考</b></a> ·
    <a href="docs/reference/config.md"><b>🧩 配置 Schema v2</b></a> ·
    <a href="docs/reference/mcp.md"><b>🤖 MCP 参考</b></a> ·
    <a href="docs/troubleshooting/index.md"><b>🔧 故障排查</b></a> ·
    <a href="README_en.md"><b>English</b></a>
  </p>
</div>

---

**XOps v2** 是基于全新零历史包袱架构重写的单二进制跨平台 SSH/SFTP 运维与 AI 自动化工具箱（Go 1.27+、`CGO_ENABLED=0`），并随附独立只读升级迁移工具 **`xops-migrate`**（ADR-018）：

- **OpenSSH 协议互操作、统一声明式 CLI 解析与 4 槽 52 项选项求解**：完整支持 OpenSSH 短参数肌肉记忆（`-p/-l/-i/-J/-L/-R/-D/-W/-w/-o/-O/-M/-S/-A/-a/-g/-n/-c/-4/-6/-e/-s/-G/-v/-q/-t/-tt/-T/-N/-f`，移除运行期 `-F` 与动态节点解析），统一提供可读长别名（`--port`/`--user`/`--identity`/`--identity-file`/`--jump`/`--proxy-jump`/`--option`/`--cipher`/`--ipv4`/`--ipv6`/`--verbose`/`--quiet`/`--control-path`/`--socket`）、`ssh`/`exec` 目标后本地标志（如 `xops ssh node1 -vvv`）与独立 `-h`/`--` 一致文法；按原生 4 槽（`CLI > 节点 > Profiles > 全局 > 内置默认`）代数求解全部 **52 项** OpenSSH 选项（含 4 态 `ForwardAgent`），并由顶层统一 `dns:`（`servers`/`routes`/`search_domains` 与 `--dns-server`）承接拨号期多 IP 容错与分流解析；支持交互式 `ssh --sudo/--su/--doas`（128-bit 随机 `readyToken` 零提示符猜测握手）、`--remember [--alias]`、四平台跨进程 `-f`/`ControlPersist` 后台脱离、Unix 双向 `SCM_RIGHTS` 原生 `/usr/bin/ssh` ControlMaster 互操作（`xops mux`）与本地/远端（含反向动态 SOCKS5）/SOCKS5（含 Unix）/StreamLocal/L3 TUN（4 字节 AF 帧头）隧道（`xops tunnel`）。
- **结构化资产图、声明式复用模板与离线幂等同步**：Host（支持多别名 `aliases`）/ Identity（`password` 支持省略 `password_ref` 惰性交互口令）/ Profile（命名复用模板，单节点有序去重最多 8 个、无环组合）/ Node（可选 `identity`，静态按 `Node > Profiles > default_identity` 解析；支持持久化 `privilege` 策略与 `execution`）解耦 + 顶层只读 `adhoc_rules`（仅 CLI 末跳生效，CIDR/域名后缀自动路由）+ Tarjan 跳板 DAG 校验（含孤立 `Profile.Proxy`）+ `hosts quick-add` / `hosts probe` / `add-node --verify` + 乐观锁 CAS 落盘；外部 `~/.ssh/config`（支持 `--follow-includes` 递归展开）与 CSV 通过 `xops config import --sync [--prune]` 离线幂等同步并保留手工字段与 Vault 凭据保护；配置采用严格 `version: 2` YAML（`~/.xops/config.yaml`，支持 `XOPS_HOME`），零明文密码字段，零明文密码 CLI 参数；内置 `offline_aead`（Argon2id 主口令与 HKDF-SHA-256 无头 `key_file` 双解锁、`--kdf-helper` 四平台子进程隔离、`creds {inspect,rewrap,reencrypt,clone,restore,prune,enroll-totp,enroll-challenge}` 全生命周期运维）、平台原生 `os_keychain`（Windows Credential Manager / macOS Keychain / Linux Secret Service）、`external_helper`（JSON v2 stdin/stdout）与 `none` 四类凭据存储；旧版用户可通过独立 [`xops-migrate`](docs/guide/migration.md) 无损迁移旧 Schema v2 配置、离线库、三平台钥匙串与 Playbook。
- **批量并发、纯 Go 交互工作台与 Playbook v2**：支持单机/批量并发 `exec`（含批量提权、`--shell <file|-> -- <args...>`、`--symlink-policy` 与非 TTY 管道 stdin 自动脚本模式）、批量多目标上传与双远端零本地落盘流式直转 `scp`（含提权 `sftp-server` 与纯 Go `stderr` 进度条）、纯 Go 零依赖 `sftpshell` 行编辑器（UTF-8/CJK 列宽、`Ctrl+R`、Tab 补全、500 行历史、`glob`/`cp`/`ll` 及全走引擎门控的 `lmkdir`/`lrm`/`lcp`/`lmv`/`!`/`shell`/`exec`）、全功能 Bubble Tea v2 `tui` 工作台（单一托管视图、3 实体节点 CRUD（支持 Profile 绑定与省略身份继承）、`Ctrl+T` 探测、多选批量标签、纯 `[]byte` Vault 加解锁、彩色监控进度条、明暗自适应主题与 Docker 容器日志）以及声明式 Playbook v2（`shell`/`script`/`copy`/`template`/`ensure`）；全链路严格区分三态结果，面对 `OutcomeUnknown` 显式标记 `do_not_retry` 严禁自动重试。
- **Fail-Closed 安全护栏、受控 `doctor --fix`、O(1) 审计对账与沙箱 MCP**：所有操作经能力门控签发、强制执行全策略档 `policy.guardrail.blocked_patterns`（UTF-8 Glob 黑名单）并同步写入 `audit.jsonl`（含启动期 O(1) 进程锁崩溃对账）；`xops doctor` 默认严格只读，可选 `--fix [--dry-run] [--yes]` 执行 4 类确定性安全白名单修复；内置 **7 个强类型判别式 MCP 工具**（`stdio` 与内置 Bearer Token 三选一鉴权的 Streamable HTTP 双传输 + 10 GiB 双代 WAL 流式端点，支持 `nodes` 29 动作含 Profile CRUD/`set_default_identity`/沙箱流式 `upsert`、`terminal_exec` 输出折叠与单租约 `remote_cache`/`local_artifact`、`file` 行号切片/单租约目录树/`fuzzy_indent`、`transfer` 10 动作含沙箱 `upload`/`download`、`tunnel` 9 动作含 `list`/`request_id`/`ttl_seconds`），默认启用 `strict_agent` 熔断档、强制全 Vault `read_only: true` 并**物理禁用 `OperatorReadFS`、`adhoc_rules`、文件导入与 `prune`**。
- **原生中英双语国际化与规范英文机器契约**：内置纯内存 `embed.FS` 英文（`en`）与简体中文（`zh`）双语词库（12 对镜像共 **1,978** 条双语词条），通过全局 `--lang <en|zh>` 与 `XOPS_LANG` 无持久化零触盘切换；严格按 `--lang > XOPS_LANG > LC_ALL > LC_MESSAGES > LANG > OS Locale > en` 探测（`LC_ALL=C`/`POSIX` 显式解析为 `en` 并阻断 `LANG`，Windows 读取 `GetUserDefaultLocaleName`）；TUI 工作台支持按大写 **`L`** 实时热切换中英文并同步接管交互提示；同时所有机器契约（`--json` 结构字段名与 `error_code`、`doctor`/`config import` 的 `--json` 诊断字段与 `approval_challenge.reason`、MCP 7 工具描述与响应、审计日志 `audit.jsonl`、OpenSSH `-O` / `mux` 控制输出）恒保持规范英文，不受界面语言影响。

---

## ⚡ 快速上手

### 1. 安装或从源码构建

```bash
# Linux / macOS 一键安装预编译二进制
curl -fsSL https://raw.githubusercontent.com/wentf9/xops-cli/master/install.sh | bash
```

```powershell
# Windows (PowerShell 5.1+，无需管理员权限)
irm https://raw.githubusercontent.com/wentf9/xops-cli/master/install.ps1 | iex
```

```bash
# 从源码构建（需 Go 1.27+，CGO_ENABLED=0 原生支持 Linux / macOS / Windows）
git clone https://github.com/wentf9/xops-cli.git && cd xops-cli && make build
./bin/xops version
```

### 2. 导入现有资产并体检

```bash
# 预览并离线导入/同步 ~/.ssh/config（支持 --follow-includes 递归展开与 --sync --prune 幂等同步；同样支持 --format csv）
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync --plan
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync

# 查看资产并执行只读健康诊断（校验 DAG、凭据引用与旧版配置共存探测）
xops hosts list
xops doctor

# 如需从旧版 v1 (schema_version: 2) 升级，请使用独立迁移工具 xops-migrate：
xops-migrate plan --json
xops-migrate apply
```

- 升级迁移完整步骤参阅：[从旧版（v1）升级至 v2 迁移指南](docs/guide/migration.md)

### 3. 连接主机、并发执行与打开 TUI 工作台

```bash
# 直接 SSH 登录或透传 OpenSSH 选项与跳板链
xops ssh web-01
xops ssh -J bastion -i ~/.ssh/id_ed25519 deploy@192.0.2.10

# 跨节点并发执行并实时流式输出（支持 --json 输出规范 JSON/v2）
xops exec --tags web --exclude-nodes web-maint-01 --concurrency 5 --stream -- uptime

# 启动全功能 Bubble Tea v2 终端工作台（3 实体 CRUD/多选标签/Vault 加解锁/指标/Docker 日志/操作 + Enter 接管 SSH + 大写 L 热切中英文）
xops tui
```

### 4. 全局选项与中英双语切换

几乎所有命令均支持统一的前置或子命令级全局选项：`--lang <en|zh>`、`--json`（交互式 `tui` 与交互式 `sftp <target>` 不支持）、`--policy <profile>`、`--dns-server <spec,...>`、`-h`/`--help`；`-V`/`--version` 仅在根命令/子命令前可用。

```bash
# 按需切换简体中文或英文界面（可置于子命令前或后、'--' 之前，末次生效，零持久化且 --help/version 零触盘）
xops --lang zh --help
xops version --lang zh
XOPS_LANG=zh xops hosts list

# 远端命令参数不受影响：ssh / exec 支持目标主机后书写已知本地标志，遇首个远端命令词或 '--' 后停止扫描
xops ssh web-01 -vvv
xops ssh web-01 mytool --lang=fr
```

- **语言探测优先级**：`--lang > XOPS_LANG > LC_ALL > LC_MESSAGES > LANG > OS Locale > en`。其中 `LC_ALL=C` / `POSIX` 会显式解析为 `en` 并阻断更低优先级的 `LANG`；Windows 在环境变量全空时查询系统 `GetUserDefaultLocaleName`；非法 `--lang` 值（如 `--lang fr`）会以退出码 `2`（`usage_error`）失败关闭。
- **TUI 实时热切换**：在 `xops tui` 中按大写 **`L`** 可即时在中英文间切换全部视图（与小写 `l` 日志流区分，过滤模式 `/` 下不误触，并同步更新 `Enter` 接管 SSH 会话时的交互提示语种）。
- **机器契约规范英文边界**：无论启用何种显示语言，`--json` 结构字段名与 `error_code`（仅面向人工阅读的 `error`/`diagnostic` 文本本地化，`doctor --json` / `config import --json` 诊断字段与 `approval_challenge.reason` 保持规范英文）、MCP 7 工具描述与 JSON-RPC 响应、`~/.xops/audit.jsonl` 审计日志以及 OpenSSH `-O` / `mux` 控制输出恒为规范英文。

---

## 🛠️ 核心能力速览

### 1. 资产图、复用模板（Profiles）、离线同步与 4 槽 52 项选项

```bash
# 创建复用模板与默认身份，并用 quick-add 一行建档
xops hosts create-identity --id id-deploy --user deploy --auth-kind private_key --key-path ~/.ssh/id_ed25519
xops hosts set-default-identity id-deploy
xops hosts profiles add --id prod-bastion --jump bastion --privilege sudo --tag prod
xops hosts quick-add --id web-01 --profile prod-bastion --tag web 192.0.2.10

# 解析最终生效连接计划（3 级目标解析 + 4 槽 52 项选项折叠与摘要）与校验跳板 DAG
xops hosts resolve web-01 --json
xops hosts validate-dag

# 离线递归同步 ~/.ssh/config（保留手工维护字段并保护带 Vault 凭据的实体）或导入 CSV
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync --prune --plan
xops config import --format csv --file ./hosts.csv --plan
```

- 详见：[主机资产、复用模板与配置同步](docs/guide/hosts.md) · [配置 Schema v2 参考](docs/reference/config.md)

### 2. 零明文凭据库与多后端路由

```bash
# 初始化并检查本地离线 AEAD 凭据库（Argon2id + XChaCha20-Poly1305）
xops creds init
xops creds status
xops creds doctor

# 交互式录入登录密码、加密私钥口令或节点提权密码（零明文 CLI 标志）
xops creds enroll-password --id id-app --user app --store offline
xops creds enroll-key --id id-key --user deploy --key-path ~/.ssh/id_ed25519 --store offline
xops creds set-node-privilege --node web-01 --store offline

# 原子轮换凭据与安全垃圾回收（引用未清空时拒绝删除）
xops creds rotate offline/old-item --store offline
xops creds gc offline/orphan-item
```

- 详见：[凭据路由与密钥管理](docs/guide/credentials.md) · [离线加密凭据库](docs/guide/offline-store.md)

### 3. SSH、隧道、ControlMaster 多路复用与 SFTP/SCP

```bash
# 单目标或批量提权执行（sudo / su / doas）与明确启动方言
xops exec --sudo --password-ref offline/web01-sudo web-01 -- systemctl status nginx
xops exec --dialect powershell --interpreter pwsh win-01 -- 'Get-Process | Select-Object -First 5'

# 本地 (-L)、远端 (-R)、动态 SOCKS5 (-D)、Stdio (-W)、StreamLocal 或 L3 TUN (-w) 转发，及跨进程 ControlMaster 复用
xops tunnel local web-01 127.0.0.1:18080:127.0.0.1:80
xops ssh -M -f -N -S /tmp/xops-mux-web01.sock -o ControlPersist=10m web-01
xops mux check -S /tmp/xops-mux-web01.sock web-01

# 并行可续传 SCP 与单步/交互式 SFTP
xops scp -r --resume --concurrency 4 ./dist web-01:/srv/app/
xops sftp patch --old "debug=true" --new "debug=false" web-01 /srv/app/app.ini
xops sftp web-01
```

- 详见：[SSH、隧道与多路复用](docs/guide/ssh.md) · [命令执行与批量并发](docs/guide/exec.md) · [SFTP 与 SCP 文件传输](docs/guide/sftp.md) · [终端工作台 (TUI)](docs/guide/tui.md)

### 4. Playbook v2、护栏策略与审计对账

编写声明式 Playbook v2（`deploy.yaml`，同时支持严格 JSON）：

```yaml
version: 2
id: deploy-web
name: "Deploy Nginx Web Fleet"
on_error: fail_fast # fail_fast | continue | abort
target:
  tags: [web]
  exclude_nodes: [web-maint-01]
vars:
  app_port: "8080"
steps:
  - id: ensure-nginx
    name: "Ensure nginx is installed"
    action:
      kind: ensure
      check:
        kind: shell
        command: "nginx -v"
      action:
        kind: shell
        command: "apt-get update && apt-get install -y nginx"
  - id: render-conf
    name: "Render and atomically upload config"
    action:
      kind: template
      source: "./nginx.conf.tmpl"
      dest: "/etc/nginx/nginx.conf"
      mode: "0644"
      overwrite: true
      atomic: true
  - id: reload-nginx
    name: "Reload nginx"
    action:
      kind: shell
      command: "systemctl reload nginx"
```

```bash
# 纯离线 AST 与 Schema 校验（不初始化引擎、不连远端）
xops playbook validate deploy.yaml

# 执行 Playbook（支持 --var、--target、--concurrency、--scoped-root、--policy、--json）
xops playbook run deploy.yaml --var app_port=8081 --concurrency 2 --json

# 审计日志查询与跨进程崩溃锁 O(1) 对账
xops audit tail --limit 20
xops audit reconcile --json
```

- 详见：[Playbook v2、护栏与审计](docs/guide/automation.md)

### 5. AI 集成：7 工具沙箱 MCP 服务 & `xops-agent` Skill

#### 方式 A：内置 MCP 服务端（Claude Desktop / Cursor / Codex / Antigravity）

```bash
# stdio 模式（默认 strict_agent 安全档，物理 0 OperatorReadFS）
xops mcp serve --transfer-root ~/.xops/transfers

# Streamable HTTP 模式（默认仅绑定 127.0.0.1:8080；支持顶层 mcp: 配置、内置 Bearer Token 三选一鉴权与 10 GiB 流式端点）
xops mcp serve --transport http --listen 127.0.0.1:8080 --token-ref offline/mcp-token --transfer-root ~/.xops/transfers
```

> **安全边界提示**：MCP 模式出于最小权限隔离物理禁用了 `OperatorReadFS`（仅允许访问 `ScopedRootFS` 沙箱目录），同时强制全部 Vault 为 `read_only: true`（`offline_aead` `unlock: key_file` 默认注入 `5m` 空闲自动锁 TTL）并禁止 `key_file`/`token_file` 落入沙箱。使用本地私钥文件（`AuthPrivateKey`）的节点在 MCP 模式下**请提前将密钥加载到 `ssh-agent`**（或使用 `kind: agent` / `key_file` 只读 Vault / 系统钥匙串）。

- 详见：[MCP 服务与 HTTP 流式传输](docs/guide/mcp-http.md) · [MCP 隧道与多路复用工具](docs/guide/mcp-tunnels.md) · [MCP 7 工具协议参考](docs/reference/mcp.md)

#### 方式 B：`xops-agent` Agent Skill

让支持 Skill 的 AI 助手在本地直接调用 `xops` CLI（搭配 `--json` 与 `--policy`）：

```bash
npx skills add https://github.com/wentf9/xops-cli --skill xops-agent
# 或在源码仓库内一键安装
make install-skill
```

- 详见：[Agent Skill 与 AI 集成概览](docs/guide/agent-skill.md) · [`skills/xops-agent/SKILL.md`](skills/xops-agent/SKILL.md)

---

## 📄 开源协议

本项目基于 [MIT License](LICENSE) 开源。
