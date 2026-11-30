# XOps v2 与旧版基线（`feat/openssh-compatibility`）全量功能差异分析

> **核验基线**：
> - **旧版基线**：`feat/openssh-compatibility`（`ee77ac49c4924bdc6e71841d8904fedc2c0dd283`）
> - **最新 v2**：`refactor/v2-architecture`（`71c4e51d4ceda458b29da8ba319674805bbffea4`，已锁 `core/v1.3.2`，含 ADR-019 v2.2 SSH/OpenSSH 兼容性全量补齐、多平台 CI 与原生 Mux 竞态修复）
> - **文档性质**：只读源码级功能比对基线文档，用于追踪 v2 架构演进成果、语义变化与待决策的功能缺口/回归项；所有关键结论均附精确 `路径:符号`。

---

## 1. 全局概览与体量对比

| 维度 | 旧版基线 (`feat/openssh-compatibility`) | 最新 v2 (`refactor/v2-architecture`) |
| :--- | :--- | :--- |
| **Go 工具链与模块结构** | Go `1.26.0`，单模块 `go.mod` | Go `1.27.0`，三模块 Workspace（[`go.work`](../../go.work)：根 CLI + `core/` + `tools/xopsvet/`，永久 0 `replace`） |
| **发布二进制** | 单二进制 `xops`（内嵌旧配置兼容与迁移） | 双二进制：`xops`（[`cmd/xops/main.go`](../../cmd/xops/main.go)，零 v1 兼容）+ 独立迁移工具 `xops-migrate`（[`cmd/xops-migrate/main.go`](../../cmd/xops-migrate/main.go)，ADR-018 编译期隔离） |
| **代码规模（不含 `testdata`）** | 53 生产包 / 502 生产文件（~156.5K LOC）；867 测试文件（~295.6K LOC） | 121 生产包 / 816 生产文件（~180.3K LOC，含 `xopsvet` 14.7K 与 `migrate` 17.0K）；373 测试文件（~132.1K LOC，含 TCK 与万种子 DST） |
| **直接第三方生产依赖** | 30+ 项（含 `cobra`/`pflag`、`pkg/sftp` v1+v2、`modelcontextprotocol/go-sdk`、`go-i18n/v2`、`bubbles/v2`、`huh/v2`、`creack/pty`、`x/conpty`、`vt10x`、`progressbar/v3`、`x/term`） | 仅 8 项（`bubbletea/v2`、`lipgloss/v2`、`purego`、`godbus/dbus/v5`、`go.yaml.in/yaml/v3`、`x/crypto`、`x/sys`、`x/text`；其余 CLI/SFTP/MCP/i18n/PTY 全部纯 Go 自研） |
| **正式发布平台矩阵** | Linux / macOS / Windows（`amd64`/`arm64`；FreeBSD 仅局部源码且离线库 KDF 报错） | Linux / macOS / Windows / **FreeBSD**（全四平台 `amd64`/`arm64`、`CGO_ENABLED=0`，双二进制同发） |

### 一页式核心变化速览

- **v2 显著新增与强化的功能**：
  1. **统一结构化机器契约**：全 CLI 统一 `--json`（确定性 `encoding/json/v2`）+ 统一 `ErrorEnvelope` 错误码 + 标准化退出码 + 规范英文/人类界面双轨延迟渲染 i18n（499 → 1,704 词条，TUI 大写 `L` 热切）。
  2. **安全门控与可观测体系下沉至全引擎**：移除 `guardrail.disabled` 与 `allow/downgrade` 回退；CLI/TUI/Playbook/MCP 统一走 `gate.WithAuthorized` + `ApprovalFSM` + 全 Profile 黑名单 + O(1) 跨进程崩溃审计对账（`xops audit`）+ `strict_agent` 不可逆 `Halted` 熔断 + MCP `OperatorReadFS == nil` 编译期/运行期物理隔离（ADR-019 进一步补齐独立 `MCPSession`、`DisallowForwardAgent=true`、`DisallowNativeMux=true`、`-L`/`-D` 本地 Unix 内核级目录约束、`AllowFullAdHocTier4=false` 与 `AllowDNSResolve=false`）。
  3. **SSH/OpenSSH 与协议纵深（ADR-019 v2.2 全量补齐）**：完整支持 57 项 OpenSSH 选项（含 5 项 `Canonicalize*` 两轮 DNS 规范化与 4 态 `ForwardAgent`）、`Match originalhost`/`user`/`localuser`/`canonical`/`!canonical`/`final`、`xops ssh -G` 配置导出与 `-v`/`-vv`/`-vvv`/`-q` 无损 stderr 诊断；补齐 TUN L3 `tun@openssh.com` 4 字节 OpenBSD AF 帧头编解码（含 ControlMaster 长度前缀单包帧）、`-W` Stdio 转发、`-R` 反向动态 SOCKS5（默认防 SSRF）、`-D` Unix 套接字、`-s` Subsystem、`EscapeChar` 本地转义（`~.`/`~^Z`/`~#`/`~?`/`~~`）、`LocalCommand`、`IdentitiesOnly=yes` 配合 agent 公钥过滤 + `<key>-cert.pub` 自动发现 + 惰性私钥口令（守 `INV-F1`）与 `SSH_ASKPASS` 能力解耦；同时支持跨平台 `xops-stream-mux@xops.dev`、Unix 双向 `SCM_RIGHTS` 原生 OpenSSH `PROTOCOL.mux` v4 互操作、`-f`/`ControlMaster=auto + ControlPersist` 跨进程脱离后台化、`-O conninfo|channels` 与批量 `-O forward/cancel`；纯 Go SFTP v3 客户端 + `SSH_FXP_FSTAT (dev,ino)` 锚定 + `hardlink`/`posix-rename`/`fsync` + `TransferFSM` 10 GiB 双代 WAL + `xops sftp` 15 个非交互单步子命令。
  4. **MCP 与自动化**：0 SDK 重构 Stdio + Streamable HTTP/SSE + `/transfers/{id}/stream` + `/healthz`，统一 7 工具（`nodes` 21 action、`terminal_exec`+`terminal_session`、`file` 9 action、`tunnel` 8 action 含 Mux、`gui` 含 X11/VNC 会话）；Playbook v2 增加 `validate`、`when_tags`、`exclude_*`、`EnsureFSM` 全动作收敛、`doas` 提权；Vault 升级为 XChaCha20-Poly1305 + Linux 纯 Go DH 加密 SecretService + `SecretBox`/`runtime/secret` + `xops-migrate` 独立无损迁移器（ADR-019 联动后残余不兼容项由 7 类收敛至 6 类）。

- **相较旧版基线在 v2 中移除、收缩或有意收紧的能力（ADR-019 v2.2 已清零全部 15 项 SSH/OpenSSH 缺口）**：
  1. **SSH / OpenSSH 刻意保留的差异与边界**：`ProxyCommand` 与 `LocalCommand` 改为零 Shell 先分词后单遍展开（防注入，含管道/重定向需显式包 `sh -c '...'`）；TUN L2 `ethernet` 模式暂显式返回 `ErrUnsupported`（L3 `point-to-point` 完整互通）；`OriginManaged` 与 MCP `OriginAdHoc` 保持 Tier-4 安全裁剪（CLI `OriginAdHoc` 开放完整 Tier-4）；`SSH_ASKPASS` 仅作用于 SSH 认证与主机密钥确认（Vault 解锁与 `PromptApproval` 物理拒绝）；`xops ssh` 移除旧版非标准扩展旗标（`--host`/`--password-stdin`/`--otp`/`--remember`/`--sudo` 等）。
  2. **交互式体验大幅收缩**：
     - **`sftpshell`**：移除 Bubble Tea 行编辑器（无历史持久化 `~/.xops_sftp_history`、无 `Ctrl+R`、无 Tab 补全、无字素编辑）、无 glob 展开、移除 `cp`/`lmkdir`/`lrm`/`lcp`/`lmv`/`ll`/`shell`/`lshell`/`exec`/`lexec`/`!`、无进度条与非 TTY batch 遇错即停。
     - **`tui`**：改为纯只读观测+SSH 接管工作台，移除节点增删改表单（`n`/`e`/`d`）、多选与批量标签（`Space`/`a`/`v`/`g`）、Vault 加解锁（`Ctrl+L`/`Ctrl+U`）、远端日志扫描/手动路径/Docker 日志选择与高亮（固定默认 `/var/log/syslog`）、监控彩色进度条/暂停/升降序与明暗背景自适应。
     - **首连自动保存与探测**：移除 `ssh/scp/sftp --remember`、独立 `xops host probe [--all] [--save]` 与 `xops config doctor --fix`；`PendingEnrollFSM` 与 `ProbeShell` 已在引擎层就绪，但 CLI 尚未绑定独立入口。
  3. **批处理与离线库维护收缩**：
     - **`scp`**：移除批量多目标上传（`--host`/`-I`/`--tag`/`--exclude`）、远端到远端中继、`--sudo` SFTP、进度条与覆写确认。
     - **`exec`**：移除 `--shell <script>`、stdin 脚本文本模式、`-I/--ifile` 与批量 `--sudo`（多机提权需走 Playbook）。
     - **Playbook**：不再对非 `template` 步骤（`shell`/`script`/`copy`/`ensure`）执行 `{{ .Var }}` 模板插值；移除 `--dry-run` 与 `~/.xops/playbooks/` 隐式路径搜索。
     - **Offline Vault**：移除 `credential store {rewrap, reencrypt, probe, inspect, resume, restore, clone, prune}`（当前无在线改密/切解锁模式与 DEK 轮换）及内置 `pass` 直连后端；主 CLI 默认在进程内执行 Argon2id（未接线 `kdfhelper` 子进程/cgroup 隔离）。
     - **MCP 细粒度特性**：移除 `terminal` 自动输出折叠及远端 `.cache/xops-mcp` 日志落盘、`file patch` 模糊缩进对齐/`read` 行号范围/`stat` 2 级过滤树/`.json` lint、Stdio 直接本地目录递归传输、`tunnel` `list`/`requestID`/`ttlSeconds` 以及 `transfer.py` 客户端脚本。

---

## 2. CLI 命令体系、全局选项与参数路由

### 2.1 顶层与多级子命令全景对照

旧版基于 `cobra`/`pflag` 注册 13 个顶层命令（`cmd/root.go:registerCommands`）；v2 零第三方 CLI 框架重构为自研词法游标 [`internal/entry/cli/clikit/flags.go`](../../internal/entry/cli/clikit/flags.go)（`FlagCursor`），拆分为 **`xops`（16 顶层入口，[`internal/entry/cli/app.go`](../../internal/entry/cli/app.go)）** + **`xops-migrate`（5 顶层入口，[`cmd/xops-migrate/main.go`](../../cmd/xops-migrate/main.go)）**。

| 状态 | 旧版命令 (`feat/openssh-compatibility`) | 最新 v2 命令 (`refactor/v2-architecture`) | 核心差异与源码定位 |
| :--- | :--- | :--- | :--- |
| **保留/增强** | `ssh` (`cmd/ssh.go:NewCmdSsh`) | `ssh` ([`cmdssh/ssh_run.go`](../../internal/entry/cli/cmdssh/ssh_run.go):`RunSSH`) | ADR-019 全量补齐 OpenSSH 标志（新增 `-W/-A/-a/-g/-n/-c/-4/-6/-e/-s/-G/-v/-vv/-vvv/-q`，`-O` 含 `conninfo\|channels` 与批量 `forward/cancel`，`-f` 跨进程后台脱离）；移除旧版非标准 `--host/--password-stdin/--otp/--remember/--alias/--sudo` |
| **保留/重构** | `exec` (`cmd/exec.go:NewCmdExec`) | `exec` ([`cmdssh/exec.go`](../../internal/entry/cli/cmdssh/exec.go):`RunExec`) | 新增 `--all/--nodes/--tags/--exclude-nodes/--exclude-tags/--concurrency/--fail-fast/--timeout/--workdir/--env/--doas/--privilege*` 与 `-S`（ControlPath）；移除 `--ifile/--cmd/--shell/--task/-x/--remember` 及批量 `--sudo` |
| **保留/重构** | `scp` (`cmd/scp.go:NewCmdScp`) | `scp` ([`cmdtransfer/scp.go`](../../internal/entry/cli/cmdtransfer/scp.go):`RunSCP`) | 仅保留双位置参数单目标上传/下载；新增 `-p/--resume/--no-clobber/--expand-into-dir/--symlink-policy/--local-root/--perm/--chunk-size/--concurrency/--max-files/--max-bytes/--expected-digest` |
| **保留/扩展** | `sftp`（交互 Shell / 非 TTY batch） | `sftp`（交互 Shell + **15 个单步子命令**，[`cmdtransfer/sftp.go`](../../internal/entry/cli/cmdtransfer/sftp.go)） | 新增 `ls`, `stat`, `cat`, `read`, `write`, `patch`, `mkdir`, `mv`, `rename`, `rm`, `rmdir`, `chmod`, `realpath`, `readlink`, `recover`（全支持 `--json`） |
| **保留/重构** | `tui` (`cmd/tui.go:NewCmdTui`) | `tui` ([`cmdops/subentry.go`](../../internal/entry/cli/cmdops/subentry.go):`RunTUI`) | 新增 `--node`/`--refresh`/`--no-alt-screen`，拒绝 `--json`；转为只读观测+SSH 接管工作台 |
| **保留/重构** | `mcp {serve, recover}` | `mcp [serve]` ([`cmdops/mcp_parse.go`](../../internal/entry/cli/cmdops/mcp_parse.go)) | `serve` 可省略；**移除 `mcp recover`**（恢复迁入启动自检、`sftp recover` 与 MCP `transfer(action="recover")`） |
| **保留** | `version` (`-v`/`--version`), `help` | `version` (`-V`/`--version`), `help` (`-h`/`--help`) | 短旗标 `-v` 改为 `-V`；纯内存零触盘、支持 `--json` 与 `--lang` |
| **重命名/重构** | `play <file>` (`cmd/play.go`) | `playbook`（别名 `play`）-> `validate`, `run` ([`cmdops/playbook.go`](../../internal/entry/cli/cmdops/playbook.go)) | 拆分离线 AST 校验 `validate` 与门控执行 `run` |
| **重命名/重构** | `host` (`h`/`hosts`/`inventory`/`inv`) | `hosts`（别名 `host`/`inventory`）([`cmdasset/hosts_query.go`](../../internal/entry/cli/cmdasset/hosts_query.go)) | 吸收 `identity` CRUD，新增 `resolve`（含 `--resolve-dns` 两轮规范化）/`validate-dag`/`check-secret-refs` 与三元 CAS CRUD；移除 `probe`/`import`/`tags`/`tag`/`credential` |
| **重命名/重构** | `credential` (`cred`/`cr`) | `creds`（别名 `cred`/`vault`）([`cmdasset/vault.go`](../../internal/entry/cli/cmdasset/vault.go)) | 新增 `status/init/unlock/lock/refs/enroll-key/enroll-password/set-node-privilege/rotate`；移除 `store {probe,inspect,rewrap,reencrypt,resume,restore,clone,prune}` 与 `migrate`/`finalize-migration` |
| **重构** | `config` (`cfg`) -> `doctor [--fix]` | `config` -> `formats`, `import` ([`cmdasset/config_import.go`](../../internal/entry/cli/cmdasset/config_import.go)) | 专职外部格式导入（`openssh`/`csv`），原配置体检并入顶层 `doctor` |
| **新增** | *无*（仅 `ssh -L/-R/-D/-w`） | `tunnel`（别名 `forward`）-> `[start], local, remote, dynamic, tun` ([`cmdssh/tunnel.go`](../../internal/entry/cli/cmdssh/tunnel.go)) | 独立端口与 TUN 隧道命令族（支持 `-R` 反向动态 SOCKS5 与 `-D` 本地 Unix 套接字） |
| **新增** | *无*（仅 `ssh -M/-S/-O`） | `mux` -> `start, check/status, info/conninfo, channels, forward, cancel, exit, stop, proxy, daemon` ([`cmdssh/mux.go`](../../internal/entry/cli/cmdssh/mux.go)) | 独立 ControlMaster 多路复用管理命令族（支持 `info`/`channels` 查询与跨进程脱离守护） |
| **新增** | *无*（分散于 `config/credential doctor`） | `doctor` ([`cmdops/doctor.go`](../../internal/entry/cli/cmdops/doctor.go)) | 统一只读零泄露健康诊断（`--scope all\|inventory\|vault`, `--check-vault`, `--check-keys`） |
| **新增** | *无* | `audit` -> `reconcile, list, tail, inspect` ([`cmdops/audit.go`](../../internal/entry/cli/cmdops/audit.go)) | O(1) 崩溃审计对账与 `audit.jsonl` 检索 |
| **新增（独立）** | *无*（内嵌于 `credential migrate`） | `xops-migrate` -> `plan, apply, playbook, version, help` ([`cmd/xops-migrate/main.go`](../../cmd/xops-migrate/main.go)) | 独立编译期隔离的跨版本配置/凭据/Playbook 迁移二进制 |
| **移除** | `init`, `identity` (`id`/`auth`) | *移除*（合并至 `config import` / `hosts` / `vault`） | v2 写操作自动按需 `EnsureRoot` 建配置；身份 CRUD 并入 `hosts` |

### 2.2 全局选项、参数路由与输出契约差异

- **全局选项**：旧版提供 `--log-level`/`--debug`/`--lang`/`--color`（`cmd/root.go:initRootFlags`）；v2 全局改为 `--lang <en|zh>`、`--json[=true|false]`、`--policy <direct_operator|strict|strict_operator|strict_agent>`、`-F`/`--ssh-config <file>`、`-h`/`--help`、`-V`/`--version`，移除 `--log-level`/`--debug`/`--color`（`xops ssh` 侧已通过 ADR-019 补齐 OpenSSH 原生 `-v`/`-vv`/`-vvv`/`-q` stderr-only 无损诊断分级）。
- **参数路由与 `--lang` 扫描**：
  - 旧版 `cmd/argument_routing.go:normalizeCommandArgs` 允许在 `ssh`/`exec` 目标主机**之后**再写本地 flags 并自动插 `--`；但 `cmd/cli/main.go:parseLangFromArgs` 全量盲扫 `os.Args`，可能误拦远端命令中的 `--lang`。
  - v2 [`clikit/lang_scan.go`](../../internal/entry/cli/clikit/lang_scan.go):`ScanPreFlags` 实现命令与带值选项感知的词法状态机，遇 `--` 或 `ssh`/`exec` 首个位置参数即停止扫描以原样透传远端参数；`ssh`/`exec` 严格遵循 OpenSSH 惯例，不再接受位于目标主机之后的本地选项。
- **Target Selector**：旧版支持 `openssh:` 字符串前缀与 `--host` flag（`pkg/config/target_ref.go`）；v2 取消 CLI 层 `openssh:` 前缀与 `--host`，改以强类型 `inventory.NodeOrigin` + `inventory.TargetKey` 区分命名空间，按 `Managed > OpenSSHVirtual > AdHoc` 解析（[`targetparse.go`](../../core/internal/usecase/inventory/targetparse/targetparse.go)）。
- **结构化输出与退出码**：旧版仅 `credential store` 支持 `--json`；v2 全命令族（交互 `tui` 和交互 `sftp` 除外）统一支持确定性 JSON/v2 输出与 [`clikit/jsonout.go`](../../internal/entry/cli/clikit/jsonout.go):`ErrorEnvelope`（35+ 稳定英文 `error_code`），退出码标准化为 `0` / `1` / `2`（usage）/ `128+sig` / `255`（SSH/NotStarted/Unknown/PostAuditError，[`clikit/exitcode.go`](../../internal/entry/cli/clikit/exitcode.go)）。

---

## 3. 资产配置、拓扑校验、诊断与跨大版本迁移

### 3.1 文件布局、环境变量与配置 Schema

| 维度 | 旧版 (`pkg/config/*`, `pkg/models/types.go`) | 最新 v2 ([`internal/host/store`](../../internal/host/store/inventory_store.go), [`yamlcodec`](../../internal/host/store/yamlcodec/config_codec.go), [`core/domain/inventory`](../../core/domain/inventory/entities.go)) |
| :--- | :--- | :--- |
| **配置文件与状态目录** | `~/.xops/xops_config.yaml`；分散支持 `XOPS_CONFIG_DIR`、`XOPS_CONFIG_PATH`、`XOPS_CREDENTIAL_DIR`、`XOPS_KEY_PATH`、`XOPS_JOURNAL_DIR` | `~/.xops/config.yaml`（0600，8 MiB 上限）；所有路径变量统一收敛至单一 **`XOPS_HOME`**（WAL 位于 `journals/`、审计位于 `audit.jsonl`、崩溃锁位于 `run/<pid>.lock`） |
| **顶层 Schema** | `schema_version: 2`（含 `credential`, `identities`, `hosts`, `nodes`, `guardrail`, `mcp`, `password_prompt_pattern`, `execution`, `ssh_options`） | `version: 2` + 乐观锁 `revision`（`KnownFields(true)` 拒未知字段/重复键/多文档），重组为 `vault`, `policy`, `options`, `execution`, `mcp`（`auth` 三选一互斥）, `inventory.{known_stores,hosts,identities,nodes}`；时长禁用裸 `time.Duration` 统一 `algebraic.Duration` |
| **并发落盘契约** | `<config>.lock` 排他锁 + SHA-256 比对 | `*os.Root` + 同目录旁路锁 + CAS `ports.Revision` + 失败持锁复核返回精确 `ports.DurabilityOutcome`（区分 `AppliedNotDurable` 与 `OutcomeUnknown`，INV-F3） |
| **实体模型演进** | `Host`(Alias/Address/Port)；`Identity` 扁平含遗留明文字段与单 `KeyPath`；`Node` 含 `ProxyJump string`、6 态 `SudoMode` 及明文 `SuPwd`；仅 `Node` 有 `Tags` | 全私有字段 + `valid bool` 零值最严；`Host`/`Identity`/`Node` 均有强校验 `Tags` 与 `Description`；`Identity.Auth` 重构为 5 变体封闭和类型（`*AuthPassword`/`*AuthPrivateKey` 多密钥+INV-F1 强制成对指纹绑定/`*AuthAgent`/`*AuthKeyboardInteractive`/`*AuthComposite`）；`Node` 用封闭 `option.ProxyRoute` + 5 态 `PrivilegePolicy`（新增 `doas`）+ 持久化 `NodeOrigin` |
| **DAG 环检** | 逐链遍历（`pkg/config/proxy_jump_cycle.go`，最大深 64） | 跨命名空间（`managed:` / `openssh:`）**Tarjan SCC 算法**（[`dag.go`](../../core/domain/inventory/dag.go)、[`tarjan.go`](../../core/domain/inventory/internal/invgraph/tarjan.go)），O(V+E) 检出全量环路、拓扑排序与精确去重上游祖先跳数，暴露 `xops hosts validate-dag` |
| **外部导入 / 导出** | `xops init` 读盘导 `~/.ssh/config`；`xops host import` **接受明文 CSV 密码列**且默认联网验证，支持 `-T` 导出空白 CSV 模板 | 统一 `ports.FormatImporter` -> `ImportBundle` -> `PlanImport`（`xops config formats` / `xops config import --format openssh\|csv --plan\|--dry-run`）；`OpenSSHImporter` 纯内存零触盘；`CSVImporter` **Fail-Closed 封禁 11 种明文机密列**（[`importer_csv.go`](../../internal/host/store/importer_csv.go)）；移除 CSV 模板导出，改用 `hosts list --kind all --json` |

### 3.2 Doctor 诊断与主动探测

- **旧版**：`xops config doctor --fix` 支持原地自动修复并写盘；`xops credential doctor` 单独排查凭据；`xops host probe [id|--all] [--save]` 主动 SSH 探测远端 Shell/解释器并持久化；`host add`/`import`/`ssh --remember` 内嵌首连验证与自动入库。
- **v2**：
  - 顶层 `xops doctor`（[`cmdops/doctor.go`](../../internal/entry/cli/cmdops/doctor.go)）统一整合资产图（含 `legacy_config_detected` 共存探测、`openssh_alias_shadowed`、Tarjan DAG、`--check-keys` INV-F1 指纹核验）与多库 Vault（权威 `KnownStores` 白名单 + 解锁态零明文 `WithSecret` 探活），**严格只读零副作用、移除 `--fix`**；新增 `hosts resolve`、`hosts validate-dag`、`hosts check-secret-refs` 与 `audit` 命令族。
  - **引擎已就绪但 CLI 尚未暴露的探测入口**：引擎层已实现 `Engine.ProbeShell` / `Engine.ProbePrivilegeMethod`（[`session_transfer.go`](../../core/engine/session_transfer.go)）和 Mealy FSM 作用域首连验证租约 `Engine.WithPendingEnrollment`（[`pending_enroll.go`](../../core/engine/pending_enroll.go)），但 CLI 层当前无独立 `hosts probe` 命令，`hosts add-node` 仅做纯本地 CAS 写盘，未接首连验证交互。

### 3.3 迁移机制：内嵌兼容 vs 独立 `xops-migrate`

- **旧版**（`cmd/legacy_config.go`, `cmd/credential_migrate.go`）：主程序内置 Schema v1 (`ENC:` + `secret.key`) -> v2 及后端间迁移，原地备份覆盖 `xops_config.yaml`，需事后手动 `credential finalize-migration`；**不支持 Playbook 迁移**。
- **v2**（[`cmd/xops-migrate`](../../cmd/xops-migrate/main.go), [`internal/migrate/apply/apply.go`](../../internal/migrate/apply/apply.go)）：
  - 主程序 `xops` 仅做纯文件名级只读 `Lstat` 探测旧 `xops_config.yaml` 给出提示，零解析代码。
  - `xops-migrate` 面向旧版 Schema v2 -> v2 `version: 2`（遇旧 Schema v1 `secret.key` 直接报 `legacy_schema_v1_unsupported`），通过最小特权只读叶包 [`internal/migrate/legacyvault`](../../internal/migrate/legacyvault) 无锁验签读旧离线容器/三平台旧钥匙串/`pass`/helper v1，零修改旧目录、路径物理隔离、独立生成新 32B `vault.key`；提供 **TTY 交互向导**与 CI 非交互 Fail-Closed（ADR-019 补齐 57/57 OpenSSH 选项与自定义路径 `ForwardAgent` 后，残余不兼容项由 7 类收敛至 **6 类**，5 项 `canonicalize_*` 与自定义路径 `ForwardAgent` 均无损直迁）、三阶段原子落盘（Phase 1 凭据迁移回读校验 → Phase 2 原子写 `config.yaml` + 可选 `--copy-known-hosts` → Phase 3 同源引擎级 57 项 Dry-Load 自检），并**新增 `xops-migrate playbook`**（含静态变量预展开与 v2 AST 回读自检）。

---

## 4. SSH 连接、OpenSSH 兼容性、隧道转发与 Mux 复用

### 4.1 `ssh` 命令行标志对比

| 分类 | 旧版基线 (`cmd/ssh*.go`) | 最新 v2（ADR-019 v2.2，[`cmdssh/ssh_parse.go`](../../internal/entry/cli/cmdssh/ssh_parse.go), [`clikit/sshopts.go`](../../internal/entry/cli/clikit/sshopts.go)） |
| :--- | :--- | :--- |
| **共同保留与全量对齐** | `-p`, `-l`, `-i`, `-J`, `-F`, `-o`, `-L`, `-R`, `-D`, `-W`, `-w`, `-N`, `-f`, `-t`/`-tt`, `-T`, `-M`/`-MM`, `-S`, `-O`, `-A`/`-a`, `-g`, `-n`, `-c`, `-4`, `-6`, `-e`, `-s`, `-v`/`-vvv`/`-q` | **全部补齐并运行期闭环**（`-F` 长名 `--ssh-config`；`-w` 增 `--tun-mode`；`-O` 支持 `check`/`exit`/`stop`/`forward`/`cancel`/`proxy`/`conninfo`/`channels` 且 `forward`/`cancel` 支持单次批量；`-f` 恢复四平台跨进程后台脱离含 `ssh -f host cmd` 与配置级转发；`-v/-vv/-vvv/-q` 走有界可取消 `DiagnosticSink` 仅输出 `stderr`，零污染 `--json` `stdout`） |
| **v2 新增标准 OpenSSH 标志** | *不支持 `-G`* | **新增 `-G`**（57 项配置求解导出，与 `/usr/bin/ssh -G` 白名单归一化差分对齐） |
| **旧版非标准扩展标志移除** | `--host`, `--password-stdin`, `--passphrase-stdin`, `--otp`, `--otp-stdin`, `--remember`, `--sudo`, `--alias`, `--tag`, `--interpreter`, `--launch-dialect`, `--login-shell`, `--no-login` | 全部从 `xops ssh` 移除；新增 `--json`、`--policy`、`--lang`、`--tun-mode` |
| **两者均不支持** | `-X`, `-Y`, `-B`, `-b`, `-m`（仅 `-o MACs`）, `-C` | 相同 |

### 4.2 OpenSSH `ssh_config` 指令集、Match 与四层策略求解

- **指令集（旧版 57 项 vs v2 57 项，100% 建模与运行期闭环）**：
  - ADR-019 v2.2 已全量补齐最后 **5 项 `Canonicalize*`** 指令（`CanonicalizeHostname`, `CanonicalDomains`, `CanonicalizeMaxDots` 上限 `<= 64`, `CanonicalizeFallbackLocal`, `CanonicalizePermittedCNAMEs`），并同步实现总预算 `5s`、CNAME `<= 8` 跳防环的两轮 DNS 规范化与结果冻结进 `SealedConnectionPlan`（MCP 下恒置 `AllowDNSResolve=false` 零外发 DNS）。
  - 先前 6 类已折叠未接线/拒绝项已全部完成运行期闭环：
    1. `ForkAfterAuthentication=yes`（与 `-f` / `ControlMaster=auto + ControlPersist` 统一走 `~/.xops/run/` `0600` `AF_UNIX` 握手套接字 + `DetachSelf` 四平台跨进程脱离）；
    2. `SessionType=subsystem`（与 `-s` 经 `ports.SubsystemRemoteSession` 打通直连与 `muxstream`）；
    3. `EscapeChar`（`usecase/session/internal/sessplan` `EscapeFilter` 支持 `~.`/`~^Z`（守 `INV-E1`）/`~#`/`~?`/`~~` 并经 `sessrt.relayOutputMux` 单写者串行化）；
    4. `LocalCommand` / `PermitLocalCommand`（先引号感知分词与元字符拦截再单遍展开含 `%T`，严格守 `gate.WithAuthorized` 包裹 `pool.WithLease`，MCP/中间跳拒绝）；
    5. `ForwardAgent`（4 态 `Disabled`/`Default`/`CustomPath`/`ExplicitDisabled` + 5×4 ControlMaster 复用矩阵 + `floor.Join` 抬升至 `RiskDangerous` + MCP 物理 `DisallowForwardAgent=true`）；
    6. `RemoteForward` 反向动态 SOCKS5（客户端本机解析并默认拒绝 loopback/link-local 防 SSRF）与 `DynamicForward` Unix 套接字（`osfs.WithSocketSlot` 对端校验；MCP 下 `-L`/`-D` Unix 严限 `TransferRoot`/`ArtifactRoot` 且 `StreamLocalBindUnlink=no` + `osfs.ConfineRoot` 内核级防软链）。
- **`Match` 块大幅增强**：旧版仅支持 `Match all` 和 `Match host`；v2 [`internal/host/openssh/match.go`](../../internal/host/openssh/match.go) 支持 `originalhost`、`user`、`localuser`、`canonical`、`!canonical`（对齐 `post_canon=1`）、多条件组合、否定 `!` 与 **`Match final` 两轮求值**；对 `Match exec`/`!exec` 严格 Fail-Closed 返回 `false` 并记 `StreamDiagnostic` 告警，对未命中块内 57 项指令同样执行语法校验（对齐 `ssh -G`）。
- **`Include` 与 `%` Token**：两边均支持 12 个 `%` Token（含 `%C` SHA-1，且 `LocalCommand` 单独白名单放行 `%T`）；v2 纯函数化至 [`optparse/percent.go`](../../core/domain/option/internal/optparse/percent.go)，`ExpandPathTokens` 阻断非 `%d` 注入路径分隔符/`..`，且二次展开残余 `%`/`${` 立即失败关闭。
- **四层策略求解与三态 `INV-D2`（ADR-019 修订）**：两者均为 `CLI > Node > Global > ~/.ssh/config > Defaults`，v2 经纯数学不可变幺半群 [`option.ResolveEffectivePolicyWithOptions`](../../core/domain/option/solver.go) 与中间跳裁剪 `ForIntermediateHop()` 求解。按修订后三态 `INV-D2`：`OriginOpenSSHVirtual`/`OriginOpenSSHDerived` 与 **CLI `OriginAdHoc`**（`AllowFullAdHocTier4=true`）开放完整 Tier-4 继承；而 **`OriginManaged` 与 MCP `OriginAdHoc`**（`AllowFullAdHocTier4=false`，阻断 `resolve_hop.go` 隐式升级为 `OriginOpenSSHVirtual`）将 Tier-4 收紧为仅继承 `Mux ∪ Transport`（保持 Tier-3 完整不裁剪）。

### 4.3 认证、密钥、证书、KnownHosts 与算法策略

- **密码、惰性回调与 `SSH_ASKPASS`**：v2 移除 `--password-stdin`，但经 ADR-019 补齐 **`SSH_ASKPASS` / `SSH_ASKPASS_REQUIRE`** 支持并在 `core/ports/interaction.go` 显式拆分 `CanInteract()`（真实控制 TTY）、`CanPromptSecret()` 与默认关闭的请求级 `AllowAskpass`（仅 SSH 认证与主机密钥确认开启，Vault 解锁与 `PromptApproval` 物理拒绝走 askpass；Windows `#!` shebang 经 `OperatorReadFS` 有界只读且拒相对解释器/`exec.ErrDot`）；密码认证使用惰性 `ssh.PasswordCallback` 仅在服务端请求密码时提示（[`dial/auth.go`](../../core/internal/sshnet/dial/auth.go)）。
- **加密私钥、惰性口令与 `INV-F1`**：默认私钥集移除 `id_dsa`；已登记 Vault 绑定（`KeyPassphraseBinding`）的加密私钥严守 `INV-F1` 仅经 `SecretVault` 解密且指纹失配绝不回退交互口令；对未入库/临时加密私钥，ADR-019 新增 [`keysigner/lazy_passphrase.go`](../../core/internal/sshnet/dial/keysigner/lazy_passphrase.go) 实现 `ssh.AlgorithmSigner`/`MultiAlgorithmSigner` 惰性口令提示（解密后复核指纹防 TOCTOU、提示期暂停握手 deadline、3 次失败/取消优雅回落后续认证方法；`BatchMode` 下返 `ErrSignerUnavailable` 跳过；老式缺 `.pub` PEM 经 `ssh.PublicKeysCallback` 延后至主机密钥校验后弹窗）。
- **`IdentitiesOnly=yes` 与证书自动发现**：ADR-019 统一 `Dialer` `pubkey` 管线（[`dial/auth.go`](../../core/internal/sshnet/dial/auth.go)），完整支持 `<key>-cert.pub` 自动发现、证书与私钥/agent 配对、以及 `IdentitiesOnly=yes` 下按显式 `IdentityFile`/`CertificateFile`（含仅 `.pub` 硬件密钥）公钥指纹过滤 `ssh-agent`（MCP 下无指纹返回 0 agent 密钥）。
- **Keyboard-Interactive / TOTP**：两边均支持多轮质询与 RFC 6238 TOTP（详见 §9.2）；v2 增加同题重试防 `pam_faillock` 回退交互及提示注入净化（[`dial/auth_ki.go`](../../core/internal/sshnet/dial/auth_ki.go)）。
- **KnownHosts / 主机证书 / SSHFP / 算法**：
  - v2 `known_hosts` 升级为同目录旁路锁 + 原子替换 + Windows 安全删锁；主机证书强制 `@cert-authority` 与三级 `@revoked`（cert/hostKey/CA）查验且禁 TOFU（[`hostkey/cert.go`](../../core/internal/sshnet/hostkey/cert.go)）。
  - SSHFP：旧版仅采信 SHA-256 并区分 AD=1/AD=0；v2 仅采信 DNSSEC `AD=1` 且按算法优先 SHA-256 防降级（[`hostkey/sshfp.go`](../../core/internal/sshnet/hostkey/sshfp.go)）。两边均不支持 `UpdateHostKeys`、PKCS11 与本地原生 FIDO-SK（仅经 agent 间接可用）。
  - 默认算法集：v2 显式固化现代默认集（含后量子 `mlkem768x25519-sha256`、`sntrup761x25519-sha512@openssh.com`）与 `x/crypto/ssh` 求交集。

### 4.4 转发、隧道与代理

- **`-L` Local Forward**：两边均支持 TCP/Unix 4 组合 + `GatewayPorts` + `StreamLocalBindMask/Unlink`；v2 增加 `osfs.WithSocketSlot` 权限与对端凭证校验、上游断连立即回收及 `CapTunnel` 审批绑定（MCP 下 `-L` 本地 Unix 强制约束于 `TransferRoot`/`ArtifactRoot`、`StreamLocalBindUnlink=no` + `osfs.ConfineRoot` 防软链逃逸，且拒非回环本地 TCP 绑定）。
- **`-R` / `-D` / `-W` / `-A`（ADR-019 全量补齐）**：
  - **`-R` 反向动态 SOCKS5**：[`forward/reverse_socks5.go`](../../core/internal/sshnet/forward/reverse_socks5.go) 支持 `-R [bind:]port` 反向动态 SOCKS5（客户端本机解析、默认拒绝 loopback/link-local 防 SSRF、受控并发上限与 `AddressFamily`；风险抬升至 `RiskDangerous`，MCP 物理拒绝）。
  - **`-D` Unix 套接字 SOCKS5**：支持 `-D /path/to/socks.sock` 经 `osfs.WithSocketSlot` 验对端凭证（MCP 下与 `-L` 同受 `TransferRoot`/`ArtifactRoot` + `ConfineRoot` + `StreamLocalBindUnlink=no` 约束）。
  - **`-W` Stdio 转发**：完整支持 `-W host:port`（含 `%h`/`%p` 延迟展开与 `CloseWrite` 半关闭，可直接作 `ProxyCommand`）。
  - **`-A` / `ForwardAgent`**：支持 4 态 `ForwardAgent`（`-A`/`-a`/`-o ForwardAgent=<path>`）、叶跳与多跳转发、单连接 `AgentForwardRouter` 并发 `epoch` 同路径隔离与退出回收（MCP 物理 `DisallowForwardAgent=true`）。
- **TUN（`-w`）协议互通（ADR-019 已修复 P0）**：
  - 抽离共享无特权叶包 [`core/internal/sshnet/tunframe`](../../core/internal/sshnet/tunframe) 完整实现 OpenSSH `tun@openssh.com` **L3 4 字节 OpenBSD AF 帧头（`AF_INET=2`/`AF_INET6=24`）编解码与 IPv4/IPv6 包头严校验**，删除旧 `startDirectTUNBridge` 旁路并升级 `XOpsCOpenTUN` 为 `[4B len][4B AF][IP pkt]` 长度前缀单包帧彻底解决经 ControlMaster 复用的粘包问题；
  - **边界收敛**：L2 `TUNModeEthernet`（`--tun-mode ethernet`）现显式返回 `ports.ErrUnsupported`（Linux `/dev/net/tun` 与 macOS `utun` L3 `point-to-point` 与标准 OpenSSH `sshd` 完整互通）。
- **`ProxyJump` 与 `ProxyCommand`**：v2 将多跳编译为不可变 Merkle `plan.SealedConnectionPlan` 逐跳连接池复用 + `chanconn.WatchedConn` 看门狗防黑洞悬挂；**`ProxyCommand` 由旧版 `$SHELL -c` 改为零 Shell 先分词后单词元单遍展开直接 exec**（[`dial/dialer.go`](../../core/internal/sshnet/dial/dialer.go)），消除注入但含管道/重定向的旧命令需显式包一层 `sh -c '...'`。

### 4.5 ControlMaster Mux 多路复用

| 维度 | 旧版 (`cmd/ssh_control.go`, `cmd/mux_daemon_*.go`, `core/ssh/mux_*.go`) | 最新 v2（ADR-019 v2.2，[`cmdssh/mux.go`](../../internal/entry/cli/cmdssh/mux.go), [`sshnet/mux`](../../core/internal/sshnet/mux/server.go), [`muxdaemon`](../../internal/entry/muxdaemon/handshake.go)） |
| :--- | :--- | :--- |
| **控制命令 (`-O`)** | 9 个（`check`, `exit`, `stop`, `forward`, `cancel`, `proxy`, `proxy-stream`, `conninfo`, `channels`）；单次 `forward/cancel` 支持多条转发 | **8 个**（`check`, `exit`, `stop`, `forward`, `cancel`, `proxy`, `conninfo`, `channels`，仅移除冗余 `proxy-stream`）+ 独立 `xops mux` 子命令族（含 `info`/`channels`）；**单次 `forward/cancel` 恢复支持多条批量转发**（单批次聚合审批 + 逐条审计 + `ExitOnForwardFailure` LIFO 回滚）且支持动态 TUN 转发 |
| **Windows 传输机制** | **Windows 原生 `AF_UNIX`** + `WSAIoctl(SIO_AF_UNIX_GETPEERPID)` + Owner-Only DACL（未用 Named Pipe） | **同为 Windows 原生 `AF_UNIX`** + `FileIndex` 急切锚定 + `.xops-socket-slot.lock` + 单条越权仅丢弃不杀 Master（Windows Named Pipe 仅用于 `openssh-ssh-agent`） |
| **线缆协议与互操作** | Unix 支持 OpenSSH `PROTOCOL.mux` v4 **`MUX_C_NEW_SESSION` + `SCM_RIGHTS` FD 传递**（可与原生 `ssh` 双向复用会话）；Windows 退回 `MUX_C_PROXY` | **双协议并存**：跨平台流式扩展 **`xops-stream-mux@xops.dev`**（四平台同构复用 Session/SFTP/Subsystem/ForwardAgent/TCP/StreamLocal/TUN）**+ Unix 双向原生 OpenSSH `PROTOCOL.mux` v4 `SCM_RIGHTS` 互操作**（[`sshnet/mux/nativemux`](../../core/internal/sshnet/mux/nativemux) + [`core/osfs/internal/unixipc`](../../core/osfs/internal/unixipc)，支持 `xops` ↔ `/usr/bin/ssh` 双向 `NEW_SESSION` 3 FD / `NEW_STDIO_FWD` 2 FD / PTY+`SIGWINCH` / SFTP；入站强制经 `AuthorizeSessionScope`/`AuthorizeStdioScope` 审计与 `blocked_patterns` 门控，MCP/strict 禁用入站原生会话） |
| **守护进程与 `ControlPersist`** | 支持真跨进程脱离后台化（`os.Executable()` re-exec + Unix `Setsid` / Windows `DETACHED_PROCESS`），单次 `ssh` 可透明拉起后台 Master | **四平台同构跨进程脱离后台化**（[`muxdaemon/handshake.go`](../../internal/entry/muxdaemon/handshake.go) + `~/.xops/run/` `0600` `AF_UNIX` 握手套接字 + `DetachSelf` + `OpenNullDevice`）：`-f`（含 `ssh -f host cmd` 与配置级转发）、`ForkAfterAuthentication=yes` 与显式 CLI `ssh` 下的 `ControlMaster=auto + ControlPersist` 均可自动拉起独立后台守护进程（离线 Vault 锁态自动走交互脱离并防僵尸回收） |

---

## 5. 远程执行（`exec`）与自动化编排（Playbook）

### 5.1 `xops exec` 对比

- **目标选择与并发**：旧版 `--host`/`-I --ifile`/`--tag` 互斥三选一 + `--exclude` + `--task`；v2 移除 `-I/--ifile`，改用可组合强类型选择器 `--all`/`--nodes`/`--tags`/`--target(s)` + 分离式 `--exclude-nodes`/`--exclude-tags` + `--concurrency` + **新增 `--fail-fast`**。
- **输入来源（关键差异）**：旧版支持位置命令、`-c/--cmd`、**`--shell <本地脚本文件>`** 与 **管道 stdin 脚本文本模式（含 shebang）**；v2 仅支持位置命令（单机透传 stdin 给远端命令标准输入，批量不透传），**CLI 尚未暴露 `--shell` 文件脚本与 stdin 脚本入口**（尽管底层 `execution.PlanKindScript` 已存在）。
- **执行环境与提权**：
  - 两者均支持 10 种解释器与多方言引用；v2 CLI 参数重命名为 `--dialect`/`--interpreter`/`--login <disabled|login|inherit>`，**新增 `--workdir <remote_path>`（带 Round-2 软链防 TOCTOU）与 `--env K=V`**，并用标准 `-t`/`-tt`/`-T` 替代 `-x/--interactive`。
  - **新增原生 `doas` 提权**（`--sudo`/`--su`/`--doas`/`--privilege`/`--privilege-user`/`--privilege-non-interactive`/`--privilege-prompt-pattern`/`--password-ref`/`--prompt-password`），`su -c` 采用 256B hex 分片 + `LC_ALL=C awk` 不动点引导器免疫 fish/csh 注入（[`priv/command.go:196-210`](../../core/internal/sshnet/priv/command.go#L196-L210)）。
  - **批量禁提权**：旧版允许批量 `exec --sudo`；v2 显式拒绝批量提权（[`exec_parse.go:363-365`](../../internal/entry/cli/cmdssh/exec_parse.go#L363-L365)），多机提权需改用 `xops playbook`。
- **超时与输出**：v2 **新增 `--timeout`、`--max-output-bytes`、`--json`**（含三态 `ExecutionOutcome` 与 `do_not_retry`）；`--out-dir` 原子分离写入 `node-<id>.stdout.log` / `node-<id>.stderr.log` 且允许与 `--stream` 共用（旧版互斥且合并单文件）。

### 5.2 Playbook 自动化编排对比

| 特性 | 旧版 (`cmd/play.go`, `pkg/playbook/*`) | 最新 v2 ([`cmdops/playbook.go`](../../internal/entry/cli/cmdops/playbook.go), [`domain/playbook`](../../core/domain/playbook), [`usecase/automation`](../../core/internal/usecase/automation)) |
| :--- | :--- | :--- |
| **命令与格式** | `xops play <file>`（支持 `--dry-run`、`--limit`、`--sudo` 及 `~/.xops/playbooks/` 隐式查找）；仅宽松 YAML | `xops playbook validate\|run`（别名 `play`）；YAML/JSON 双格式严格解码（拒未知字段/Alias/重复键/null，强制 `version: 2` + `id` + 可选 `digest` 防篡改）；支持 `--stdin`/`-`；移除 `--dry-run`（由 `validate` 替代）与隐式目录查找 |
| **目标选择** | `targets: {tags, nodes, hosts}`（含临时裸主机列表） | `target: {all, nodes, tags, exclude_nodes, exclude_tags}`（排除恒优先；移除 `hosts`） |
| **步骤与条件** | 5 类扁平步骤：`shell`, `script`, `copy`, `template`（落盘临时文件上传）, `ensure`（仅 shell check + shell action）；无步骤条件 | 5 类封闭和类型 `StepAction`：`shell`, `script`（**新增 `args` 数组**）, `copy`（默认 `overwrite: false`）, `template`（**新增步骤级 `vars`**，纯内存渲染直接原子写）, `ensure`（**check 支持 `shell`/`script`，action 支持任意非 `ensure` 步骤含 `copy`/`template`**）；**新增 `step.when_tags`** |
| **变量插值边界（重要差异）** | 加载期对**所有步骤全部字符串字段**（含 `shell`/`script`/`copy`/`ensure`）做 Go `text/template` 替换 | `Vars` + `ExtraVars` **仅在 `StepTemplate` 源文件内容渲染时生效**，绝不对 `shell.command`/`script.source`/`copy.dest` 插值（保障静态 AST 摘要与黑名单确定性） |
| **提权 / 幂等 / 重试** | 仅布尔 `sudo`；命令式 `runEnsure`；`on_error: stop\|continue\|abort_all` + `ignore_error`；无回滚 | 4 级强类型 `PrivilegePolicy`（`sudo`/`su`/`doas`/`auto`，提权自动升格至 `RiskDangerous`）；纯 Mealy **`fsm.EnsureFSM`**（`applyTriggered` 保证 action 绝不重跑，遇 `OutcomeUnknown` 停机于 `UncertainOutcome` 零重试）；`on_error: fail_fast\|continue\|abort` 支持步骤级覆盖；均无声明式回滚 |
| **安全与输出** | 无能力门控/审批/黑名单，仅文本报告 | 强制 `gate.WithAuthorized[CapExecute]`、预冻结脚本防 TOCTOU、全量命令过黑名单、两步审批绑定 `Playbook.Digest` + Merkle `TargetPlans` + `VarsDigest`、Round-2 写路径软链校验；支持 `--json` 与双层 `OperationStream` 事件流 |

---

## 6. 文件传输（`scp` / `sftp`）与 SFTP 交互式 Shell

### 6.1 `scp` 与底层 SFTP 引擎

- **传输模式与 Flags**：
  - 旧版支持 **4 种方向**（上传、下载、**远端到远端单文件中继** `RelayFileFrom`、**批量多目标上传** `--host`/`-I`/`--tag`/`--exclude`/`--task`）、`--src`/`--dest`、`--sudo` SFTP、`-f` 强制/交互确认覆盖、`-v`/`-q` 诊断日志与 `progressbar/v3` 实时进度条。
  - v2 仅支持 **单目标上传/下载**（精确双位置参数），移除中继、批量上传、`--sudo`、交互确认、`-v`/`-q` 与终端进度条；**新增**显式 `-p/--preserve`、`--resume`（默认关）、`--expand-into-dir`、`--symlink-policy`（默认 `reject`）、`--local-root`、`--perm`、`--chunk-size`、`--concurrency`、`--max-files`、`--max-bytes`、`--expected-digest` 与 `--json` 结构化报告。
- **底层协议与安全质变**：
  - 旧版依赖 `pkg/sftp` v1+v2（含 `StatVFS` 空间检测）；使用固定 `.xops-tmp` 前缀校验续传、支持 `size+mtime` 跳过、无 `FSTAT (dev,ino)` 锚定与 `hardlink`/`fsync` 扩展。
  - v2 **纯 Go 自研 SFTP v3 客户端**（[`core/internal/sshnet/sftp/ops_write.go`](../../core/internal/sshnet/sftp/ops_write.go)）：严禁 `SSH_FXF_TRUNC`，支持 `limits@openssh.com`、`posix-rename@openssh.com`、`hardlink@openssh.com`（内核原子 NoClobber）、`fsync@openssh.com` 与 `SSH_FXP_FSTAT (dev,ino)` 锚定校验；上传续传逐片回读比对、下载用有界滑动窗口按序落盘 + 全量 SHA-256 与远端未漂移验证；全链路引入 `pathalg.SymlinkPolicy` 全图检验 + Unicode 全折叠碰撞检测 + `ScopedRootFS`/`OperatorReadFS` 物理隔离；新增 **10 GiB `fsm.TransferFSM` + 双代自校验 WAL 崩溃恢复**（[`core/domain/fsm/transfer.go`](../../core/domain/fsm/transfer.go)）。

### 6.2 `xops sftp` 单步子命令与交互式 `sftpshell`

- **`xops sftp` 命令行模式**：旧版仅启动 `sftpshell`（非 TTY stdin 自动切 batch 遇错即停）；v2 保留交互模式并**新增 15 个支持 `--json` 的非交互原子单步子命令**：`ls`, `stat`, `cat`/`read`, `write`, `patch`（锚定 FSTAT 防 Lost Update）, `mkdir`, `mv`/`rename`, `rm`, `rmdir`, `chmod`, `realpath`, `readlink`, `recover`（单笔/全量 WAL 崩溃恢复）。
- **交互式 `sftpshell` 命令对比**：
  - **新增**：`rmdir`（与仅删文件/软链的 `rm` 严格分离）、`rename` 别名、`cat`、`write`、`chmod`、`chtimes`、`stat`/`lstat`（输出 `(dev,ino)`）、`realpath`、`readlink`、`ls -a`、`mkdir -m`、`help <topic>`、无参 `cd` 回远端 home、零 `os.Chdir` 副作用的代数 `lcd`（支持沙箱）。
  - **移除**：`cp`（远端复制）、`lmkdir`/`lrm`/`lcp`/`lmv`（本地写操作）、`ll`/`lll` 别名与 `ls -1`/多列排版、`shell`/`lshell`/`exec`/`lexec`/`!`（Shell/命令逃逸）、所有远端与本地 glob 通配符展开、交互覆写确认与进度条。
- **行编辑器收缩（高关注点）**：旧版 `cmd/sftpshell/editor_*.go` 基于 Bubble Tea v2 + `bubbles/v2` + `ultraviolet` + `uniseg` 实现了完整内联编辑器（`~/.xops_sftp_history` 500 行持久化、`Ctrl+R` 增量反向搜索、命令/远端/本地路径异步 Tab 补全、字素簇编辑、Bracketed Paste、窗口自适应与动态 `sftp:<cwd>> ` 提示符）；v2 [`internal/entry/sftpshell/shell.go`](../../internal/entry/sftpshell/shell.go) 简化为 `bufio.NewReaderSize` 逐行读取 + 固定 `sftp> ` 提示符（仅保留单命令中断恢复、引号转义与 `#` 注释）。

---

## 7. TUI 交互工作台

| 维度 | 旧版 (`pkg/tui/*`) | 最新 v2 ([`internal/entry/tui/model.go`](../../internal/entry/tui/model.go)) |
| :--- | :--- | :--- |
| **定位与依赖** | 全功能交互管理面板（依赖 `bubbletea/v2` + `lipgloss/v2` + `bubbles/v2` + `huh/v2`），直连 `Repository`/`Connector`/`CredentialService` | 纯只读可观测 + SSH 接管工作台（仅 `bubbletea/v2` + `lipgloss/v2`，**零 `bubbles`/`huh`**），全受 `conc.Nursery` 监管并由 `engine.Projection` 驱动 |
| **视图面板** | `viewList`（多选主机表）、`viewMonitor`（彩色进度条+进程表）、`viewLogSelect`（自动扫描 `/var/log/*.log` 与 `docker ps` + 手动路径）、`viewLogStream`（viewport 滚动/搜索/过滤/高亮）、`viewForm`（新增/编辑节点表单）、`viewTagSelect`（批量标签多选） | 顶部 5 Tab 自由切换：`1:Hosts`、`2:Metrics`（文本汇总 CPU/Load/Mem/Uptime/Disks/Top5）、`3:Logs`（直连默认 `/var/log/syslog` + 操作输出聚合）、**新增 `4:Operations`**（活跃/历史操作 + 诊断记录 + 连接池状态）、**新增 `?:Help`** + **`Halted` 红横幅 / `OutcomeUnknown` 黄横幅** |
| **核心快捷键与动作** | `Enter` SSH、`m` 监控（`p`/`Space` 暂停、`s` 排序、`o` 升降序）、`l` 日志选择/流（`/` 搜索、`f` 过滤、`h` 高亮）、**`n` 新建、`e` 编辑（含连测确认）、`d` 删节点、`Space/a/v` 多选、`g` 批量标签、`Ctrl+L`/`Ctrl+U` 锁/解锁 Vault** | `Tab`/`Shift+Tab`/`1-4`/`?` 切视图、`/` 全局跨视图过滤、`Enter` 排空 Nursery 接管 SSH 并恢复、`m` 启动指标流、`l` 启动日志流、`x` 停全部流、`r` 刷资产、`s` 切 CPU/Mem 排序、**新增大写 `L` 实时中英文热切换（同步更新 SSH 交互提示语种）**；**无资产 CRUD、无多选/标签管理、无 Vault 加解锁、无日志发现/Docker 日志选择** |
| **主题样式** | 响应 `tea.BackgroundColorMsg` 动态自适应终端明暗背景 | 固定 Tokyo Night 暗色主题（[`view.go:newWorkbenchTheme`](../../internal/entry/tui/view.go)） |

---

## 8. MCP 服务与 AI Agent 安全门控 / 审批 / 审计体系

### 8.1 传输层、CLI 参数与配置

- **完整保留并零依赖重构 HTTP/SSE**：v2 彻底移除 `modelcontextprotocol/go-sdk`、`jsonschema-go` 与 `transfer.py`，在 [`core/internal/mcpruntime`](../../core/internal/mcpruntime) 纯 Go 自研 JSON-RPC 2.0 + `json/v2` 协议栈（协商 `2025-03-26` / `2024-11-05`），完整支持 **Stdio** 与 **Streamable HTTP / SSE**。
- **HTTP 路由与鉴权演进**：
  - 端点：`/mcp`（POST JSON/SSE、GET SSE、DELETE 会话）、`/transfers/{transfer_id}/stream`（分片断点续传流，支持 `X-Xops-Start-Offset`/`X-Xops-Approval`/`?commit=true`，取代旧版一次性 `/v1/transfers/{id}[/content]`）、**新增 `/healthz`**（未就绪或 `Halted` 返 503）。
  - 鉴权与入场：新增 `--allow-non-loopback`（默认 false，开启强制配令牌）、**新增 `--token-ref <store/item>`**（与 `--token-file`/`--token-env` 三选一互斥，内存转为零明文 `*secret.Verifier`）、显式封禁 9 种查询串令牌参数、有界 `authSlots` 鉴权并发槽与 `httpConnTracker` 零泄漏停机；超会话数改为驱逐最老会话而非返 429；移除旧版多车道独立 `body_timeout`/`stream_idle_timeout`。
  - 参数对齐：`--allowed-host`/`--allowed-origin` 改为单数可重复/CSV；移除 `--state-dir`，新增 `--transfer-root`/`--artifact-root`（启动期校验与 `vault_key_file`/`mcp_token_file` 沙箱互斥，抗悬空软链）；MCP 凭据路由器强制 `ReadOnly=true` 且为未设 TTL 的 `key_file` 库注入 `5m` 默认空闲清零 TTL。

### 8.2 MCP 工具全景对比（旧版 6/5 工具 → v2 统一 7 工具）

旧版 Stdio 提供 6 工具、HTTP 禁用 `tunnel` 仅 5 工具且 `transfer` Schema 不兼容；v2 在 Stdio & HTTP 下**统一暴露 7 个强判别式工具**（[`protocol/schemas_spec.go`](../../core/internal/mcpruntime/protocol/schemas_spec.go)，规范英文机器契约，统一 JSON-RPC 保留码 `-32001` Halted / `-32002` ApprovalRequired / `-32003` Denied / `-32004` UncertainOutcome / `-32005` InvalidState）：

| 工具 | 旧版 (`core/mcp/runtime/tool_*.go`) | 最新 v2 ([`core/internal/mcpruntime/tools`](../../core/internal/mcpruntime/tools)) |
| :--- | :--- | :--- |
| **`nodes`** | 仅只读列表（单参 `tag`） | 扩展至 **21 个 action**：Host/Identity/Node 全量查询与 CAS CRUD、`resolve`、`validate_dag`、`doctor`、`list_import_formats`、`plan_import`、`apply_import` |
| **`terminal_exec`** | 旧版单工具 `terminal(session="once")`；自动输出折叠并将完整日志经 SFTP 存远端 `$HOME/.cache/xops-mcp/` | 拆出独立执行工具 **5 个 action**：`exec`、`exec_privileged`（`sudo`/`su`/`doas`/`auto` + 节点提权配置继承）、`probe_shell`、`batch_exec`、`run_playbook`。改为有界内存缓冲（默认 1 MiB/硬限 8 MiB）+ 三态 `ExecutionOutcome`，**移除输出折叠与远端 `.cache` 日志落盘** |
| **`terminal_session`** | 旧版 `terminal(session="<name>")` 复用 | 拆出独立 PTY 工具 **7 个 action**：`open`/`read`/`write`/`resize`/`signal`/`inspect`/`close`，UTF-8 + Base64 双轨、世代 `ManagedHandle` 受 `Halted` 吊销 |
| **`file`** | 4 个 action（`read` 带行号与 `range` 切片、`write` 可回退非原子 `inPlace`、`patch` 3 阶段模糊缩进对齐、`stat` 含 2 级过滤树；附 `.json` `lintWarning`） | 扩展为 **9 个 action**：`read`/`write`/`patch`/`stat` + **新增 `rename`/`list`/`mkdir`/`remove`/`removedir`**；增 `content_b64`、`no_clobber`、`FSTAT (dev,ino)` 锚定、`expected_digest` 纯原子写；**精简**：`patch` 仅结构化精确子串替换（移除 `<<<< ==== >>>>` 模糊对齐与 `.json` lint）、`read` 去行号与 `range`、`stat` 去 2 级目录树 |
| **`transfer`** | Stdio 直读/写任意宿主路径与递归目录；HTTP 4-action 队列配额+每任务 Bearer Token | **Stdio & HTTP 统一 8-action 流式控制面**（`start`/`chunk`/`pull`/`commit`/`abort`/`resume`/`recover`/`inspect`），10 GiB `TransferFSM` + 双代 WAL；移除任意宿主直访、目录递归与旧 HTTP 独立队列模型 |
| **`tunnel`** | 仅 Stdio，4 action（`create`/`list`/`status`/`stop`），仅 TCP `-L`/`-R`，支持 `requestID` 幂等与 `ttlSeconds` | **Stdio & HTTP 均可用，扩展至 8 action**：`start/inspect/stop_forward`（增 `-D`/Unix StreamLocal/TUN）+ **新增 5 个 Mux 控制**（`start/inspect/stop/probe/control_mux`）；移除 `list`、`requestID` 与 `ttlSeconds` |
| **`gui`** | 扁平 9 action（`shot`, `click`...`drag`），每次动作强制等 500ms 并附截图 | 升级为 **4 个顶层 action**：`exec`（9 选 1，`shot` 改名 `screenshot`，**新增可选 `include_shot` 与 `artifact_file`**，增纯 Go PNG/JPEG/WebP 处理）+ **新增 `open/inspect/close_session`** 受管 X11/VNC 隧道 |

### 8.3 安全门控、审批、审计与物理隔离

- **护栏全引擎化与策略收紧**：
  - 永久移除 `guardrail.disabled: true` 与 `no_elicit_fallback: allow|downgrade`（仅留 `deny` 与 `challenge`）；默认 `ApprovalThreshold` 由 `Dangerous` 收紧为 `Moderate`；引入 3 档 `PolicyProfileKind`（`direct_operator` / `strict_operator` / `strict_agent`）。
  - **命令评估重构**：移除旧版启发式正则 + 21 条只读命令白名单，改用「能力/动作结构化风险基准 + UTF-8 Glob `blocked_patterns`（全 Profile 含 `direct_operator` 均不可审批拒绝，锚定于 `GuardrailPolicy.Digest()`）」；`NodeOverrides` 新增 `decision_floor` 单调半格折叠。
  - **受保护路径与软链检测**：`pathalg.ProtectedPathMatcher` 命中默认抬升至 `RiskDangerous`；[`escalation.go`](../../core/domain/security/escalation.go):`InspectScopeEscalation` 显式捕获 `Protected-A -> Protected-B` 同风险重定向并作废旧审批。
- **审批状态机与反预言机**：引入纯 Mealy `fsm.ApprovalFSM` + `xopsvet/digestcover` 全字段校验的 `ApprovalEnvelope` + FIFO 防重放双表 + **INV-E5 反预言机验签序**（全部本地静态验签通过后才发 Round-2 远端软链探测）。
- **审计、O(1) 崩溃对账与 `Halted` 熔断**：
  - 旧版 `~/.xops/audit.log` 无跨进程锁与崩溃对账，写后失败仅返错不熔断。
  - v2 [`internal/host/audit/reconciler.go`](../../internal/host/audit/reconciler.go) 以跨进程旁路锁写 `~/.xops/audit.jsonl` 并持内核独占进程锁 `~/.xops/run/<pid>.lock`（`+opID`/`-opID`），启动与 `xops audit reconcile` 实现 O(1) 零扫描快路径与死亡进程 `AbortedByCrash` 补写；`strict_agent` 下遇 `*ports.AuditPostWriteError` 立即不可逆进入 **`Halted` 熔断**，吊销全部连接池托管句柄并拒绝新请求（`-32001` / `503`）。
- **MCP `OperatorReadFS == nil` 物理隔离**：`xopsvet/archbound` 编译期封死 `mcpruntime/**` 引用 `OperatorReadFS`，组合根与引擎双层置 `nil`；运行期 MCP 模式下无法直接读取宿主私钥文件，须使用 `ssh-agent` 或 Vault（[`skills/xops-agent/SKILL.md`](../../skills/xops-agent/SKILL.md) 已同步双轨规范）。

---

## 9. 凭据保险库（Vault）、`core/auth`、i18n 与跨平台底座

### 9.1 凭据后端、离线库与 `kdfhelper` 现状

- **后端集合**：由旧版 5 类（`encrypted-file`, `system`, `pass`, `helper`, `none`）精简为 4 类（`offline_aead`, `os_keychain`, `external_helper`, `none`），**内置 `pass` 直连后端移除**（迁移期仍可由 `xops-migrate` 只读拉取，生产可经 `external_helper` 对接）；新增 `RouterVault` / `ReadOnlyVault` / `ControlRouter` 统一管理。
- **离线加密库演进**：
  - 旧版（`internal/credentialfile`）：v1 多修订二进制容器（`XOPSCURR`/`XOPSMETA`/`XOPSITEM`/`XOPSTXNS`/`XOPSMANF`）+ **AES-256-GCM**（12B nonce 世代配额）+ 条目 `ExpiresAt`；配备 `credential store {init, probe, inspect, rewrap, reencrypt, resume, restore, clone, prune}` 完整维护命令族。
  - v2（[`internal/host/vault/offline`](../../internal/host/vault/offline)）：v2 扁平 `*os.Root` 沙箱确定性 JSON 格式（`vault.meta.json` + `items/<sha256(store\x00item)>.enc`）+ **XChaCha20-Poly1305**（24B nonce + 域分离 AAD）+ `Argon2id`/`HKDF-SHA-256` + 旁路锁写入常量时间回读与失败回滚 + **`UnlockIdleTTL` 自动清零**；**移除了条目 `ExpiresAt`、多修订结构以及 `rewrap`（改密/切解锁模式）/`reencrypt`/`probe`/`inspect`/`resume`/`restore`/`clone`/`prune` 全部维护子命令**。
- **`kdfhelper` 子进程隔离现状**：旧版主二进制含隐藏自重入参数执行 Argon2id 子进程（Linux 支持 cgroup v2 硬限，但导致 FreeBSD 等平台 fail-closed 不可用）；v2 已在 [`vault/helper/kdf_helper.go`](../../internal/host/vault/helper/kdf_helper.go) 重写平台无关 `XOPSKDF2` 协议并保留 `offline.Spec.KDFProcess` 钩子，**但 `cmd/xops/main.go` 与 `cmd/xops/vault_wire.go` 目前未接线自重入 Worker**，生产路径默认在主进程内执行 `argon2.IDKey`。
- **三平台钥匙串与 Helper v2**：
  - macOS Keychain & Windows CredMan 由自重入子进程+包级全局句柄改为**进程内结构体字段直调**（零 `init()`、读后先 `clear(src)` 再释放、强制 `PutAndVerify`、macOS 禁弹窗）；
  - Linux SecretService **彻底移除 `secret-tool` 外部依赖**，纯 Go `godbus/dbus/v5` + `osfs.DialUnixVerified` + **新增 RFC 2409 Group 2 DH 会话加密**（`dh-ietf1024-sha256-aes128-cbc-pkcs7`）；
  - External Helper 升级至协议 v2（snake_case JSON + `secret_b64` + 丢弃原始诊断 `message` 防明文反射）；
  - 键位变更：Linux 改为 `application=xops, xops_store, xops_item`，Windows 改为 `xops:<store>:<item>`，macOS 同槽位。
- **内存与事务保护**：新增 `core/domain/secret.SecretBox`（作用域借用 + `runtime/secret.Do` 钩子 + `json/v2` 原生拒绝 + `xopsvet/secrettaint` 编译期 SSA 污点封锁）与纯 Mealy **`VaultSagaFSM`**（全图 5 位置原子轮换、`Applied && !Durable` 禁重试禁删新旧凭据、零磁盘事务日志）。CLI 凭据写入收口至 `creds enroll-key`/`enroll-password`/`set-node-privilege`/`rotate`/`refs`/`delete`/`gc`（注：无旧版 `credential set --totp`/`--challenge` 快捷命令）。

### 9.2 旧版 `core/auth/*` 去向核实

旧版 `core/auth/*` **并非离线库恢复码**，而是 SSH 认证辅助包，核实去向如下：
- **`core/auth/totp.go`**（SSH `keyboard-interactive` 2FA RFC 6238/4226 TOTP 生成器）→ **完整保留并安全加固**，领域层建模为 `inventory.RuleTOTP`，实现下沉至 [`core/internal/sshnet/dial/auth_totp.go`](../../core/internal/sshnet/dial/auth_totp.go)（全程 `SecretBox.Use` 零明文作用域 + 可注入时钟 + 零明文入错）。
- **`core/auth/recovery.go`**（旧版 Vault 读错自动降级终端弹窗分类器）→ **有意移除**，v2 改行 Fail-Closed：Vault 锁定、指纹失配、坏 PEM/口令直接失败关闭，仅无 `PasswordRef` 时按需惰性弹窗、KI 重复质询时防 `pam_faillock` 回退交互。
- **`core/auth/errors.go`** → 按六边形边界拆分并升级为可本地化 `i18n.Sentinel` 归入 `core/ports`、`core/domain/secret` 与 `core/domain/inventory`。

### 9.3 国际化（i18n）与底座工程治理

- **i18n 全面重构**：去除 `go-i18n/v2` 与包级可变单例，改为 `core/domain/i18n` + [`internal/i18n`](../../internal/i18n) **纯数据延迟渲染双轨制**；词库从 1 对 499 条扩展至 **12 对镜像共 1,704 条双语词条**（加载期强校验双语对称与占位符一致）；探测优先级修正为标准 POSIX `--lang > XOPS_LANG > LC_ALL > LC_MESSAGES > LANG > OS 区域(Windows GetUserDefaultLocaleName) > en`（旧版 `LANG > LC_ALL` 逆序且**默认回退 `zh`**，v2 改为**默认回退 `en`** 并正确截断 `LC_ALL=C/POSIX`）；确保 `err.Error()`/审计/事件/MCP/JSON 错误码恒为规范英文，`enLoc.RenderError(err) == err.Error()`。
- **OS/事件/工程底座**：
  - 原 `core/fsx` + `core/winsec` + `internal/vaultsys` 统一收敛至四层最小特权 [`core/osfs`](../../core/osfs)（主包 + `winpipe` + `unixipc` + `osfsutil`：`*os.Root` + 旁路锁 + 三平台安全删锁 + `ReadVerifiedPrivateFile` + `DialUnixVerified`/`DialWindowsNamedPipeVerified` + 单 FD `SendUnixFD`/`RecvUnixFD` + `OpenNullDevice` + `ConfineRoot`）。
  - 废除全局 `pkg/logger` 与扁平 `core/log`，构建 12 变体封闭 `events.Event` + `OperationStream`（差异化背压 + `iter.Seq2`）+ `SystemBus` + `AuditDispatcher`。
  - 新增 10 大正交 Go 编译器静态分析器 [`tools/xopsvet`](../../tools/xopsvet)、统一四端验证脚本 [`scripts/ci/verify.go`](../../scripts/ci/verify.go)、全端口 `core/ports/tck` 与确定性内存故障注入仿真 `core/internal/sim`（CI 2,000 / Gate 10,000 种子 DST）。

---

## 10. 需重点关注的功能缺口与回归风险清单

以下按对既有用户/生产场景的实际影响程度整理旧版已具备项在 v2（含 ADR-019 v2.2 补齐后）的当前收敛状态：

| 优先级 / 状态 | 所属子域 | 具体差异 / 缺口 | 性质判定 |
| :---: | :--- | :--- | :--- |
| **已补齐 (ADR-019)** | **SSH TUN L3 (`-w`)** | 已抽离 [`core/internal/sshnet/tunframe`](../../core/internal/sshnet/tunframe) 完整实现 OpenSSH `tun@openssh.com` L3 4 字节 OpenBSD AF 帧头编解码与 `XOpsCOpenTUN` 长度前缀单包帧（L2 `ethernet` 显式返 `ErrUnsupported`） | **已闭环（`core/v1.3.0` → `v1.3.2`）** |
| **已补齐 (ADR-019)** | **SSH / OpenSSH 常用与进阶能力** | 已全量补齐 57/57 选项（含 5 项 `Canonicalize*` 与 4 态 `ForwardAgent`）、`Match canonical`/`!canonical`、`-W`/`-A`/`-a`/`-g`/`-n`/`-c`/`-4`/`-6`/`-e`/`-s`/`-G`/`-v`/`-q`、`-R` 反向动态 SOCKS5（防 SSRF）、`-D` Unix 套接字、`EscapeChar` 本地转义、`LocalCommand`、`IdentitiesOnly=yes`+`<key>-cert.pub`+惰性私钥口令（守 `INV-F1`）与 `SSH_ASKPASS` 能力解耦 | **已闭环（`core/v1.3.0` → `v1.3.2`）** |
| **已补齐 (ADR-019)** | **ControlMaster 后台化与互操作** | 已补齐 `-f`/`ForkAfterAuthentication`/`ControlMaster=auto + ControlPersist` 四平台跨进程脱离后台化、Unix 双向 `SCM_RIGHTS` `/usr/bin/ssh` 原生 `PROTOCOL.mux` v4 互操作、`-O conninfo\|channels` 与批量 `-O forward/cancel` | **已闭环（`core/v1.3.0` → `v1.3.2`）** |
| **P1** | **Offline Vault 维护能力** | 缺失 `rewrap`（修改离线库主口令或 `passphrase`↔`key_file` 切换）、`reencrypt`（DEK 轮换）与 `restore`/`clone`/`inspect` | **离线库全生命周期运维缺口** |
| **P1** | **批处理工作流** | `scp` 移除批量多目标分发与远端到远端中继；`exec` 移除 `--shell <file>`、stdin 脚本文本模式、`-I/--ifile` 与批量 `--sudo` | **批量运维体验回归**（部分需改写为 Playbook） |
| **P2** | **交互式 SFTP Shell** | 移除 Bubble Tea 行编辑器（无命令历史、`Ctrl+R`、Tab 补全）、移除 glob 通配符与 `cp`/`!`/`shell`/`exec` | **交互体验显著收缩** |
| **P2** | **TUI 工作台** | 移除节点增删改表单、多选批量打标、Vault 快捷加解锁、远端日志自动发现/手动路径/Docker 容器日志、监控进度条/暂停与明暗主题自适应 | **定位转向只读观测工作台** |
| **P2** | **资产探测与快捷登记** | 引擎已实现 `ProbeShell` 与 `WithPendingEnrollment`，但 CLI 尚未暴露独立 `hosts probe` / 首连验证入库流及 `--totp`/`--challenge` 快捷凭据登记命令；移除了 `--remember` 与 `config doctor --fix` | **CLI 接线缺口 / 刻意显式化** |
| **P2** | **刻意保留的规范化与安全收紧项** | 移除 `scp` 进度条；默认回退语种由 `zh` 改为 `en`；`ProxyCommand`/`LocalCommand` 零 Shell 执行导致含管道/重定向命令需包 `sh -c`；Playbook 非 `template` 步骤不做 `{{ .Var }}` 插值；L2 `TUNModeEthernet` 显式返 `ErrUnsupported` | **安全收紧与规范化破坏性变更**（迁移项已由 `xops-migrate` 引导提示） |
| **P3** | **MCP 细节与安全纵深** | 移除 MCP `terminal` 自动折叠与远端 `.cache` 日志、`file patch` 模糊缩进对齐/`read` 行号范围/`stat` 目录树、`tunnel list`/`ttlSeconds`；`cmd/xops` 生产路径尚未接线 `kdfhelper` 子进程隔离 | **设计精简 / 可选增强** |
