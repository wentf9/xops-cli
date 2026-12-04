# XOps v2 与旧版基线（`feat/openssh-compatibility`）全量功能差异分析

> **核验基线**：
> - **旧版基线**：`feat/openssh-compatibility`（`ee77ac49c4924bdc6e71841d8904fedc2c0dd283`）
> - **最新 v2**：`refactor/v2-architecture`（已锁 **`core/v1.5.1`** @ 打标 `c8f744f3` / 根锁版 `34db4cc3`，含 ADR-018 迁移隔离、ADR-019 v2.2 OpenSSH 协议与 CLI 互操作补齐、ADR-020 全功能对等 6 大分支 A–F 补齐、ADR-021 v2.1 配置架构收敛与原生复用，以及 **ADR-022 v1.4 统一命令行解析架构、`exec` 本地脚本参数执行与 `PlanKindScript` 独占标准输入契约**）
> - **文档性质**：只读源码级功能比对基线文档，用于追踪 v2 架构演进成果、语义变化与明确排除的非目标项；所有关键结论均附精确 `路径:符号`。

---

## 1. 全局概览与体量对比

| 维度 | 旧版基线 (`feat/openssh-compatibility`) | 最新 v2 (`refactor/v2-architecture`) |
| :--- | :--- | :--- |
| **Go 工具链与模块结构** | Go `1.26.0`，单模块 `go.mod` | Go `1.27.0`，三模块 Workspace（[`go.work`](../../go.work)：根 CLI + `core/` + `tools/xopsvet/`，永久 0 `replace`） |
| **发布二进制** | 单二进制 `xops`（内嵌旧配置兼容与迁移） | 双二进制：`xops`（[`cmd/xops/main.go`](../../cmd/xops/main.go)，零 v1 兼容）+ 独立迁移工具 `xops-migrate`（[`cmd/xops-migrate/main.go`](../../cmd/xops-migrate/main.go)，ADR-018 编译期隔离） |
| **代码规模（不含 `scripts` 与 `testdata`）** | 53 生产包 / 502 生产文件（~156.5K LOC）；867 测试文件（~295.6K LOC） | 165 生产包 / 1,319 生产文件（~264.1K LOC，含 `xopsvet` 14.8K 与 `migrate` 18.9K）；634 测试文件（~216.9K LOC，含 TCK、真实 `sshd` E2E 与万种子 DST） |
| **直接第三方生产依赖** | 30+ 项（含 `cobra`/`pflag`、`pkg/sftp` v1+v2、`modelcontextprotocol/go-sdk`、`go-i18n/v2`、`bubbles/v2`、`huh/v2`、`creack/pty`、`x/conpty`、`vt10x`、`progressbar/v3`、`x/term`） | 仅 8 项（`bubbletea/v2`、`lipgloss/v2`、`purego`、`godbus/dbus/v5`、`go.yaml.in/yaml/v3`、`x/crypto`、`x/sys`、`x/text`；其余 CLI/SFTP/MCP/i18n/PTY 全部纯 Go 自研） |
| **正式发布平台矩阵** | Linux / macOS / Windows（`amd64`/`arm64`；FreeBSD 仅局部源码且离线库 KDF 报错） | Linux / macOS / Windows / **FreeBSD**（全四平台 `amd64`/`arm64`、`CGO_ENABLED=0`，双二进制同发） |

### 一页式核心变化速览

- **v2 显著新增与强化的功能**：
  1. **统一结构化机器契约**：全 CLI 统一 `--json`（确定性 `encoding/json/v2`）+ 统一 `ErrorEnvelope` 错误码 + 标准化退出码 + 规范英文/人类界面双轨延迟渲染 i18n（499 → **1,978** 双语词条：Core 1,008 + Root 970，TUI 大写 `L` 热切）。
  2. **安全门控与可观测体系下沉至全引擎**：移除 `guardrail.disabled` 与 `allow/downgrade` 回退；CLI/TUI/Playbook/MCP 统一走 `gate.WithAuthorized` + `ApprovalFSM` + 全 Profile 黑名单 + O(1) 跨进程崩溃审计对账（`xops audit`）+ `strict_agent` 不可逆 `Halted` 熔断 + MCP 组合根与 `InventoryService.ForMCPSandbox()` 编译期/运行期物理隔离（`OperatorReadFS == nil`、`Interaction == nil`、独立 `MCPSession`、`DisallowForwardAgent=true`、`DisallowNativeMux=true`、`-L`/`-D` 本地 Unix 内核级目录约束、`AllowAdHocRules=false`、`AllowDNSResolve=false` 与物理剥离 `FileFormatImporter`）。
  3. **SSH/OpenSSH 线缆协议与 CLI 互操作纵深（ADR-019 v2.2 补齐 + ADR-021 收敛）**：完整支持 **52 项** OpenSSH 选项（节点/模板级 47 项，含 4 态 `ForwardAgent`）、`xops ssh -G` 52 项配置导出与 `-v`/`-vv`/`-vvv`/`-q` 无损 stderr 诊断；补齐 TUN L3 `tun@openssh.com` 4 字节 OpenBSD AF 帧头编解码（含 ControlMaster 长度前缀单包帧）、`-W` Stdio 转发、`-R` 反向动态 SOCKS5（默认防 SSRF）、`-D` Unix 套接字、`-s` Subsystem、`EscapeChar` 本地转义（`~.`/`~^Z`/`~#`/`~?`/`~~`）、`LocalCommand`、`IdentitiesOnly=yes` 配合 agent 公钥过滤 + `<key>-cert.pub` 自动发现 + 惰性私钥口令（守 `INV-F1`）与 `SSH_ASKPASS` 能力解耦；同时支持跨平台 `xops-stream-mux@xops.dev`、Unix 双向 `SCM_RIGHTS` 原生 OpenSSH `PROTOCOL.mux` v4 互操作、`-f`/`ControlMaster=auto + ControlPersist` 跨进程脱离后台化（`muxdaemon.HandshakeVersion = 2`）、`-O conninfo|channels` 与批量 `-O forward/cancel`；纯 Go SFTP v3 客户端 + `SSH_FXP_FSTAT (dev,ino)` 锚定 + `hardlink`/`posix-rename`/`fsync` + `TransferFSM` 10 GiB 双代 WAL + `xops sftp` 单步子命令；`internal/host/openssh` 收敛为纯离线解析核，支撑 `ports.FileFormatImporter` 离线递归 `Include` 与幂等 `--sync [--prune]` 同步。
  4. **全功能对等与交互体验闭环（ADR-020 `core/v1.4.0` 全量补齐，0 新增三方依赖）**：
     - **统一提权与批处理**：贯通 `ssh`/`scp`/`sftp`/批量 `exec` 提权（交互式 128-bit `readyToken` 零启发式握手 + 非 PTY 提权 `sftp-server` `stdout` `READY` 定界剥离 MOTD 噪音 + 批量 `exec --prompt-password` 单协程顺序循环）；补齐 `scp` 批量多目标上传与双远端纯内存零落盘流式直转、`exec --shell <file|->` + 非 TTY 管道 stdin 自动脚本模式与纯 Go `progressui` `stderr` 进度条；
     - **Offline Vault 运维与 `--kdf-helper` 隔离**：补齐 `creds {inspect,rewrap,reencrypt,clone,restore,prune}`（兼容 `generation == 0`、`passphrase <-> key_file` CAS 同步 `config.yaml`）与 `cmd/xops` 最前置 `--kdf-helper` 四平台自重入子进程隔离；
     - **`sftpshell` 与 `tui` 交互工作台**：纯 Go 零依赖 `sftpshell` 行编辑器（UTF-8/CJK 列宽、Bracketed Paste、`Ctrl+R`、Tab 补全、500 行 `~/.xops_sftp_history`、`sftp:<cwd>> `、`glob`/`cp`/`ll`/覆写确认/进度条及全受门控的 `lmkdir`/`lrm -r`/`lcp`/`lmv`/`!`/`lexec`/`shell`/`exec`）；纯 `bubbletea/v2` + `lipgloss/v2` 全功能 `tui`（明暗自适应、监控彩色进度条/`p`/`Space`/`s`/`o`、纯 `[]byte` `Ctrl+U`/`Ctrl+L` Vault 加解锁、3 实体单次 CAS CRUD `n`/`e`/`d`/`Ctrl+T` + 多选批量标签 `Space`/`a`/`v`/`g`、手动日志路径 + `c` Docker 容器选择器 + `/`/`f`/`h`/`n`/`N`、大写 `L` 双语热切）；
     - **资产探测、`doctor --fix` 与 MCP 4 项增强**：新增 `hosts probe`、`hosts add-node --verify`、`ssh/scp/sftp --remember [--alias]`、`creds {enroll-totp,enroll-challenge}`、`doctor --fix [--dry-run] [--yes]`（4 类确定性安全白名单，默认严格只读）；MCP 7 工具增强 `terminal_exec` 输出折叠与单租约 `remote_cache`/`local_artifact`、`file` 行号切片/单租约 `StatTree`/`fuzzy_indent` + `.json` `lint_warning`、`transfer` 扩展至 10 动作（新增沙箱 `upload`/`download` + `recursive`）与 `tunnel` 扩展至 9 动作（新增 `list`、256 条 `request_id` 幂等与 `ttl_seconds` 自动回收）。
  5. **配置架构收敛与原生复用（ADR-021 `core/v1.5.0` 全量落地，0 新增三方依赖）**：
     - 彻底移除运行期 `~/.ssh/config` 动态节点解析（删除全局 `-F`/`--ssh-config`、3 代 `OpenSSHConfigSource`、`openssh_virtual`/`openssh_derived` 与 5 项 `Canonicalize*`），收敛为二态 `NodeOrigin`（`OriginManaged | OriginAdHoc`）、3 级解析（`Managed > AdHocRule > Unified DNS`）与原生 4 槽求解（`CLI > Node > Fold(Profiles) > Global > Default`）；
     - 原生内化 5 大高价值配置能力：**C1** `inventory.profiles`（有序去重上限 8、左高右低、无嵌套物理无环，新增第 6 凭据引用位置 `SecretLocProfilePrivilege`）、**C2** 顶层只读 `adhoc_rules`（纯数学 CIDR 最长前缀 + 域名最长后缀 → `Profile`，仅 CLI 末跳生效 + `INV-E2` 凭据防线，MCP 物理禁）、**C3** 纯离线 `internal/host/openssh` + `ports.FileFormatImporter`（请求级 `SymlinkPolicy`、`--follow-includes --sync --prune --sync-source --symlink-policy` 与 `SyncSource` 幂等两阶段裁剪）、**C4** `inventory.default_identity` + 可选 `Node.IdentityRef` + `hosts {quick-add,profiles,set-default-identity}` + TUI 简化表单、**C5** 顶层统一 `dns:`（`servers`/`routes`/`search_domains` + 拨号期多 IP 容错 + `hosts resolve` 只读诊断探针）；
     - 同步完成安全与工具闭环：`InventoryService.ForMCPSandbox()` 物理沙箱（MCP `nodes` 扩展至 **29 动作**）、`muxdaemon.HandshakeVersion = 2`（移除 `ssh_config_path`）以及 `xops-migrate` 对旧版 5 项 `canonicalize_*` 降级为非阻塞 `IncompatIgnoredField` 告警。
  6. **统一命令行解析架构、`exec` 本地脚本参数与核心脚本根治（ADR-022 `core/v1.5.1` 全量完工，0 新增三方依赖）**：
     - 新增纯 Go 无环声明式解析内核 [`internal/entry/cli/cliflag`](../../internal/entry/cli/cliflag/parse.go) 与全量 16 命令单一事实源 [`internal/entry/cli/clispec`](../../internal/entry/cli/clispec/root_spec.go)（物理删除 `clikit/lang_scan_spec.go`，`cmd/xops-migrate` 在 ADR-018 隔离边界内同构对齐），统一 `--` 终止符、根级 `--` 两段组合式 `PreScan`（`R-M15`）、独立 `-h` 禁短簇混写（`-vh`/`-hl` 报 `ErrUsage`）、三态早退 `EffectiveJSONForSpec`（`R-N6`）、业务回放前 `ResolveHelpCommon`（`R-N7`）及空/空白输入与传输端点解析期零触盘拦截（`R-M13`/`R-M16`/`R-M17`）；
     - `ssh`（`StopAfterTargetBeforeCommand`）与 `exec`（`StopExecAware`）支持在目标主机之后、远端命令词或 `--` 之前继续解析本地标志；远端命令族统一补齐 11 项 OpenSSH 通用长别名（`--port`/`--user`/`--identity`/`--identity-file`/`--jump`/`--proxy-jump`/`--option`/`--cipher`/`--ipv4`/`--ipv6`/`--verbose`/`--quiet`/`--control-path`/`--socket`）与单趟有序回放；
     - `xops exec` 补齐 `--shell <file|-> -- <args...>` 位置参数闭环（100% 复用 `PlanKindScript` + `Argv`）与请求级 `--symlink-policy <reject|follow_operator_source>`（默认 `reject`，`R-B2`）；
     - **`core/v1.5.1` 核心脚本根治（`R-B1`/`R-B8`/`R-M6`/`R-M12`）**：消除 `automation/batch_lease.go` 批量脚本双发并在全仓确立 `PlanKindScript` 独占远端标准输入契约（覆盖 `ports`/TCK、`session` 5 入口门控前拦截、`remotesess`/`nativemux`/`muxstream`/`priv`/`sim`，CLI `exec --shell <file>` 显式置 `Stdin: nil` 不转发宿主 `os.Stdin`）；修复单机/批量脚本自动继承 `Node > Global` 外层方言（`WithOuterDialect`）与 `autoplan` 非法零值 `LaunchProfile` 失败关闭，经真实 `sshd`（直连 + ControlMaster mux）端到端回归实测通过。
  7. **MCP 与自动化**：0 SDK 重构 Stdio + Streamable HTTP/SSE + `/transfers/{id}/stream` + `/healthz`，统一 7 工具；Playbook v2 增加 `validate`、`when_tags`、`exclude_*`、`EnsureFSM` 全动作收敛、`doas` 提权；Vault 升级为 XChaCha20-Poly1305 + Linux 纯 Go DH 加密 SecretService + `SecretBox`/`runtime/secret` + `xops-migrate` 独立无损迁移器（残余阻断类不兼容项收敛至 6 类，旧版 5 项 `canonicalize_*` 降级为非阻塞 `IncompatIgnoredField` 告警）。

- **相较旧版基线在 v2 中永久排除的非目标项与刻意收紧的安全边界（ADR-019 / ADR-020 / ADR-021 / ADR-022 已清零全部计划内功能缺口）**：
  1. **SSH / OpenSSH 刻意保留的安全与架构收敛差异**：运行期彻底移除 `~/.ssh/config` 动态节点解析、全局 `-F`/`--ssh-config` 与 5 项 `Canonicalize*` 两轮 DNS 规范化（由原生 `profiles`/`adhoc_rules`/`dns:` 与离线幂等 `config import --format openssh --follow-includes --sync --prune` 替代）；`ProxyCommand` 与 `LocalCommand` 改为零 Shell 先分词后单遍展开（防注入，含管道/重定向需显式包 `sh -c '...'`）；TUN L2 `ethernet` 模式显式返回 `ErrUnsupported`（L3 `point-to-point` 完整互通）；`SSH_ASKPASS` 仅作用于 SSH 认证与主机密钥确认（Vault 解锁与 `PromptApproval` 物理拒绝）；`xops ssh` 不恢复明文口令/OTP 参数（`--password-stdin`/`--otp`）。
  2. **永久明确排除项（Non-Goals，经 ADR-020 §0.3 与 ADR-021 §1.2 锁定）**：
     - **运行期动态读取 `~/.ssh/config` 与 `-F`/`--ssh-config`**：主程序 `cmd/xops` 零导入 `internal/host/openssh`，OpenSSH 配置统一经离线 `xops config import --format openssh --follow-includes --sync --prune` 幂等同步进 `config.yaml`；
     - **`-I` / `--ifile` 裸主机列表文件**：由强类型选择器（`--all`/`--nodes`/`--tags`/`--exclude-*`）与 `xops config import` 替代；
     - **远端 `/var/log/*.log` 自动扫描**：TUI 改为显式手动日志路径 + 受控 `CapInspect` Docker 容器选择器；
     - **内置 `pass` 直连后端**：主程序统一走 `external_helper` 协议（`xops-migrate` 仅在迁移期只读导入旧 `pass`）；
     - **`guardrail.disabled` 与降级回退**：全链路始终启用 `gate.WithAuthorized` + 全 Profile `blocked_patterns`；
     - **MCP `OperatorReadFS` / `AdHocRules` / `FileFormatImporter` 开放**：MCP 组合根与 `InventoryService.ForMCPSandbox()` 永久强制 `OperatorReadFS == nil`、`Interaction == nil`、`AllowAdHocRules == false`、`AllowDNSResolve == false`、`DisallowForwardAgent == true`、`DisallowNativeMux == true`、`disallowLocalFsOp == true`，物理剥离 `FileFormatImporter`，传输与产物严格锁定 `--transfer-root`/`--artifact-root`；
     - **Playbook 非 `template` 步骤 `{{ .Var }}` 模板插值**：`Vars`/`ExtraVars` 永久仅在 `StepTemplate` 源内容渲染时生效（保障静态 AST 摘要与黑名单确定性），移除 `--dry-run`（由 `playbook validate` 替代）与 `~/.xops/playbooks/` 隐式路径搜索。

---

## 2. CLI 命令体系、全局选项与参数路由

### 2.1 顶层与多级子命令全景对照

旧版基于 `cobra`/`pflag` 注册 13 个顶层命令（`cmd/root.go:registerCommands`）；v2 零第三方 CLI 框架重构为纯 Go 声明式解析引擎 [`internal/entry/cli/cliflag`](../../internal/entry/cli/cliflag/parse.go) + 全量命令单一事实源 [`internal/entry/cli/clispec`](../../internal/entry/cli/clispec/root_spec.go)（驱动 `PreScan` 与全部 16 命令单趟有序回放），拆分为 **`xops`（16 顶层入口，[`internal/entry/cli/app.go`](../../internal/entry/cli/app.go)）** + **`xops-migrate`（5 顶层入口，[`cmd/xops-migrate/main.go`](../../cmd/xops-migrate/main.go)，ADR-018 隔离同构对齐）**。

| 状态 | 旧版命令 (`feat/openssh-compatibility`) | 最新 v2 命令 (`refactor/v2-architecture`) | 核心差异与源码定位 |
| :--- | :--- | :--- | :--- |
| **保留/增强** | `ssh` (`cmd/ssh.go:NewCmdSsh`) | `ssh` ([`cmdssh/ssh_run.go`](../../internal/entry/cli/cmdssh/ssh_run.go):`RunSSH`) | ADR-019 补齐 OpenSSH 标志（新增 `-W/-A/-a/-g/-n/-c/-4/-6/-e/-s/-G/-v/-vv/-vvv/-q`，`-O` 含 `conninfo\|channels` 与批量 `forward/cancel`，`-f` 跨进程后台脱离且 `HandshakeVersion=2`）；ADR-020 补齐交互/单命令 `--sudo/--su/--doas/--privilege*`/`--password-ref`/`--prompt-password` 与 `--remember [--alias]`（ADR-021 R-B10 命中含身份的 `AdHocRule` Profile 时精确绑定）；ADR-021 移除运行期 `-F`/`--ssh-config`（改走离线 `config import`），永不恢复明文口令/OTP 参数；ADR-022 迁入 `cliflag`（`StopAfterTargetBeforeCommand`）支持目标主机后本地标志、11 项 OpenSSH 通用长别名、单趟有序回放与独立 `-h` 禁混写 |
| **保留/增强** | `exec` (`cmd/exec.go:NewCmdExec`) | `exec` ([`cmdssh/exec.go`](../../internal/entry/cli/cmdssh/exec.go):`RunExec`) | 新增 `--all/--nodes/--tags/--exclude-nodes/--exclude-tags/--concurrency/--fail-fast/--timeout/--workdir/--env/--doas/--privilege*` 与 `-S`（ControlPath）；ADR-020 开放批量提权（`--prompt-password` 单协程顺序循环）、前置 `--shell <file\|->` 与非 TTY 管道 stdin 自动脚本模式；ADR-022 迁入 `cliflag`（`StopExecAware`）支持目标后本地标志、11 项 OpenSSH 长别名、`--shell <file\|-> -- <args...>` 位置参数闭环、`--symlink-policy <reject\|follow_operator_source>`、`PlanKindScript` 独占远端标准输入（`R-B1`/`R-B8`，不转发宿主 `os.Stdin`）与 `Node > Global` 外层方言自动继承（`R-M6`/`R-M12`）；永久移除 `-I/--ifile` |
| **保留/增强** | `scp` (`cmd/scp.go:NewCmdScp`) | `scp` ([`cmdtransfer/scp.go`](../../internal/entry/cli/cmdtransfer/scp.go):`RunSCP`) | ADR-020 恢复批量多目标上传（`--all/--nodes/--tags/--exclude-*`/`--concurrency`/`--fail-fast`）、双远端零本地落盘流式直转（`--src-privilege`/`--dst-privilege`）、`--sudo/--doas/--privilege*`/`--sftp-server`、纯 Go `progressui` `stderr` 进度条（`--no-progress`）与 `--remember [--alias]`；新增 `-p/--resume/--no-clobber/--expand-into-dir/--symlink-policy/--local-root/--perm/--chunk-size/--max-files/--max-bytes/--expected-digest`；ADR-022 迁入 `cliflag` 补齐 10 项 OpenSSH 长别名、统一 `--quiet`/`-q` 与 4 模式空/空白源与目标零触盘拦截（`R-M17`）；永久禁 `-I/--ifile` |
| **保留/扩展** | `sftp`（交互 Shell / 非 TTY batch） | `sftp`（交互 Shell + **单步子命令**，[`cmdtransfer/sftp.go`](../../internal/entry/cli/cmdtransfer/sftp.go)） | 新增 `ls`, `stat`, `cat`/`read`, `get`, `put`, `write`, `patch`, `mkdir`, `mv`/`rename`, `rm`, `rmdir`, `chmod`, `realpath`, `readlink`, `recover`（全支持 `--json`）；ADR-020 补齐 `--sudo/--doas/--privilege*`/`--sftp-server`/`--no-progress`/`--no-history`/`--remember [--alias]` 及纯 Go `sftpshell` 行编辑器与全量受门控命令；ADR-022 迁入 `cliflag` `OptionalSubcommand` 单次跃迁、补齐 10 项 OpenSSH 长别名及 17 单步子命令空/空白目标零触盘拦截（保护 0 参 `recover`，`R-M17`） |
| **保留/增强** | `tui` (`cmd/tui.go:NewCmdTui`) | `tui` ([`cmdops/subentry.go`](../../internal/entry/cli/cmdops/subentry.go):`RunTUI`) | 新增 `--node`/`--refresh`/`--no-alt-screen`，拒绝 `--json`；ADR-020 升级为纯 `bubbletea/v2` + `lipgloss/v2` 全功能管理与观测工作台（3 实体 CRUD、多选标签、纯 `[]byte` Vault 加解锁、Docker 容器日志、明暗自适应、大写 `L` 双语热切）；ADR-021 统一受管资产视图并支持 Profile 绑定与可选 Identity 简化建档表单 |
| **保留/重构** | `mcp {serve, recover}` | `mcp [serve]` ([`cmdops/mcp_parse.go`](../../internal/entry/cli/cmdops/mcp_parse.go)) | `serve` 可省略；**移除 `mcp recover`**（恢复迁入启动自检、`sftp recover` 与 MCP `transfer(action="recover")`） |
| **保留** | `version` (`-v`/`--version`), `help` | `version` (`-V`/`--version`), `help` (`-h`/`--help`) | 短旗标 `-v` 改为 `-V`；纯内存零触盘、支持 `--json` 与 `--lang` |
| **重命名/重构** | `play <file>` (`cmd/play.go`) | `playbook`（别名 `play`）-> `validate`, `run` ([`cmdops/playbook.go`](../../internal/entry/cli/cmdops/playbook.go)) | 拆分离线 AST 校验 `validate` 与门控执行 `run` |
| **重命名/增强** | `host` (`h`/`hosts`/`inventory`/`inv`) | `hosts`（别名 `host`/`inventory`）([`cmdasset/hosts_query.go`](../../internal/entry/cli/cmdasset/hosts_query.go)) | 吸收 `identity` CRUD，新增 `resolve`（3 级解析 `Managed > AdHocRule > Unified DNS` + `--resolve-dns`/`--no-dns` 只读 DNS 探测，[`hosts_inspect.go`](../../internal/entry/cli/cmdasset/hosts_inspect.go)）/`validate-dag`/`check-secret-refs` 与三元 CAS CRUD；ADR-020 补齐 `probe [--all\|--nodes\|--tags] [--privilege] [--save]`（R-M7 对齐 Profile 提权防断链）与 `add-node\|create-node --verify`；ADR-021 新增低摩擦 `quick-add`（[`assetprof/quick_add.go`](../../internal/entry/cli/cmdasset/internal/assetprof/quick_add.go)）、`profiles {list\|get\|add\|create\|update\|delete}`（[`assetprof/profiles_cmd.go`](../../internal/entry/cli/cmdasset/internal/assetprof/profiles_cmd.go)）与 `set-default-identity`（[`assetprof/default_identity_cmd.go`](../../internal/entry/cli/cmdasset/internal/assetprof/default_identity_cmd.go)） |
| **重命名/增强** | `credential` (`cred`/`cr`) | `creds`（别名 `cred`/`vault`）([`cmdasset/vault.go`](../../internal/entry/cli/cmdasset/vault.go)) | 新增 `status/init/unlock/lock/refs/enroll-key/enroll-password/set-node-privilege/rotate`；ADR-020 补齐 Offline Vault 6 项运维 `inspect/rewrap/reencrypt/clone/restore/prune` 与 `enroll-totp/enroll-challenge`（`migrate` 迁至独立 `xops-migrate`） |
| **重构** | `config` (`cfg`) -> `doctor [--fix]` | `config` -> `formats`, `import` ([`cmdasset/config_import.go`](../../internal/entry/cli/cmdasset/config_import.go)) | 专职外部格式离线导入与声明式同步（`openssh`/`csv`，基于 `ports.FileFormatImporter`），ADR-021 补齐 `--file`/`--stdin`（互斥）、`--follow-includes`（仅 CLI）、`--sync`、`--prune`、`--sync-source` 与请求级 `--symlink-policy`（默认 `reject`）；配置体检与安全修复并入顶层 `doctor` |
| **新增** | *无*（仅 `ssh -L/-R/-D/-w`） | `tunnel`（别名 `forward`）-> `[start], local, remote, dynamic, tun` ([`cmdssh/tunnel.go`](../../internal/entry/cli/cmdssh/tunnel.go)) | 独立端口与 TUN 隧道命令族（支持 `-R` 反向动态 SOCKS5 与 `-D` 本地 Unix 套接字；ADR-022 迁入 `cliflag` `OptionalSubcommand` 支持前置 SSH 选项如 `tunnel -p 2222 local ...` 与 10 项长别名） |
| **新增** | *无*（仅 `ssh -M/-S/-O`） | `mux` -> `start, check/status, info/conninfo, channels, forward, cancel, exit, stop, proxy, daemon` ([`cmdssh/mux.go`](../../internal/entry/cli/cmdssh/mux.go)) | 独立 ControlMaster 多路复用管理命令族（支持 `info`/`channels` 查询与跨进程脱离守护；ADR-022 迁入 `cliflag` 补齐 11 项长别名并合一 `-f`/`--daemon` 与 `-S`/`--control-path`/`--socket`） |
| **新增** | *无*（分散于 `config/credential doctor`） | `doctor` ([`cmdops/doctor.go`](../../internal/entry/cli/cmdops/doctor.go), [`doctor_fix.go`](../../internal/entry/cli/cmdops/doctor_fix.go)) | 默认严格只读零泄露健康诊断（`--scope all\|inventory\|vault`, `--check-vault`, `--check-keys`）；ADR-020 新增 `--fix [--dry-run] [--yes] [--store] [--class]` 4 类确定性安全修复白名单 |
| **新增** | *无* | `audit` -> `reconcile, list, tail, inspect` ([`cmdops/audit.go`](../../internal/entry/cli/cmdops/audit.go)) | O(1) 崩溃审计对账与 `audit.jsonl` 检索 |
| **新增（独立）** | *无*（内嵌于 `credential migrate`） | `xops-migrate` -> `plan, apply, playbook, version, help` ([`cmd/xops-migrate/main.go`](../../cmd/xops-migrate/main.go)) | 独立编译期隔离的跨版本配置/凭据/Playbook 迁移二进制 |
| **移除** | `init`, `identity` (`id`/`auth`) | *移除*（合并至 `config import` / `hosts` / `vault`） | v2 写操作自动按需 `EnsureRoot` 建配置；身份 CRUD 并入 `hosts` |

### 2.2 全局选项、参数路由与输出契约差异

- **全局选项**：旧版提供 `--log-level`/`--debug`/`--lang`/`--color`（`cmd/root.go:initRootFlags`）；v2 全局改为 `--lang <en|zh>`、`--json[=true|1|yes|false|0|no]`、`--policy <direct_operator|strict|strict_operator|strict_agent>`、**`--dns-server <addr[,...]>`**（运行期自定义 DNS 覆写，联动 `INV-E2`）、`-h`/`--help`、`-V`/`--version`（[`clikit/flags.go`](../../internal/entry/cli/clikit/flags.go):`ParseGlobalPrefix`），ADR-021 移除全局 `-F`/`--ssh-config`；移除 `--log-level`/`--debug`/`--color`（`xops ssh` 侧已通过 ADR-019 补齐 OpenSSH 原生 `-v`/`-vv`/`-vvv`/`-q` stderr-only 无损诊断分级）。
- **参数路由与 `--lang` 扫描**：
  - 旧版 `cmd/argument_routing.go:normalizeCommandArgs` 允许在 `ssh`/`exec` 目标主机**之后**再写本地 flags 并自动插 `--`；但 `cmd/cli/main.go:parseLangFromArgs` 全量盲扫 `os.Args`，可能误拦远端命令中的 `--lang`。
  - v2 经 [`cliflag/prescan.go`](../../internal/entry/cli/cliflag/prescan.go) + [`clispec/root_spec.go`](../../internal/entry/cli/clispec/root_spec.go) 单一事实源驱动 [`clikit/lang_scan.go`](../../internal/entry/cli/clikit/lang_scan.go):`ScanPreFlags`（物理删除手工镜像 `lang_scan_spec.go`），并由 [`app.go`](../../internal/entry/cli/app.go) 与 [`cmd/xops-migrate/main.go`](../../cmd/xops-migrate/main.go) 同构落地根级 `--` 两段组合式 `PreScan`（`R-M15`）；`ssh`（`StopAfterTargetBeforeCommand`）与 `exec`（`StopExecAware`）支持在目标主机之后、首个远端命令词或 `--` 之前继续解析已知本地选项（如 `xops ssh node1 -vvv`、`xops ssh node1 -G --json`、`xops exec node1 -vvv uname -a`），远端命令起点前的未知 `-` 标志 fail-closed 报 `ErrUsage`，远端命令开始或越过 `--` 后全部 token 原样透传；全命令统一 `--` 终止符、独立 `-h` 禁短簇混写（`-vh`/`-hl` 报 `ErrUsage`）、三态早退 `EffectiveJSONForSpec`（`R-N6`）与业务回放前 `ResolveHelpCommon`（`R-N7`）。
- **Target Selector**：旧版支持 `openssh:` 字符串前缀与 `--host` flag（`pkg/config/target_ref.go`）；v2 取消 CLI 层 `openssh:` 前缀与 `--host`，改以强类型二态 `inventory.NodeOrigin`（`OriginManaged | OriginAdHoc`）与 3 级统一解析（`Managed > AdHocRule > Unified DNS`，`dns.ResolutionTier`: `TierManaged | TierAdHocRule | TierCustomDNS | TierSystemDNS`）解析目标（[`targetparse.go`](../../core/internal/usecase/inventory/targetparse/targetparse.go)）。
- **结构化输出与退出码**：旧版仅 `credential store` 支持 `--json`；v2 全命令族（交互 `tui` 和交互 `sftp` 除外）统一支持确定性 JSON/v2 输出与 [`clikit/jsonout.go`](../../internal/entry/cli/clikit/jsonout.go):`ErrorEnvelope`（35+ 稳定英文 `error_code`），退出码标准化为 `0` / `1` / `2`（usage）/ `128+sig` / `255`（SSH/NotStarted/Unknown/PostAuditError，[`clikit/exitcode.go`](../../internal/entry/cli/clikit/exitcode.go)）。

---

## 3. 资产配置、拓扑校验、诊断与跨大版本迁移

### 3.1 文件布局、环境变量与配置 Schema

| 维度 | 旧版 (`pkg/config/*`, `pkg/models/types.go`) | 最新 v2 ([`internal/host/store`](../../internal/host/store/inventory_store.go), [`yamlcodec`](../../internal/host/store/yamlcodec/config_codec.go), [`core/domain/inventory`](../../core/domain/inventory/entities.go)) |
| :--- | :--- | :--- |
| **配置文件与状态目录** | `~/.xops/xops_config.yaml`；分散支持 `XOPS_CONFIG_DIR`、`XOPS_CONFIG_PATH`、`XOPS_CREDENTIAL_DIR`、`XOPS_KEY_PATH`、`XOPS_JOURNAL_DIR` | `~/.xops/config.yaml`（0600，8 MiB 上限）；所有路径变量统一收敛至单一 **`XOPS_HOME`**（WAL 位于 `journals/`、审计位于 `audit.jsonl`、崩溃锁位于 `run/<pid>.lock`） |
| **顶层 Schema** | `schema_version: 2`（含 `credential`, `identities`, `hosts`, `nodes`, `guardrail`, `mcp`, `password_prompt_pattern`, `execution`, `ssh_options`） | `version: 2` + 乐观锁 `revision`（`KnownFields(true)` 拒未知字段/重复键/多文档），重组为 `vault`, `policy`, `dns`（顶层统一 DNS：`servers`/`routes`/`search_domains`/`timeout`/`fallback_to_system`/`trust_ad`）, `adhoc_rules`（顶层只读 AdHoc 匹配规则，仅 CLI 末跳生效，MCP 物理禁用）, `options`（52 项全局选项，移除 5 项 `canonicalize_*`）, `execution`, `mcp`（`auth` 三选一互斥）, `inventory.{default_identity,known_stores,profiles,hosts,identities,nodes}`；时长禁用裸 `time.Duration` 统一 `algebraic.Duration` |
| **并发落盘契约** | `<config>.lock` 排他锁 + SHA-256 比对 | `*os.Root` + 同目录旁路锁 + CAS `ports.Revision` + 失败持锁复核返回精确 `ports.DurabilityOutcome`（区分 `AppliedNotDurable` 与 `OutcomeUnknown`，INV-F3） |
| **实体模型演进** | `Host`(Alias/Address/Port)；`Identity` 扁平含遗留明文字段与单 `KeyPath`；`Node` 含 `ProxyJump string`、6 态 `SudoMode` 及明文 `SuPwd`；仅 `Node` 有 `Tags` | 全私有字段 + `valid bool` 零值最严；`Host`/`Identity`/`Node`/`Profile` 均有强校验 `Tags` 与 `Description`；`Identity.Auth` 重构为 5 变体封闭和类型（`*AuthPassword`/`*AuthPrivateKey` 多密钥+INV-F1 强制成对指纹绑定/`*AuthAgent`/`*AuthKeyboardInteractive`/`*AuthComposite`）；`Node` 用封闭 `option.ProxyRoute` + 5 态 `PrivilegePolicy`（新增 `doas`）+ 有序去重 `Profiles`（上限 8 无嵌套）+ 可选 `IdentityRef`（按 `Node > Profiles > DefaultIdentity` 静态必解）+ 二态 `NodeOrigin`（`OriginManaged \| OriginAdHoc`）；无环叶包 `core/domain/inventory/invval` 新增 `Profile`/`AdHocRule`/`SyncSource` 与第 6 凭据引用位置 `SecretLocProfilePrivilege` |
| **DAG 环检** | 逐链遍历（`pkg/config/proxy_jump_cycle.go`，最大深 64） | 纯受管图 **Tarjan SCC 算法**（[`dag.go`](../../core/domain/inventory/dag.go):`ValidateProxyDAG`、[`tarjan.go`](../../core/domain/inventory/internal/invgraph/tarjan.go)）：托管节点按组合后 `EffectiveNodeProxy` 构边，带 `ProxyJumpChain` 的孤立 `Profile` 作为无入边虚拟顶点一并入图，O(V+E) 检出全量环路、跳板存在性、拓扑排序与最大跳板深度，暴露 `xops hosts validate-dag` |
| **外部导入 / 导出** | `xops init` 读盘导 `~/.ssh/config`；`xops host import` **接受明文 CSV 密码列**且默认联网验证，支持 `-T` 导出空白 CSV 模板 | 统一 `ports.FormatImporter` / **`ports.FileFormatImporter`**（请求级 `SymlinkPolicy`，零值 `SymlinkReject`）-> `ImportBundle` -> `PlanImport`/`ApplyImport`（`xops config formats` / `xops config import --format openssh\|csv [--file\|--stdin] [--follow-includes] [--sync [--prune]] [--sync-source] [--symlink-policy] [--plan\|--dry-run]`）；[`OpenSSHImporter`](../../internal/host/store/importer_openssh.go) 复用纯离线 `internal/host/openssh`（流式零触盘，`ImportFile` 仅 CLI 注入 `OperatorReadFS` 支持递归 `Include`、`SyncSource` 幂等更新与两阶段安全裁剪，保护携带 Vault `SecretRef` 实体与用户手工字段，空源恒 fail-closed）；[`CSVImporter`](../../internal/host/store/importer_csv.go) 支持格式感知 `--sync` 并 **Fail-Closed 封禁 11 种明文机密列**；移除 CSV 模板导出，改用 `hosts list --kind all --json` |

### 3.2 Doctor 诊断、安全修复与主动探测

- **旧版**：`xops config doctor --fix` 支持原地自动修复并写盘；`xops credential doctor` 单独排查凭据；`xops host probe [id|--all] [--save]` 主动 SSH 探测远端 Shell/解释器并持久化；`host add`/`import`/`ssh --remember` 内嵌首连验证与自动入库。
- **v2（含 ADR-020 / ADR-021 补齐与收敛）**：
  - 顶层 `xops doctor`（[`cmdops/doctor.go`](../../internal/entry/cli/cmdops/doctor.go)、[`doctor_fix.go`](../../internal/entry/cli/cmdops/doctor_fix.go)）统一整合资产图（含 `legacy_config_detected` 共存探测、`ProfileCount`、`unused_profile`、`adhoc_rule_missing_profile`、Tarjan DAG、`--check-keys` INV-F1 指纹核验）与多库 Vault（权威 `KnownStores` 白名单 + 6 位置凭据引用与解锁态零明文 `WithSecret` 探活），**不带 `--fix` 时恒严格只读零副作用**；ADR-020 新增 `--fix [--dry-run] [--yes] [--store <name>] [--class <cls,...>]` 严格受限 4 类确定性安全白名单修复（`permissions` 经 `ports.PermissionTightener` 收紧权限、`audit_reconcile` 残留崩溃锁对账、`vault_prune` 离线库冗余清理、`key_fingerprint` INV-F1 指纹补算），强制需 `--dry-run` 或 `--yes` 确认并过 `CapMutate` 门控与审计。
  - **主动探测与首连验证入库已全量接线 CLI**：[`cmdasset/hosts_probe.go`](../../internal/entry/cli/cmdasset/hosts_probe.go) 提供 `xops hosts probe [<target> | --all | --nodes | --tags] [--exclude-*] [--privilege] [--save] [--concurrency N]`（默认只读，仅 `--save` 时对托管节点 CAS 写回并遵循 R-M1/R-M7 成对原子提权语义防切断模板密码引用）；[`cmdasset/hosts_node_verify.go`](../../internal/entry/cli/cmdasset/hosts_node_verify.go) 与 [`assetprof/quick_add.go`](../../internal/entry/cli/cmdasset/internal/assetprof/quick_add.go) 为 `xops hosts add-node|create-node|quick-add` 接入单次 CAS 写入与 `--verify`（`Engine.WithPendingEnrollment` 首连探测并原子落盘）；[`clikit/remember.go`](../../internal/entry/cli/clikit/remember.go) 为 `ssh`/`scp`/`sftp` 接入显式 CLI 专属 `--remember [--alias <name>]`（零明文密码、拒覆写同名节点、R-B10 命中含身份的 `AdHocRule` Profile 时精确绑定 `Profiles: [matched]` 且不隐式回落 `DefaultIdentity`、MCP 物理禁入）。

### 3.3 迁移机制：内嵌兼容 vs 独立 `xops-migrate`

- **旧版**（`cmd/legacy_config.go`, `cmd/credential_migrate.go`）：主程序内置 Schema v1 (`ENC:` + `secret.key`) -> v2 及后端间迁移，原地备份覆盖 `xops_config.yaml`，需事后手动 `credential finalize-migration`；**不支持 Playbook 迁移**。
- **v2**（[`cmd/xops-migrate`](../../cmd/xops-migrate/main.go), [`internal/migrate/apply/apply.go`](../../internal/migrate/apply/apply.go)）：
  - 主程序 `xops` 仅做纯文件名级只读 `Lstat` 探测旧 `xops_config.yaml` 给出提示，零解析代码。
  - `xops-migrate` 面向旧版 Schema v2 -> v2 `version: 2`（遇旧 Schema v1 `secret.key` 直接报 `legacy_schema_v1_unsupported`），通过最小特权只读叶包 [`internal/migrate/legacyvault`](../../internal/migrate/legacyvault) 无锁验签读旧离线容器/三平台旧钥匙串/`pass`/helper v1，零修改旧目录、路径物理隔离、独立生成新 32B `vault.key`；提供 **TTY 交互向导**与 CI 非交互 Fail-Closed（残余阻断级不兼容项保持 **6 类**，详见 [`transform/types.go`](../../internal/migrate/transform/types.go)；自定义路径 `ForwardAgent` 无损直迁；ADR-021 移除的旧版 5 项 `canonicalize_*` 在 `legacyschema` 标回 `SupportedInV2: false` 并在 [`optxform/options.go`](../../internal/migrate/transform/internal/optxform/options.go) 降级为非阻塞 **`IncompatIgnoredField`** 告警提示迁移至 `dns.search_domains`，绝不阻断存量配置迁移）、三阶段原子落盘（Phase 1 凭据迁移回读校验 → Phase 2 原子写 `config.yaml` + 可选 `--copy-known-hosts` → Phase 3 同源引擎级 **52 项** Dry-Load 自检），并**新增 `xops-migrate playbook`**（含静态变量预展开与 v2 AST 回读自检）。

---

## 4. SSH 连接、OpenSSH 兼容性、隧道转发与 Mux 复用

### 4.1 `ssh` 命令行标志对比

| 分类 | 旧版基线 (`cmd/ssh*.go`) | 最新 v2（ADR-019 v2.2 + ADR-021 + ADR-022，[`clispec/ssh_spec.go`](../../internal/entry/cli/clispec/ssh_spec.go), [`sshfmt/ssh_parse.go`](../../internal/entry/cli/cmdssh/internal/sshfmt/ssh_parse.go), [`clikit/sshopts.go`](../../internal/entry/cli/clikit/sshopts.go)） |
| :--- | :--- | :--- |
| **共同保留与全量对齐** | `-p`, `-l`, `-i`, `-J`, `-o`, `-L`, `-R`, `-D`, `-W`, `-w`, `-N`, `-f`, `-t`/`-tt`, `-T`, `-M`/`-MM`, `-S`, `-O`, `-A`/`-a`, `-g`, `-n`, `-c`, `-4`, `-6`, `-e`, `-s`, `-v`/`-vvv`/`-q` | **全部补齐并运行期闭环**（`-w` 增 `--tun-mode`；`-O` 支持 `check`/`exit`/`stop`/`forward`/`cancel`/`proxy`/`conninfo`/`channels` 且 `forward`/`cancel` 支持单次批量；`-f` 恢复四平台跨进程后台脱离含 `ssh -f host cmd` 与配置级转发，`HandshakeVersion=2`；`-v/-vv/-vvv/-q` 走有界可取消 `DiagnosticSink` 仅输出 `stderr`，零污染 `--json` `stdout`）；ADR-022 统一补齐 11 项通用 OpenSSH 长别名（`--port`/`--user`/`--identity`/`--identity-file`/`--jump`/`--proxy-jump`/`--option`/`--cipher`/`--ipv4`/`--ipv6`/`--verbose`/`--quiet`/`--control-path`/`--socket`）、目标主机后本地标志支持与单趟有序回放 |
| **v2 新增标准 OpenSSH 标志** | *不支持 `-G`* | **新增 `-G`**（**52 项**建模配置求解导出，[`sshfmt/config_dump.go`](../../internal/entry/cli/cmdssh/internal/sshfmt/config_dump.go)，与 `/usr/bin/ssh -G` 白名单归一化差分对齐） |
| **ADR-021 移除的运行期标志** | `-F <file>`（运行期加载 OpenSSH 配置） | **永久移除运行期 `-F`/`--ssh-config`**（OpenSSH 配置改由离线 `xops config import --format openssh --file <path> --follow-includes --sync [--prune]` 同步入 `config.yaml`） |
| **CLI 扩展标志（ADR-020 / ADR-021）** | `--host`, `--password-stdin`, `--passphrase-stdin`, `--otp`, `--otp-stdin`, `--remember`, `--sudo`, `--alias`, `--tag`, `--interpreter`, `--launch-dialect`, `--login-shell`, `--no-login` | ADR-020 补齐统一提权族（`--sudo`/`--su`/`--doas`/`--privilege*`/`--password-ref`/`--prompt-password`，零启发式 128-bit `readyToken` 交互握手）与 `--remember [--alias <name>]`；新增 `--json`/`--policy`/`--lang`/`--dns-server`/`--tun-mode`；永久移除明文凭据参数（`--password-stdin`/`--passphrase-stdin`/`--otp*`）、`-F`/`--ssh-config` 与 `--host` |
| **两者均不支持** | `-X`, `-Y`, `-B`, `-b`, `-m`（仅 `-o MACs`）, `-C` | 相同 |

### 4.2 OpenSSH 选项代数、离线配置解析与原生 4 槽策略求解

- **指令集（旧版 57 项 vs v2 52 项，节点/模板级 47 项，运行期 100% 闭环）**：
  - ADR-019 v2.2 曾补齐 57 项；**ADR-021 彻底移除 5 项 `Canonicalize*`（`CanonicalizeHostname`/`CanonicalDomains`/`CanonicalizeMaxDots`/`CanonicalizeFallbackLocal`/`CanonicalizePermittedCNAMEs`）与运行期两轮 DNS 回算**，将短主机名补全与分流统一收敛至顶层 `dns:`（`servers` + `routes` + `search_domains`，拨号期由 `sshnet/dial/dialer.go` 经统一 `ports.DNSResolverPort` 执行多 IP/双栈容错，计划期严禁冻结单 IP，`ProbeDNSAddress` 专供 `hosts resolve` 只读溯源，MCP 下恒置 `AllowDNSResolve=false` 零外发 DNS）。
  - 其余 **52 项**（`OptionLayer.WithoutEntityTargetAndProxyFields()` 剥离 `hostname`/`port`/`user`/`proxy_jump`/`proxy_command` 后保留节点/模板级 **47 项**）全部运行期闭环，先前 6 类增强能力完整保留：
    1. `ForkAfterAuthentication=yes`（与 `-f` / `ControlMaster=auto + ControlPersist` 统一走 `~/.xops/run/` `0600` `AF_UNIX` 握手套接字 `HandshakeVersion=2` + `DetachSelf` 四平台跨进程脱离）；
    2. `SessionType=subsystem`（与 `-s` 经 `ports.SubsystemRemoteSession` 打通直连与 `muxstream`）；
    3. `EscapeChar`（`usecase/session/internal/sessplan` `EscapeFilter` 支持 `~.`/`~^Z`（守 `INV-E1`）/`~#`/`~?`/`~~` 并经 `sessrt.relayOutputMux` 单写者串行化）；
    4. `LocalCommand` / `PermitLocalCommand`（先引号感知分词与元字符拦截再单遍展开含 `%T`，严格守 `gate.WithAuthorized` 包裹 `pool.WithLease`，MCP/中间跳拒绝）；
    5. `ForwardAgent`（4 态 `Disabled`/`Default`/`CustomPath`/`ExplicitDisabled` + 5×4 ControlMaster 复用矩阵 + `floor.Join` 抬升至 `RiskDangerous` + MCP 物理 `DisallowForwardAgent=true`）；
    6. `RemoteForward` 反向动态 SOCKS5（客户端本机解析并默认拒绝 loopback/link-local 防 SSRF）与 `DynamicForward` Unix 套接字（`osfs.WithSocketSlot` 对端校验；MCP 下 `-L`/`-D` Unix 严限 `TransferRoot`/`ArtifactRoot` 且 `StreamLocalBindUnlink=no` + `osfs.ConfineRoot` 内核级防软链）。
- **纯离线 `Match` / `Include` 解析核（ADR-021 收敛）**：旧版运行期仅支持 `Match all` 和 `Match host`；v2 [`internal/host/openssh`](../../internal/host/openssh/match.go) 已瘦身为**纯离线导入解析核**（`cmd/xops` 零直接导入），专供 `OpenSSHImporter` 在 `config import` 时处理 `Host`/`Include` 与 `Match originalhost`/`user`/`localuser`/`final`（支持多条件组合、否定 `!` 与未命中块 52 项指令语法校验）；离线解析遇已废弃的 5 项 `Canonicalize*`、`Match canonical` 或 `Match exec`/`!exec` 时严格 Fail-Closed（`Match canonical`/`exec` 恒返回 `false`）并跨 `Include` 聚合发射结构化非致命 `StreamDiagnostic` 告警。
- **`%` Token**：两边均支持 12 个 `%` Token（含 `%C` SHA-1，且 `LocalCommand` 单独白名单放行 `%T`）；v2 纯函数化至 [`optparse/percent.go`](../../core/domain/option/internal/optparse/percent.go)，`ExpandPathTokens` 阻断非 `%d` 注入路径分隔符/`..`，且二次展开残余 `%`/`${` 立即失败关闭。
- **原生 4 槽策略求解与二态 `NodeOrigin`（ADR-021）**：彻底废除运行期 `~/.ssh/config` 层、Tier-4 裁剪矩阵与三态 `INV-D2`；v2 经纯数学不可变幺半群 [`option.ResolveEffectivePolicy`](../../core/domain/option/solver.go) / `ResolveEffectivePolicyWithOriginalHost` 与中间跳裁剪 `ForIntermediateHop()` 执行原生 **4 槽求解**（`CLI > Node.Options > Fold(Profiles.Options) > GlobalOptions > DefaultOptionLayer()`）。`NodeOrigin` 收敛为二态（`OriginManaged | OriginAdHoc`）：`OriginManaged` 完整走 4 槽继承（有序去重 `Profiles` 上限 8，左高右低）；`OriginAdHoc` 钳位忽略 `Node` 槽位，仅 CLI 末跳且 `depth==0 && cliOpts.HostName().IsNone()` 时可由顶层只读 `adhoc_rules` 命中并注入 `Profile` 槽位（带凭据 Profile 强制经 `INV-E2` 守卫且禁回落 `DefaultIdentity`，MCP 经 `ForMCPSandbox()` 物理锁定 `AllowAdHocRules=false`）。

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
| **守护进程与 `ControlPersist`** | 支持真跨进程脱离后台化（`os.Executable()` re-exec + Unix `Setsid` / Windows `DETACHED_PROCESS`），单次 `ssh` 可透明拉起后台 Master | **四平台同构跨进程脱离后台化**（[`muxdaemon/handshake.go`](../../internal/entry/muxdaemon/handshake.go)、[`handshake_codec.go`](../../internal/entry/muxdaemon/handshake_codec.go) **`HandshakeVersion = 2`** + `~/.xops/run/` `0600` `AF_UNIX` 握手套接字 + `DetachSelf` + `OpenNullDevice`，ADR-021 移除 `ssh_config_path`）：`-f`（含 `ssh -f host cmd` 与配置级转发）、`ForkAfterAuthentication=yes` 与显式 CLI `ssh` 下的 `ControlMaster=auto + ControlPersist` 均可自动拉起独立后台守护进程（离线 Vault 锁态自动走交互脱离并防僵尸回收） |

---

## 5. 远程执行（`exec`）与自动化编排（Playbook）

### 5.1 `xops exec` 对比

- **目标选择与并发**：旧版 `--host`/`-I --ifile`/`--tag` 互斥三选一 + `--exclude` + `--task`；v2 移除 `-I/--ifile`，改用可组合强类型选择器 `--all`/`--nodes`/`--tags`/`--target(s)` + 分离式 `--exclude-nodes`/`--exclude-tags` + `--concurrency` + **新增 `--fail-fast`**。
- **输入来源与脚本参数执行（ADR-020 五态消歧 + ADR-022 闭环）**：旧版支持位置命令、`-c/--cmd`、`--shell <本地脚本文件>` 与管道 stdin 脚本文本模式；v2（[`cmdssh/exec_script.go`](../../internal/entry/cli/cmdssh/exec_script.go), [`sshfmt/exec_parse.go`](../../internal/entry/cli/cmdssh/internal/sshfmt/exec_parse.go)）完整支持 **`--shell <file|-> -- <args...>`**（经 `OperatorReadFS` 有界读取 `<= 1 MiB` 按 `PlanKindScript` + `Argv` 透传位置参数，脚本参数强制经 `--` 分隔，位置目标与包含型批量选择器严格互斥且空白目标零触盘拦截 `R-B6`/`R-M13`；补齐请求级 `--symlink-policy <reject|follow_operator_source>` 默认 `reject`，`R-B2`）及**无位置命令且非 TTY 管道 stdin 自动脚本模式**；同时 `core/v1.5.1` 彻底消除批量脚本双发（`R-B1`）并在全仓确立 **`PlanKindScript` 独占远端标准输入**契约（`R-B8`，CLI `exec --shell <file>` 显式置 `Stdin: nil` 不转发宿主 `os.Stdin`，透传标准输入继续走无 `--shell` 的普通远端命令如 `cat data | xops exec node1 -- grep foo`），未显式传 `--dialect` 时保留 `#!` shebang 解释器并由 Core 按 `Node > Global` 自动重投影外层方言（`R-M6`/`R-M12`）；永久移除 `-I/--ifile`。
- **执行环境与提权（ADR-020 开放批量提权）**：
  - 两者均支持 10 种解释器与多方言引用；v2 CLI 参数重命名为 `--dialect`/`--interpreter`/`--login <disabled|login|inherit>`，**新增 `--workdir <remote_path>`（带 Round-2 软链防 TOCTOU）与 `--env K=V`**，并用标准 `-t`/`-tt`/`-T` 替代 `-x/--interactive`。
  - **统一提权与批量提权**：支持 `--sudo`/`--su`/`--doas`/`--privilege`/`--privilege-user`/`--privilege-non-interactive`/`--privilege-prompt-pattern`/`--password-ref`/`--prompt-password`（`su -c` 采用 256B hex 分片 + `LC_ALL=C awk` 不动点引导器免疫 fish/csh 注入，[`priv/command.go:196-210`](../../core/internal/sshnet/priv/command.go#L196-L210)）；ADR-020 全面开放批量 `exec` 提权——使用 `--password-ref`/节点继承/免密时支持完整 `--concurrency N` 并发，使用 `--prompt-password` 时在同步回调内**单协程顺序执行（`0 n.Go`）**严守 `SecretBox` 单协程不变量并零 TTY 抢占。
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

- **传输模式与 Flags（ADR-020 全量补齐）**：
  - 旧版支持 4 种方向（上传、下载、远端到远端中继、批量多目标上传）、`--sudo` SFTP、覆写确认与 `progressbar/v3` 进度条。
  - v2 完整恢复 4 种传输方向：**单目标上传/下载**、**批量多目标上传**（`--all`/`--nodes`/`--tags`/`--target`/`--exclude-nodes`/`--exclude-tags`/`--concurrency`/`--fail-fast`，永久禁 `-I/--ifile`）及**双远端零本地落盘纯内存流式直转**（复用 `pool.WithMultiLease` 内置排序去重，含同 `(dev,ino)` 自拷贝与子树重叠防护，支持 `--src-privilege`/`--dst-privilege`）；支持非 PTY 提权 `sftp-server`（`--sudo`/`--doas`/`--privilege*`/`--sftp-server`）、纯 Go `progressui` `stderr` 进度条（`--no-progress` / `-q` / `--json` 自动静默）与 `--remember [--alias]`；并新增 `-p/--preserve`、`--resume`、`--no-clobber`、`--expand-into-dir`、`--symlink-policy`（默认 `reject`）、`--local-root`、`--perm`、`--chunk-size`、`--max-files`、`--max-bytes`、`--expected-digest` 与 `--json` 结构化报告。
- **底层协议与安全质变**：
  - 旧版依赖 `pkg/sftp` v1+v2（含 `StatVFS` 空间检测）；使用固定 `.xops-tmp` 前缀校验续传、支持 `size+mtime` 跳过、无 `FSTAT (dev,ino)` 锚定与 `hardlink`/`fsync` 扩展。
  - v2 **纯 Go 自研 SFTP v3 客户端**（[`core/internal/sshnet/sftp/ops_write.go`](../../core/internal/sshnet/sftp/ops_write.go)）：严禁 `SSH_FXF_TRUNC`，支持 `limits@openssh.com`、`posix-rename@openssh.com`、`hardlink@openssh.com`（内核原子 NoClobber）、`fsync@openssh.com` 与 `SSH_FXP_FSTAT (dev,ino)` 锚定校验；上传续传逐片回读比对、下载用有界滑动窗口按序落盘 + 全量 SHA-256 与远端未漂移验证；全链路引入 `pathalg.SymlinkPolicy` 全图检验 + Unicode 全折叠碰撞检测 + `ScopedRootFS`/`OperatorReadFS` 物理隔离；新增 **10 GiB `fsm.TransferFSM` + 双代自校验 WAL 崩溃恢复**（[`core/domain/fsm/transfer.go`](../../core/domain/fsm/transfer.go)）。

### 6.2 `xops sftp` 单步子命令与交互式 `sftpshell`

- **`xops sftp` 命令行模式**：旧版仅启动 `sftpshell`（非 TTY stdin 自动切 batch 遇错即停）；v2 保留交互模式并**新增非交互原子单步子命令**（全支持 `--json` 及 ADR-020 `--sudo`/`--doas`/`--privilege*`/`--sftp-server`/`--no-progress`/`--remember`）：`ls`, `stat`, `cat`/`read`, `get`, `put`, `write`, `patch`（锚定 FSTAT 防 Lost Update）, `mkdir`, `mv`/`rename`, `rm`, `rmdir`, `chmod`, `realpath`, `readlink`, `recover`（单笔/全量 WAL 崩溃恢复）。
- **交互式 `sftpshell` 命令与行编辑器（ADR-020 纯 Go 零依赖补齐）**：
  - **纯 Go 行编辑器（0 新增三方依赖）**：[`internal/entry/sftpshell/internal/{lineedit,complete,history}`](../../internal/entry/sftpshell/internal/lineedit/editor.go) 在单行 `RawTerminal.WithRaw` 退场后派发命令，完整实现 UTF-8/CJK 列宽编辑、Bracketed Paste（防换行注入）、`Ctrl+R` 增量反向搜索、命令/远端/本地 Tab 补全、500 行 `~/.xops_sftp_history`（`0600`，`--no-history` 可关）、动态 `sftp:<cwd>> ` 提示符与非 TTY batch 遇错即停；
  - **完整命令集（100% 经 `core/engine` 门控）**：保留全部 `rmdir`/`rename`/`cat`/`write`/`chmod`/`chtimes`/`stat`/`lstat`/`realpath`/`readlink`/零 `os.Chdir` 代数 `lcd`，并补齐 `glob`（上限 1,000）、远端 `cp`、`ll`/多列 `ls`、覆写确认（`-f`）、`progressui` 进度条，以及 100% 走受门控 `core/engine` 方法（`ExplicitCLI: true`、`gate.WithAuthorized` + `blocked_patterns`）的本地文件写操作（`lmkdir`/`lrm -r` 后序递归/`lcp`/`lmv`）与命令执行（`!`/`lexec`/`shell`/`exec`）。

---

## 7. TUI 交互工作台

| 维度 | 旧版 (`pkg/tui/*`) | 最新 v2（ADR-020，[`internal/entry/tui/model.go`](../../internal/entry/tui/model.go)） |
| :--- | :--- | :--- |
| **定位与依赖** | 全功能交互管理面板（依赖 `bubbletea/v2` + `lipgloss/v2` + `bubbles/v2` + `huh/v2`），直连 `Repository`/`Connector`/`CredentialService` | **全功能交互管理 + 实时观测 + SSH 接管工作台**（严格仅 `bubbletea/v2` + `lipgloss/v2`，**零 `bubbles`/`huh`**；下沉 `internal/{tuitheme,tuiform,tuiview}`），全受 `conc.Nursery` 监管并由 `engine.Projection` 驱动 |
| **视图面板** | `viewList`（多选主机表）、`viewMonitor`（彩色进度条+进程表）、`viewLogSelect`（自动扫描 `/var/log/*.log` 与 `docker ps` + 手动路径）、`viewLogStream`（viewport 滚动/搜索/过滤/高亮）、`viewForm`（新增/编辑节点表单）、`viewTagSelect`（批量标签多选） | 顶部 5 Tab 自由切换：`1:Hosts`（统一受管资产视图、多选 + 3 实体 CRUD 模态表单含 Profile 绑定与可选 Identity 简化建档 + 批量标签模态）、`2:Metrics`（彩色进度条 CPU/Mem/Disk + 进程排序表）、`3:Logs`（手动路径输入 + `CapInspect` Docker 容器选择器，**永久禁 `/var/log/*.log` 自动扫描** + 滚屏搜索/过滤/高亮）、**新增 `4:Operations`**（活跃/历史操作 + 诊断记录 + 连接池状态）、**新增 `?:Help`** + **`Halted` 红横幅 / `OutcomeUnknown` 黄横幅** |
| **核心快捷键与动作** | `Enter` SSH、`m` 监控（`p`/`Space` 暂停、`s` 排序、`o` 升降序）、`l` 日志选择/流（`/` 搜索、`f` 过滤、`h` 高亮）、`n` 新建、`e` 编辑（含连测确认）、`d` 删节点、`Space/a/v` 多选、`g` 批量标签、`Ctrl+L`/`Ctrl+U` 锁/解锁 Vault | 全部完整补齐并加固：`Tab`/`Shift+Tab`/`1-4`/`?` 切视图、`/` 全局搜索过滤、`Enter` 排空 Nursery 接管 SSH 并恢复、`m` 指标流（`p`/`Space` 暂停、`s` CPU/Mem/PID 排序、`o` 升降序）、`l` 日志流 / 日志视图内 `l` 手动路径 / `c` Docker 容器选择（`/`/`f`/`h`/`n`/`N`）、`n`/`e` 3 实体单次 CAS 无损合并 CRUD（保留既有 `Profiles`/`SyncSource`/`Aliases`，`Ctrl+S`/`Enter` 保存、`Ctrl+T` 异步 `ProbeShell`）、`d` 确认删除、`Space`/`a`/`v` 多选 + `g` 批量标签、`Ctrl+U`/`Ctrl+L` 纯 `[]byte` 掩码 Vault 加解锁（`clear(buf)` 零化，0 明文白名单扩张）、`x` 停流、`r` 刷资产、**大写 `L` 实时中英文热切换（同步更新 SSH 交互提示语种）** |
| **主题样式** | 响应 `tea.BackgroundColorMsg` 动态自适应终端明暗背景 | 响应 `tea.BackgroundColorMsg` 动态自适应明暗主题（[`tuitheme`](../../internal/entry/tui/internal/tuitheme)） |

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
| **`nodes`** | 仅只读列表（单参 `tag`） | 扩展至 **29 个 action**（[`schemas_spec.go`](../../core/internal/mcpruntime/protocol/schemas_spec.go)、[`tools/internal/nodeops`](../../core/internal/mcpruntime/tools/internal/nodeops)）：Host/Identity/Node 全量查询与 CAS CRUD、**`set_default_identity`**、**Profile 全量 CRUD（`list_profiles` + `get/create/update/upsert/delete_profile`）**、`resolve`、`validate_dag`、`doctor`、`list_import_formats`、`plan_import`、`apply_import`（沙箱化放行流/包 `sync_mode=add_only\|upsert` + `merge_policy`，物理禁 `prune`/`follow_includes`/`file_path`/非 `SymlinkReject`/改写 `sync_source`/修改被 `adhoc_rules` 引用的 Profile） |
| **`terminal_exec`** | 旧版单工具 `terminal(session="once")`；自动输出折叠并将完整日志经 SFTP 存远端 `$HOME/.cache/xops-mcp/` | 拆出独立执行工具 **5 个 action**：`exec`、`exec_privileged`（`sudo`/`su`/`doas`/`auto` + 节点提权配置继承）、`probe_shell`、`batch_exec`、`run_playbook`。ADR-020 补齐 `max_inline_bytes`（`1024..262144`，默认 16 KiB）与 `spill_mode`（`local_artifact` 走 `ScopedRootFS(artifactRoot)` / `remote_cache` 同租约单审批写 `<$HOME>/.cache/xops-mcp/exec-<artifact_id>.log` / `truncate_only`），后置落盘失败降级为非致命 `spill_error` 保留 `ExecutionOutcome` |
| **`terminal_session`** | 旧版 `terminal(session="<name>")` 复用 | 拆出独立 PTY 工具 **7 个 action**：`open`/`read`/`write`/`resize`/`signal`/`inspect`/`close`，UTF-8 + Base64 双轨、世代 `ManagedHandle` 受 `Halted` 吊销 |
| **`file`** | 4 个 action（`read` 带行号与 `range` 切片、`write` 可回退非原子 `inPlace`、`patch` 3 阶段模糊缩进对齐、`stat` 含 2 级过滤树；附 `.json` `lintWarning`） | 扩展为 **9 个 action**：`read`/`write`/`patch`/`stat` + **新增 `rename`/`list`/`mkdir`/`remove`/`removedir`**；增 `content_b64`、`no_clobber`、`FSTAT (dev,ino)` 锚定、`expected_digest` 纯原子写；ADR-020 补齐 `read`（`start_line`/`end_line`/`line_numbers`）、`stat` 单租约 `StatTree`（`tree_depth` `0..2`、`max_entries` `1..500`、`ignore_patterns`）、`patch`（`fuzzy_indent` 歧义严格 fail-closed + `.json` 纯内存 `lint_warning`） |
| **`transfer`** | Stdio 直读/写任意宿主路径与递归目录；HTTP 4-action 队列配额+每任务 Bearer Token | **Stdio & HTTP 统一 10-action 控制面**：8 项 10 GiB `TransferFSM` + 双代 WAL 流式动作（`start`/`chunk`/`pull`/`commit`/`abort`/`resume`/`recover`/`inspect`）**+ ADR-020 新增 2 项一次性沙箱动作 `upload`/`download`**（支持 `local_path`、`recursive`，严格限定 `--transfer-root` + `SymlinkReject`，永不开放任意宿主 `OperatorReadFS`） |
| **`tunnel`** | 仅 Stdio，4 action（`create`/`list`/`status`/`stop`），仅 TCP `-L`/`-R`，支持 `requestID` 幂等与 `ttlSeconds` | **Stdio & HTTP 均可用，扩展至 9 action**：`start/inspect/stop_forward`（增 `-D`/Unix StreamLocal/TUN）+ **5 个 Mux 控制**（`start/inspect/stop/probe/control_mux`）**+ ADR-020 新增 `list`**、256 条有界 `request_id` 幂等表（`1..128` 字符）与 `ttl_seconds`（`1..86400`，托管 `conc.Nursery` 自动回收并写审计/事件） |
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
- **MCP `OperatorReadFS == nil` 与 `InventoryService.ForMCPSandbox()` 双重物理隔离**：`xopsvet/archbound` 编译期封死 `mcpruntime/**` 引用 `OperatorReadFS`，组合根（彻底删除原 MCP `-F` 侧门，零导入 `internal/host/openssh`）与引擎双层置 `nil`；`core/engine/internal/assembly/services.go` 经 [`InventoryService.ForMCPSandbox()`](../../core/internal/usecase/inventory/service.go) 构建隔离视图（共享活跃首连租约状态的同时强制 `AllowAdHocRules == false`、`AdHocRules == empty`、`AllowDNSResolve == false`，物理剥离 `ports.FileFormatImporter` 且拦截修改被 `adhoc_rules` 引用的 Profile）；运行期 MCP 模式下无法直接读取宿主私钥文件，须使用 `ssh-agent` 或 Vault（[`skills/xops-agent/SKILL.md`](../../skills/xops-agent/SKILL.md) 已同步双轨规范）。

---

## 9. 凭据保险库（Vault）、`core/auth`、i18n 与跨平台底座

### 9.1 凭据后端、离线库与 `kdfhelper` 现状

- **后端集合**：由旧版 5 类（`encrypted-file`, `system`, `pass`, `helper`, `none`）精简为 4 类（`offline_aead`, `os_keychain`, `external_helper`, `none`），**内置 `pass` 直连后端移除**（迁移期仍可由 `xops-migrate` 只读拉取，生产可经 `external_helper` 对接）；新增 `RouterVault` / `ReadOnlyVault` / `ControlRouter` 统一管理。
- **离线加密库演进（ADR-020 补齐全生命周期运维）**：
  - 旧版（`internal/credentialfile`）：v1 多修订二进制容器（`XOPSCURR`/`XOPSMETA`/`XOPSITEM`/`XOPSTXNS`/`XOPSMANF`）+ **AES-256-GCM**（12B nonce 世代配额）+ 条目 `ExpiresAt`；配备 `credential store {init, probe, inspect, rewrap, reencrypt, resume, restore, clone, prune}` 维护命令族。
  - v2（[`internal/host/vault/offline`](../../internal/host/vault/offline)）：v2 扁平 `*os.Root` 沙箱确定性 JSON 格式（`vault.meta.json` + `items/<sha256(store\x00item)>.enc`）+ **XChaCha20-Poly1305**（24B nonce + 域分离 AAD）+ `Argon2id`/`HKDF-SHA-256` + 旁路锁写入常量时间回读与失败回滚 + **`UnlockIdleTTL` 自动清零**；ADR-020 通过具名可选 `ports.VaultMaintenancePort` 全量补齐 **`creds {inspect, rewrap, reencrypt, clone, restore, prune}`**（兼容既有 `generation == 0` 离线库升级至 generation 1、`PutAndVerify`/`Delete` 持 `LockShared` 与维护写持 `LockExclusive` 跨进程互斥、`rewrap` `passphrase <-> key_file` 联动 CAS 更新 `config.yaml`、`prune` 保护活跃 `.lock`）。
- **`kdfhelper` 子进程隔离（ADR-020 全四平台接线）**：旧版主二进制含隐藏自重入参数执行 Argon2id 子进程（依赖 Linux cgroup v2 导致 FreeBSD 不可用）；v2 在 [`vault/helper/kdf_helper.go`](../../internal/host/vault/helper/kdf_helper.go) 采用平台无关 `XOPSKDF2` 协议，ADR-020 已在 `cmd/xops/main.go`（`i18n.LoadCatalog()` 之前最前置分发 `--kdf-helper`，零词库分配、零触碰 `XOPS_HOME`）与 `cmd/xops/vault_wire.go` 双构造路径完成接线（经 `sys.ResolveSelfExecutable` 四平台原生可用，`*.test` 测试二进制自动回退进程内 KDF）。
- **三平台钥匙串与 Helper v2**：
  - macOS Keychain & Windows CredMan 由自重入子进程+包级全局句柄改为**进程内结构体字段直调**（零 `init()`、读后先 `clear(src)` 再释放、强制 `PutAndVerify`、macOS 禁弹窗）；
  - Linux SecretService **彻底移除 `secret-tool` 外部依赖**，纯 Go `godbus/dbus/v5` + `osfs.DialUnixVerified` + **新增 RFC 2409 Group 2 DH 会话加密**（`dh-ietf1024-sha256-aes128-cbc-pkcs7`）；
  - External Helper 升级至协议 v2（snake_case JSON + `secret_b64` + 丢弃原始诊断 `message` 防明文反射）；
  - 键位变更：Linux 改为 `application=xops, xops_store, xops_item`，Windows 改为 `xops:<store>:<item>`，macOS 同槽位。
- **内存与事务保护**：新增 `core/domain/secret.SecretBox`（作用域借用 + `runtime/secret.Do` 钩子 + `json/v2` 原生拒绝 + `xopsvet/secrettaint` 编译期 SSA 污点封锁）与纯 Mealy **`VaultSagaFSM`**（全图 **6 处持久化凭据引用位置**原子轮换，[`invval/ref_types.go`](../../core/domain/inventory/invval/ref_types.go)：`SecretLocAuthPassword`/`SecretLocPrivateKeyPassphrase`/`SecretLocChallengeTOTP`/`SecretLocChallengeSecret`/`SecretLocNodePrivilege` + ADR-021 新增 **`SecretLocProfilePrivilege`**；`Applied && !Durable` 禁重试禁删新旧凭据、零磁盘事务日志）。CLI 凭据写入收口至 `creds enroll-key`/`enroll-password`/`set-node-privilege`/`rotate`/`refs`/`delete`/`gc`，并经 ADR-020 补齐 **`creds enroll-totp`**（隐藏提示采密 → 纯 Go 规范 `otpauth://` URI，零明文 CLI 参数）与 **`creds enroll-challenge`**（`secret_ref`/`command`/`login_password`/`totp` 单次 CAS 挂载）。

### 9.2 旧版 `core/auth/*` 去向核实

旧版 `core/auth/*` **并非离线库恢复码**，而是 SSH 认证辅助包，核实去向如下：
- **`core/auth/totp.go`**（SSH `keyboard-interactive` 2FA RFC 6238/4226 TOTP 生成器）→ **完整保留并安全加固**，领域层建模为 `inventory.RuleTOTP`，实现下沉至 [`core/internal/sshnet/dial/auth_totp.go`](../../core/internal/sshnet/dial/auth_totp.go)（全程 `SecretBox.Use` 零明文作用域 + 可注入时钟 + 零明文入错）。
- **`core/auth/recovery.go`**（旧版 Vault 读错自动降级终端弹窗分类器）→ **有意移除**，v2 改行 Fail-Closed：Vault 锁定、指纹失配、坏 PEM/口令直接失败关闭，仅无 `PasswordRef` 时按需惰性弹窗、KI 重复质询时防 `pam_faillock` 回退交互。
- **`core/auth/errors.go`** → 按六边形边界拆分并升级为可本地化 `i18n.Sentinel` 归入 `core/ports`、`core/domain/secret` 与 `core/domain/inventory`。

### 9.3 国际化（i18n）与底座工程治理

- **i18n 全面重构**：去除 `go-i18n/v2` 与包级可变单例，改为 `core/domain/i18n` + [`internal/i18n`](../../internal/i18n) **纯数据延迟渲染双轨制**；词库从 1 对 499 条扩展至 **12 对镜像共 1,978 条双语词条**（Core 1,008 + Root 970，`en`/`zh` 100% 双射，加载期强校验双语对称与占位符一致；`internal/i18n` 直接导入兄弟叶包 `internal/rootcatalog/{sftp,tui}`）；探测优先级修正为标准 POSIX `--lang > XOPS_LANG > LC_ALL > LC_MESSAGES > LANG > OS 区域(Windows GetUserDefaultLocaleName) > en`（旧版 `LANG > LC_ALL` 逆序且**默认回退 `zh`**，v2 改为**默认回退 `en`** 并正确截断 `LC_ALL=C/POSIX`）；确保 `err.Error()`/审计/事件/MCP/JSON 错误码恒为规范英文，`enLoc.RenderError(err) == err.Error()`。
- **OS/事件/工程底座**：
  - 原 `core/fsx` + `core/winsec` + `internal/vaultsys` 统一收敛至四层最小特权 [`core/osfs`](../../core/osfs)（主包 + `winpipe` + `unixipc` + `osfsutil`：`*os.Root` + 旁路锁 + 三平台安全删锁 + `ReadVerifiedPrivateFile` + `DialUnixVerified`/`DialWindowsNamedPipeVerified` + 单 FD `SendUnixFD`/`RecvUnixFD` + `OpenNullDevice` + `ConfineRoot`）。
  - 废除全局 `pkg/logger` 与扁平 `core/log`，构建 12 变体封闭 `events.Event` + `OperationStream`（差异化背压 + `iter.Seq2`）+ `SystemBus` + `AuditDispatcher`。
  - 新增 10 大正交 Go 编译器静态分析器 [`tools/xopsvet`](../../tools/xopsvet)、统一四端验证脚本 [`scripts/ci/verify.go`](../../scripts/ci/verify.go)、全端口 `core/ports/tck` 与确定性内存故障注入仿真 `core/internal/sim`（CI 2,000 / Gate 10,000 种子 DST）。

---

## 10. 功能缺口收敛总表与永久非目标清单

以下汇总旧版已具备项在 v2（含 ADR-019 v2.2、ADR-020 `core/v1.4.0`、ADR-021 `core/v1.5.0` 与 **ADR-022 `core/v1.5.1`** 收敛后）的最终收敛状态：

| 优先级 / 状态 | 所属子域 | 具体能力 / 收敛结论 | 性质判定 |
| :---: | :--- | :--- | :--- |
| **已补齐 (ADR-019)** | **SSH TUN L3 (`-w`)** | 已抽离 [`core/internal/sshnet/tunframe`](../../core/internal/sshnet/tunframe) 完整实现 OpenSSH `tun@openssh.com` L3 4 字节 OpenBSD AF 帧头编解码与 `XOpsCOpenTUN` 长度前缀单包帧（L2 `ethernet` 显式返 `ErrUnsupported`） | **已闭环（`core/v1.3.0` → `v1.3.2`）** |
| **已补齐 (ADR-019)** | **SSH / OpenSSH 协议与 CLI 互操作** | 已补齐 52 项选项代数（含 4 态 `ForwardAgent`）、`-W`/`-A`/`-a`/`-g`/`-n`/`-c`/`-4`/`-6`/`-e`/`-s`/`-G`（52 项）/`-v`/`-q`、`-R` 反向动态 SOCKS5（防 SSRF）、`-D` Unix 套接字、`EscapeChar` 本地转义、`LocalCommand`、`IdentitiesOnly=yes`+`<key>-cert.pub`+惰性私钥口令（守 `INV-F1`）与 `SSH_ASKPASS` 能力解耦（原 5 项 `Canonicalize*` 与运行期动态解析已由 ADR-021 收敛至顶层 `dns:` 与原生复用架构） | **已闭环（`core/v1.3.0` → `v1.5.0`）** |
| **已补齐 (ADR-019)** | **ControlMaster 后台化与互操作** | 已补齐 `-f`/`ForkAfterAuthentication`/`ControlMaster=auto + ControlPersist` 四平台跨进程脱离后台化（`muxdaemon.HandshakeVersion = 2`）、Unix 双向 `SCM_RIGHTS` `/usr/bin/ssh` 原生 `PROTOCOL.mux` v4 互操作、`-O conninfo\|channels` 与批量 `-O forward/cancel` | **已闭环（`core/v1.3.0` → `v1.5.0`）** |
| **已补齐 (ADR-020)** | **统一提权体系（分支 A）** | 已贯通 `ssh`/`scp`/`sftp`/批量 `exec` 提权（交互 128-bit `readyToken` 零启发式握手 + 非 PTY 提权 `sftp-server` `stdout` `READY` 定界 + 7 路径探测 + 批量 `exec --prompt-password` 单协程顺序循环） | **已闭环（`core/v1.4.0`）** |
| **已补齐 (ADR-020)** | **批处理工作流与进度条（分支 B）** | 已补齐 `scp` 批量多目标上传与双远端零落盘纯内存流式直转、`exec --shell <file\|->` 与非 TTY 管道 stdin 自动脚本模式、纯 Go `internal/entry/cli/progressui` `stderr` 进度条 | **已闭环（`core/v1.4.0`）** |
| **已补齐 (ADR-020)** | **Offline Vault 运维与 `--kdf-helper`（分支 C）** | 已补齐 `creds {inspect,rewrap,reencrypt,clone,restore,prune}`（含 `generation == 0` 升级与 `passphrase <-> key_file` CAS 同步 `config.yaml`）及 `cmd/xops` 最前置 `--kdf-helper` 四平台子进程隔离 | **已闭环（`core/v1.4.0`）** |
| **已补齐 (ADR-020)** | **交互式 SFTP Shell（分支 D）** | 已补齐纯 Go 零依赖行编辑器（UTF-8/CJK 列宽、Bracketed Paste、`Ctrl+R`、Tab 补全、500 行 `~/.xops_sftp_history`、`sftp:<cwd>> `）、`glob`/`cp`/`ll`/覆写确认/进度条及全走 `core/engine` 门控的 `lmkdir`/`lrm -r`/`lcp`/`lmv`/`!`/`lexec`/`shell`/`exec` | **已闭环（`core/v1.4.0`）** |
| **已补齐 (ADR-020)** | **TUI 全功能工作台（分支 E）** | 仅用既有 `bubbletea/v2` + `lipgloss/v2` 补齐 3 实体单次 CAS 无损合并 CRUD（`n`/`e`/`d`/`Ctrl+T`）、多选批量标签（`Space`/`a`/`v`/`g`）、纯 `[]byte` Vault 加解锁（`Ctrl+U`/`Ctrl+L`）、监控彩色进度条/`p`/`Space`/`s`/`o`、明暗自适应、手动日志路径 + Docker 容器选择器（`c`）与 `/`/`f`/`h`/`n`/`N` | **已闭环（`core/v1.4.0`）** |
| **已补齐 (ADR-020)** | **资产探测、`doctor --fix` 与 MCP 增强（分支 F）** | 已补齐 `hosts probe`、`hosts add-node --verify`、`ssh/scp/sftp --remember [--alias]`、`creds {enroll-totp,enroll-challenge}`、`doctor --fix [--dry-run] [--yes]`（4 类确定性安全白名单，默认只读）；MCP 增强 `terminal_exec` 折叠/双轨落盘、`file` 行号/单租约 `StatTree`/`fuzzy_indent` + `.json` lint、`transfer` 沙箱 `upload`/`download`（10 动作）与 `tunnel` `list`/`request_id`/`ttl_seconds`（9 动作） | **已闭环（`core/v1.4.0`）** |
| **已收敛 (ADR-021)** | **配置架构收敛与原生复用（C1–C5）** | 彻底移除运行期 `~/.ssh/config` 动态节点解析（全局 `-F`/`--ssh-config`、`openssh_virtual`/`openssh_derived`、5 项 `Canonicalize*`），收敛为 52 项选项（节点/模板级 47 项）、二态 `NodeOrigin`（`OriginManaged \| OriginAdHoc`）、3 级解析（`Managed > AdHocRule > Unified DNS`）与原生 4 槽求解（`CLI > Node > Fold(Profiles) > Global > Default`）；落地 `inventory.profiles`（有序去重上限 8 无嵌套，第 6 凭据位置 `SecretLocProfilePrivilege`）、`inventory.default_identity`、顶层只读 `adhoc_rules`（仅 CLI 末跳 + `INV-E2`）、`hosts {quick-add,profiles,set-default-identity}`、纯离线 `internal/host/openssh` + `FileFormatImporter`（`--follow-includes --sync --prune --sync-source --symlink-policy`）、`InventoryService.ForMCPSandbox()`（MCP `nodes` **29 动作**）、`muxdaemon.HandshakeVersion = 2` 及 `xops-migrate` 旧版 `canonicalize_*` 非阻塞 `IncompatIgnoredField` 告警降级 | **已闭环（`core/v1.5.0`）** |
| **已完工 (ADR-022)** | **统一命令行解析、`exec` 脚本参数与 `PlanKindScript` 独占 stdin** | 新增纯 Go 无环声明式解析内核 [`cliflag`](../../internal/entry/cli/cliflag/parse.go) + 全 16 命令单一事实源 [`clispec`](../../internal/entry/cli/clispec/root_spec.go)（物理删除 `lang_scan_spec.go`，`cmd/xops-migrate` 隔离同构对齐），统一 `--` 终止符、根级 `--` 两段 `PreScan`（`R-M15`）、独立 `-h` 禁短簇混写、`EffectiveJSONForSpec`/`ResolveHelpCommon` 与解析期空白输入/端点零触盘拦截；补齐 11 项 OpenSSH 通用长别名、`ssh`/`exec` 目标后本地标志、`exec --shell <file\|-> -- <args...>` 与 `--symlink-policy <reject\|follow_operator_source>`；根治 `R-B1`/`R-B8`（消除批量脚本双发并全仓确立 `PlanKindScript` 独占远端 stdin 契约，CLI `exec --shell <file>` 不转发宿主 `os.Stdin`）与 `R-M6`/`R-M12`（单机/批量脚本自动继承 `Node > Global` 外层方言及非法零值 `LaunchProfile` 失败关闭），过真实 `sshd`（直连 + ControlMaster mux）端到端回归 | **已闭环（`core/v1.5.1`）** |
| **永久排除 (Non-Goal)** | **安全边界与架构红线项** | 永久不恢复：运行期动态解析 `~/.ssh/config`（`-F`/`--ssh-config`）与 5 项 `Canonicalize*` 两轮 DNS 规范化、`-I/--ifile` 裸主机列表文件、TUI 远端 `/var/log/*.log` 自动扫描、内置 `pass` 直连后端、`guardrail.disabled` 与降级回退、MCP 开放 `OperatorReadFS`/`Interaction`/`ForwardAgent`/`NativeMux`/`AdHocRules`/`FileFormatImporter`、Playbook 非 `template` 步骤 `{{ .Var }}` 插值；保留安全收紧语义：`ProxyCommand`/`LocalCommand` 零 Shell 执行、L2 `TUNModeEthernet` 显式返 `ErrUnsupported`、默认回退语种为 `en` | **永久排除（合规替代方案已完备）** |
