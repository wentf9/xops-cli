# XOps v2 统一命令行解析架构与 `exec` 脚本参数执行设计规范（ADR-022）

> **关联架构文档**：[工程宪法（AGENTS.md）](../../AGENTS.md) · [XOps v2 全新架构定稿规范（RFC）](./v2-architecture-rfc.md) · [OpenSSH 兼容设计规范（ADR-019）](./v2-openssh-compat-design.md) · [全功能对等设计规范（ADR-020）](./v2-feature-parity-design.md) · [配置架构收敛设计规范（ADR-021）](./v2-config-convergence-design.md) · [本规范配套分阶段实施计划](./v2-cli-argparser-implementation-plan.md)  
> **核验基线**：`2165b785`（`refactor/v2-architecture`，原锁 `core/v1.5.0`，2026-12-03）→ Phase 4 真实 `sshd` E2E 与核心打标 `c8f744f3` → 根模块锁版 `34db4cc3`（2026-12-04，锁版 **`core/v1.5.1`**）  
> **文档状态**：**v1.4（已实施完工，锁版 `core/v1.5.1`；Phase 0–4 全量闭环并累计收口 `R-B1..R-B8` / `R-M1..R-M17` / `R-N1..R-N9`）**

> [!IMPORTANT]
> **架构宪法与零退让边界**
> 本规范执行**CLI 解析层架构级统一重构**、**`xops exec` 本地脚本位置参数闭环**及双路/Phase 0 对抗评审检出的 **`core/` 脚本执行链根治修复**（`R-B1`/`R-B8` 批量脚本双发与全仓 `PlanKindScript` 独占标准输入契约、`R-M6`/`R-M12` 非 POSIX 外层方言继承与非法零值配置失败关闭），严格恪守既有工程宪法：
> 1. **0 新增三方依赖**：不引入 `cobra`/`pflag` 或任何新外部库，在 `internal/entry/cli` 下构建纯 Go 声明式命令/标志元数据解析引擎（`cliflag` + `clispec`）；
> 2. **0 `CommandPlan` 摘要与序列化契约破坏、0 导出签名变更**：`xops exec --shell <file|-> -- <args...>` 100% 复用 `core/domain/execution` 既有 `PlanKindScript` + `Argv` 契约（POSIX `<interp> [-l] -s -- <args>`、Fish `source - <args>`、PowerShell `& { ... } <args>` + stdin 投递）；`core/` 仅做无破坏缺陷修复与独占 stdin 契约对齐（`R-B1`/`R-B8`/`R-M6`/`R-M12`，`core/domain/execution` 0 改动、`core/ports` 与 `core/engine` 导出签名 0 变更、mux 线协议维持 `HandshakeVersion=2`），已正式打标 `core/v1.5.1`（`c8f744f3`）并锁定根 `go.mod`（`34db4cc3`），收官由 `--gowork-off` 全量验收；
> 3. **0 `xopsvet` 护栏放宽**：新建包 `internal/entry/cli/cliflag` 与 `internal/entry/cli/clispec` 按 [`tools/xopsvet/internal/vetutil/pkgclass.go:140`](../../tools/xopsvet/internal/vetutil/pkgclass.go#L140) 原生归属 `LayerEntry`，全包 0 `init()`、0 可变包级 `var`（Schema 全部采用纯函数返回）、0 `//nolint:`、0 `os`/`filepath` 导入、单包 prod `<= 3,000 LOC`、逻辑单文件 `<= 500 LOC`（`*_spec.go <= 800 LOC`）、`gocognit <= 15`；
> 4. **严守 ADR-018 / ADR-021 既有安全红线**：永久不恢复运行期 `-F`/`--ssh-config`、`-I`/`--ifile`、`--host` 与明文凭据参数；`cmd/xops-migrate` 保持 ADR-018 编译期隔离（不导入 `internal/entry/**`），在自身解析层同步对齐词法行为、根级 `--` 两段预扫描与空白/延迟校验，并修复 3 处现存耦合缺陷（`R-M8`/`R-M15`/`R-M16`/`R-N8`）。

---

## 1. 问题诊断与已锁定用户决策

### 1.1 现状问题实证（基线 `2165b785`）

经全量盘点 `internal/entry/cli/**`、`cmd/xops-migrate` 与 `core/internal/usecase/{session,automation}`，当前体系存在 6 类结构性缺陷：

1. **解析逻辑高度碎片化且语义漂移**：
   - 仅有底层字符游标 [`clikit/internal/optkit/flags.go`](../../internal/entry/cli/clikit/internal/optkit/flags.go)（`FlagCursor`）与 `CommonFlags`，16 个顶层命令及数十个二级/三级子命令各自手写 `for cur.HasNext()` 解析循环（共 25+ 处分散循环）；
   - **`--` 选项终止符支持残缺**：`ssh`/`exec`/`tunnel`/`mux`/`scp`/`sftp`/`hosts resolve` 处理了 `--`，但 [`assetfmt/parse.go`](../../internal/entry/cli/cmdasset/internal/assetfmt/parse.go)（`ParseLongFlags`，基线 `2165b785` 原位置 `:41`）、[`cmdops/playbook_parse.go`](../../internal/entry/cli/cmdops/playbook_parse.go)（原 `:64`）、[`cmdops/doctor.go`](../../internal/entry/cli/cmdops/doctor.go)（原 `:249`）、[`cmdops/audit.go`](../../internal/entry/cli/cmdops/audit.go)（原 `:38`）、[`cmdops/mcp_parse.go`](../../internal/entry/cli/cmdops/mcp_parse.go)（原 `:27`）、[`cmdops/subentry.go`](../../internal/entry/cli/cmdops/subentry.go)（原 `:55`）均未统一处理 `--`；
   - **`-h` 在短选项簇内行为分裂**：`ssh`/`exec`/`scp`/`hosts probe` 允许 `-hl`/`-vh` 静默短路帮助，而 `tunnel`/`sftp`/`playbook`/`hosts resolve` 在 `-h` 后跟其他字符时拒绝（且对 `-vh` 仍未拦截）；
   - **`tunnel` 可选二级子命令漏跳 SSH 前置选项**：[`sshfmt/tunnel_parse.go`](../../internal/entry/cli/cmdssh/internal/sshfmt/tunnel_parse.go)（基线 `2165b785` 原位置 `:28`）仅检查 `args[0]`，导致 `xops tunnel -p 2222 local web 8080:127.0.0.1:80` 解析失败。
2. **`ssh` / `exec` 不支持目标主机之后书写本地选项**：
   - [`sshfmt/ssh_parse.go`](../../internal/entry/cli/cmdssh/internal/sshfmt/ssh_parse.go)（基线 `2165b785` 原位置 `:118`）与 [`sshfmt/exec_parse.go`](../../internal/entry/cli/cmdssh/internal/sshfmt/exec_parse.go)（原 `:80`）遇到**第一个**非 `-` 位置参数（即目标主机 `node1`）就无条件 `break` 停止标志解析；
   - 导致 `xops ssh node1 -vvv`、`xops ssh node1 -p 2222`、`xops ssh node1 -G --json`、`xops exec node1 -vvv uname -a`、`xops exec node1 --shell deploy.sh` 全部将本地标志误当作远端命令执行。
3. **预扫描器与正式解析器双份维护，天然易漂移**：
   - `internal/entry/cli/clikit/lang_scan_spec.go`（基线 `2165b785`，已于 `P1-T2` 物理删除）手工镜像维护所有子命令的带值短/长标志清单（201 LOC），且 [`clikit/lang_scan.go`](../../internal/entry/cli/clikit/lang_scan.go)（基线 `2165b785` 原位置 `:149`）`scanSSHOrExecPre` 遇首个位置参数即止，导致 `xops ssh node1 --json`、`xops ssh node1 --lang zh -vvv` 预扫描失效；
   - [`clikit/lang_scan.go`](../../internal/entry/cli/clikit/lang_scan.go)（基线 `2165b785` 原位置 `:219`）接受 `--json=t/f`，而 [`optkit/flags.go`](../../internal/entry/cli/clikit/internal/optkit/flags.go)（原 `:93`）仅接受 `true/1/yes/false/0/no`。
4. **OpenSSH 常用短选项缺乏可读长别名**：远程命令仅接受 `-p`/`-l`/`-i`/`-J`/`-o`/`-c`/`-4`/`-6`/`-v`/`-q`/`-S` 短选项，缺乏统一可读长别名。
5. **`xops exec --shell <file|->` 缺失脚本位置参数与符号链接策略入口**：
   - [`sshfmt/exec_parse_priv.go`](../../internal/entry/cli/cmdssh/internal/sshfmt/exec_parse_priv.go)（基线 `2165b785` 原位置 `:79`）禁止 `--shell` 附带任何参数，且 [`cmdssh/exec_script.go`](../../internal/entry/cli/cmdssh/exec_script.go)（原 `:85`）硬编码 `SymlinkReject` 未暴露 `--symlink-policy`。
6. **核心脚本批量执行与非 POSIX 外层方言潜伏缺陷（双路对抗评审实证检出）**：
   - **批量脚本双发（`R-B1`）**：[`core/internal/usecase/automation/batch_lease.go`](../../core/internal/usecase/automation/batch_lease.go)（基线 `2165b785` 原位置 `:57-61`）对 `PlanKindScript` 预先将 `cmd.StdinPayload()` 填入 `streams.Stdin`，随后真实传输层（[`remotesess/io.go`](../../core/internal/sshnet/dial/remotesess/io.go) 原 `:40-49`、[`nativemux/client_session_unix.go`](../../core/internal/sshnet/mux/nativemux/client_session_unix.go) 原 `:200-209`、[`muxstream/session_server.go`](../../core/internal/sshnet/mux/muxstream/session_server.go) 原 `:113-126`）再次前置拼接 `cmd.StdinPayload()`，导致真实 `sshd` 批量执行脚本正文被运行**两遍**；
   - **脚本外层方言继承断裂（`R-M6`）**：[`cmdssh/exec_script.go`](../../internal/entry/cli/cmdssh/exec_script.go)（基线 `2165b785` 原位置 `:121`）遇 `--dialect`-only 会覆盖丢弃 `#!` shebang 且将 shebang 误标为显式 `ExecutionOverride`；[`sessplan/command_policy.go`](../../core/internal/usecase/session/internal/sessplan/command_policy.go)（原 `:84-86`）与 [`autoplan/plan.go`](../../core/internal/usecase/automation/internal/autoplan/plan.go)（原 `:332`）永远不会为 `PlanKindScript` 按 `Node.Execution` / `Global` 重投影外层方言（导致对 `csh`/`fish` 登录壳节点执行 POSIX 脚本带参时发生 `!` 历史展开或引号崩坏）。

### 1.2 已锁定用户决策清单（3 轮 grill-me + 对抗评审确认）

| 编号 | 决策议题 | 锁定结论 |
| :---: | :--- | :--- |
| **D1** | **`ssh` / `exec` 目标后标志定界** | 目标主机之后继续解析已知本地标志，直至遇到首个远端命令词或 `--` 才停止；远端命令起点之前的未知 `-` 标志 **fail-closed 报 `ErrUsage`**；远端命令一旦开始或越过 `--`，后续全部 token 原样透传。 |
| **D2** | **`exec --shell` 脚本参数与目标互斥** | `--shell <file\|->` 模式下脚本参数**强制经 `--` 分隔**（无 `--` 的多余位置参数报明确用法错）；无 `--shell` 时 `--` 后仍视为远端命令（保护 `cat data \| xops exec node1 -- grep -v x`），且显式 `--` 后为空必报缺命令错；位置目标与包含型批量选择器（`--all`/`--nodes`/`--tags`/`--target(s)`）**严格互斥**；管道 stdin 脚本传参须显式写 `--shell - -- <args...>`。 |
| **D3** | **脚本远端执行、`$1..$N` 与核心根治** | 统一复用 `core/domain/execution` 既有 `PlanKindScript` + `Argv` 的 stdin 投递契约（POSIX `<interp> [-l] -s -- <args>`、Fish `source - <args>`、PowerShell `& { ... } <args>`，最大 1 MiB、零 `ARG_MAX` 风险、零改 `CommandPlan` 摘要）；一并根治 `R-B1`/`R-B8`（消除 `BatchExec` 脚本双发并在全仓确立 `PlanKindScript` 独占远端标准输入契约，CLI `exec --shell <file>` 明确不转发宿主 `os.Stdin`）与 `R-M6`/`R-M12`（脚本外层方言自动继承 `Node > Global` 与 `autoplan` 非法零值配置失败关闭）并发版 `core/v1.5.1`。 |
| **D4** | **统一架构载体与覆盖范围** | 纯 Go 0 新增三方依赖，在 `internal/entry/cli` 建声明式 `cliflag` + `clispec` 单一事实源，同时驱动 `ScanPreFlags` 与全部 16 个 `xops` 命令（彻底删除 `lang_scan_spec.go`）；`cmd/xops-migrate` 保持 ADR-018 编译期隔离并在自身解析层对齐语义。 |
| **D5** | **OpenSSH 长选项别名粒度** | 远程命令统一补齐通用 SSH/诊断/控制套接字长别名：`--port`（`-p`/`-P`）、`--user`（`-l`，避开既有 `--login`）、`--identity`/`--identity-file`（`-i`）、`--jump`/`--proxy-jump`（`-J`）、`--option`（`-o`）、`--cipher`（`-c`）、`--ipv4`（`-4`）、`--ipv6`（`-6`）、`--verbose`（`-v`）、`--quiet`（`-q`）、`--control-path`/`--socket`（`-S`）；其余专有控制开关维持原生 OpenSSH 短选项。 |
| **D6** | **`-h` 规则与 `exec --symlink-policy`** | `-h` 仅在非远端命令区生效（含 `xops ssh node1 -h` 显示本地帮助，`xops ssh node1 ls -h` 透传远端），且**严禁与其他短标志混写**（`-vh`/`-hl`/`-hh` 报用法错；带值短标志的紧贴值如 `-lh` 除外）；`exec` 补齐 `--symlink-policy <reject\|follow_operator_source>`（默认 `reject`，严格对齐 `pathalg.ParseSymlinkPolicy` 与全仓 4 命令，仅 `--shell <file>` 本地文件生效），保持 `CLI > #! shebang > sh` 解释器推导优先级。 |

---

## 2. 源码对抗评审与分阶段架构裁决校准记录（v1.1 → v1.4）

设计定稿及 Phase 0 / Phase 2 / Phase 3 实施审查经双路独立源码对抗评审（v1.1）、Phase 0 独立代码审查与架构师裁决（v1.2）、Phase 2 独立代码审查与架构师裁决（v1.3）及 Phase 3 双路独立代码审查与架构师裁决（v1.4），累计检出并闭环 **`8` 项 `[Blocker]`（`R-B1..R-B8`）**、**`17` 项 `[Major]`（`R-M1..R-M17`）** 与 **`9` 项 `[Minor]`（`R-N1..R-N9`）**：

| 编号 | 级别 | 源码实证隐患 | 最终定稿裁决 |
| :---: | :---: | :--- | :--- |
| **`R-B1`** | `Blocker` | `core/internal/usecase/automation/batch_lease.go:57-61` 为 `PlanKindScript` 填 `streams.Stdin`，而 `remotesess/io.go:40-49`、`nativemux/client_session_unix.go:200-209`、`muxstream/session_server.go:113-126` 再次前置拼接 `cmd.StdinPayload()`，致真实 `sshd` 批量脚本执行两遍；`automation_ext_test.go:163-175` 与 `sim/memtree/remote_session.go:82-110` 漏读 `StdinPayload`。 | 新增 **Phase 0 前置核心修复**：`batch_lease.go` 传 `Stdin: nil` 对齐 `session_exec.go`/`batch_priv.go`，修正 `automation_ext_test.go` 与 `memtree/remote_session.go`，并由 v1.2 **`R-B8`** 扩展为全仓统一的 `PlanKindScript` 独占 stdin 契约；`P4-T1` 用真实 `sshd`（直连与 mux）实测批量 `--shell -- args` 仅执行一次，发版 `core/v1.5.1` 过 `--gowork-off`。 |
| **`R-B2`** | `Blocker` | 初稿写 `--symlink-policy <reject\|follow>`，与 `core/domain/pathalg/symlink.go:40-51`（仅认 `reject\|contained_relative\|follow_operator_source`）及全仓 4 命令（`config import`/`playbook`/`scp`/`sftp`）冲突。 | 统一规范值为 **`reject\|follow_operator_source`**（调 `pathalg.ParseSymlinkPolicy` 并对 `SymlinkContainedRelative` 显式报 `KeyCLIInvalidFlagValueEnum`）。 |
| **`R-B3`** | `Blocker` | `tools/xopsvet/analyzers/failclosed/error_swallow.go:53-68` 禁止裸 `bool` 函数（`HasJSONFlag*`）调返回 `(PreScanResult, error)` 的函数并丢错。 | `cliflag` 拆分双接口：`PreScan`/`PreScanCommand`（返 `(PreScanResult, error)`）与 `PreScanBestEffort`/`PreScanCommandBestEffort`（纯值无 `error`，专供 `HasJSONFlag*`/`effectiveJSONForCommand`/`applySubcommandPrefix`）。 |
| **`R-B4`** | `Blocker` | `hosts_probe.go:28` 传伪键 `"hosts:probe"`，且 40+ 处叶命令报错早退传「父名 + 已剥离 2/3 级动作词的 `args`」；分层 `clispec` 后父节点无叶标志，会将 `--desc --json` 误判为 `JSON=true`。 | 新增 `clikit.HasJSONFlagForSpec(spec cliflag.CommandSpec, args []string) bool`，所有叶命令报错早退传精确叶 `CommandSpec`；保留 `HasJSONFlagForCommand` 兼容顶层与测试（支持 `":"` 路径查找；含 `*Runtime` 的解析早退于 v1.3 `R-N6` 进一步升级为 `(*Runtime).EffectiveJSONForSpec`）。 |
| **`R-B5`** | `Blocker` | `RootPrefix()` 启 `ShowHelp` 短路会打坏 `xops --help ssh`、`--help --lang zh`、`-V --lang zh`、`ssh -hl --lang=zh`；`StopAtFirstPositional` 未定义剩余切片归属；`help` 短路 `-h` 会打坏 `xops help ssh -h`；未知根前缀影响 `clikit_ext_test.go:122`。 | ① `PreScan` 永不在 `-h`/`--help`/`-V`/`--version` 短路退出（根级路由入 `help`/`version`，子命令仅中止当前簇/token 继续扫至边界）；② `StopAtFirstPositional` 剩余切片（含触发词）恒入 `Parsed.PassThrough`；③ `RootPrefix` 不吞 `-h`/`--help`/`-V`/`--version` 与未知根前缀（保 `app.go:250` 与 `clikit_ext_test.go:122,362`）；④ `help` 跳过 `-h`/`--help` 保留主题。 |
| **`R-B6`** | `Blocker` | `StopExecAware` 单布尔 `hasInc` + 扫描期粘滞冲突在 `--all --all=false web cmd`、`--nodes n1 --all --all=false cmd`、`web --all --all=false cmd` 下出错；且 `--exclude-nodes web1 -- uname -a` 提升 `AfterDash[0]` 为 `posTarget` 会向主机 `"uname"` 拨号并破坏 `unified_exec_ext_test.go:38`。 | ① 拆状态 `hasAll bool` + `hasOtherInc bool`（`hasInc := hasAll \|\| hasOtherInc`）；② 取消扫描期粘滞冲突，由 `finalizeExecArgs` 按最终生效状态判互斥；③ 仅当 `!hasShell && !hasInc && !hasExclude && !hasPosTarget` 时允许 `-- -weird-host cmd` 提升非空白首词，有 `--exclude-*` 或 `--shell` 时报 `KeyCLIExecMissingTarget`（位置槽位态与空白校验由 v1.3 `R-M13` 补强为显式 `hasPosTarget bool` + `strings.TrimSpace`）。 |
| **`R-B7`** | `Blocker` | `scripts/ci/verify.go:325` 将 `--pkg` 作为单个 argv 传给 `go test`，带空格多包字符串必失败。 | G0 拆为独立单包调用（`--pkg=./internal/i18n/...` + `--pkg=./internal/entry/cli/cliflag/...`）；G1 用 `--pkg=./internal/entry/cli/...`。 |
| **`R-M1`** | `Major` | `OptionalSubcommand` 缺父标志继承、单次跃迁禁重入（`sftp ls ls /etc`）、内置 `help` 动作词（`sftp.go:248`）与 `PreScan` 未知命令回退规则；漏列 `hosts`（`ls`/`show`/`profile`/`create-*`）、`hosts profiles`（`ls`/`show`/`rm`）、`vault`（第 21 词 `rm`）、`mux`（`-f`/`--daemon` 合并）。 | 补齐 4 条 `OptionalSubcommand` 铁律与 `PreScan` 未知命令回退规则；`clispec` 完整登记全部子命令与别名并由 `ValidateSpec` 验父子 0 冲突。 |
| **`R-M2`** | `Major` | `PreScan` 短簇遇未知字符（`-zp --json`、`-vzl --lang=zh`）未规定立即中止本簇，会误吞后续标志。 | 固化 `PreScan` 短簇 4 步表：已知带值（含 `-lh` 紧贴值）→ `'h'` 中止 → 已知布尔继续 → **未知字符立即中止本簇返回 0**。 |
| **`R-M3`** | `Major` | `SSHCommandArgs` 缺 `Common.Locale`/`JSONExplicit`；`hooks.go:155-174` `EffectiveJSON` 漏 `JSONExplicit=false`、`EffectiveInitOptionsFromCommon` 漏 `merged.Locale`；`ConsumeSubcommandPrefix` 遇 `--` 致 `RunHosts(["--","--json"])` 误报 JSON。 | `SSHCommandArgs` 补 `Common clikit.CommonFlags`；`Runtime` 补 `WithCommon`/`EffectiveJSONFromCommon` 并修复 `EffectiveInitOptionsFromCommon` 与 `--` 剥离防护。 |
| **`R-M4`** | `Major` | `--ipv4=false`/`--ipv6=false` 与不可变 `OptionLayer` 冲突；`diagnostic.go` 缺 `ResetVerbose`/`ClearQuiet`；`playbook` 仅支持 6 项窄提权子集；`scp -I/--ifile` 需明确 `FlagValue` 行为。 | `--ipv4`/`--ipv6` 设 `NoValueEq: true`；`diagnostic.go` 补 `ResetVerbose`/`ClearQuiet`；强制单趟按 `Occurrences` 顺序回放所有 SSH/Diag/TTY/`-M`/`-o`；`groups.go` 拆出 `PlaybookPrivilegeFlagDefs()`；`scp -I/--ifile` 显式定为 `FlagValue`。 |
| **`R-M5`** | `Major` | 错写 `internal/rootcatalog/**`（真路径 `internal/i18n/internal/rootcatalog/catalog_cli_spec.go`），且误要求帮助文案写进 `root_fallback` 违反 `keys_bijection_test.go:59-63`；漏更词条数 `1,974 -> 1,978`。 | 更正 5 文件精确清单：仅 4 错误键进 `catalog_cli_spec.go` 与 `cli.yaml`，帮助文案仅改 `cli_help.yaml` 并守 `catalog_test.go:379-405` 锚点；同步 `1,974 -> 1,978`。 |
| **`R-M6`** | `Major` | `exec_script.go:121` 遇 `--dialect`-only 丢弃 `#!` shebang 且把 shebang 误置 `ExecutionOverride`；`sessplan/command_policy.go:84-86` 与 `autoplan/plan.go:332` 永不为 `PlanKindScript` 重投影 `Node > Global` 外层方言。 | **双层根治（0 改 `CommandPlan` 摘要）**：① Core `sessplan.ResolveEffectiveCommand` 与 `autoplan.effectiveBatchScriptMode` 在 `PlanKindScript && override.IsNone()` 时，若 `Node > Global` 指定了非默认有效 `Dialect`，自动调 `cmd.WithOuterDialect(d)` 保留脚本解释器与 `Argv` 并按目标外层方言安全转义；② CLI `exec_script.go` 未传 `--interpreter` 时先读 `#!` 再叠 `--dialect`/`--login`，仅显式传 `--dialect` 时置 `outOverride = Some(prof)` 锁定外层方言。 |
| **`R-M7`** | `Major` | §6.2 漏列 `lang_scan_parity_ext_test.go:187`（`ssh ... web --alias x --json`）与 `cli_i18n_r2_ext_test.go:349-363`（旧 `ConsumeValueLongFlag` 对 `--badflag` 误报缺值）。 | 全部补入 §6.2 变更清单并同步更新测试。 |
| **`R-M8`** | `Major` | `P3-T4` 漏 `cmd/xops-migrate/main.go:134-209` 3 处缺陷（`gFlags.jsonOut` 覆写 `pre.jsonOut=false`、`-V --badflag` 丢 `rest`、`runHelp` 不解析 `--lang`/`--json`）及 `flags.go:75-77` `scanPreFlags` 短簇对齐。 | `P3-T4` 纳入 `cmd/xops-migrate/main.go` 全部 3 处修复与 `flags.go` 预扫描/布尔/终止符对齐。 |
| **`R-N1..N5`** | `Minor` | 枚举缺 `//xops:failclosed`、`{flag}` 须用 `BoundStr`、`cliflag` 需拆 6 小文件防 `gocognit > 15`、`openssh_sshd_mux_e2e_unix_test.go` 已 498 LOC、`Argv` 字符边界测试。 | 全部固化至 §3、§4 与实施计划 P0–P4 验收项。 |
| **`R-B8`** | `Blocker` | `v1.2` Phase 0 审查检出：`R-B1` 仅在 `sim/memtree/remote_session.go` 单点拒 `PlanKindScript` + 非空 `streams.Stdin`，而 `muxstream/session_server.go:73,110,126` 无条件建 `io.Pipe()` 传 `streams.Stdin` 致 `muxstream -> sim` 脚本路径失败；且 `remotesess`/`nativemux`/`priv` 仍以 `io.MultiReader(scriptBody, userStdin)` 拼接未审计 `userStdin` 并被远端解释器作为脚本代码执行，`session` 5 入口亦未在门控前拦截。 | **全仓统一确立 `PlanKindScript` 独占远端 stdin 契约（方案 A，补全 `R-B1`；0 改线协议、0 改 `ports`/`engine` 导出签名、0 改 `CommandPlan` 摘要）**：`core/ports` 文档与 `tck` 双套件、`session` 5 入口（门控前 fail-closed）、`remotesess`/`nativemux`/`muxstream`/`priv`/`sim` 全链路统一拒绝 `PlanKindScript + non-nil Stdin / StdinPipe()` 并删 `io.MultiReader`；`muxstream` 客户端保 `SessMsgStdinEOF` 兼容 `v1.5.0` daemon，服务端按需延迟建 `io.Pipe()`（传无类型 nil `inR`、幂等忽略 `SessMsgStdinEOF`、拒越权非空 `SessMsgStdinData`）；CLI `exec --shell <file>` 显式置 `Stdin: nil` 不转发宿主 `os.Stdin`。 |
| **`R-M9`** | `Major` | `v1.2`：`cliflag.PreScanBestEffort` / `PreScanCommandBestEffort` 将 `--lang` 错误标记耦合于 `firstErr *error`，无错轨道丢失污染状态，导致 `--lang` 缺值/非法（如 `--lang=zh --lang=fr`）时未清空 `Locale`，与 `PreScan` / `PreScanCommand` 失败关闭语义漂移。 | `preScanCtx` 独立维护 `langInvalid bool`（与 `firstErr *error` 解耦），统一收口函数在 `langInvalid == true` 时对双轨一并清零 `res.Locale = None`，严格保证无条件值等价 `best == res`；`FuzzParseAndPreScan` 去除 `if err == nil` 放宽，无条件断言 `res == best` 及 `Parse`/`PreScan` `Locale` 一致。 |
| **`R-M10`** | `Major` | `v1.2`：`PreScan*` / `PreScan*BestEffort` 入口与子命令进入未校验 `StopPolicy.IsValid()`，零值规格遇首个位置词前误扫 `--json`/`--lang`；且 `consumeLong` 在查 `index.longs` 前硬编码拦截 `"lang"`/`"json"`，绕过 `CommandSpec` 注册表并存在未校验 `"help"` 吞参隐患。 | ① `PreScan*` 全入口与子命令进入强制校验 `StopPolicy.IsValid()`，非法置 `specInvalid = true` 立即中止并清零返 `PreScanResult{}`（有错轨道返错）；② `consumeLong` 先显式跳过 `name == "help"`（防吞参分叉），再查 `def, ok := index.longs[name]` 门控匹配 `FlagValue` `"lang"` 与 `FlagBool` `"json"`（遵守 `!hasEq \|\| !def.NoValueEq`）；③ 要求 `clispec` 所有允许前缀 `--lang`/`--json` 的父节点显式声明 `AllowCommon: true`。 |
| **`R-M11`** | `Major` | `v1.2`：`ValidateSpec` 未封禁非常规 `"help"` 声明（如 `Kind: FlagValue` 致 `Parse` 短路而 `PreScan` 吞参分叉）；未禁止 `OptionalSubcommand` 子节点携带下级 `Subcommands` 或嵌套 `OptionalSubcommand`；运行期 `tryEnterOptionalSubcommand` 遇 `!sub.StopPolicy.IsValid()` 静默沿用父策略。 | ① `ValidateSpec` 限制长名/别名 `"help"` 仅允许唯一规范声明（`ID=="help" && Long=="help" && len(Aliases)==0 && len(Shorts)==0 && Kind==FlagBool && NoValueEq && Role==FlagRoleNone`）；② `validateSubcommands` 在父节点 `OptionalSubcommand==true` 时拒绝子节点带 `Subcommands` 或 `OptionalSubcommand==true`；③ 运行期跃迁（`tryEnterOptionalSubcommand` / `preScanner.stepPositional`）遇 `!sub.StopPolicy.IsValid()` 立即 fail-closed 报错/置 `specInvalid`。 |
| **`R-M12`** | `Major` | `v1.2`：`autoplan.EffectiveBatchCommand` 直接依赖 `ResolvePlaybookProfile` 会静默跳过无效零值 `Some(LaunchProfile{})` 并穿透至 `globalProf`，弱于 `sessplan.ResolveEffectiveCommand`（`command_policy.go:79`）的 fail-closed 契约。 | `autoplan.EffectiveBatchCommand` 入口对非空 `overrideProf`/`nodeProf`/`globalProf` 显式校验 `IsValid()`，遇到非法零值 `Some(LaunchProfile{})` 立即 fail-closed 返回 `ErrInvalidRequest` 并补齐 `script_dialect_test.go` 负向单测。 |
| **`R-M13`** | `Major` | `v1.3` Phase 2 审查检出：§5.2 与 `sshfmt/exec_parse.go:50-57,102-104`、`exec_parse_priv.go:141-163` 用字符串零值 `posTarget == ""` 重载「未传入位置目标槽位」与「传入空串位置参数」，且未对位置目标及 `--` 首词执行 `strings.TrimSpace` 校验；导致 `xops exec "" -- rm -rf /tmp/x` 将 `"rm"` 误提升为目标主机、`xops exec "" --nodes n1 reboot` 绕过 `KeyCLIExecPosTargetConflictSelector`、`xops exec "   " id` / `exec -- "" id` / `exec -- "   " id` 解析期放行空白目标。 | `execParseState` 增显式 `hasPosTarget bool`（`len(parsed.Positionals) > 0` 置 `true` 并存 `strings.TrimSpace(parsed.Positionals[0])`）；`resolveExecTargets` 严守三步序：① `hasPosTarget && hasFinalInc` 无条件报 `KeyCLIExecPosTargetConflictSelector`；② `hasPosTarget && posTarget == ""` 立即报 `KeyCLIExecMissingTarget`（物理阻断落入 `--` 提升）；③ `!hasPosTarget` 允许提升分支须验 `len(afterDash) > 0 && strings.TrimSpace(afterDash[0]) != ""`，否则报 `KeyCLIExecMissingTarget`；顺带将 `tunnel_parse.go:83` 的 `out.Target` 做 `strings.TrimSpace` 归一化。 |
| **`R-M14`** | `Major` | `v1.3` Phase 2 审查检出：`P2-T1` 将 `xops ssh` 切入 `cliflag` 后按 D6 / §7.2(1) 正确将 `ssh -hl --lang=zh` 收紧为 `ExitUsage` 中文报错，但原实施计划将该断言更新延后至 `P3-T3`，且 Gate G2 仅测 `./internal/entry/cli/cmdssh/...`，导致 `go test ./internal/entry/cli/...` 失败于 `cli_i18n_r2_ext_test.go:101`，破坏 Phase 2 提交可二分性（commit-level bisectability）。 | 将 `cli_i18n_r2_ext_test.go:90-107`（`assertSSHShortClusterHelp`）前置至 `P2-T1` 同步更新（断言 `ssh -hl --lang=zh` 返 `ExitUsage` + 中文报错，并补 `ssh -h --lang=zh` 与 `ssh node1 -h --lang=zh` 返 `ExitOK` 零触盘中文帮助），`:349-363`（`hosts list`）仍留 Phase 3 由 `P3-T3` 在 Gate G3 前同步收口；**Gate G2 升格为** `verify.go --stage=xopsvet` + `verify.go --stage=root --pkg=./internal/entry/cli/...`（覆盖 CLI 全部 13 包）。 |
| **`R-N6`** | `Minor` | `v1.3` Phase 2 审查检出：`clikit.HasJSONFlagForSpec(spec, args) bool` 将三态 `algebraic.Option[bool]`（`None \| Some(false) \| Some(true)`）投影为二态 `bool`；当直调 `RunSSH`/`RunExec`/`RunTunnel` 等入口且 `rt.Global.JSON=true`、`rt.PreScannedJSON=None` 时，`rt.EffectiveJSON(HasJSONFlagForSpec(...))` 遇 `--json=false --badflag` 退化为 `Global.JSON \|\| false = true`，丢失显式关闭覆盖语义。 | 在 `clikit/lang_scan.go` 导出权威方法 **`(*Runtime).EffectiveJSONForSpec(spec cliflag.CommandSpec, args []string) bool`**（优先级 `PreScannedJSON > PreScanCommandBestEffort(spec, args).JSONExplicit > r.EffectiveJSON(false)`，nil-safe 且满足 `xopsvet/failclosed`），私有 `effectiveJSONForCommand` 收缩为 1 行委托；全仓 Phase 2 / Phase 3 全部含 `*Runtime` 的解析早退统一改调 `rt.EffectiveJSONForSpec(spec, args)`，保留 `HasJSONFlagForSpec` 仅作无 `Runtime` 上下文或测试用的纯无状态单切片探测辅助。 |
| **`R-N7`** | `Minor` | `v1.3` Phase 2 审查检出：直调帮助路径存在三处分叉——① `ssh`/`tunnel` 在 `-h` 短路后未回扫后置 `--lang`，致 `ssh -h --lang zh` 输出英文帮助；② `exec` 与 `clikit/hooks.go:148-154`（`PrepareSubcommand` 帮助分支经 `applySubcommandPrefix`）调无错 `PreScanCommandBestEffort`，吞掉 `--lang fr -h` / `mux help --lang fr` 的非法语种错误；③ `ssh`/`tunnel`/`mux` 将业务 `Occurrences` 回放置于 `if parsed.ShowHelp` 之前，致 `ssh --port abc -h` 报错而非短路帮助。 | 在 `clikit/lang_scan.go` 新增统一纯函数 **`ResolveHelpCommon(spec cliflag.CommandSpec, args []string, base CommonFlags) (CommonFlags, error)`**（经有错轨道 `cliflag.PreScanCommand(spec, args)` 补扫并校验整条命令边界内的 `--lang` 与 `--json`）；全仓命令解析器须在 `cliflag.Parse` 返回后、回放业务 `Occurrences` **之前**检查 `parsed.ShowHelp`（`OptionalSubcommand` 含 `parsed.Subcommand == "help"`）并调用 `ResolveHelpCommon`；`PrepareSubcommand` 帮助分支同步经 `ResolveHelpCommon` 收口，保证直调与 `App.Run` 100% 等价。 |
| **`R-M15`** | `Major` | `v1.4` Phase 3 审查检出（`[ADR-Design-Issue]`）：根级 `--`（`prefixParsed.HasDash` / `gFlags.hasDash`）令 `PreScan` 遇 `--` 停机而 `RootPrefix`/`parseGlobalArgs` 剥离 `--` 继续分发子命令，造成语义分裂——① `app.go` 拿未扫子命令区的 `pre` 锁死 `PreScannedJSON` 与 `Global.Locale`，致 `xops -- tui --json` **绕过 `KeyCLIInteractiveNoJSON` 直接启动 TUI**、`xops -- version/doctor --json` 与 `xops --json -- version --json=false` 静默忽略 `--json`、`xops -- playbook/audit --lang zh ...` 丢弃子命令 `--lang`；② `xops -- -h/--help/-V/--version` 越过 `--` 仍被误当根快捷开关路由；③ `app.go` `failUnknownCommand` 仍用二态 `HasJSONFlagForCommand` 丢三态 `JSONExplicit`；④ `cmd/xops-migrate` 中 `plan`/`apply`/`playbook` 未消费 `flags.common.locale`、`--json -- plan/version --json=false --badflag` 锁死 JSON 早退、解析早退漏用子命令 `--lang` 且 `flags_prescan.go` `preScanInvalid` 未写 `*firstErr`。 | **`cliflag`/`clikit` 0 修改，确立全仓同构的「根级 `--` 两段组合式 `PreScan` + 禁用 `--` 后根级快捷开关」契约**：① 仅 `!HasDash` 时特判根级 `-h`/`--help`/`-V`/`--version`；`HasDash == true && len(rest) > 0` 时对 `rest[0]` 严格字面查表（`app.go` 调 `cliflag.FindSubcommand(clispec.Root(), cmd)`，未命中回退 `unknownFallbackSpec()`；`dispatchCommand` 纳入 `"help"`/`"version"` 守 AST 双向闭合），对 `rest[1:]` 执行阶段 2 `PreScanCommand` 并按末次覆盖合并 `finalJSON`/`effectiveLocale`（阶段 2 `subErr != nil` 按 `R-M9` 回退 `defaultLocale` 立即报错），锁定权威态后透明透传全量下游命令；② `app.go` `failUnknownCommand` 升格 `rt.EffectiveJSONForSpec(unknownFallbackSpec(), subArgs)`；③ `cmd/xops-migrate` 同构增 `globalFlags.hasDash`、`cliRuntime.defaultLocale`、两段 `PreScan` 合并、`withCommonLocale`（接入 `plan`/`apply`/`playbook`）与 `failSubParseError`（接入全部 5 命令解析早退），`flags_prescan.go` `preScanInvalid` 同步写 `*firstErr`（对齐 `R-M10`）。 |
| **`R-M16`** | `Major` | `v1.4` Phase 3 审查检出（与 `R-M13` 同源）：① `cmdops/playbook_parse.go` 以字符串零值 `out.filePath != ""` 重载输入槽位，致 `xops playbook validate "" a.yaml` / `--file "" a.yaml` 静默吞掉首参放行第二参数、`--file ""` / `"   "` 静默回退读 `Stdin`，且 `--stdin --stdin=false a.yaml` 未撤销先前置入的 `"-"` 误报 `KeyCLIUnexpectedArg`；② `cmd/xops-migrate/flags.go` `consumeRequiredFlagValue`（`hasEq==false`）与 `consumeShortAttachedOrNext`（`attached != ""`）漏验空白，且 `cmd_playbook.go` 以 `strings.TrimSpace(out.inputPath) != ""` 重载槽位，致 `xops-migrate playbook "" deploy.yaml` / `-i "" deploy.yaml` 绕过 `KeyCLIUnexpectedArg` 静默覆盖（与 `--input=""` 报错分裂）。 | ① `cmdops/playbook_parse.go` 引入显式 `playbookInputState{hasFile, filePath, useStdin}`：`--file` 空白立即报 `KeyCLIInvalidFlagValue("--file", val)`（`parsed.ShowHelp` 前置短路不阻断 `--file "" -h`），`--stdin` 按 `occ.BoolVal` 可撤销末次覆盖（`false` 仅清 `useStdin` 不误清 `--file`），位置参数阶段严格拦截 `hasFile \|\| useStdin`、`len(pos) > 1`（均报 `KeyCLIUnexpectedArg`）与 `TrimSpace(pos[0]) == ""`（报 `KeyCLIInvalidField(KeyCLIFieldLocalFilePath, pos[0])`），无文件无 `--stdin` 时保默认读 `Stdin`；② `cmd/xops-migrate` 统一 `consumeRequiredFlagValue`/`consumeShortAttachedOrNext` 纯空白报 `KeyMigrateCLIMissingFlagValue`，`cmd_playbook.go` 增显式 `hasInputFlag bool` 隔离槽位（重复输入报 `KeyCLIUnexpectedArg`，空/空白输入报 `KeyMigrateCLIMissingInput("playbook")`）。 |
| **`R-M17`** | `Major` | `v1.4` Phase 3 审查检出：① `cmdtransfer/sftp_parse.go` 仅在交互分支校验空目标，17 个单步子命令（`ls`/`get`/`put`/`write`/`mv`/`chmod`/`recover` 等）未校验/归一化 `out.pos[0]`，致 `xops sftp ls "" /etc` / `sftp write "   " /tmp/a` / `sftp ls -- "" /etc` 绕过解析期零触盘 fail-closed 直接初始化引擎（甚至先调 `ReadLocalInput`）并误报 `ExitSSHError`（3）或 `ExitGeneral`（1）；② `cmdtransfer/scp_parse.go` 未在 `finalizeSCPArgs` 拦截空/空白 `<source>`/`<dest>`，致 `xops scp "" web:/tmp/b`、`xops scp --all "" /tmp/b` 先初始化引擎再报 `ExitUsage`。 | ① `cmdtransfer/sftp_parse.go:finalizeSFTPArgs` 入口统一收口：当 `out.sub != "" && len(out.pos) > 0`（显式保护 0 参 `sftp recover` 全量恢复，且 `parsed.ShowHelp` 已前置短路）时对 `out.pos[0]` 执行 `strings.TrimSpace` 归一化，为空立即返 `invalidTargetErr(out.pos[0])`（`clikit.ErrUsage`），确保 17 个单步子命令零引擎初始化、零本地文件读取确定性返 `ExitUsage`（2）；② `cmdtransfer/scp_parse.go:finalizeSCPArgs` 收紧为 `len(pos) != 2 \|\| strings.TrimSpace(pos[0]) == "" \|\| strings.TrimSpace(pos[1]) == ""`，于进入 `WithEngineDiagnostic` 前零触盘返 `ExitUsage`。 |
| **`R-N8`** | `Minor` | `v1.4` Phase 3 审查检出：① `cmd/xops-migrate` 的 `parseVersionFlags`/`parseConfigCmdFlags`/`parsePlaybookCmdFlags` 在扫描循环内遇多余位置参数立即早退，阻断后置 `-h`/`--help`（如 `xops-migrate version extra -h`、`plan extra -h`、`playbook a.yaml b.yaml -h`），与 `xops` `R-N7` 短路优先级存在漂移；② `cmdops/argparser_ext_test.go` `assertPlaybookLongAliasesAndFirstWins` 漏验 `layer.ProxyJump()` 与 `layer.Ciphers()` 断言。 | ① `cmd/xops-migrate/{flags.go,cmd_playbook.go}` 扫描期收集全部位置参数（遇 `--` 追加剩余并终止选项扫描），循环结束后仅在 `!showHelp` 时校验位置参数数量，对齐 `R-N7` 后置 `-h` 短路并保持 `version -- -h` 拒绝契约；② `cmdops/argparser_ext_test.go` 补齐 `layer.ProxyJump()`（First-Wins）与 `layer.Ciphers()` 断言，完整覆盖 `playbook` 全部 8 项 OpenSSH 长别名。 |
| **`R-N9`** | `Minor` | `v1.4` Phase 3 审查检出：① `cmdasset/internal/assetprof` 两处共享解析器（`ParseIdentityUpsertFlags`、`ParseNodeUpsertFlags`）硬编码 `HostsLeafSpec("add-identity")` / `HostsLeafSpec("add-node")`，未承接调用方按 `isUpdate` 构造的精确 `CommandSpec`，存在后续 `add-*`/`update-*` 标志集分化时的规格漂移隐患；② `assetprof/doc.go:6` 包文档漏列新增的 `cliflag`/`clispec` 依赖。 | ① `assetprof.ParseIdentityUpsertFlags` 与 `assetprof.ParseNodeUpsertFlags` 统一改为显式首参透传 `spec cliflag.CommandSpec`（对齐 `parseHostUpsertFlags`/`parseProfileUpsertFlags`），同步更新 `hosts_mutate.go`/`hosts_node_mutate.go` 与 `assetprof_test.go`（补窄 `spec` 拒绝回归断言）；② 同步更新 `assetprof/doc.go:6` 依赖列表为 `internal/entry/cli/{cliflag,clikit,clispec}`。 |

---

## 3. 目标架构与无环包拓扑

### 3.1 包体量约束与解耦设计

基线 `2165b785` → 完工实测（`34db4cc3`）关键 CLI 包 prod LOC 如下：
- `internal/entry/cli/cliflag`（新建）：**1,293 LOC**（6 文件均 `<= 293 LOC`）、`internal/entry/cli/clispec`（新建）：**833 LOC**（5 `*_spec.go` 均 `<= 303 LOC`）
- `internal/entry/cli/clikit`：`2,628` → **2,461 LOC**（余量 539 LOC）
- `internal/entry/cli/cmdasset`：`2,891` → **2,708 LOC**（余量 292 LOC）、`cmdasset/internal/assetfmt`：`2,894` → **2,791 LOC**（余量 209 LOC）
- `internal/entry/cli/cmdtransfer`：`2,850` → **2,663 LOC**（余量 337 LOC）

为避免触碰 3,000 LOC 红线并彻底打破 `clikit` 与 `cmd*` 之间的循环依赖，引入两个无环纯内存叶包（原生归属 `LayerEntry`，0 改动 `tools/xopsvet`）：

```mermaid
flowchart TD
    CORE["core/v1.5.1 (R-B1/R-B8 全仓PlanKindScript独占stdin + R-M6/R-M12 脚本外层方言继承与零值校验)"]
    CLIFLAG["internal/entry/cli/cliflag\n(6小文件: 声明式词法/解析/预扫描内核 + 标志组 + ErrUsage)"]
    CLISPEC["internal/entry/cli/clispec\n(全量 16 顶层命令与 2/3 级子命令静态 CommandSpec 单一事实源)"]
    OPTKIT["internal/entry/cli/clikit/internal/optkit\n(复用 cliflag.ErrUsage + SSHOpts/Privilege/Profile/绑定器)"]
    CLIKIT["internal/entry/cli/clikit\n(Runtime + ScanPreFlags/EffectiveJSONForSpec/ResolveHelpCommon 委托 cliflag)"]
    CMDS["cmdssh / cmdtransfer / cmdasset / cmdops\n(调用 cliflag.Parse(clispec.Xxx(), args) + 单趟有序绑定)"]
    APP["internal/entry/cli\n(App.Run 根分发 + 根级 -- 两段PreScan + help/version)"]
    MIG["cmd/xops-migrate (ADR-018 物理隔离)\n(main.go + flags*.go + cmd_*.go 同构对齐)"]

    CORE --> OPTKIT
    CORE --> CLIKIT
    CORE --> CMDS
    CLIFLAG --> CLISPEC
    CLIFLAG --> OPTKIT
    CLIFLAG --> CLIKIT
    CLISPEC --> CLIKIT
    OPTKIT --> CLIKIT
    CLIFLAG --> CMDS
    CLISPEC --> CMDS
    CLIKIT --> CMDS
    CLIFLAG --> APP
    CLISPEC --> APP
    CLIKIT --> APP
    CMDS --> APP
```

**核心不变量**：
1. **`cliflag` 零向上依赖**：仅导入 Go 标准库、`core/domain/{algebraic,i18n}` 与 `internal/i18n`，不依赖 `clikit`、`core/engine` 或任何 `cmd*`；拆分为 6 个小文件（`doc.go`/`spec.go`/`lex.go`/`parse.go`/`prescan.go`/`groups.go`，`R-N3`），确保每文件 `<= 300 LOC`、`gocognit <= 15`；
2. **`clispec` 零业务逻辑、零可变包级 `var`**：全部 `CommandSpec` 由纯函数按需返回，严格满足 `xopsvet/noimplicit`；
3. **单一权威哨兵 `ErrUsage`**：`cliflag.ErrUsage = i18n.Sentinel(i18n.KeyCLIUsage)`，`optkit.ErrUsage = cliflag.ErrUsage`，`clikit.ErrUsage = optkit.ErrUsage`（经 `noimplicit/pkgvars.go:196-263` 实证放行）；
4. **`lang_scan_spec.go` 物理删除**：`clikit.ScanPreFlags` / `(*Runtime).EffectiveJSONForSpec` / `ResolveHelpCommon` / `HasJSONFlag` / `HasJSONFlagForCommand` / `HasJSONFlagForSpec` 全部委托 `cliflag.PreScan*` / `PreScan*BestEffort`（含 `*Runtime` 的解析早退统一调用 `rt.EffectiveJSONForSpec` 保留三态 `JSONExplicit`，帮助短路统一经 `clikit.ResolveHelpCommon` 收口；`HasJSONFlagForSpec` 仅用于无 `Runtime` 上下文或测试，落实 `R-N6` / `R-N7`）。

---

## 4. `cliflag` 声明式解析引擎规范

### 4.1 核心数据结构（枚举零值 Fail-Closed）

```go
// FlagKind 定义命令行标志的参数形态（零值 FlagKindInvalid 严格失败关闭）。
//
//xops:failclosed
type FlagKind uint8

const (
	FlagKindInvalid FlagKind = iota
	FlagBool                 // 布尔标志：--flag / --flag=true|false（NoValueEq=true 时禁 =value）；短标不吞下参
	FlagCount                // 可重复计数标志（如 -v / --verbose）：每次出现递增 1；--verbose=false 归零
	FlagValue                // 必填值标志：--flag val / --flag=val / -xval / -x val
)

// FlagRole 标记具有状态机定界意义的特殊标志语义角色（零值 FlagRoleNone 表示普通标志）。
//
//xops:failclosed
type FlagRole uint8

const (
	FlagRoleNone              FlagRole = iota
	FlagRoleInclusionSelector          // exec 包含型批量选择器（--all=true / --nodes / --tags / --target / --targets）
	FlagRoleExclusionSelector          // exec 排除型批量选择器（--exclude-nodes / --exclude-tags，用于 R-B6 防误提升）
	FlagRoleScriptMode                 // exec 脚本执行模式开关（--shell）
)

// StopPolicy 定义位置参数与选项交错扫描的终止策略（零值 StopPolicyInvalid 失败关闭）。
//
//xops:failclosed
type StopPolicy uint8

const (
	StopPolicyInvalid StopPolicy = iota
	// StopAtDash 允许选项与位置参数自由交错，遇 `--` 停止选项解析（其余全归入 Positionals 与 AfterDash）。
	StopAtDash
	// StopAtFirstPositional 遇 `--`、首个非 `-` 位置参数、或（配置 RootPrefix 时）触发边界的标志立即停止；
	// 触发停机的首 token 及之后全部参数原样写入 Parsed.PassThrough（R-B5）。
	StopAtFirstPositional
	// StopAfterTargetBeforeCommand 适用于 `ssh`：允许目标主机前与目标主机后继续解析已知本地标志，
	// 直到遇到第二个非标志位置参数（远端命令起点）或 `--` 才停止，剩余 token 原样归入 PassThrough。
	StopAfterTargetBeforeCommand
	// StopExecAware 适用于 `exec`：扫描期维护独立的 hasAll / hasOtherInc / hasShell 状态（无粘滞冲突），
	// 协同判定目标槽位、远端命令起点与 `--` 脚本参数边界；FlagRoleExclusionSelector 随 Occurrences
	// 保留，交由下游 finalizeExecArgs 复核 `--` 首词防误提升（R-B6）。
	StopExecAware
)

// FlagDef 描述单个命令行标志的完整静态契约（导出纯数据描述符，不标 //xops:opaque）。
type FlagDef struct {
	ID        string   // 稳定逻辑标识（如 "port", "user", "verbose", "shell"）
	Long      string   // 主长选项名（不含 "--"），可为空（仅短选项如 -N/-G/-O）
	Aliases   []string // 附加长选项别名（如 "identity-file", "proxy-jump", "socket"）
	Shorts    []byte   // 单字节 ASCII 短选项列表（如 {'p'} 或 {'P', 'p'}；严禁注册 'h'）
	Kind      FlagKind
	Role      FlagRole
	NoValueEq bool // 为 true 时禁止 `--name=...` 形式（如 --help / --ipv4 / --ipv6，R-M4）
}

// CommandSpec 描述单个命令或子命令节点的静态解析元数据。
type CommandSpec struct {
	Name                string        // 规范命令名（如 "ssh", "exec", "hosts", "probe"）
	Aliases             []string      // 命令别名（如 "host", "inventory"；"profile"；"ls"；"rm"）
	StopPolicy          StopPolicy    // 本节点选项定界策略
	AllowCommon         bool          // 自动注入 --json/--policy/--lang/--dns-server/--help
	AllowHelpOnlyCommon bool          // 仅注入 --json/--lang/--help（供 help/version）
	DisableHelpShort    bool          // 为 true 时不拦截 -h/--help 短路（供 RootPrefix 与 help 主题解析，R-B5）
	StopOnUnknownFlag   bool          // 为 true 时遇未知标志不报错而停止并将剩余切片写入 PassThrough（专供 ParseGlobalPrefix 兼容，R-B5）
	OptionalSubcommand  bool          // 首个 `--` 前位置词若命中 Subcommands 则单次跃迁并继承父 Flags（R-M1）
	Flags               []FlagDef     // 本节点标志集合
	Subcommands         []CommandSpec // 递归下级子命令树（支持 2 级与 3 级如 hosts -> profiles -> add）
}
```

### 4.2 词法结果与双轨 `PreScan` API（落实 `R-B3` / `R-B5` / `R-M9` / `R-M10` / `R-N6` / `R-N7`）

```go
// Occurrence 按原始从左到右出现顺序记录每次已匹配标志，支撑单趟保序回放（R-M4/R-N1）。
type Occurrence struct {
	ID      string
	RawFlag string
	IsShort bool
	Short   byte
	Value   string
	BoolVal bool
	HasEq   bool
}

// Parsed 保存一次 cliflag.Parse 的完整不可变解析结果。
type Parsed struct {
	Subcommand  string       // OptionalSubcommand 命中时的规范子命令名（含 "help"；空串表示默认模式）
	ShowHelp    bool         // 遇合法独立 `-h` 或 `--help`（且 !DisableHelpShort）时短路置 true
	Occurrences []Occurrence // 按原始出现顺序记录的全部标志事件
	Positionals []string     // `--` 之前收集的非标志位置参数（ssh/exec 下仅含目标槽位）
	AfterDash   []string     // 显式 `--` 之后的全部原始参数
	PassThrough []string     // StopAtFirstPositional / StopAfterTargetBeforeCommand / StopExecAware 捕获的剩余切片
	HasDash     bool         // 命令行是否显式出现 `--`
	DashPos     int          // `--` 在位置序列中的索引（HasDash=false 时为 -1）
}

// PreScan / PreScanCommand 校验 `--lang` 与规格 StopPolicy 合法性并返回准确 JSON 状态（供 ScanPreFlags / ScanLangFlag / ResolveHelpCommon，R-N7）。
func PreScan(root CommandSpec, args []string) (PreScanResult, error)
func PreScanCommand(spec CommandSpec, args []string) (PreScanResult, error)

// PreScanBestEffort / PreScanCommandBestEffort 为纯值无 error 尽力预扫描（严格满足 xopsvet/failclosed，R-B3），
// 与 PreScan / PreScanCommand 共享同一收口语义并无条件满足值等价（R-M9/R-M10），
// 专供 clikit.(*Runtime).EffectiveJSONForSpec / HasJSONFlag / HasJSONFlagForCommand / HasJSONFlagForSpec 调用（R-N6）。
func PreScanBestEffort(root CommandSpec, args []string) PreScanResult
func PreScanCommandBestEffort(spec CommandSpec, args []string) PreScanResult
```

**双轨 `PreScan` 失败关闭与值等价契约（`R-M9` / `R-M10`）**：
- **无条件值等价（`R-M9`）**：对任意输入 `args`（含 `--lang` 缺值、非法语种或前后覆盖如 `--lang=zh --lang=fr`），恒满足 `PreScanBestEffort(root, args) == res`（其中 `res, _ := PreScan(root, args)`）与 `PreScanCommandBestEffort(spec, args) == res`（其中 `res, _ := PreScanCommand(spec, args)`）。底层 `preScanCtx` 将 `langInvalid bool` 与 `specInvalid bool` 同 `firstErr *error` 彻底解耦，双轨共用统一收口函数：凡 `langInvalid == true` 一律清零 `res.Locale = None`。
- **无效 `StopPolicy` 失败关闭（`R-M10`）**：`PreScan*` 与 `PreScan*BestEffort` 在顶层入口及进入任一子命令（`dispatchSub` / `OptionalSubcommand`）时必须校验 `StopPolicy.IsValid()`；一旦非法即置 `specInvalid = true`、立即中止扫描并清空返回零值 `PreScanResult{}`（有错轨道同步返错），杜绝零值 `CommandSpec` 在遇到首个位置词前误扫 `--json`/`--lang`。

### 4.3 统一词法、短簇、`OptionalSubcommand` 与 `PreScan` 规则

1. **长选项（`--name` / `--name=val`）**：
   - `"--"`：立即终止选项扫描，置 `HasDash = true`，剩余全入 `AfterDash`（`StopAtDash` 同步追加至 `Positionals`；`StopAfterTargetBeforeCommand`/`StopExecAware`/`StopAtFirstPositional` 进入 `PassThrough`）；
   - `"--="` 或空名：返回 `KeyCLIUnknownLongFlag`；
   - `--help`（`!DisableHelpShort`）：带 `=` 报 `KeyCLIHelpNoValue`，无 `=` 短路 `ShowHelp = true`；
   - `FlagBool` / `FlagCount`：若 `NoValueEq == true` 且 `HasEq` 报 `KeyCLIInvalidBoolFlag`（对 `--ipv4=`/`--ipv6=`，R-M4）；否则无 `=` 默认 `BoolVal = true`（不吞下参），有 `=` 统一仅认大小写不敏感 `true/1/yes` 与 `false/0/no`；
   - `FlagValue`：有 `=` 取 `val`（含空串），无 `=` 无条件消费下一 token，缺失报 `KeyCLIMissingLongValue`；
   - 未注册长选项：若 `StopOnUnknownFlag`（仅 `RootPrefix`）则停机留入 `PassThrough`，否则 Fail-Closed 报 `KeyCLIUnknownLongFlag`。
2. **短选项与短选项簇（`-x`, `-vvv`, `-p2222`, `-vvvp2222`, `-oK=V`）**：
   - 单字符 `"-"` 按普通位置参数处理；
   - 独立 `"-h"`：当 `!DisableHelpShort` 时置 `ShowHelp = true` 并立即短路；
   - 多字符簇 `cluster := tok[1:]` 逐字节扫描：
     1. 先查 `ch` 是否为本命令**已知 `FlagValue` 短标**：若是，有余串则 `cluster[i+1:]` 为 OpenSSH 紧贴值（不剥离 `=`，使 `-oK=V` 与 `-lh` 正常、`-p=2222` 报非法端口），在簇尾则消费下一 token（缺则报 `KeyCLIMissingShortValue`），结束本簇；
     2. 再判 `ch == 'h'`：此时必有 `len(cluster) > 1` 且此前皆为布尔/计数短标（如 `-hl`、`-vh`、`-thl`、`-hh`），**严格 Fail-Closed 返回 `KeyCLIShortHelpNoCluster`**（`i18n.BoundStr("flag", tok)`，`R-N2`）；
     3. 再查 `ch` 是否为本命令**已知 `FlagBool`/`FlagCount` 短标**：发射 `Occurrence{BoolVal: true}`，继续下一字节；
     4. 否则解码首 UTF-8 rune 报 `KeyCLIUnknownShortFlag`。
3. **`OptionalSubcommand` 与 `ValidateSpec` 静态/运行期铁律（落实 `R-M1` / `R-M11`）**：
   - **单次跃迁禁重入**：遇 `--` 前的首个位置词命中 `Subcommands`（含其别名）时，记录规范 `Subcommand` 并**单次跃迁**至子命令视图，后续位置词绝不再次触发子命令匹配（保证 `xops sftp ls ls /etc` 中第 2 个 `ls` 作为主机名）；
   - **`--` 后永不触发**：如 `xops sftp -- ls`、`xops sftp -- help` 将 `ls`/`help` 视为目标主机名；
   - **父级标志继承**：命中可选子命令后，后续标志解析同时可见「父级 `Flags` ∪ 子命令 `Flags`」，由 `ValidateSpec` 静态强制父子 0 名称/短字符冲突；
   - **内置 `help` 子词与空参帮助**：`sftp` 与 `tunnel` 的 `Subcommands` 显式纳入 `help` 动作词（保 `xops sftp -P 2222 help` 输出帮助）；无位置参数且未命中子命令（如 `xops sftp --lang zh`、`xops tunnel --lang zh`）由业务入口判空打印帮助并返回 `ExitOK`；
   - **单跳静态封顶与运行期 `StopPolicy` 校验（`R-M11`）**：`ValidateSpec` 在父节点 `OptionalSubcommand == true` 时强制拒绝任一子命令声明下级 `Subcommands`（`len(sub.Subcommands) > 0`）或嵌套 `OptionalSubcommand == true`（从静态校验彻底消除单跳运行期静默丢弃孙级子树）；运行期跃迁（`parse.go:tryEnterOptionalSubcommand` 与 `prescan.go:stepPositional`）遇 `!sub.StopPolicy.IsValid()` 立即 fail-closed 报错/置 `specInvalid`，严禁静默沿用父节点策略；
   - **保留名 `"help"` 规范声明约束（`R-M11`）**：`ValidateSpec` 限制全树长名或别名 `"help"` 仅允许匹配唯一规范布尔描述符（`ID == "help" && Long == "help" && len(Aliases) == 0 && len(Shorts) == 0 && Kind == FlagBool && NoValueEq && Role == FlagRoleNone`），彻底杜绝非常规 `FlagValue` `"help"` 导致 `Parse`（抢先短路）与 `PreScan`（按值吞参）语义分叉。
4. **`PreScan` 精确同步、根级 `--` 两段组合预扫描、早退 JSON 与帮助收口规则（落实 `R-B4` / `R-B5` / `R-M1` / `R-M2` / `R-M9` / `R-M10` / `R-M15` / `R-N6` / `R-N7`）**：
   - **永不在 `-h`/`--help`/`-V`/`--version` 短路退出**：根级将 `-h`/`--help` 路由进 `help`、`--version`/`-V` 路由进 `version` 继续扫后置 `--lang`/`--json`；子命令内遇 `-h`/`--help` 仅结束当前短簇/当前 token，继续扫描同边界内后续 `--lang`/`--json`；
   - **`index.longs` 门控与 `"help"` 防吞参（`R-M10`）**：`consumeLong` 先显式拦截 `name == "help"` 直接返回 0（防未校验 spec 声明 `FlagValue` `"help"` 误吞下参），随后强制查询 `def, ok := index.longs[name]`：仅当 `ok` 且匹配已注册的 `FlagValue` `"lang"` 或 `FlagBool` `"json"`（遵守 `!hasEq || !def.NoValueEq`）时方生效，严禁绕过 `CommandSpec` 注册表硬编码识别；据此，`clispec` 中所有允许前缀 `--lang`/`--json` 的父节点（`Root`/`hosts`/`hosts profiles`/`creds`/`config`/`playbook`/`audit`/`mux`/`sftp`/`tunnel`/`mcp` 等）必须显式声明 `AllowCommon: true`；
   - **入口/子命令 `StopPolicy` 失败关闭与双轨等价（`R-M9` / `R-M10`）**：入口或子命令跃迁发现 `!StopPolicy.IsValid()` 立即中止并清零返 `PreScanResult{}`；`--lang` 缺值/非法时有错轨道与 `*BestEffort` 轨道均无条件清零 `Locale = None`；
   - **短选项簇 4 步表（`R-M2`）**：已知带值短标（余串为紧贴值返回 0，簇尾跳下参返回 1）→ `'h'` 立即中止本簇返回 0 → 已知布尔/计数短标继续 → **未知短字符立即中止本簇返回 0**（杜绝 `-zp --json`、`-vzl --lang=zh` 误吞）；
   - **未知子命令回退（`R-M1`）**：在根级或非 `OptionalSubcommand` 的多级命令中遇到未知命令词时，不提前中止，回退至通用 `--lang`/`--json` 扫描至 `--`（保 `xops unknown --lang zh --json` 契约）；
   - **多级子命令与 `(*Runtime).EffectiveJSONForSpec`（`R-B4` / `R-N6`）**：`PreScan` 自动沿 `Subcommands` 树递归下钻（含 3 级 `hosts -> profiles -> add`）；所有含 `*Runtime` 的顶层与叶命令解析早退一律调 `rt.EffectiveJSONForSpec(spec, args)`（按 `PreScannedJSON > PreScanCommandBestEffort(spec, args).JSONExplicit > r.EffectiveJSON(false)` 精确保留三态 `JSONExplicit`，彻底消灭伪键 `"hosts:probe"` 与 `Global.JSON=true` + `--json=false` 覆盖丢失；私有 `effectiveJSONForCommand` 收缩为 1 行委托）；`clikit.HasJSONFlagForSpec(spec, args)` 仅保留用于无 `*Runtime` 上下文或测试的纯无状态单切片探测；
   - **帮助短路前置收口与 `ResolveHelpCommon`（`R-N7`）**：全仓命令解析器须在 `cliflag.Parse` 返回后、回放业务 `Occurrences` **之前**优先检查 `parsed.ShowHelp`（`OptionalSubcommand` 含 `parsed.Subcommand == "help"`），统一调用 `clikit.ResolveHelpCommon(spec cliflag.CommandSpec, args []string, base CommonFlags) (CommonFlags, error)`（经有错轨道 `cliflag.PreScanCommand(spec, args)` 补扫并校验整条命令边界内的 `--lang` 与 `--json`，支持后置 `--lang` 末次覆盖且对非法/缺值 `--lang` 返回 `ErrUsage`）；`(*Runtime).PrepareSubcommand` 帮助分支同步经 `ResolveHelpCommon` 收口，保障业务标志校验不阻断合法 `-h`（如 `ssh --port abc -h`）且直调路径与 `App.Run` 100% 等价；
   - **根级 `--` 两段组合式 `PreScan` 与字面子命令路由契约（`R-M15`）**：
     - **分层边界**：根级 `--` 终止的是**根命令自身的选项与快捷开关**（`--json`/`--policy`/`--lang`/`--dns-server` 与 `-h`/`--help`/`-V`/`--version`），其后 `rest[0]` 强制按字面子命令查表，`rest[1:]` 属于该子命令独立选项空间（含子命令自身的 `--`）；`cliflag.PreScan(Root(), args)` 仍遇根级 `--` 立即停机以保护 `HasJSONFlag(["--", "--json"]) == false` 与全部既有预扫描契约（`cliflag`/`clikit` **0 修改**），由 `internal/entry/cli/app.go` 与 `cmd/xops-migrate` 以同构的两段组合式 `PreScan` 合并求解（避免仅留 `None` 导致单级早退丢语言、跨 `--` 末次 `--lang` 被 `WithPrefix` 锁死及跨 `--` `R-M9` 不等价）；
     - **`app.go` 两段合流与路由闭合**：① 阶段 1 经 `clikit.ScanPreFlags(args)` + `RootPrefix()` 校验并解析 `--` 前根级标志（如 `xops --lang fr -- tui` 阶段 1 立即失败关闭 0 触盘；`len(rest) == 0` 如 `xops --` / `xops --lang zh --` 输出根帮助返 `ExitOK`）；② 阶段 2 当 `prefixParsed.HasDash && len(rest) > 0`（`cmd, subArgs := rest[0], rest[1:]`）时，经 `cliflag.FindSubcommand(clispec.Root(), cmd)` 严格字面查表（**严禁**映射 `-h`/`--help`/`-V`/`--version`，未命中回退 `unknownFallbackSpec()` 即 `{Name: "fallback", StopPolicy: StopAtDash, AllowCommon: true}`），调用 `cliflag.PreScanCommand(subSpec, subArgs)` 按末次覆盖合并：`finalJSON` 优先取 `subPre.JSONExplicit` 否则继承阶段 1 `pre.JSON`；若 `subErr != nil` 按 `R-M9` 回退 `defaultLocale` 立即 `rt.Fail(ExitUsage, finalJSON, subErr)`；若 `subPre.Locale` 有效则覆写 `effectiveLocale` 与 `rt.Localizer`；③ 合并完成后锁定权威态 `global.Locale = Some(effectiveLocale)`、`rt.Global = global`、`rt.PreScannedJSON = Some(finalJSON)` 透明透传全部单/多级子命令；④ 仅 `!prefixParsed.HasDash` 时特判根级 `-h`/`--help` → `runHelp`、`-V`/`--version` → `runVersion`，`dispatchCommand` 纳入 `case "help":` / `case "version":` 保 AST 双向闭合，`failUnknownCommand` 升格 `rt.EffectiveJSONForSpec(unknownFallbackSpec(), subArgs)`（闭合 `R-N6`）；
     - **0 歧义组合校验与 `cmd/xops-migrate` 同构落地**：`xops -- tui --json` → `finalJSON=true` 拦截 `KeyCLIInteractiveNoJSON`（绝不启动 TUI）；`xops -- version --json` 输出 JSON、`xops --json -- version --json=false` 输出纯文本；`xops -- -h`/`-- --help`/`-- -V`/`-- --version`/`-- --json`/`-- --lang fr` 均报纯文本 `unknown command <tok>`；`xops -- playbook --lang zh validate --stdin` / `xops -- version --badflag --lang zh` / `xops -- ssh -hl --lang=zh` 生效中文；`xops --lang zh -- hosts --lang en list` 按末次覆盖生效英文；`xops --lang zh -- tui --lang fr --json` 阶段 2 报 JSON 非法 `--lang`（回退默认语种）；`xops --json -- ssh -- --json=false` 双重 `--` 隔离保 JSON；`cmd/xops-migrate` 在 ADR-018 隔离边界内以 `globalFlags.hasDash`、`cliRuntime.defaultLocale`、阶段 2 `scanSubPreFlags`、`withCommonLocale` 与 `failSubParseError` 同构落地全部 5 命令。

---

## 5. `ssh`、`exec` 状态机与核心脚本根治方案

### 5.1 `xops ssh`（`StopAfterTargetBeforeCommand`）全场景矩阵

| 命令行输入 | Target | 本地标志（含 Common/Diag/SSH） | 远端 `CommandArgs` | `PreScan` 行为 |
| :--- | :--- | :--- | :--- | :--- |
| `xops ssh node1 -vvv` | `node1` | `Verbosity=3` | `nil`（交互 Shell） | 扫描至末尾 |
| `xops ssh node1 -p2222 --user=ops -vv` | `node1` | `Port=2222, User=ops, Verbosity=2` | `nil` | 扫描至末尾 |
| `xops ssh -v node1 -p 2222 uname -a` | `node1` | `Verbosity=1, Port=2222` | `["uname", "-a"]` | 遇 `uname` 停止 |
| `xops ssh node1 ls -la --json --lang zh` | `node1` | 无 | `["ls", "-la", "--json", "--lang", "zh"]` | 遇 `ls` 停止，`JSON=false, Locale=None` |
| `xops ssh node1 -G --json --lang zh` | `node1` | `DumpConfig=true, JSON=true, Locale=zh` | `nil` | 捕获 `JSON=true, Locale=zh` |
| `xops ssh node1 -h` / `xops ssh node1 -h --lang zh` | — | `ShowHelp=true`（短路） | — | 捕获 `Locale=zh`，零触盘中文帮助 |
| `xops ssh node1 ls -h` | `node1` | 无 | `["ls", "-h"]` | 遇 `ls` 停止 |
| `xops ssh node1 -z` / `xops ssh -zp --json node1` | — | **Fail-Closed `ErrUsage`** | — | `-zp` 遇 `z` 止簇，捕获 `JSON=true` 报 JSON 错 |
| `xops ssh node1 -- -z` | `node1` | 无 | `["-z"]` | 遇 `--` 停止 |
| `xops ssh -- -weird-host uname -a` | `-weird-host` | 无 | `["uname", "-a"]` | 遇 `--` 停止 |
| `xops ssh -vh node1` / `xops ssh -hl --lang=zh` | — | **Fail-Closed `ErrUsage`**（`KeyCLIShortHelpNoCluster`） | — | 簇遇 `h` 止，捕获 `Locale=zh` 报中文错 |
| `xops ssh -lh node1` | `node1` | `User="h"`（`-l` 紧贴值） | `nil` | `-l` 吃紧贴值，正常 |

### 5.2 `xops exec`（`StopExecAware`）校准后状态机与定型规则（落实 `R-B2` / `R-B6` / `R-M13` / `R-N7`）

```mermaid
stateDiagram-v2
    [*] --> Scanning: hasAll=false, hasOtherInc=false, hasShell=false, hasPosTarget=false
    Scanning --> Scanning: 合法标志 (按 Role 更新 hasAll=BoolVal / hasOtherInc=true / hasShell=true; 不设粘滞冲突; Exclusion 交 finalizeExecArgs)
    Scanning --> HelpShortCircuit: 独立 -h 或 --help (经 ResolveHelpCommon 补扫校验 --lang/--json)
    Scanning --> ErrorFailClosed: 未知标志 / -h 混写 / 缺值
    Scanning --> Scanning: 位置词 tok 且 !(hasAll||hasOtherInc) && !hasPosTarget -> hasPosTarget=true, posTarget=TrimSpace(tok)
    Scanning --> ErrorScriptNeedsDash: 位置词 tok 且 (hasAll||hasOtherInc||hasPosTarget) && hasShell
    Scanning --> PassThroughCmd: 位置词 tok 且 (hasAll||hasOtherInc||hasPosTarget) && !hasShell -> PassThrough=rest
    Scanning --> DashTerminated: 遇到 "--" -> HasDash=true, AfterDash=rest
    DashTerminated --> Finalize
    PassThroughCmd --> Finalize
    Scanning --> Finalize: EOF
```

> 注：`StopExecAware` 扫描期追踪显式位置槽位占用态 `hasPosTarget`（`len(Positionals) > 0` / `seenTarget`）与 `hasAll`/`hasOtherInc`/`hasShell`，严禁以空串 `posTarget == ""` 混用「未传位置目标」与「传入空串/空白位置目标」（`R-M13`）；`FlagRoleExclusionSelector`（`--exclude-nodes`/`--exclude-tags`）不改变扫描转移，而是随 `Occurrences` 完整保留并交由下游 `finalizeExecArgs` 计算最终 `hasExclude` 以阻断 `--exclude-* -- cmd` 首词误提升（`R-B6`）。

**`finalizeExecArgs` 确定性校验（按精确顺序，严格 Fail-Closed）**：

1. **帮助短路优先（`R-N7`）**：`cliflag.Parse` 返回 `parsed.ShowHelp == true` 时，在回放业务 `Occurrences` **之前**立即调用 `clikit.ResolveHelpCommon(clispec.Exec(), args, clikit.CommonFlags{})` 补扫并校验整条命令边界内的 `--lang`/`--json`（非法/缺值 `--lang` 返回 `ErrUsage`，合法时返回帮助）；
2. **显式位置目标槽位、选择器互斥与空白拒收（`R-B6` / `R-M13`）**：`execParseState` 维护显式 `hasPosTarget bool`（`len(parsed.Positionals) > 0` 时置 `true` 并存 `posTarget = strings.TrimSpace(parsed.Positionals[0])`），与显式 `--target`/`--targets`（`explicitTargets`）分离保存；`resolveExecTargets` 按精确顺序执行：
   - ① 若 `hasPosTarget && hasFinalInc`（其中 `hasFinalInc := out.AllNodes || len(out.Nodes)>0 || len(out.Tags)>0 || len(explicitTargets)>0`）→ 无条件返回 `ErrUsage`（`KeyCLIExecPosTargetConflictSelector`，阻断 `xops exec "" --nodes n1 reboot` 绕过互斥校验）；
   - ② 若 `hasPosTarget`：若 `posTarget == ""` 立即返回 `KeyCLIExecMissingTarget`（物理阻断 `xops exec "" -- rm -rf /tmp/x` 落入 `--` 首词提升并拒收 `xops exec "   " id`）；否则将 `posTarget` 写入 `out.Targets` 并以 `PassThrough` 作为远端命令切片；
3. **无位置目标时的 `--` 首词提升与非空目标规则（`R-B6` / `R-M13`）**：仅当 `!hasPosTarget` 时进入：
   - 若 `!HasShell && HasDash && !hasFinalInc && !hasExclude`：须校验 `len(AfterDash) > 0` 且 `trimmed := strings.TrimSpace(AfterDash[0]) != ""`（否则一律报 `KeyCLIExecMissingTarget`，拦截 `xops exec -- "" id` 与 `xops exec -- "   " id`），通过时允许 `xops exec -- -weird-host uname -a`（取 `Targets = [trimmed]`、`CommandArgs = AfterDash[1:]`）；
   - 其余情形（含存在 `--exclude-nodes`/`--exclude-tags` 而无包含目标，或处于 `--shell` 模式）只要 `!hasFinalInc` → **一律报 `KeyCLIExecMissingTarget`**（杜绝 `xops exec --exclude-nodes web1 -- uname -a` 将 `uname` 误拨号为主机，保护 `unified_exec_ext_test.go:38`）；
4. **脚本模式（`HasShell == true`）**：
   - `ShellPath` 去空白为空 → `KeyCLIInvalidFlagValue(--shell)`；
   - `RequestTTY == Yes/Force` → `KeyCLIExecScriptNoPTY`；
   - 出现无 `--` 的多余位置词 → 扫描期即报 `KeyCLIExecScriptArgsRequireDash`；
   - `HasDash == true`：`ScriptArgs = AfterDash`（原样保留空串 `""`、含空格、含换行、以 `-` 开头参数，绝不空格拼接）；
   - `--symlink-policy`（`R-B2`）：仅接受 `reject` 或 `follow_operator_source`（底层调 `pathalg.ParseSymlinkPolicy`，对 `SymlinkContainedRelative` 显式报 `KeyCLIInvalidFlagValueEnum`）；若 `HasSymlinkPolicy && strings.TrimSpace(ShellPath) == "-"` → 报 `KeyCLIExecSymlinkPolicyRequiresFile`；
5. **非脚本模式（`HasShell == false`）**：
   - `HasSymlinkPolicy == true` → 报 `KeyCLIExecSymlinkPolicyRequiresFile`；
   - `HasDash == true && len(CommandArgs) == 0` → **必报 `KeyCLIExecMissingCommand`**（显式 `--` 禁静默回退管道自动脚本）；
   - `len(CommandArgs) > 0` → `PlanKindCommand`（保留 `strings.Join(CommandArgs, " ")` 与管道 stdin 透传）；
   - `len(CommandArgs) == 0 && !HasDash` → 保持 ADR-020 状态 4/5（非 TTY 管道 stdin 自动零参脚本，TTY 报 `KeyCLIExecMissingCommand`）。

### 5.3 核心脚本执行链根治设计（`core/v1.5.1`，`R-B1` + `R-B8` + `R-M6` + `R-M12`）

#### (1) `R-B1` + `R-B8`：`BatchExec` 消除双发与全仓 `PlanKindScript` 独占远端标准输入契约
- **第一性原理与全仓统一契约**：全部 4 类 `PlanKindScript` 解释器（`sh/bash/zsh -s`、`fish`/`source -`、`csh/tcsh -s`、`pwsh -Command -`）均持续读取远端 stdin 至 EOF 并作为**可执行脚本源码**求值；`streams.Stdin` 不参与 `CommandPlan.Digest()`、`CommandTexts` 黑名单、`ApprovalEnvelope` 签名与 `audit.jsonl` 审计。传输层与提权层曾以 `io.MultiReader(scriptBody, userStdin)` 拼接 `userStdin`，不仅使任意额外 stdin 成为未审计的远端（乃至 root 提权）脚本代码，也掩盖了 `batch_lease.go` 双发缺陷。因此全仓统一确立 **`PlanKindScript` 独占远端标准输入**不变量（**0 改 `CommandPlan` 摘要、0 改 `core/ports`/`core/engine` 导出签名、0 改 mux 线协议、0 新增 Core i18n 键**）：凡 `cmd.StdinPayload()` 为真，调用方严禁传入非空 `streams.Stdin` 或预先获取 `StdinPipe()`。
- **端口契约与 TCK（`core/ports` + `core/ports/tck`）**：
  - 同步 [`core/ports/transport.go:138-152`](../../core/ports/transport.go#L138-L152)（`RemoteSession`）与 [`core/ports/session.go:194-200`](../../core/ports/session.go#L194-L200)（`PrivilegeEscalationPort`）GoDoc 契约：明确 `PlanKindScript` 遇非空 `streams.Stdin` 或已取 `StdinPipe()` 须返回 `ports.ErrInvalidArgument`；
  - 在 [`core/ports/tck/internal/tcktransport/dialer.go`](../../core/ports/tck/internal/tcktransport/dialer.go)（`RunDialerSuite`）、[`core/ports/tck/downstream_session.go`](../../core/ports/tck/downstream_session.go)（`RunPrivilegeEscalationSuite`）与 [`core/ports/tck/transport_audit_system_ext_test.go`](../../core/ports/tck/transport_audit_system_ext_test.go)（`memRemoteSession.Start`）增补独占 stdin 契约套件断言（`Stdin: nil` 正常执行，传非空 `streams.Stdin` 或已取 `StdinPipe()` 均返回 `ports.ErrInvalidArgument`）。
- **用例层门控前 Fail-Closed（`core/internal/usecase/{automation,session}`）**：
  - **批量路径（`R-B1`）**：[`core/internal/usecase/automation/batch_lease.go:57-61`](../../core/internal/usecase/automation/batch_lease.go#L57-L61) 删除重复构造 `streams.Stdin` 的代码，对 `PlanKindScript` 传 `Stdin: nil`（与 `batch_priv.go:207`、`playbook_privilege.go:141` 对齐），并同步更新 [`core/internal/usecase/automation/automation_ext_test.go`](../../core/internal/usecase/automation/automation_ext_test.go)（`scriptedSession.Start`）；
  - **单机/提权 5 入口（`R-B8`）**：在 [`core/internal/usecase/session/internal/sessplan/options.go`](../../core/internal/usecase/session/internal/sessplan/options.go) 新增 `ValidateScriptStdin(cmd, hasStdin)`（复用已有 `domi18n.KeyCommonMutuallyExclusive("PlanKindScript", "Stdin")` 包装 `ErrInvalidRequest`），在 [`core/internal/usecase/session/internal/sesspriv/plan.go`](../../core/internal/usecase/session/internal/sesspriv/plan.go) 为 `PrivilegePlanInput` 增 `HasStdin bool`；在 `gate.WithAuthorized` **之前**全量拦截 5 条入口——`session/service.go:Exec`、`session/remote_spill.go:ExecWithSpill`、`session/escalate.go:ExecPrivileged`、`session/remote_spill.go:ExecPrivilegedWithSpill` 与 `session/ssh_policy.go:prepareExplicitSSHSession`（须严格置于 `if data.StdinNull { stdin = nil }` 之后以放行 `-n`/`StdinNull=yes`），拒发时 0 拨号、0 审计、0 审批（`OutcomeNotStarted(StartPhaseValidate, "invalid_script_stdin", err)`）。
- **传输层 3 适配器、提权器与仿真全对齐（`core/internal/{sshnet,sim}`）**：
  - `dial/remotesess/{session.go,io.go}` 与 `mux/nativemux/client_session_unix.go`：`beginStart` 在锁内拒绝 `hasScript && (streams.Stdin != nil || stdinTaken)` 返 `ports.ErrInvalidArgument`，彻底删除 `io.MultiReader`；
  - `mux/muxstream/session_client.go`：`beginStart` 同款拒绝，但**保留 `closeEmptyStdin = true` 发送 `SessMsgStdinEOF`**（确保 `v1.5.1` 客户端连入运行中的 `v1.5.0` mux daemon 时可闭合旧 daemon 的 `io.Pipe()`，防止远端 `sh -s` 永久挂死）；
  - `mux/muxstream/session_server.go`：维持 `HandshakeVersion=2` 零线协议变更；`claimAndStartRemoteSession`/`startExecOnUpstream` **先解码 `cmd` 再按需决定是否创建 `io.Pipe()`**——`hasScript` 时不建管道，传严格无类型 nil `var inR io.Reader` 给上游（严禁 `(*io.PipeReader)(nil)` typed-nil 陷阱）；帧泵参数收敛为具体指针 `*io.PipeWriter`，以统一 nil-safe `closeStdin()` 替代各处直接关闭；`SessMsgStdinEOF` 在 `stdinW == nil` 时幂等忽略（兼容 `v1.5.0` 客户端与 `closeEmptyStdin=true`）；`SessMsgStdinData` 在 `len(data) > 0 && stdinW == nil` 时 fail-closed 立即终止会话（`_ = sess.Close(); return true, ports.ErrInvalidArgument`），触发 `sessCtx` 取消与 `conc.RunScoped` 确定性回收（0 死锁、0 `goleak`）；
  - `sshnet/priv/escalator.go`（`validateCall`）与 `sim/session_ext.go`（`SimPrivilegeEscalator.RunPrivileged`）：在 `OpenSession` 前拒绝 `hasScript && streams.Stdin != nil` 返 `ports.ErrInvalidArgument`，`buildPostReadyStdin` 删除 `io.MultiReader`，同步迁移 `priv_ext_test.go` 与 `race_regression_ext_test.go` 并补齐负向断言；[`core/internal/sim/memtree/remote_session.go`](../../core/internal/sim/memtree/remote_session.go) 对 `PlanKindScript` 从 `cmd.StdinPayload()` 消费一次并拒绝 `streams.Stdin != nil` 及已取 `StdinPipe()`。
- **CLI 宿主标准输入边界契约（[`internal/entry/cli/cmdssh/exec.go:59-62`](../../internal/entry/cli/cmdssh/exec.go#L59-L62)）**：
  - `xops exec --shell <file>` 独占远端标准输入传输脚本文本，**不转发宿主 `os.Stdin` 数据**（CLI 显式置 `stdin = nil`，严禁按 `!IsStdinTTY()` 拒绝，保护 CI/cron/`< /dev/null`/`while read h; do xops exec --shell ...; done < hosts.txt` 自动化循环，并使单机与批量 `--shell` 行为 100% 对等）；向脚本传参须经 `-- <args...>`，透传标准输入请使用无 `--shell` 的普通远端命令（如 `cat data | xops exec node1 -- grep foo`）。

#### (2) `R-M6` + `R-M12`：单机/批量 `PlanKindScript` 自动继承 `Node > Global` 外层方言与非法零值配置失败关闭（0 改 `CommandPlan` 摘要）
- **Core 单机路径（[`core/internal/usecase/session/internal/sessplan/command_policy.go:69-88`](../../core/internal/usecase/session/internal/sessplan/command_policy.go#L69-L88)）**：
  - `ResolveEffectiveCommand(cmd, override, node, global)` 在 `override.IsNone() && cmd.Kind() == execution.PlanKindScript` 时：
    - `resolved` 已由 `ResolveLaunchProfile(Node, Global)` 校验并求解；
    - 若 `d := resolved.Dialect(); d.IsValid() && d != execution.DialectUnknown && d != cmd.Profile().Dialect()`，调用 **`cmd.WithOuterDialect(d)`**（保留脚本解释器、`LoginMode`、`Command`、`Argv`、`WorkDir`、`Env`、超时与输出上限，按目标外层方言重新安全转义，不兼容组合如 `bash` 脚本落于 `cmd.exe` 节点时 fail-closed 返回 `ErrUnsupportedExecutionCombination`）；
    - 否则保持 `cmd` 不变。
- **Core 批量路径（[`core/internal/usecase/automation/internal/autoplan/plan.go:285-340`](../../core/internal/usecase/automation/internal/autoplan/plan.go#L285-L340)）**：
  - **`R-M12` 入口失败关闭**：`EffectiveBatchCommand` 入口对非空 `overrideProf`/`nodeProf`/`globalProf` 显式校验 `IsValid()`，遇到非法零值 `Some(LaunchProfile{})` 立即 fail-closed 返回 `ErrInvalidRequest`（与 `sessplan.ResolveEffectiveCommand` 对齐，杜绝静默跳过并穿透至 `globalProf`），并补齐 `script_dialect_test.go` 负向单测；
  - **`R-M6` 外层方言继承**：`effectiveBatchScriptMode(base, overrideProf, nodeProf, globalProf)` 替换不可达死分支 `base.Profile().Dialect() == DialectUnknown`：当 `overrideProf.IsNone()` 时，求解 `eff := ResolvePlaybookProfile(none, none, none, nodeProf, globalProf)`；若 `d := eff.Dialect(); d.IsValid() && d != execution.DialectUnknown && d != base.Profile().Dialect()`，调用 **`base.WithOuterDialect(d)`**；否则返回 `base`。
- **CLI 脚本构建路径（[`internal/entry/cli/cmdssh/exec_script.go:25-140`](../../internal/entry/cli/cmdssh/exec_script.go#L25-L140)）**：
  - 脚本模式下不再在读取脚本前无脑调用 `BuildOptionalLaunchProfile`（修复 `--dialect csh --shell bash.sh` 丢弃 `#!/bin/bash`）：
    1. 先解析脚本首行 `#!` shebang（`parseShebangLaunchProfile(scriptText)`）；
    2. 按优先级组装最终 `LaunchProfile`：
       - `Interpreter`：CLI `--interpreter` > `#!` shebang >（仅传 `--dialect` 时 `defaultInterpreterForDialect(d)`，否则 `InterpreterSH`）；
       - `Dialect`：CLI `--dialect` > `defaultDialectForInterpreter(interp)`；
       - `Login`：CLI `--login` > `LoginModeDisabled`；
    3. **`outOverride` 精确锁定规则**：仅当用户在 CLI 显式指定了 `--dialect`（`parsed.Dialect.IsSome()`）时返回 `outOverride = algebraic.Some(prof)` 锁定外层方言；未传 `--dialect` 时返回 `outOverride = algebraic.None[execution.LaunchProfile]()`，使 `cmdPlan` 携带确定的脚本解释器并自动由 Core 按 `Node > Global` 重投影外层方言（支持对 `csh`/`fish` 节点免手写 `--dialect` 安全执行 `#!/bin/bash` 带参脚本）。

---

## 6. 全命令 OpenSSH 长别名、全量命令族与 `xops-migrate` 清单

### 6.1 OpenSSH 通用长选项别名映射（落实 D5 + `R-M4`）

| 标志组 | 逻辑 ID | 短选项 | 长选项 / 别名 | 类型 | 约束 | 适用命令范围 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **SSH 通用（8 项）** | `port` | `-p`（`scp` `-P`；`sftp` `-P`/`-p`） | `--port` | `FlagValue` | — | `ssh`, `exec`, `scp`, `sftp`, `tunnel`, `mux`, `playbook`, `hosts resolve`, `hosts probe` |
| | `user` | `-l` | `--user` | `FlagValue` | 避开 `--login` | 同上 9 命令 |
| | `identity` | `-i` | `--identity`, `--identity-file` | `FlagValue` | 可重复 | 同上 9 命令 |
| | `jump` | `-J` | `--jump`, `--proxy-jump` | `FlagValue` | — | 同上 9 命令 |
| | `option` | `-o` | `--option` | `FlagValue` | 可重复 | 同上 9 命令 |
| | `cipher` | `-c` | `--cipher` | `FlagValue` | — | 同上 9 命令 |
| | `ipv4` | `-4` | `--ipv4` | `FlagBool` | `NoValueEq: true` | 同上 9 命令 |
| | `ipv6` | `-6` | `--ipv6` | `FlagBool` | `NoValueEq: true` | 同上 9 命令 |
| **诊断分级（2 项）** | `verbose` | `-v` | `--verbose` | `FlagCount` | `=false` 调 `ResetVerbose()` | `ssh`, `exec`, `scp`, `sftp`, `tunnel`, `mux` |
| | `quiet` | `-q` | `--quiet` | `FlagBool` | `=false` 调 `ClearQuiet()` | 同上 6 命令（与 `scp`/`sftp` 原 `--quiet` 统一） |
| **控制套接字（1 项）** | `control-path` | `-S` | `--control-path`, `--socket` | `FlagValue` | — | `ssh`, `exec`, `mux` |

**单趟有序回放铁律（`R-M4`）**：所有命令绑定器必须在**同一趟** `for _, occ := range parsed.Occurrences` 循环中按原始出现顺序回放全部 SSH、诊断、TTY（`-t`/`-T`）、`-M` 与 `-o` 选项，严格保持 OpenSSH First-Wins（`-p`/`-l`/`-J`/`-o`/`-M`）与末次状态转移（`-v`/`-q`/`-t`/`-T`/`-A`/`-a`/`--json`/`--lang`）语义无损。

### 6.2 全部 16 顶层命令（含完整别名）与 `cmd/xops-migrate` 清单（落实 `R-M1` / `R-M4` / `R-M8` / `R-M13` / `R-M15`..`R-M17` / `R-N6`..`R-N9`）

| 顶层命令（含别名） | 子命令与别名（源码全量核验） | `StopPolicy` | 关键改造要点 |
| :--- | :--- | :--- | :--- |
| **根级前缀**（`app.go`） | `RootPrefix()`（`DisableHelpShort: true, StopOnUnknownFlag: true`） | `StopAtFirstPositional` | 剩余切片入 `PassThrough`；`!HasDash` 时保留 `-h`/`--help`/`-V`/`--version` 与未知根前缀原路由；`HasDash == true` 时禁根级快捷开关、严格按字面子命令查表（`dispatchCommand` 纳入 `help`/`version`）并执行两段组合式 `PreScan` 合并 `finalJSON`/`effectiveLocale`，`failUnknownCommand` 升格 `EffectiveJSONForSpec`（`R-M15`） |
| **`help`**, **`version`** | 1 级（`help` 设 `DisableHelpShort: true`） | `StopAtDash` | `help` 跳过 `-h`/`--help` 保留主题（保 `xops help ssh -h`）；`version` 仅允 `--json`/`--lang`/`--help`/`-h`（早退/帮助对齐 `EffectiveJSONForSpec` + `ResolveHelpCommon`） |
| **`ssh`** | 1 级 | `StopAfterTargetBeforeCommand` | 目标后本地标志 + 11 长别名 + `SSHCommandArgs.Common`（`R-M3`）+ 单趟回放 + 独立 `-h`（`EffectiveJSONForSpec` + `ResolveHelpCommon`） |
| **`exec`** | 1 级 | `StopExecAware` | 目标后标志 + 11 长别名 + `--shell <file\|-> -- <args...>` + `--symlink-policy <reject\|follow_operator_source>` + `R-B6`/`R-M13` 显式槽位互斥/防误提升/空白校验 + `EffectiveJSONForSpec` + `ResolveHelpCommon` |
| **`tunnel`**（`forward`） | 可选 2 级：`start`/`local`/`remote`/`dynamic`/`tun`/`help` | `StopAtDash` | `OptionalSubcommand`（父标志继承，修 `tunnel -p 2222 local ...`）+ 10 长别名 + `Target` `TrimSpace` 归一化 + 独立 `-h`（`EffectiveJSONForSpec` + `ResolveHelpCommon`） |
| **`mux`** | 2 级（12 词：`start`/`check`/`status`/`info`/`conninfo`/`channels`/`forward`/`cancel`/`exit`/`stop`/`proxy`/`daemon`） | `StopAtDash` | 11 长别名 + `-f`/`--daemon` 合一 + `EffectiveJSONForSpec` + `ResolveHelpCommon` |
| **`scp`** | 1 级 | `StopAtDash` | 10 长别名 + `--quiet`/`-q` 合一 + `-I`/`--ifile` 定为 `FlagValue` 并在绑定器报 `KeyCLISCPIFileForbidden` + `finalizeSCPArgs` 零触盘拦截空/空白源与目标（`R-M17`）+ `EffectiveJSONForSpec` + `ResolveHelpCommon` |
| **`sftp`** | 可选 2 级（17 动作词 + `help`：`ls`/`stat`/`cat`/`read`/`write`/`patch`/`mkdir`/`mv`/`rename`/`rm`/`rmdir`/`chmod`/`realpath`/`readlink`/`recover`/`get`/`put`/`help`） | `StopAtDash` | `OptionalSubcommand`（单次跃迁、`--` 后禁用、父标志继承）+ 10 长别名 + `--quiet`/`-q` 合一 + `finalizeSFTPArgs` 对 17 单步子命令统一 `TrimSpace` 校验目标并零触盘返 `ExitUsage`（保护 0 参 `recover`，`R-M17`）+ `EffectiveJSONForSpec` + `ResolveHelpCommon` |
| **`hosts`**（`host`/`inventory`） | 2 级：`list`（`ls`）、`get`（`show`）、`resolve`、`probe`、`validate-dag`、`check-secret-refs`、`quick-add`、`set-default-identity`、`add-host`（`create-host`）、`update-host`、`delete-host`、`add-identity`（`create-identity`）、`update-identity`、`delete-identity`、`add-node`（`create-node`）、`update-node`、`rename-node`、`delete-node`；<br>3 级：`profiles`（`profile`）→ `list`（`ls`）、`get`（`show`）、`add`（`create`）、`update`、`delete`（`rm`） | `StopAtDash` | 精确按叶注册（`probe` 布尔 `--privilege` vs `add-node` 带值 `--privilege`）；`resolve`/`probe` 补 8 长别名；`assetprof` 共享解析器显式透传调用方精确 `CommandSpec` 并同步包依赖注释（`R-N9`）；全叶切 `EffectiveJSONForSpec` + `ResolveHelpCommon` 消 `"hosts:probe"` 伪键 |
| **`creds`**（`cred`/`vault`） | 2 级（21 动作词：`status`/`init`/`unlock`/`lock`/`doctor`/`refs`/`delete`（`rm`）/`gc`/`enroll-key`/`enroll-password`/`set-node-privilege`/`rotate`/`inspect`/`rewrap`/`reencrypt`/`clone`/`restore`/`prune`/`enroll-totp`/`enroll-challenge`） | `StopAtDash` | 全叶迁入 `cliflag.Parse` + `EffectiveJSONForSpec` + `ResolveHelpCommon` + `--` 与独立 `-h` |
| **`config`** | 2 级：`formats`, `import` | `StopAtDash` | 全叶迁入 `cliflag.Parse` + `EffectiveJSONForSpec` + `ResolveHelpCommon` + `--` 与独立 `-h` |
| **`playbook`**（`play`） | 2 级：`validate`, `run` | `StopAtDash` | 补 8 SSH 长别名 + 独立 `PlaybookPrivilegeFlagDefs()`（6 项窄子集，`R-M4`）+ 显式 `playbookInputState{hasFile, filePath, useStdin}` 拒空/空白输入与重复位置参并支持 `--stdin=false` 可撤销覆盖（`R-M16`）+ `EffectiveJSONForSpec` + `ResolveHelpCommon` + `--` 与独立 `-h` |
| **`doctor`** | 1 级（含 `-y`/`--yes`） | `StopAtDash` | 迁入 `cliflag.Parse` + `EffectiveJSONForSpec` + `ResolveHelpCommon` + `--` 与独立 `-h` |
| **`audit`** | 2 级：`reconcile`, `list`, `tail`, `inspect` | `StopAtDash` | 全叶迁入 `cliflag.Parse` + `EffectiveJSONForSpec` + `ResolveHelpCommon` + `--` 与独立 `-h` |
| **`mcp`** | 可选 2 级：`serve` | `StopAtDash` | `OptionalSubcommand` + `EffectiveJSONForSpec` + `ResolveHelpCommon` + `--` 与独立 `-h` |
| **`tui`** | 1 级 | `StopAtDash` | 迁入 `cliflag.Parse` + `EffectiveJSONForSpec` + `ResolveHelpCommon` + `--` 与独立 `-h` |
| **`cmd/xops-migrate`** | 1 级：`plan`/`apply`/`playbook`/`version`/`help`（ADR-018 隔离） | 本地对齐 | 修 `main.go` 3 处缺陷 + 根级 `--` 两段组合式 `PreScan` 与 `withCommonLocale`/`failSubParseError` 收敛 5 命令语种和三态早退 JSON、`preScanInvalid` 记错（`R-M8`/`R-M15`）+ 空白值统一报 `KeyMigrateCLIMissingFlagValue` 与 `cmd_playbook` `hasInputFlag` 槽位隔离（`R-M16`）+ 位置参数延迟至 `!showHelp` 校验对齐后置 `-h` 短路（`R-N8`）+ `flags.go`/`cmd_playbook.go` 短簇/布尔文法/`--`/紧贴值对齐 |

> **多级父节点 `AllowCommon` 显式声明与全 16 命令早退/帮助统一铁律（`R-M10` / `R-N6` / `R-N7`）**：① 因 `PreScan*` 严格按 `index.longs` 门控识别 `--lang`/`--json`，`clispec` 中所有允许在子命令词之前书写通用前缀标志的父节点（`Root`/`hosts`/`hosts profiles`/`creds`/`config`/`playbook`/`audit`/`mux`/`sftp`/`tunnel`/`mcp` 等）均须显式设置 `AllowCommon: true`；② 全部 16 命令（含所有 2/3 级叶命令）的含 `*Runtime` 解析早退一律调用 `rt.EffectiveJSONForSpec(spec, args)`，帮助短路（含 `OptionalSubcommand` 的 `"help"`）一律在业务 `Occurrences` 回放之前调用 `clikit.ResolveHelpCommon(spec, args, base)`，多级入口 `PrepareSubcommand` 帮助分支同步经 `ResolveHelpCommon` 收口。

---

## 7. 国际化（`internal/i18n`）与既有行为变更清单（落实 `R-M5` / `R-M7` / `R-M14`）

### 7.1 新增 4 个 Root 错误键（精确 5 文件同步，全仓词条 `1,974 -> 1,978`）

1. [`internal/i18n/keys_cli_spec.go`](../../internal/i18n/keys_cli_spec.go)：声明 4 个 `const`；
2. [`internal/i18n/internal/rootcatalog/catalog_cli_spec.go`](../../internal/i18n/internal/rootcatalog/catalog_cli_spec.go)：同步登记 `lookupCLI` 与 `errorKeysCLI()`（**严禁将任何 `cli_help.yaml` 帮助文案登记入 `rootcatalog`**，守 `keys_bijection_test.go:59-63`）；
3. [`internal/i18n/locales/en/cli.yaml`](../../internal/i18n/locales/en/cli.yaml)（与 `lookupCLI` 逐字一致）；
4. [`internal/i18n/locales/zh/cli.yaml`](../../internal/i18n/locales/zh/cli.yaml)（占位符 100% 对称、剥离占位符后 ≥ 2 汉字）；
5. [`internal/i18n/keys_bijection_test.go`](../../internal/i18n/keys_bijection_test.go)（`allDeclaredRootKeys()` 补齐 4 常量）。

| 常量符号 | MessageID | 规范英文（`en/cli.yaml` & `catalog_cli_spec.go`） | 简体中文（`zh/cli.yaml`） |
| :--- | :--- | :--- | :--- |
| `KeyCLIShortHelpNoCluster` | `cli.err.short_help_no_cluster` | `-h cannot be combined with other short flags in {flag}` | `-h 不能与其他短标志混写于 {flag}` |
| `KeyCLIExecScriptArgsRequireDash` | `cli.err.exec.script_args_require_dash` | `script arguments with --shell must be passed after '--'` | `使用 --shell 传递脚本参数时必须置于 '--' 之后` |
| `KeyCLIExecPosTargetConflictSelector` | `cli.err.exec.pos_target_conflict_selector` | `positional target cannot be combined with --all/--nodes/--tags/--targets` | `位置目标参数不能与 --all/--nodes/--tags/--targets 同时使用` |
| `KeyCLIExecSymlinkPolicyRequiresFile` | `cli.err.exec.symlink_policy_requires_file` | `--symlink-policy can only be used with --shell <file>` | `--symlink-policy 仅可与 --shell <file> 本地脚本文件配合使用` |

> 注：`KeyCLIShortHelpNoCluster` 的未信入参 `{flag}` 强制使用 `i18n.BoundStr("flag", tok)`（`R-N2`）；帮助文案仅同步更新 `internal/i18n/locales/{en,zh}/cli_help.yaml` 并保留 [`internal/i18n/catalog_test.go:379-405`](../../internal/i18n/catalog_test.go#L379-L405) 全部锚点。

### 7.2 全部有意演进的既有测试与契约点（5 处全量登记）

1. **`ssh -hl --lang=zh`（[`internal/entry/cli/cli_i18n_r2_ext_test.go:90-107`](../../internal/entry/cli/cli_i18n_r2_ext_test.go#L90-L107)，`R-M14`）**：由旧短路 `ExitOK` 收紧为 `ExitUsage`（因 `PreScan` 遇簇内 `h` 中止不吞 `--lang=zh`，以中文输出 `-h` 禁混写错误）；同步补 `ssh -h --lang=zh` 与 `ssh node1 -h --lang=zh` 返回 `ExitOK` 零触盘中文帮助正向用例，且**随 Phase 2 `P2-T1` 同步更新**以保证 Phase 2 落库时 CLI 全 13 包可二分全绿；
2. **`ssh ... web --json`（[`internal/entry/cli/clikit/lang_scan_parity_ext_test.go:143`](../../internal/entry/cli/clikit/lang_scan_parity_ext_test.go#L143)）**：由 `wantJSON=false` 演进为 `wantJSON=true`（目标后、远端命令前属本地选项；补 `web echo --json` 保持 `false` 对照）；
3. **`ssh --remember --alias --json web --alias x --json`（[`internal/entry/cli/clikit/lang_scan_parity_ext_test.go:187`](../../internal/entry/cli/clikit/lang_scan_parity_ext_test.go#L187)，`R-M7`）**：同上，目标 `web` 后、远端命令前 `--alias x --json` 属本地选项，`wantJSON` 演进为 `true`（补 `web uname --alias x --json` 保持 `false` 对照）；
4. **`hosts --lang en list --lang zh --badflag`（[`internal/entry/cli/cli_i18n_r2_ext_test.go:349-363`](../../internal/entry/cli/cli_i18n_r2_ext_test.go#L349-L363)，`R-M7` / `R-M14`）**：旧 `assetfmt.ConsumeValueLongFlag` 对未知 `--badflag` 误报缺值（`KeyCLIMissingLongValue`），统一后纠正为 `KeyCLIUnknownLongFlag`（同步更新断言并另增 `--kind` 缺值测试，随 Phase 3 `P3-T2` 迁移 `hosts list` 翻转并由 `P3-T3` 在 Gate G3 前同步收口）；
5. **布尔长标志 `=t`/`=f` 收敛**：统一收敛至 `true/1/yes` 与 `false/0/no`（`cliflag` 与 `cmd/xops-migrate/flags.go` 一致）；`version`/`help` 对未知长标志返回 `KeyCLIUnknownLongFlag`（`version` 保留多余位置参数返 `KeyCLIVersionInvalidArg` 以保错误键不死）。

---

## 8. 安全不变量与对抗边界核查

1. **零误拦远端命令、零静默远端投毒、零触盘空白拦截与防绕过门禁（`R-B6` / `R-M13` / `R-M15`..`R-M17`）**：
   - 远端命令一旦开始或越过 `--`，`PreScan` 与 `Parse` 同步停止；远端命令起点前任何未知 `-...` token 恒 Fail-Closed 报 `ErrUsage`；存在 `--exclude-*` 而无包含选择器时严禁把 `--` 后首个远端命令词提升为主机目标（`R-B6`）；`exec` 以显式 `hasPosTarget bool` + `strings.TrimSpace` 隔离空串/空白目标，物理阻断 `xops exec "" -- cmd` 首词误提升与 `xops exec "" --nodes n1 cmd` 选择器互斥绕过（`R-M13`）；
   - **根级 `--` 防绕过（`R-M15`）**：根级 `--` 仅终止根命令自身选项与快捷开关，禁用 `--` 后 `-h`/`--help`/`-V`/`--version` 路由，并经两段组合式 `PreScan` 合流子命令区 `--json`/`--lang`（`app.go` 与 `cmd/xops-migrate` 同构落地），物理阻断 `xops -- tui --json` 绕过 `KeyCLIInteractiveNoJSON` 直接启动交互 TUI，以及 `xops-migrate --json -- plan --json=false --badflag` 等三态早退分裂；
   - **输入槽位与传输端点解析期零触盘空白拦截（`R-M16` / `R-M17`）**：`playbook`（`playbookInputState`）与 `xops-migrate playbook`（`hasInputFlag` + 空白值统一报 `KeyMigrateCLIMissingFlagValue`）物理杜绝空串/空白输入静默丢弃或误退回 `Stdin`；`sftp` 17 个单步子命令（保护 0 参 `recover`）与 `scp` 4 种模式在进入引擎初始化及 `ReadLocalInput` 前对空/空白目标与端点统一零触盘 Fail-Closed 返回 `ExitUsage`。
2. **`PlanKindScript` 独占远端标准输入、零双发与防未审计脚本代码注入（`R-B1` / `R-B8`）**：
   - 全仓从用例层 5 入口（`gate.WithAuthorized` 门控前，0 拨号/0 审计/0 审批）至 `core/ports`/TCK、全部 3 条传输适配器（`remotesess`/`nativemux`/`muxstream`）、`priv.Escalator` 与 `sim` 统一禁止将未审计/未签名的 `streams.Stdin` 或 `StdinPipe()` 拼接进 `PlanKindScript`（彻底删除 `io.MultiReader(scriptBody, userStdin)`），严防任意标准输入被远端解释器作为可执行脚本代码注入执行；
   - `muxstream` 服务端对脚本会话按需不建 `io.Pipe()`（传无类型 nil `inR`），对越权发送的非空 `SessMsgStdinData` 帧立即 fail-closed 关闭会话返回 `ports.ErrInvalidArgument`（0 死锁、0 `goleak`）；
   - `BatchExec` 修复 `batch_lease.go` 双发后，单机/批量/提权/Mux 四路严格投递一次 `StdinPayload()`；CLI `xops exec --shell <file>` 显式置 `Stdin: nil` 不转发宿主 `os.Stdin`。
3. **脚本参数零 Shell 注入、非法配置失败关闭与全链审计（`R-B2` / `R-M6` / `R-M12`）**：
   - `ScriptArgs` 逐项传入 `CommandPlanSpec.Argv`（绝不做 `strings.Join`），按目标外层方言（含自动从 `Node > Global` 重投影的 `csh`/`fish`，`R-M6`）安全引用；`sessplan` 与 `autoplan` 双端对非法零值 `Some(LaunchProfile{})` 入口 fail-closed 返回 `ErrInvalidRequest`（`R-M12`）；
   - 脚本文本与 `Argv` 同时经 [`core/internal/usecase/internal/cmdtexts`](../../core/internal/usecase/internal/cmdtexts/cmdtexts.go) 参与 `blocked_patterns` 扫描、审批摘要计算与 `audit.jsonl` 留痕；
   - `--symlink-policy` 默认 `SymlinkReject`，仅显式 `follow_operator_source` 且 `--shell <file>` 时放行只读源文件软链（受 `OperatorReadFS` 1 MiB 有界保护），MCP 物理隔离。
4. **跨层静态、规格一致性与 Fuzz 守护（`R-M9` / `R-M10` / `R-M11` / `R-M15` / `R-N9`）**：`clispec_test.go` 全树 `ValidateSpec` 校验 0 重复标志/短标、0 注册 `'h'`、保留名 `"help"` 仅允许规范 `FlagBool + NoValueEq` 声明、`OptionalSubcommand` 严禁嵌套子命令、0 父子冲突、0 无效零值枚举、顶层与多级子命令全闭合；`app_clispec_dispatch_ext_test.go` 校验 `App.dispatchCommand`（含 `"help"`/`"version"`）与 `clispec.Root()` AST/运行期双向闭合，`assetprof` 共享解析器显式透传调用方精确 `CommandSpec` 防 `add-*`/`update-*` 规格漂移（`R-N9`）；`PreScan*` 强制 `StopPolicy.IsValid()` 失败关闭与 `index.longs` 门控；`FuzzParseAndPreScan` 无条件校验双轨值等价 `res == best`、`Parse`/`PreScan` `Locale` 及边界一致性与 0 panic。
