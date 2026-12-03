# XOps v2 统一命令行解析架构与 `exec` 脚本参数执行设计规范（ADR-022）

> **关联架构文档**：[工程宪法（AGENTS.md）](../../AGENTS.md) · [XOps v2 全新架构定稿规范（RFC）](./v2-architecture-rfc.md) · [OpenSSH 兼容设计规范（ADR-019）](./v2-openssh-compat-design.md) · [全功能对等设计规范（ADR-020）](./v2-feature-parity-design.md) · [配置架构收敛设计规范（ADR-021）](./v2-config-convergence-design.md) · [本规范配套分阶段实施计划](./v2-cli-argparser-implementation-plan.md)  
> **核验基线**：`2165b785`（`refactor/v2-architecture`，原锁 `core/v1.5.0`，2026-12-03）→ 计划随核心缺陷根治发版 **`core/v1.5.1`**  
> **文档状态**：**v1.1（已完成双路独立源码对抗评审校准 `R-B1..R-B7` / `R-M1..R-M8` / `R-N1..R-N5`，待确认后进入 Phase 0 实施）**

> [!IMPORTANT]
> **架构宪法与零退让边界**
> 本规范执行**CLI 解析层架构级统一重构**、**`xops exec` 本地脚本位置参数闭环**及双路评审检出的 **2 项 `core/` 脚本执行链根治修复**（`R-B1` 批量脚本双发 + `R-M6` 非 POSIX 外层方言继承），严格恪守既有工程宪法：
> 1. **0 新增三方依赖**：不引入 `cobra`/`pflag` 或任何新外部库，在 `internal/entry/cli` 下构建纯 Go 声明式命令/标志元数据解析引擎（`cliflag` + `clispec`）；
> 2. **0 `CommandPlan` 摘要与序列化契约破坏**：`xops exec --shell <file|-> -- <args...>` 100% 复用 `core/domain/execution` 既有 `PlanKindScript` + `Argv` 契约（POSIX `<interp> [-l] -s -- <args>`、Fish `source - <args>`、PowerShell `& { ... } <args>` + stdin 投递）；`core/` 仅做两处无破坏生产缺陷修复（`R-B1`/`R-M6`），完工后发 `core/v1.5.1` Tag 并过 `--gowork-off` 全量验收；
> 3. **0 `xopsvet` 护栏放宽**：新建包 `internal/entry/cli/cliflag` 与 `internal/entry/cli/clispec` 按 [`tools/xopsvet/internal/vetutil/pkgclass.go:140`](../../tools/xopsvet/internal/vetutil/pkgclass.go#L140) 原生归属 `LayerEntry`，全包 0 `init()`、0 可变包级 `var`（Schema 全部采用纯函数返回）、0 `//nolint:`、0 `os`/`filepath` 导入、单包 prod `<= 3,000 LOC`、逻辑单文件 `<= 500 LOC`（`*_spec.go <= 800 LOC`）、`gocognit <= 15`；
> 4. **严守 ADR-018 / ADR-021 既有安全红线**：永久不恢复运行期 `-F`/`--ssh-config`、`-I`/`--ifile`、`--host` 与明文凭据参数；`cmd/xops-migrate` 保持 ADR-018 编译期隔离（不导入 `internal/entry/**`），在自身解析层同步对齐词法行为并修复 3 处现存耦合缺陷（`R-M8`）。

---

## 1. 问题诊断与已锁定用户决策

### 1.1 现状问题实证（基线 `2165b785`）

经全量盘点 `internal/entry/cli/**`、`cmd/xops-migrate` 与 `core/internal/usecase/{session,automation}`，当前体系存在 6 类结构性缺陷：

1. **解析逻辑高度碎片化且语义漂移**：
   - 仅有底层字符游标 [`clikit/internal/optkit/flags.go:FlagCursor`](../../internal/entry/cli/clikit/internal/optkit/flags.go#L13) 与 `CommonFlags`，16 个顶层命令及数十个二级/三级子命令各自手写 `for cur.HasNext()` 解析循环（共 25+ 处分散循环）；
   - **`--` 选项终止符支持残缺**：`ssh`/`exec`/`tunnel`/`mux`/`scp`/`sftp`/`hosts resolve` 处理了 `--`，但 [`assetfmt.ParseLongFlags`](../../internal/entry/cli/cmdasset/internal/assetfmt/parse.go#L41)、[`cmdops/playbook_parse.go`](../../internal/entry/cli/cmdops/playbook_parse.go#L64)、[`cmdops/doctor.go`](../../internal/entry/cli/cmdops/doctor.go#L249)、[`cmdops/audit.go`](../../internal/entry/cli/cmdops/audit.go#L38)、[`cmdops/mcp_parse.go`](../../internal/entry/cli/cmdops/mcp_parse.go#L27)、[`cmdops/subentry.go`](../../internal/entry/cli/cmdops/subentry.go#L55) 均未统一处理 `--`；
   - **`-h` 在短选项簇内行为分裂**：`ssh`/`exec`/`scp`/`hosts probe` 允许 `-hl`/`-vh` 静默短路帮助，而 `tunnel`/`sftp`/`playbook`/`hosts resolve` 在 `-h` 后跟其他字符时拒绝（且对 `-vh` 仍未拦截）；
   - **`tunnel` 可选二级子命令漏跳 SSH 前置选项**：[`sshfmt/tunnel_parse.go:28`](../../internal/entry/cli/cmdssh/internal/sshfmt/tunnel_parse.go#L28) 仅检查 `args[0]`，导致 `xops tunnel -p 2222 local web 8080:127.0.0.1:80` 解析失败。
2. **`ssh` / `exec` 不支持目标主机之后书写本地选项**：
   - [`sshfmt/ssh_parse.go:118`](../../internal/entry/cli/cmdssh/internal/sshfmt/ssh_parse.go#L118) 与 [`sshfmt/exec_parse.go:80`](../../internal/entry/cli/cmdssh/internal/sshfmt/exec_parse.go#L80) 遇到**第一个**非 `-` 位置参数（即目标主机 `node1`）就无条件 `break` 停止标志解析；
   - 导致 `xops ssh node1 -vvv`、`xops ssh node1 -p 2222`、`xops ssh node1 -G --json`、`xops exec node1 -vvv uname -a`、`xops exec node1 --shell deploy.sh` 全部将本地标志误当作远端命令执行。
3. **预扫描器与正式解析器双份维护，天然易漂移**：
   - [`clikit/lang_scan_spec.go`](../../internal/entry/cli/clikit/lang_scan_spec.go) 手工镜像维护所有子命令的带值短/长标志清单（201 LOC），且 [`clikit/lang_scan.go:149`](../../internal/entry/cli/clikit/lang_scan.go#L149) `scanSSHOrExecPre` 遇首个位置参数即止，导致 `xops ssh node1 --json`、`xops ssh node1 --lang zh -vvv` 预扫描失效；
   - [`clikit/lang_scan.go:219`](../../internal/entry/cli/clikit/lang_scan.go#L219) 接受 `--json=t/f`，而 [`optkit/flags.go:93`](../../internal/entry/cli/clikit/internal/optkit/flags.go#L93) 仅接受 `true/1/yes/false/0/no`。
4. **OpenSSH 常用短选项缺乏可读长别名**：远程命令仅接受 `-p`/`-l`/`-i`/`-J`/`-o`/`-c`/`-4`/`-6`/`-v`/`-q`/`-S` 短选项，缺乏统一可读长别名。
5. **`xops exec --shell <file|->` 缺失脚本位置参数与符号链接策略入口**：
   - [`sshfmt/exec_parse_priv.go:79`](../../internal/entry/cli/cmdssh/internal/sshfmt/exec_parse_priv.go#L79) 禁止 `--shell` 附带任何参数，且 [`cmdssh/exec_script.go:85`](../../internal/entry/cli/cmdssh/exec_script.go#L85) 硬编码 `SymlinkReject` 未暴露 `--symlink-policy`。
6. **核心脚本批量执行与非 POSIX 外层方言潜伏缺陷（双路对抗评审实证检出）**：
   - **批量脚本双发（`R-B1`）**：[`core/internal/usecase/automation/batch_lease.go:57-61`](../../core/internal/usecase/automation/batch_lease.go#L57-L61) 对 `PlanKindScript` 预先将 `cmd.StdinPayload()` 填入 `streams.Stdin`，随后真实传输层（[`remotesess/io.go:40-49`](../../core/internal/sshnet/dial/remotesess/io.go#L40-L49)、[`nativemux/client_session_unix.go:200-209`](../../core/internal/sshnet/mux/nativemux/client_session_unix.go#L200-L209)、[`muxstream/session_server.go:113-126`](../../core/internal/sshnet/mux/muxstream/session_server.go#L113-L126)）再次前置拼接 `cmd.StdinPayload()`，导致真实 `sshd` 批量执行脚本正文被运行**两遍**；
   - **脚本外层方言继承断裂（`R-M6`）**：[`cmdssh/exec_script.go:121`](../../internal/entry/cli/cmdssh/exec_script.go#L121) 遇 `--dialect`-only 会覆盖丢弃 `#!` shebang 且将 shebang 误标为显式 `ExecutionOverride`；[`sessplan/command_policy.go:84-86`](../../core/internal/usecase/session/internal/sessplan/command_policy.go#L84-L86) 与 [`autoplan/plan.go:332`](../../core/internal/usecase/automation/internal/autoplan/plan.go#L332) 永远不会为 `PlanKindScript` 按 `Node.Execution` / `Global` 重投影外层方言（导致对 `csh`/`fish` 登录壳节点执行 POSIX 脚本带参时发生 `!` 历史展开或引号崩坏）。

### 1.2 已锁定用户决策清单（3 轮 grill-me + 对抗评审确认）

| 编号 | 决策议题 | 锁定结论 |
| :---: | :--- | :--- |
| **D1** | **`ssh` / `exec` 目标后标志定界** | 目标主机之后继续解析已知本地标志，直至遇到首个远端命令词或 `--` 才停止；远端命令起点之前的未知 `-` 标志 **fail-closed 报 `ErrUsage`**；远端命令一旦开始或越过 `--`，后续全部 token 原样透传。 |
| **D2** | **`exec --shell` 脚本参数与目标互斥** | `--shell <file\|->` 模式下脚本参数**强制经 `--` 分隔**（无 `--` 的多余位置参数报明确用法错）；无 `--shell` 时 `--` 后仍视为远端命令（保护 `cat data \| xops exec node1 -- grep -v x`），且显式 `--` 后为空必报缺命令错；位置目标与包含型批量选择器（`--all`/`--nodes`/`--tags`/`--target(s)`）**严格互斥**；管道 stdin 脚本传参须显式写 `--shell - -- <args...>`。 |
| **D3** | **脚本远端执行、`$1..$N` 与核心根治** | 统一复用 `core/domain/execution` 既有 `PlanKindScript` + `Argv` 的 stdin 投递契约（POSIX `<interp> [-l] -s -- <args>`、Fish `source - <args>`、PowerShell `& { ... } <args>`，最大 1 MiB、零 `ARG_MAX` 风险、零改 `CommandPlan` 摘要）；一并根治 `R-B1`（`BatchExec` 脚本双发）与 `R-M6`（脚本外层方言自动继承 `Node > Global`）并发版 `core/v1.5.1`。 |
| **D4** | **统一架构载体与覆盖范围** | 纯 Go 0 新增三方依赖，在 `internal/entry/cli` 建声明式 `cliflag` + `clispec` 单一事实源，同时驱动 `ScanPreFlags` 与全部 16 个 `xops` 命令（彻底删除 `lang_scan_spec.go`）；`cmd/xops-migrate` 保持 ADR-018 编译期隔离并在自身解析层对齐语义。 |
| **D5** | **OpenSSH 长选项别名粒度** | 远程命令统一补齐通用 SSH/诊断/控制套接字长别名：`--port`（`-p`/`-P`）、`--user`（`-l`，避开既有 `--login`）、`--identity`/`--identity-file`（`-i`）、`--jump`/`--proxy-jump`（`-J`）、`--option`（`-o`）、`--cipher`（`-c`）、`--ipv4`（`-4`）、`--ipv6`（`-6`）、`--verbose`（`-v`）、`--quiet`（`-q`）、`--control-path`/`--socket`（`-S`）；其余专有控制开关维持原生 OpenSSH 短选项。 |
| **D6** | **`-h` 规则与 `exec --symlink-policy`** | `-h` 仅在非远端命令区生效（含 `xops ssh node1 -h` 显示本地帮助，`xops ssh node1 ls -h` 透传远端），且**严禁与其他短标志混写**（`-vh`/`-hl`/`-hh` 报用法错；带值短标志的紧贴值如 `-lh` 除外）；`exec` 补齐 `--symlink-policy <reject\|follow_operator_source>`（默认 `reject`，严格对齐 `pathalg.ParseSymlinkPolicy` 与全仓 4 命令，仅 `--shell <file>` 本地文件生效），保持 `CLI > #! shebang > sh` 解释器推导优先级。 |

---

## 2. 双路源码对抗评审校准记录（v1.1）

设计定稿前经两路独立源码对抗评审（架构边界/`xopsvet`/状态机视角 + 全量 16 命令契约/`exec` 核心执行链/全测试扫描视角），检出并闭环 **`7` 项 `[Blocker]`（`R-B1..R-B7`）**、**`8` 项 `[Major]`（`R-M1..R-M8`）** 与 **`5` 项 `[Minor]`（`R-N1..R-N5`）**：

| 编号 | 级别 | 源码实证隐患 | 最终定稿裁决 |
| :---: | :---: | :--- | :--- |
| **`R-B1`** | `Blocker` | `core/internal/usecase/automation/batch_lease.go:57-61` 为 `PlanKindScript` 填 `streams.Stdin`，而 `remotesess/io.go:40-49`、`nativemux/client_session_unix.go:200-209`、`muxstream/session_server.go:113-126` 再次前置拼接 `cmd.StdinPayload()`，致真实 `sshd` 批量脚本执行两遍；`automation_ext_test.go:163-175` 与 `sim/memtree/remote_session.go:82-110` 漏读 `StdinPayload`。 | 新增 **Phase 0 前置核心修复**：`batch_lease.go` 传 `Stdin: nil` 对齐 `session_exec.go`/`batch_priv.go`，修正 `automation_ext_test.go` 与 `memtree/remote_session.go`，P4-T1 用真实 `sshd` 实测批量 `--shell -- args` 仅执行一次，发版 `core/v1.5.1` 过 `--gowork-off`。 |
| **`R-B2`** | `Blocker` | 初稿写 `--symlink-policy <reject\|follow>`，与 `core/domain/pathalg/symlink.go:40-51`（仅认 `reject\|contained_relative\|follow_operator_source`）及全仓 4 命令（`config import`/`playbook`/`scp`/`sftp`）冲突。 | 统一规范值为 **`reject\|follow_operator_source`**（调 `pathalg.ParseSymlinkPolicy` 并对 `SymlinkContainedRelative` 显式报 `KeyCLIInvalidFlagValueEnum`）。 |
| **`R-B3`** | `Blocker` | `tools/xopsvet/analyzers/failclosed/error_swallow.go:53-68` 禁止裸 `bool` 函数（`HasJSONFlag*`）调返回 `(PreScanResult, error)` 的函数并丢错。 | `cliflag` 拆分双接口：`PreScan`/`PreScanCommand`（返 `(PreScanResult, error)`）与 `PreScanBestEffort`/`PreScanCommandBestEffort`（纯值无 `error`，专供 `HasJSONFlag*`/`effectiveJSONForCommand`/`applySubcommandPrefix`）。 |
| **`R-B4`** | `Blocker` | `hosts_probe.go:28` 传伪键 `"hosts:probe"`，且 40+ 处叶命令报错早退传「父名 + 已剥离 2/3 级动作词的 `args`」；分层 `clispec` 后父节点无叶标志，会将 `--desc --json` 误判为 `JSON=true`。 | 新增 `clikit.HasJSONFlagForSpec(spec cliflag.CommandSpec, args []string) bool`，所有叶命令报错早退传精确叶 `CommandSpec`；保留 `HasJSONFlagForCommand` 兼容顶层与测试（支持 `":"` 路径查找）。 |
| **`R-B5`** | `Blocker` | `RootPrefix()` 启 `ShowHelp` 短路会打坏 `xops --help ssh`、`--help --lang zh`、`-V --lang zh`、`ssh -hl --lang=zh`；`StopAtFirstPositional` 未定义剩余切片归属；`help` 短路 `-h` 会打坏 `xops help ssh -h`；未知根前缀影响 `clikit_ext_test.go:122`。 | ① `PreScan` 永不在 `-h`/`--help`/`-V`/`--version` 短路退出（根级路由入 `help`/`version`，子命令仅中止当前簇/token 继续扫至边界）；② `StopAtFirstPositional` 剩余切片（含触发词）恒入 `Parsed.PassThrough`；③ `RootPrefix` 不吞 `-h`/`--help`/`-V`/`--version` 与未知根前缀（保 `app.go:250` 与 `clikit_ext_test.go:122,362`）；④ `help` 跳过 `-h`/`--help` 保留主题。 |
| **`R-B6`** | `Blocker` | `StopExecAware` 单布尔 `hasInc` + 扫描期粘滞冲突在 `--all --all=false web cmd`、`--nodes n1 --all --all=false cmd`、`web --all --all=false cmd` 下出错；且 `--exclude-nodes web1 -- uname -a` 提升 `AfterDash[0]` 为 `posTarget` 会向主机 `"uname"` 拨号并破坏 `unified_exec_ext_test.go:38`。 | ① 拆状态 `hasAll bool` + `hasOtherInc bool`（`hasInc := hasAll \|\| hasOtherInc`）；② 取消扫描期粘滞冲突，由 `finalizeExecArgs` 按最终生效状态判互斥；③ 仅当 `!hasShell && !hasInc && !hasExclude && posTarget == ""` 时允许 `-- -weird-host cmd` 提升首词，有 `--exclude-*` 或 `--shell` 时报 `KeyCLIExecMissingTarget`。 |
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

---

## 3. 目标架构与无环包拓扑

### 3.1 包体量约束与解耦设计

基线 `2165b785` 实测关键 CLI 包 prod LOC 如下：
- `internal/entry/cli/clikit`：**2,628 LOC**（余量 372 LOC）
- `internal/entry/cli/cmdasset`：**2,891 LOC**（余量 109 LOC）、`cmdasset/internal/assetfmt`：**2,894 LOC**（余量 106 LOC）
- `internal/entry/cli/cmdtransfer`：**2,850 LOC**（余量 150 LOC）

为避免触碰 3,000 LOC 红线并彻底打破 `clikit` 与 `cmd*` 之间的循环依赖，引入两个无环纯内存叶包（原生归属 `LayerEntry`，0 改动 `tools/xopsvet`）：

```mermaid
flowchart TD
    CORE["core/v1.5.1 (R-B1 batch_lease 修复 + R-M6 脚本外层方言继承)"]
    CLIFLAG["internal/entry/cli/cliflag\n(6小文件: 声明式词法/解析/预扫描内核 + 标志组 + ErrUsage)"]
    CLISPEC["internal/entry/cli/clispec\n(全量 16 顶层命令与 2/3 级子命令静态 CommandSpec 单一事实源)"]
    OPTKIT["internal/entry/cli/clikit/internal/optkit\n(复用 cliflag.ErrUsage + SSHOpts/Privilege/Profile/绑定器)"]
    CLIKIT["internal/entry/cli/clikit\n(Runtime + ScanPreFlags/HasJSONFlagForSpec 委托 cliflag)"]
    CMDS["cmdssh / cmdtransfer / cmdasset / cmdops\n(调用 cliflag.Parse(clispec.Xxx(), args) + 单趟有序绑定)"]
    APP["internal/entry/cli\n(App.Run 根分发 + help / version)"]
    MIG["cmd/xops-migrate (ADR-018 物理隔离)\n(main.go + flags.go + cmd_playbook.go 同步对齐)"]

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
4. **`lang_scan_spec.go` 物理删除**：`clikit.ScanPreFlags` / `HasJSONFlag` / `HasJSONFlagForCommand` / `HasJSONFlagForSpec` 全部委托 `cliflag.PreScan*` / `PreScan*BestEffort`。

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
	// StopExecAware 适用于 `exec`：通过独立的 hasAll / hasOtherInc / hasExclude / hasShell 状态协同判定
	// 目标槽位、远端命令起点、`--` 脚本参数边界与冲突（R-B6）。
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

### 4.2 词法结果与双轨 `PreScan` API（落实 `R-B3` / `R-B5`）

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

// PreScan / PreScanCommand 校验 `--lang` 合法性并返回准确 JSON 状态（供 ScanPreFlags / ScanLangFlag）。
func PreScan(root CommandSpec, args []string) (PreScanResult, error)
func PreScanCommand(spec CommandSpec, args []string) (PreScanResult, error)

// PreScanBestEffort / PreScanCommandBestEffort 为纯值无 error 尽力预扫描（严格满足 xopsvet/failclosed，R-B3），
// 专供 clikit.HasJSONFlag / HasJSONFlagForCommand / HasJSONFlagForSpec / effectiveJSONForCommand 调用。
func PreScanBestEffort(root CommandSpec, args []string) PreScanResult
func PreScanCommandBestEffort(spec CommandSpec, args []string) PreScanResult
```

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
3. **`OptionalSubcommand` 四条铁律（落实 `R-M1`）**：
   - **单次跃迁禁重入**：遇 `--` 前的首个位置词命中 `Subcommands`（含其别名）时，记录规范 `Subcommand` 并**单次跃迁**至子命令视图，后续位置词绝不再次触发子命令匹配（保证 `xops sftp ls ls /etc` 中第 2 个 `ls` 作为主机名）；
   - **`--` 后永不触发**：如 `xops sftp -- ls`、`xops sftp -- help` 将 `ls`/`help` 视为目标主机名；
   - **父级标志继承**：命中可选子命令后，后续标志解析同时可见「父级 `Flags` ∪ 子命令 `Flags`」，由 `ValidateSpec` 静态强制父子 0 名称/短字符冲突；
   - **内置 `help` 子词与空参帮助**：`sftp` 与 `tunnel` 的 `Subcommands` 显式纳入 `help` 动作词（保 `xops sftp -P 2222 help` 输出帮助）；无位置参数且未命中子命令（如 `xops sftp --lang zh`、`xops tunnel --lang zh`）由业务入口判空打印帮助并返回 `ExitOK`。
4. **`PreScan` 精确同步规则（落实 `R-B5` / `R-M1` / `R-M2`）**：
   - **永不在 `-h`/`--help`/`-V`/`--version` 短路退出**：根级将 `-h`/`--help` 路由进 `help`、`--version`/`-V` 路由进 `version` 继续扫后置 `--lang`/`--json`；子命令内遇 `-h`/`--help` 仅结束当前短簇/当前 token，继续扫描同边界内后续 `--lang`/`--json`；
   - **短选项簇 4 步表（`R-M2`）**：已知带值短标（余串为紧贴值返回 0，簇尾跳下参返回 1）→ `'h'` 立即中止本簇返回 0 → 已知布尔/计数短标继续 → **未知短字符立即中止本簇返回 0**（杜绝 `-zp --json`、`-vzl --lang=zh` 误吞）；
   - **未知子命令回退（`R-M1`）**：在根级或非 `OptionalSubcommand` 的多级命令中遇到未知命令词时，不提前中止，回退至通用 `--lang`/`--json` 扫描至 `--`（保 `xops unknown --lang zh --json` 契约）；
   - **多级子命令与 `HasJSONFlagForSpec`（`R-B4`）**：`PreScan` 自动沿 `Subcommands` 树递归下钻（含 3 级 `hosts -> profiles -> add`）；已剥离子命令词的叶命令错误早退一律调 `clikit.HasJSONFlagForSpec(leafSpec, args)`，彻底消灭伪键 `"hosts:probe"` 与剥离/未剥离混用。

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

### 5.2 `xops exec`（`StopExecAware`）校准后状态机与定型规则（落实 `R-B2` / `R-B6`）

```mermaid
stateDiagram-v2
    [*] --> Scanning: hasAll=false, hasOtherInc=false, hasExclude=false, hasShell=false, posTarget=""
    Scanning --> Scanning: 合法标志 (按 Role 更新 hasAll=BoolVal / hasOtherInc=true / hasExclude=true / hasShell=true; 不设粘滞冲突)
    Scanning --> HelpShortCircuit: 独立 -h 或 --help
    Scanning --> ErrorFailClosed: 未知标志 / -h 混写 / 缺值
    Scanning --> Scanning: 位置词 tok 且 !(hasAll||hasOtherInc) && posTarget=="" -> posTarget=tok
    Scanning --> ErrorScriptNeedsDash: 位置词 tok 且 (hasAll||hasOtherInc||posTarget!="") && hasShell
    Scanning --> PassThroughCmd: 位置词 tok 且 (hasAll||hasOtherInc||posTarget!="") && !hasShell -> PassThrough=rest
    Scanning --> DashTerminated: 遇到 "--" -> HasDash=true, AfterDash=rest
    DashTerminated --> Finalize
    PassThroughCmd --> Finalize
    Scanning --> Finalize: EOF
```

**`finalizeExecArgs` 确定性校验（按精确顺序，严格 Fail-Closed）**：

1. **帮助短路优先**：`ShowHelp == true` 立即返回帮助；
2. **位置目标与包含型选择器互斥（`R-B6`）**：在 `ExecArgs` 内将位置目标 `posTarget` 与显式 `--target`/`--targets`（`explicitTargets`）分离保存；若 `posTarget != ""` 且最终生效状态 `(out.AllNodes || len(out.Nodes)>0 || len(out.Tags)>0 || len(explicitTargets)>0)` 为真 → 返回 `ErrUsage`（`KeyCLIExecPosTargetConflictSelector`）；校验通过后再将 `posTarget` 并入 `out.Targets`；
3. **非空目标与 `--` 后首词规则（`R-B6`）**：
   - 若 `!HasShell && HasDash && !hasFinalInc && !hasExclude && posTarget == ""`：若 `len(AfterDash) == 0` 报 `KeyCLIExecMissingTarget`；否则允许 `xops exec -- -weird-host uname -a`（取 `posTarget = AfterDash[0]`、`CommandArgs = AfterDash[1:]`）；
   - 其余情形（含存在 `--exclude-nodes`/`--exclude-tags` 而无包含目标，或处于 `--shell` 模式）只要 `!hasFinalInc && posTarget == ""` → **一律报 `KeyCLIExecMissingTarget`**（杜绝 `xops exec --exclude-nodes web1 -- uname -a` 将 `uname` 误拨号为主机，保护 `unified_exec_ext_test.go:38`）；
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

### 5.3 核心脚本执行链根治设计（`core/v1.5.1`，`R-B1` + `R-M6`）

#### (1) `R-B1`：`BatchExec` / Playbook `script` 消除双发脚本正文
- **改动**：[`core/internal/usecase/automation/batch_lease.go:57-61`](../../core/internal/usecase/automation/batch_lease.go#L57-L61) 删除 `if payload, hasStdin := cmd.StdinPayload(); hasStdin { stdin = strings.NewReader(payload) }`，在 `sess.Start(ctx, cmd, ports.ExecStreams{Stdin: nil, ...})` 中严格传 `Stdin: nil`，使 `ports.RemoteSession.Start` 对 `PlanKindScript` 唯一负责通过 `cmd.StdinPayload()` 投递一次脚本文本（与单机 [`cmdssh/exec.go:60-62`](../../internal/entry/cli/cmdssh/exec.go#L60-L62)、批量提权 [`batch_priv.go:207-212`](../../core/internal/usecase/automation/batch_priv.go#L207-L212) 及全部 3 种传输层实现 100% 契约统一）；
- **仿真与测试桩对齐**：同步更新 [`core/internal/usecase/automation/automation_ext_test.go:163-175`](../../core/internal/usecase/automation/automation_ext_test.go#L163-L175)（`scriptedSession.Start`）与 [`core/internal/sim/memtree/remote_session.go:82-110`](../../core/internal/sim/memtree/remote_session.go#L82-L110)，对 `PlanKindScript` 从 `cmd.StdinPayload()` 消费一次并校验 `streams.Stdin == nil`（防止未来回归双发）。

#### (2) `R-M6`：单机/批量 `PlanKindScript` 自动继承 `Node > Global` 外层方言（0 改 `CommandPlan` 摘要）
- **Core 单机路径（[`core/internal/usecase/session/internal/sessplan/command_policy.go:69-88`](../../core/internal/usecase/session/internal/sessplan/command_policy.go#L69-L88)）**：
  - `ResolveEffectiveCommand(cmd, override, node, global)` 在 `override.IsNone() && cmd.Kind() == execution.PlanKindScript` 时：
    - `resolved` 已由 `ResolveLaunchProfile(Node, Global)` 校验并求解；
    - 若 `d := resolved.Dialect(); d.IsValid() && d != execution.DialectUnknown && d != cmd.Profile().Dialect()`，调用 **`cmd.WithOuterDialect(d)`**（保留脚本解释器、`LoginMode`、`Command`、`Argv`、`WorkDir`、`Env`、超时与输出上限，按目标外层方言重新安全转义，不兼容组合如 `bash` 脚本落于 `cmd.exe` 节点时 fail-closed 返回 `ErrUnsupportedExecutionCombination`）；
    - 否则保持 `cmd` 不变。
- **Core 批量路径（[`core/internal/usecase/automation/internal/autoplan/plan.go:316-339`](../../core/internal/usecase/automation/internal/autoplan/plan.go#L316-L339)）**：
  - `effectiveBatchScriptMode(base, overrideProf, nodeProf, globalProf)` 替换第 332 行不可达死分支 `base.Profile().Dialect() == DialectUnknown`：
    - 当 `overrideProf.IsNone()` 时，求解 `eff := ResolvePlaybookProfile(none, none, none, nodeProf, globalProf)`；若 `d := eff.Dialect(); d.IsValid() && d != execution.DialectUnknown && d != base.Profile().Dialect()`，调用 **`base.WithOuterDialect(d)`**；否则返回 `base`。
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

### 6.2 全部 16 顶层命令（含完整别名）与 `cmd/xops-migrate` 清单（落实 `R-M1` / `R-M4` / `R-M8`）

| 顶层命令（含别名） | 子命令与别名（源码全量核验） | `StopPolicy` | 关键改造要点 |
| :--- | :--- | :--- | :--- |
| **根级前缀**（`app.go`） | `RootPrefix()`（`DisableHelpShort: true, StopOnUnknownFlag: true`） | `StopAtFirstPositional` | 剩余切片入 `PassThrough`；`-h`/`--help`/`-V`/`--version` 与未知根前缀保持 `app.go` 原路由，`PreScan` 永不短路 |
| **`help`**, **`version`** | 1 级（`help` 设 `DisableHelpShort: true`） | `StopAtDash` | `help` 跳过 `-h`/`--help` 保留主题（保 `xops help ssh -h`）；`version` 仅允 `--json`/`--lang`/`--help`/`-h` |
| **`ssh`** | 1 级 | `StopAfterTargetBeforeCommand` | 目标后本地标志 + 11 长别名 + `SSHCommandArgs.Common`（`R-M3`）+ 单趟回放 + 独立 `-h` |
| **`exec`** | 1 级 | `StopExecAware` | 目标后标志 + 11 长别名 + `--shell <file\|-> -- <args...>` + `--symlink-policy <reject\|follow_operator_source>` + `R-B6` 互斥/防误提升 |
| **`tunnel`**（`forward`） | 可选 2 级：`start`/`local`/`remote`/`dynamic`/`tun`/`help` | `StopAtDash` | `OptionalSubcommand`（父标志继承，修 `tunnel -p 2222 local ...`）+ 10 长别名 + 独立 `-h` |
| **`mux`** | 2 级（12 词：`start`/`check`/`status`/`info`/`conninfo`/`channels`/`forward`/`cancel`/`exit`/`stop`/`proxy`/`daemon`） | `StopAtDash` | 11 长别名 + `-f`/`--daemon` 合一 + `HasJSONFlagForSpec` |
| **`scp`** | 1 级 | `StopAtDash` | 10 长别名 + `--quiet`/`-q` 合一 + `-I`/`--ifile` 定为 `FlagValue` 并在绑定器报 `KeyCLISCPIFileForbidden` |
| **`sftp`** | 可选 2 级（17 动作词 + `help`：`ls`/`stat`/`cat`/`read`/`write`/`patch`/`mkdir`/`mv`/`rename`/`rm`/`rmdir`/`chmod`/`realpath`/`readlink`/`recover`/`get`/`put`/`help`） | `StopAtDash` | `OptionalSubcommand`（单次跃迁、`--` 后禁用、父标志继承）+ 10 长别名 + `--quiet`/`-q` 合一 |
| **`hosts`**（`host`/`inventory`） | 2 级：`list`（`ls`）、`get`（`show`）、`resolve`、`probe`、`validate-dag`、`check-secret-refs`、`quick-add`、`set-default-identity`、`add-host`（`create-host`）、`update-host`、`delete-host`、`add-identity`（`create-identity`）、`update-identity`、`delete-identity`、`add-node`（`create-node`）、`update-node`、`rename-node`、`delete-node`；<br>3 级：`profiles`（`profile`）→ `list`（`ls`）、`get`（`show`）、`add`（`create`）、`update`、`delete`（`rm`） | `StopAtDash` | 精确按叶注册（`probe` 布尔 `--privilege` vs `add-node` 带值 `--privilege`）；`resolve`/`probe` 补 8 长别名；全叶切 `HasJSONFlagForSpec` 消 `"hosts:probe"` 伪键 |
| **`creds`**（`cred`/`vault`） | 2 级（21 动作词：`status`/`init`/`unlock`/`lock`/`doctor`/`refs`/`delete`（`rm`）/`gc`/`enroll-key`/`enroll-password`/`set-node-privilege`/`rotate`/`inspect`/`rewrap`/`reencrypt`/`clone`/`restore`/`prune`/`enroll-totp`/`enroll-challenge`） | `StopAtDash` | 全叶迁入 `cliflag.Parse` + `HasJSONFlagForSpec` + `--` 与独立 `-h` |
| **`config`** | 2 级：`formats`, `import` | `StopAtDash` | 全叶迁入 `cliflag.Parse` + `HasJSONFlagForSpec` + `--` 与独立 `-h` |
| **`playbook`**（`play`） | 2 级：`validate`, `run` | `StopAtDash` | 补 8 SSH 长别名 + 独立 `PlaybookPrivilegeFlagDefs()`（6 项窄子集，`R-M4`）+ `--` 与独立 `-h` |
| **`doctor`** | 1 级（含 `-y`/`--yes`） | `StopAtDash` | 迁入 `cliflag.Parse` + `--` 与独立 `-h` |
| **`audit`** | 2 级：`reconcile`, `list`, `tail`, `inspect` | `StopAtDash` | 全叶迁入 `cliflag.Parse` + `HasJSONFlagForSpec` + `--` 与独立 `-h` |
| **`mcp`** | 可选 2 级：`serve` | `StopAtDash` | `OptionalSubcommand` + `--` 与独立 `-h` |
| **`tui`** | 1 级 | `StopAtDash` | 迁入 `cliflag.Parse` + `--` 与独立 `-h` |
| **`cmd/xops-migrate`** | 1 级：`plan`/`apply`/`playbook`/`version`/`help`（ADR-018 隔离） | 本地对齐 | 修 `main.go` 3 处缺陷（`gFlags.jsonOut` 覆写、`-V --badflag` 丢 `rest`、`runHelp` 标志解析）+ `flags.go` `scanPreFlags` 短簇/布尔文法收敛/`--`/独立 `-h` + `cmd_playbook.go` `-i<path>`/`-o<path>` 紧贴值（`R-M8`） |

---

## 7. 国际化（`internal/i18n`）与既有行为变更清单（落实 `R-M5` / `R-M7`）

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

1. **`ssh -hl --lang=zh`（[`internal/entry/cli/cli_i18n_r2_ext_test.go:101`](../../internal/entry/cli/cli_i18n_r2_ext_test.go#L101)）**：由旧短路 `ExitOK` 收紧为 `ExitUsage`（因 `PreScan` 遇簇内 `h` 中止不吞 `--lang=zh`，以中文输出 `-h` 禁混写错误）；同步补 `ssh -h --lang=zh` 与 `ssh node1 -h --lang=zh` 返回 `ExitOK` 正向用例；
2. **`ssh ... web --json`（[`internal/entry/cli/clikit/lang_scan_parity_ext_test.go:143`](../../internal/entry/cli/clikit/lang_scan_parity_ext_test.go#L143)）**：由 `wantJSON=false` 演进为 `wantJSON=true`（目标后、远端命令前属本地选项；补 `web echo --json` 保持 `false` 对照）；
3. **`ssh --remember --alias --json web --alias x --json`（[`internal/entry/cli/clikit/lang_scan_parity_ext_test.go:187`](../../internal/entry/cli/clikit/lang_scan_parity_ext_test.go#L187)，`R-M7`）**：同上，目标 `web` 后、远端命令前 `--alias x --json` 属本地选项，`wantJSON` 演进为 `true`（补 `web uname --alias x --json` 保持 `false` 对照）；
4. **`hosts --lang en list --lang zh --badflag`（[`internal/entry/cli/cli_i18n_r2_ext_test.go:349-363`](../../internal/entry/cli/cli_i18n_r2_ext_test.go#L349-L363)，`R-M7`）**：旧 `assetfmt.ConsumeValueLongFlag` 对未知 `--badflag` 误报缺值（`KeyCLIMissingLongValue`），统一后纠正为 `KeyCLIUnknownLongFlag`（同步更新断言并另增 `--kind` 缺值测试）；
5. **布尔长标志 `=t`/`=f` 收敛**：统一收敛至 `true/1/yes` 与 `false/0/no`（`cliflag` 与 `cmd/xops-migrate/flags.go` 一致）；`version`/`help` 对未知长标志返回 `KeyCLIUnknownLongFlag`（`version` 保留多余位置参数返 `KeyCLIVersionInvalidArg` 以保错误键不死）。

---

## 8. 安全不变量与对抗边界核查

1. **零误拦远端命令与零静默远端投毒**：远端命令一旦开始或越过 `--`，`PreScan` 与 `Parse` 同步停止；远端命令起点前任何未知 `-...` token 恒 Fail-Closed 报 `ErrUsage`；存在 `--exclude-*` 而无包含选择器时严禁把 `--` 后首个远端命令词提升为主机目标（`R-B6`）。
2. **脚本参数零 Shell 注入、零双发与全链审计**：
   - `ScriptArgs` 逐项传入 `CommandPlanSpec.Argv`（绝不做 `strings.Join`），按目标外层方言（含自动从 `Node > Global` 重投影的 `csh`/`fish`，`R-M6`）安全引用；
   - `BatchExec` 修复 `batch_lease.go` 双发后（`R-B1`），单机/批量/提权/Mux 四路严格投递一次 `StdinPayload()`；
   - 脚本文本与 `Argv` 同时经 [`core/internal/usecase/internal/cmdtexts`](../../core/internal/usecase/internal/cmdtexts/cmdtexts.go) 参与 `blocked_patterns` 扫描、审批摘要计算与 `audit.jsonl` 留痕；
   - `--symlink-policy` 默认 `SymlinkReject`，仅显式 `follow_operator_source` 且 `--shell <file>` 时放行只读源文件软链（受 `OperatorReadFS` 1 MiB 有界保护），MCP 物理隔离。
3. **跨层静态守护**：`clispec_test.go` 全树 `ValidateSpec` 校验 0 重复标志/短标、0 注册 `'h'`、0 父子冲突、0 无效零值枚举、顶层与多级子命令全闭合；`FuzzParseAndPreScan` 校验 `Parse` 与 `PreScan` 边界一致性与 0 panic。
