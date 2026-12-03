# XOps v2 统一命令行解析架构与 `exec` 脚本参数执行分阶段实施计划（ADR-022）

> **关联设计规范**：[XOps v2 统一命令行解析架构与 `exec` 脚本参数执行设计规范（ADR-022，v1.3）](./v2-cli-argparser-design.md)  
> **关联工程宪法**：[AGENTS.md](../../AGENTS.md) · [Architecture RFC](./v2-architecture-rfc.md) · [OpenSSH 兼容规范（ADR-019）](./v2-openssh-compat-design.md) · [全功能对等规范（ADR-020）](./v2-feature-parity-design.md) · [配置收敛规范（ADR-021）](./v2-config-convergence-design.md)  
> **核验基线**：`2165b785`（`refactor/v2-architecture`，原锁 `core/v1.5.0`，2026-12-03）→ 计划随 `R-B1`/`R-B8`/`R-M6`/`R-M12` 核心根治锁版 **`core/v1.5.1`**  
> **计划状态**：**v1.3（Phase 2 源码对抗评审与架构裁决修订；累计闭环 `R-B1..R-B8` / `R-M1..R-M14` / `R-N1..R-N7`，按 Phase 0–4 执行）**

> [!IMPORTANT]
> **执行铁律与零破坏边界**
> 1. 全流程严守 **Go 1.27+**（`CGO_ENABLED=0`）、0 新增三方依赖、三模块 0 `replace`、外层不设 `GOWORK=off`（由 [`scripts/ci/verify.go`](../../scripts/ci/verify.go) 按模块局部管控）、0 改动 `tools/xopsvet`、0 `CommandPlan` 摘要/序列化格式变更、0 `core/ports` 与 `core/engine` 导出签名变更、0 mux 线协议变更、非特权包与全仓测试 0 `//nolint:`；
> 2. **核心缺陷随 Phase 0 前置根治，延后至 Phase 4 实测收敛后锁版 `core/v1.5.1`**：Phase 0 `P0-T0` 修复 `R-B1`/`R-B8`（`BatchExec` 批量脚本双发与全仓 `PlanKindScript` 独占远端标准输入契约，涵盖 `ports`/TCK、`session` 5 入口、`remotesess`/`nativemux`/`muxstream`/`priv`/`sim`）与 `R-M6`/`R-M12`（单机/批量 `PlanKindScript` 自动继承 `Node > Global` 外层方言及 `autoplan` 非法零值 `LaunchProfile` 失败关闭），开发期经 `go.work` 联调验收，待 `P4-T1` 真实 `sshd`（直连 + mux ControlMaster）端到端全绿后再经用户确认打 `core/v1.5.1` Tag、锁根 `go.mod` 并通过 `--gowork-off` 终验；
> 3. 严格遵守体量与复杂度上限：单包 prod `<= 3,000 LOC`、逻辑单文件 `<= 500 LOC`、声明式 `*_spec.go <= 800 LOC`、`gocognit <= 15`，所有新建/改动逻辑配齐简体中文注释；临界包（`cmdasset`/`assetfmt`/`cmdtransfer`）逐阶段保持 `< 3,000 LOC`。

---

## 1. 阶段依赖拓扑与门禁总览（Phase 0 – Phase 4，5 道硬门禁 + `core/v1.5.1` 锁版）

```mermaid
flowchart TD
    P0T0["P0-T0: core/ 根治 R-B1/R-B8(全仓PlanKindScript独占stdin+muxstream按需建管+TCK) + R-M6/R-M12(外层方言继承+零值校验)"] --> G0A["verify --stage=core + --stage=dst"]
    P0T1["P0-T1: internal/i18n 精确5文件注册4新错误键 (catalog_cli_spec.go + cli.yaml)"] --> P0T2["P0-T2: 新建 internal/entry/cli/cliflag (6小文件 + R-M9/R-M10/R-M11 + 双轨等价Fuzz)"]
    G0A --> G0{"Gate G0: xopsvet + core(含7重点子树-race) + dst + 单包 root(i18n / cliflag) + Fuzz"}
    P0T2 --> G0

    G0 --> P1T1["P1-T1: 新建 internal/entry/cli/clispec (全16命令+2/3级别名+父节点AllowCommon显式声明, R-M10)"]
    P1T1 --> P1T2["P1-T2: clikit 切 cliflag.PreScan* + 删 lang_scan_spec.go + HasJSONFlagForSpec + diagnostic/hooks修复"]
    P1T2 --> G1{"Gate G1: xopsvet + verify --stage=root --pkg=./internal/entry/cli/..."}

    G1 --> P2T0["P2-T0: clikit 补 EffectiveJSONForSpec + ResolveHelpCommon + PrepareSubcommand 帮助收口 (R-N6/R-N7)"]
    P2T0 --> P2T1["P2-T1: cmdssh/ssh 迁入 cliflag + cli_i18n_r2_ext_test.go:90-107 (R-M14/R-N6/R-N7)"]
    P2T0 --> P2T2["P2-T2: cmdssh/exec 迁入 cliflag (R-B2/R-B6/R-B8/R-M6/R-M13/R-N6/R-N7 + --shell -- args)"]
    P2T0 --> P2T3["P2-T3: cmdssh/tunnel + mux 迁入 cliflag (OptionalSubcommand+help + EffectiveJSONForSpec/ResolveHelpCommon)"]
    P2T1 --> G2{"Gate G2: xopsvet + verify --stage=root --pkg=./internal/entry/cli/..."}
    P2T2 --> G2
    P2T3 --> G2

    G2 --> P3T1["P3-T1: cmdtransfer (scp/sftp) 迁入 cliflag + EffectiveJSONForSpec/ResolveHelpCommon"]
    G2 --> P3T2["P3-T2: cmdasset (hosts/creds/config + 3级profiles) 迁入 cliflag + 全叶 EffectiveJSONForSpec/ResolveHelpCommon"]
    G2 --> P3T3["P3-T3: cmdops (playbook/doctor/audit/mcp/tui) + cli/app.go 迁入 cliflag (R-B5/R-M7/R-N6/R-N7)"]
    G2 --> P3T4["P3-T4: cmd/xops-migrate (ADR-018隔离: main.go 3缺陷 + flags.go/cmd_playbook.go对齐, R-M8)"]
    P3T1 --> G3{"Gate G3: verify.go --stage=all 全仓三模块绿灯"}
    P3T2 --> G3
    P3T3 --> G3
    P3T4 --> G3

    G3 --> P4T1["P4-T1: 新建 cmd/xops/openssh_sshd_argparser_e2e_unix_test.go 真实 sshd + mux脚本E2E (R-B8/R-N4)"]
    P4T1 --> LOCK{"锁版里程碑: 用户确认后打 core/v1.5.1 Tag + 锁根 go.mod"}
    LOCK --> P4T2["P4-T2: cli_help.yaml(注明--shell不转发stdin) + 双语文档/Skill + RFC/feature-diff/AGENTS.md(1978词条)"]
    P4T2 --> P4T3["P4-T3: 全量包 LOC / 单文件<=500 / gocognit<=15 / 0 nolint 复检"]
    P4T3 --> G4{"Gate G4: verify(all+cross+dst [--gowork-off]) + docs:check/build + test_ci_changes"}
```

---

## 2. 包容量基线与目标体量账本（基线 `2165b785` 与 Phase 0/1/2 实测）

| 包路径 | 当前 prod LOC | ADR-022 改造后预期 | 控制策略（上限 `3,000 LOC`） |
| :--- | :---: | :---: | :--- |
| `core/ports` | 2,831 | ~2,840 | 仅更新 `transport.go`/`session.go` GoDoc 契约（**0 导出签名变更**） |
| `core/ports/tck` / `tck/internal/tcktransport` | 2,501 / 477 | ~2,520 / ~505 | `RunDialerSuite` & `RunPrivilegeEscalationSuite` 增补 `PlanKindScript` 独占 stdin 断言（`R-B8`） |
| `core/internal/sshnet/dial/remotesess` | 1,296 | ~1,305 | `beginStart` 拒 `hasScript && (Stdin != nil \|\| stdinPipeTaken)`，删 `io.MultiReader`（`R-B8`） |
| `core/internal/sshnet/mux/nativemux` | 1,903 | ~1,910 | `beginStart` 拒 `hasScript && (Stdin != nil \|\| stdinTaken)`，删 `io.MultiReader`（`R-B8`） |
| `core/internal/sshnet/mux/muxstream` | 2,775 | ~2,810 | 客户端校验并保留 `SessMsgStdinEOF`（兼容 `v1.5.0` daemon）；服务端按需建 `io.Pipe()`、传无类型 nil、收紧 `*io.PipeWriter`、拒越权 `SessMsgStdinData`（`R-B8`） |
| `core/internal/sshnet/priv` | 2,778 | ~2,785 | `validateCall` 前置拒 `hasScript && Stdin != nil`，删 `io.MultiReader`（`R-B8`） |
| `core/internal/sim` / `sim/memtree` | 2,680 / 2,118 | ~2,690 / ~2,125 | `SimPrivilegeEscalator` 前置校验 + `memtree/remote_session.go` 消费一次 `StdinPayload()` 并拒非空 stdin/`StdinPipe()`（`R-B1`/`R-B8`） |
| `core/internal/usecase/session` | 2,863 | ~2,875 | 5 条入口门控前接入 `ValidateScriptStdin` / `HasStdin`（**0 导出签名变更**，`R-B8`） |
| `core/internal/usecase/session/internal/sessplan` / `sesspriv` | 2,236 / 1,277 | ~2,255 / ~1,285 | `sessplan` 增 `ValidateScriptStdin` 与 `PlanKindScript` 外层方言继承；`sesspriv` 增 `HasStdin` 校验（`R-B8`/`R-M6`） |
| `core/internal/usecase/automation` | 2,814 | ~2,810 | `batch_lease.go` 删除重复 `StdinPayload` 构造（净减 ~4 LOC，`R-B1`） |
| `core/internal/usecase/automation/internal/autoplan` | 2,357 | ~2,375 | `plan.go` 替换死分支继承外层方言 + 入口校验非法零值 `LaunchProfile` 失败关闭（`R-M6`/`R-M12`） |
| `internal/entry/cli/cliflag`（新建） | 0 → 1,244 | ~1,280 | 拆 6 小文件：`doc.go`/`spec.go`/`lex.go`/`parse.go`/`prescan.go`/`groups.go`，每文件严守 `<= 300 LOC`（`R-N3`/`R-M9..M11`） |
| `internal/entry/cli/clispec`（新建） | 0 | ~1,150 | 拆 5 声明文件：`root_spec.go`/`ssh_spec.go`/`transfer_spec.go`/`asset_spec.go`/`ops_spec.go`，每文件 `<= 400 LOC` |
| `internal/entry/cli/clikit` | 2,628 → 2,414 | ~2,460 | 删 `lang_scan_spec.go`（-201）+ 瘦身 `lang_scan.go`（-170）+ 新增 `HasJSONFlagForSpec`/`WithCommon`/`diagnostic.go` 2 方法；`P2-T0` 补 `EffectiveJSONForSpec`/`ResolveHelpCommon`/`PrepareSubcommand` 帮助收口（净增 ~43 LOC，`R-N6`/`R-N7`） |
| `internal/entry/cli/clikit/internal/optkit` | 1,228 | ~1,330 | `ErrUsage = cliflag.ErrUsage`；新增统一 `Occurrence` 绑定函数 |
| `internal/entry/cli/cmdssh` | 1,976 | ~2,035 | `exec_script.go` 透传 `Argv`/`--symlink-policy` + `R-M6` 先 `#!` 后叠 `--dialect`；4 入口早退全切 `rt.EffectiveJSONForSpec`（`R-N6`） |
| `internal/entry/cli/cmdssh/internal/sshfmt` | 2,216 | ~2,150 | 删 4 套手写循环，切 `cliflag.Parse` + 单趟有序回放；`exec` 显式 `hasPosTarget` + `TrimSpace`（`R-M13`）+ 4 解析器前置 `ResolveHelpCommon`（`R-N7`） |
| `internal/entry/cli/cmdtransfer` | 2,850 | ~2,680 | 删 `scp_parse.go`/`sftp.go` 手写词法与短簇循环 + 切 `EffectiveJSONForSpec`/`ResolveHelpCommon`（余量 150 → 320 LOC） |
| `internal/entry/cli/cmdasset` | 2,891 | ~2,720 | 删重复扫描样板 + 全叶切 `EffectiveJSONForSpec`/`ResolveHelpCommon`（余量 109 → 280 LOC） |
| `internal/entry/cli/cmdasset/internal/assetfmt` | 2,894 | ~2,750 | 收敛 `ParseLongFlags` 家族样板 + 前置 `ResolveHelpCommon`（余量 106 → 250 LOC） |
| `internal/entry/cli/cmdasset/internal/assetprof` | 1,848 | ~1,800 | 切 `cliflag.Parse` + `EffectiveJSONForSpec`/`ResolveHelpCommon` |
| `internal/entry/cli/cmdops` | 1,726 | ~1,650 | 合并 5 套手写游标循环 + 切 `EffectiveJSONForSpec`/`ResolveHelpCommon` |
| `internal/entry/cli` | 579 | ~560 | `app.go` 切 `clispec`（保留 `RootPrefix`/`help` 路由契约）；`P2-T1` 前置同步 `cli_i18n_r2_ext_test.go:90-107`（`R-M14`） |
| `cmd/xops-migrate` | 2,301 | ~2,380 | ADR-018 隔离；补修 `main.go` 3 缺陷 + `flags.go`/`cmd_playbook.go` 对齐 |

> **核心兼容与体量核验结论**：`core/domain/execution/` 0 改动，`core/ports` 与 `core/engine` 导出签名 0 变更，全部受影响 `core/` 生产逻辑单文件均 `<= 410 LOC`（上限 500）、全部包 prod LOC 均 `< 2,900`（上限 3,000），完全满足 `core/v1.5.1` SIV 兼容性与工程红线。

---

## 3. 分阶段详细工作包与验收标准

### Phase 0：核心脚本链路根治、错误词条注册与 `cliflag` 核心引擎

| 任务 ID | 工作包内容 | 目标路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`P0-T0`** | **核心 `PlanKindScript` 独占标准输入契约与外层方言根治（`R-B1` + `R-B8` + `R-M6` + `R-M12`，0 改 `CommandPlan` 摘要、0 改导出签名与线协议）**：<br>① `R-B1` + `R-B8`（端口/TCK）：同步 `core/ports/{transport,session}.go` GoDoc 契约；在 `core/ports/tck/internal/tcktransport/dialer.go`、`core/ports/tck/downstream_session.go` 与 `core/ports/tck/transport_audit_system_ext_test.go`（`memRemoteSession.Start`）增补 `PlanKindScript` 独占 stdin 断言（`Stdin: nil` 正常、非空 `Stdin` 与已取 `StdinPipe()` 均返 `ports.ErrInvalidArgument`）；<br>② `R-B1` + `R-B8`（传输/提权/仿真）：`dial/remotesess/{session,io}.go`、`mux/nativemux/client_session_unix.go` 与 `mux/muxstream/session_client.go` 的 `beginStart` 均拒绝 `hasScript && (streams.Stdin != nil \|\| stdinTaken)` 返 `ports.ErrInvalidArgument` 并删 `io.MultiReader`（`muxstream` 客户端保留 `closeEmptyStdin=true` 发 `SessMsgStdinEOF` 兼容 `v1.5.0` daemon）；`mux/muxstream/session_server.go` 先解码 `cmd` 对 `hasScript` 不建 `io.Pipe()`（传无类型 `var inR io.Reader` 避 typed-nil、帧泵参数收紧为 `*io.PipeWriter`、统一 nil-safe `closeStdin()`、幂等忽略 `SessMsgStdinEOF`、越权非空 `SessMsgStdinData` 立即 `_ = sess.Close()` 返 `ports.ErrInvalidArgument`）；`sshnet/priv/escalator.go`（`validateCall`/`buildPostReadyStdin`）与 `sim/session_ext.go`（`SimPrivilegeEscalator.RunPrivileged`）在 `OpenSession` 前同款拒绝并删 `io.MultiReader`，同步更新 `priv_ext_test.go`/`race_regression_ext_test.go` 与 `sim/memtree/remote_session.go`；<br>③ `R-B1` + `R-B8`（用例层）：`automation/batch_lease.go` 移除重复 `streams.Stdin` 构造（传 `Stdin: nil`）并修正 `automation_ext_test.go`；`sessplan/options.go` 新增 `ValidateScriptStdin`（复用 `KeyCommonMutuallyExclusive` 包装 `ErrInvalidRequest`），`sesspriv/plan.go` 增 `PrivilegePlanInput.HasStdin`，于 `gate.WithAuthorized` 前全量拦截 `session` 5 入口（`service.go:Exec`、`remote_spill.go:ExecWithSpill`/`ExecPrivilegedWithSpill`、`escalate.go:ExecPrivileged`、`ssh_policy.go:prepareExplicitSSHSession` 置于 `StdinNull` 清空之后），保证 0 拨号/0 审计/0 审批；<br>④ `R-M6` + `R-M12`：更新 `sessplan/command_policy.go`（`ResolveEffectiveCommand`）与 `autoplan/plan.go`（`effectiveBatchScriptMode`）在 `PlanKindScript && override.IsNone()` 时自动按 `Node > Global` 调 `cmd.WithOuterDialect(d)` 重投影外层方言；`autoplan.EffectiveBatchCommand` 入口显式校验非空 `overrideProf`/`nodeProf`/`globalProf` 的 `IsValid()`，非法零值 `Some(LaunchProfile{})` 立即 fail-closed 返 `ErrInvalidRequest`（`R-M12`）。 | `core/ports/{transport,session}.go`, `core/ports/tck/**`, `core/internal/sshnet/dial/remotesess/**`, `core/internal/sshnet/mux/{nativemux,muxstream}/**`, `core/internal/sshnet/mux/mux_loopback_ext_test.go`, `core/internal/sshnet/priv/**`, `core/internal/sim/{session_ext.go,memtree/remote_session*.go}`, `core/internal/usecase/session/**`, `core/internal/usecase/automation/**` | TCK 双套件、`remotesess`/`nativemux`/`muxstream`（含越权帧与 loopback 复用及 `goleak`）、`priv` 正负向测试、`session` 5 入口 0 拨号/0 审计单测、单机/批量 `PlanKindScript + Argv` 方言重投影与 `autoplan` 无效零值 `LaunchProfile` 失败关闭单测、`verify.go --stage=core` 与 `--stage=dst` 全绿。 |
| **`P0-T1`** | **精确 5 文件注册 4 个新 Root i18n 错误键（`R-M5`）**：在 `internal/i18n/keys_cli_spec.go`、`internal/i18n/internal/rootcatalog/catalog_cli_spec.go`（`lookupCLI` 与 `errorKeysCLI()` 两处）、`internal/i18n/locales/en/cli.yaml`、`internal/i18n/locales/zh/cli.yaml`、`internal/i18n/keys_bijection_test.go` 新增 `KeyCLIShortHelpNoCluster`、`KeyCLIExecScriptArgsRequireDash`、`KeyCLIExecPosTargetConflictSelector`、`KeyCLIExecSymlinkPolicyRequiresFile`（不碰 `cli_help.yaml` 与 `rootcatalog` 展示键隔离红线）。 | `internal/i18n/{keys_cli_spec.go,keys_bijection_test.go,locales/{en,zh}/cli.yaml}`, `internal/i18n/internal/rootcatalog/catalog_cli_spec.go` | `internal/i18n` 双射与回退校验全绿；`i18nguard` 规则 1–5 零违例。 |
| **`P0-T2`** | **构建纯 Go 声明式解析内核 `internal/entry/cli/cliflag`（6 小文件，`R-B3`/`R-B5`/`R-B6`/`R-M1`/`R-M2`/`R-M9..R-M11`/`R-N1..N3`）**：<br>① `doc.go` & `spec.go`：权威哨兵 `ErrUsage`、`//xops:failclosed` 枚举（`FlagKind`/`FlagRole` 含 `FlagRoleExclusionSelector`/`StopPolicy`）、`FlagDef`（含 `NoValueEq`）、`CommandSpec`（含 `DisableHelpShort`/`StopOnUnknownFlag`/`OptionalSubcommand`）、`Occurrence`/`Parsed`/`PreScanResult`、`ValidateSpec`（验 0 重复、0 注册 `'h'`、0 父子冲突、0 非法零值；按 `R-M11` 限制长名/别名 `"help"` 仅允许唯一规范 `FlagBool + NoValueEq` 描述符，且父节点 `OptionalSubcommand==true` 时拒绝子节点带 `Subcommands` 或嵌套 `OptionalSubcommand`）；同步 `StopExecAware` 注释明确扫描期仅维护 `hasAll`/`hasOtherInc`/`hasShell`；<br>② `lex.go` & `parse.go`：长选项（`true/1/yes`/`false/0/no`、`NoValueEq`）、OpenSSH 短簇与紧贴值（不剥离 `=`）、独立 `-h` 禁混写（`KeyCLIShortHelpNoCluster` 强制 `BoundStr`）、`OptionalSubcommand` 单次跃迁+父标志继承+`--` 后禁用（`tryEnterOptionalSubcommand` 遇 `!sub.StopPolicy.IsValid()` 立即 fail-closed 报错，`R-M11`）、4 种 `StopPolicy`（`StopAtFirstPositional` 剩余入 `PassThrough`、`StopExecAware` 仅维护 `hasAll`/`hasOtherInc`/`hasShell` 无粘滞冲突并清理死字段 `hasExclude`，`FlagRoleExclusionSelector` 随 `Occurrences` 保留交由下游 `finalizeExecArgs`）；<br>③ `prescan.go`：提供双轨 API `PreScan`/`PreScanCommand` 与无 `error` 的 `PreScanBestEffort`/`PreScanCommandBestEffort`（满足 `failclosed`），落实 **`R-M9`**（`preScanCtx` 拆分 `langInvalid`/`specInvalid`，统一收口函数令双轨在任意输入含非法/缺值 `--lang` 下无条件值等价 `res == best`）与 **`R-M10`**（全入口与子命令进入强制校验 `StopPolicy.IsValid()` 非法置 `specInvalid` 清零返 `PreScanResult{}`；`consumeLong` 先跳过 `name == "help"` 再查 `index.longs[name]` 门控匹配 `FlagValue` `"lang"` 与 `FlagBool` `"json"`），永不在 `-h`/`--help`/`-V`/`--version` 短路退出、严格执行短簇 4 步表、支持未知命令词回退扫描至 `--`；<br>④ `groups.go`：纯函数零全局 `var` 标志组（`CommonFlagDefs`、`HelpOnlyCommonFlagDefs`、`CommonSSHFlagDefs`、`DiagFlagDefs`、`ControlSocketFlagDefs`、`PrivilegeFlagDefs`、`PlaybookPrivilegeFlagDefs`、`RememberFlagDefs`、`SelectorFlagDefs`）；<br>⑤ 将 `clikit/internal/optkit/doc.go:26` 的 `ErrUsage` 改为 `cliflag.ErrUsage`。 | `internal/entry/cli/cliflag/{doc,spec,lex,parse,prescan,groups}.go`, `internal/entry/cli/cliflag/*_ext_test.go`, `internal/entry/cli/clikit/internal/optkit/doc.go` | 覆盖全部 4 种 `StopPolicy`、零值 `StopPolicy` 含 `["--json","pos"]`、`sftp -- help`、`sftp help -h`、`--verbose=false/true`、`StopExecAware` 远端 `--shell` 与目标后 `--shell`、空串值 `["-p",""]`/`["--port="]`、`StopAtDash` `DashPos > 0`、`-zp --json`/`-lh`/`-hl`/`-vh`、`--all --all=false`、`OptionalSubcommand` 单次跃迁与 `PreScan` 矩阵测试；收紧 `FuzzParseAndPreScan` 无条件断言 `res == best`、`Parse`/`PreScan` `Locale` 一致及 0 panic；每 prod 文件 `<= 300 LOC`、`gocognit <= 15`、0 `//nolint:`。 |

**Gate G0**（按 `R-B7` 使用单包 `--pkg` 语法与真实 `verify.go --stage=...` 参数，并显式跑齐 `R-B8` 受影响的 7 个 `core/` 子树全量 `-race` 测试）：
```bash
go run ./scripts/ci/verify.go --stage=xopsvet
go run ./scripts/ci/verify.go --stage=core
(cd core && GOWORK=off go test -race -shuffle=on -count=1 ./ports/tck/... ./internal/sshnet/dial/... ./internal/sshnet/mux/... ./internal/sshnet/priv/... ./internal/sim/... ./internal/usecase/session/... ./internal/usecase/automation/...)
go run ./scripts/ci/verify.go --stage=dst --dst-seeds=2000
go run ./scripts/ci/verify.go --stage=root --pkg=./internal/i18n/...
go run ./scripts/ci/verify.go --stage=root --pkg=./internal/entry/cli/cliflag/...
go test -fuzz=FuzzParseAndPreScan -fuzztime=5s ./internal/entry/cli/cliflag
```

---

### Phase 1：`clispec` 全量命令单一事实源与 `clikit` 预扫描/跨层合并修复

| 任务 ID | 工作包内容 | 目标路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`P1-T1`** | **声明全量 16 顶层命令与全部 2/3 级子命令 `clispec`（`R-M1`/`R-M4`/`R-M10`/`R-M11`）**：<br>① `root_spec.go`：`Root()`、`RootPrefix()`（`DisableHelpShort: true, StopOnUnknownFlag: true`）、`Help()`（`DisableHelpShort: true`）、`Version()`；<br>② `ssh_spec.go`：`SSH()`（`StopAfterTargetBeforeCommand` + 11 长别名 + `--ipv4`/`--ipv6` `NoValueEq: true`）、`Exec()`（`StopExecAware` + 11 长别名 + `RoleInclusionSelector`/`RoleExclusionSelector`/`RoleScriptMode` + `--symlink-policy`）、`Tunnel()`（`OptionalSubcommand` 含 `help` + 10 长别名）、`Mux()`（12 子命令 + 11 长别名 + `-f`/`--daemon` 合一）；<br>③ `transfer_spec.go`：`SCP()`（10 长别名 + `-I`/`--ifile` `FlagValue`）、`SFTP()`（`OptionalSubcommand` 17 子命令 + `help` + 10 长别名）；<br>④ `asset_spec.go`：`Hosts()`（补齐 `ls`/`show`/`profile`/`create-*` 及 3 级 `profiles` 的 `ls`/`show`/`rm`；精准区分 `probe` 布尔 `--privilege` 与 `add-node` 带值 `--privilege`；`resolve`/`probe` 补 8 长别名）、`Vault()`（21 动作词含 `rm`）、`Config()`（`formats`/`import`）；<br>⑤ `ops_spec.go`：`Playbook()`（`validate`/`run` + 8 长别名 + 独立 6 项 `PlaybookPrivilegeFlagDefs()`）、`Doctor()`（含 `-y`/`--yes`）、`Audit()`（4 子命令）、`MCP()`（`OptionalSubcommand: serve`）、`TUI()`；<br>⑥ **多级父节点 `AllowCommon: true` 显式声明（`R-M10`）**：所有允许前缀 `--lang`/`--json` 的父节点（`Root`/`hosts`/`hosts profiles`/`creds`/`config`/`playbook`/`audit`/`mux`/`sftp`/`tunnel`/`mcp` 等）均须显式设 `AllowCommon: true`，与受 `index.longs` 门控的 `PreScan*` 100% 对齐；<br>⑦ `clispec_test.go`：递归 `ValidateSpec` 全树校验（0 冲突、0 非法零值、0 注册 `'h'`、`"help"` 规范布尔声明、`OptionalSubcommand` 0 嵌套子树、全别名闭合）。 | `internal/entry/cli/clispec/**` | `clispec_test.go` 全绿；纯函数 0 可变包级 `var`；每文件 `<= 400 LOC`。 |
| **`P1-T2`** | **`clikit` 预扫描切换、删除 `lang_scan_spec.go` 与跨层合并修复（`R-B3`/`R-B4`/`R-M3`/`R-M4`/`R-M7`）**：<br>① 重写 `clikit/lang_scan.go` 全面委托 `cliflag.PreScan*` 与 `PreScan*BestEffort`，**物理删除 `clikit/lang_scan_spec.go`**；新增 `clikit.HasJSONFlagForSpec(spec, args)` 并使 `HasJSONFlagForCommand` 支持 `":"` 路径查找兼容既有调用方；<br>② 修复 `clikit/diagnostic.go` 新增 `ResetVerbose()` 与 `ClearQuiet()`；修复 `clikit/hooks.go` 新增 `WithCommon(local)`、`EffectiveJSONFromCommon(local)`（支持直调路径下 `--json=false` 覆盖 `Global.JSON`），修复 `EffectiveInitOptionsFromCommon` 优先采用 `merged.Locale`，修复 `ConsumeSubcommandPrefix`/`PrepareSubcommand` 遇 `--` 透传隔离防误判 JSON；<br>③ 在 `optkit` + `clikit` 新增按 `cliflag.Occurrence` 单趟有序回放的标准绑定器（`ApplyCommonOccurrence`、`ApplyCommonSSHOccurrence`、`ApplyDiagOccurrence`、`ApplyPrivilegeOccurrence`、`ApplyRememberOccurrence`）；<br>④ 更新 `clikit/lang_scan_parity_ext_test.go`（按 D1/`R-M7` 更新 `:143` 与 `:187` 并补全远端对照用例、目标后 `--lang`/`--json`、`-zp --json`、长别名与 3 级 `hosts profiles` 表驱动测试）。 | `internal/entry/cli/clikit/**` | `lang_scan_spec.go` 已物理删除；`clikit` prod LOC `< 2,420`；`clikit` 全套测试全绿。 |

**Gate G1**（按 `R-B7` 使用有效单包路径）：
```bash
go run ./scripts/ci/verify.go --stage=xopsvet
go run ./scripts/ci/verify.go --stage=root --pkg=./internal/entry/cli/...
```

---

### Phase 2：`clikit` 早退/帮助收口、`cmdssh` 全量迁移与 `exec --shell -- <args...>` 闭环

| 任务 ID | 工作包内容 | 目标路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`P2-T0`** | **`clikit` 早退三态 JSON 与统一帮助短路收口（前置微任务，`R-N6` + `R-N7`）**：<br>① `clikit/lang_scan.go`：导出权威方法 `(*Runtime).EffectiveJSONForSpec(spec cliflag.CommandSpec, args []string) bool`（优先级 `PreScannedJSON > PreScanCommandBestEffort(spec, args).JSONExplicit > r.EffectiveJSON(false)`，nil-safe 且满足 `xopsvet/failclosed`），将私有 `effectiveJSONForCommand` 收缩为 1 行委托；在 `HasJSONFlagForSpec` GoDoc 明确其仅用于无 `*Runtime` 上下文或测试；新增导出纯函数 `ResolveHelpCommon(spec cliflag.CommandSpec, args []string, base CommonFlags) (CommonFlags, error)`，经有错轨道 `cliflag.PreScanCommand(spec, args)` 补扫并校验整条命令边界内的 `--lang` 与 `--json`；<br>② `clikit/hooks.go`：将 `PrepareSubcommand`（`:148-154`）帮助分支抽为私有辅助 `finishSubcommandHelp` 并经 `ResolveHelpCommon` 收口（非法/缺值 `--lang` 返 `ExitUsage` 并按 `effectiveJSONForCommand` 输出，正常帮助经 `r.WithCommon(helpCommon)` 渲染返 `ExitOK`，不影响非帮助分发的 `applySubcommandPrefix`）；<br>③ 新建 `internal/entry/cli/clikit/help_json_spec_ext_test.go`（因 `occurrence_hooks_ext_test.go` 已 452 LOC，严禁膨胀超 500 LOC 上限）。 | `internal/entry/cli/clikit/{lang_scan.go,hooks.go,help_json_spec_ext_test.go}` | 覆盖 `EffectiveJSONForSpec` 三态优先级（`PreScannedJSON` / `Global.JSON=true` + `--json=false --badflag` / `nil Runtime`）、`ResolveHelpCommon` 7 类核心与对抗场景（`-h --badflag`、`--badflag -h`、`-h --lang fr`/`--lang fr -h`/`-h --lang`、`--lang zh -h`、`-h --lang zh`、`--lang zh -h --lang en`）、`PrepareSubcommand` `mux -h --lang fr` / `mux help --lang fr` 报 `ExitUsage` 且保护 `occurrence_hooks_ext_test.go:376`；`clikit` prod `< 2,470 LOC`、`gocognit <= 15`、0 `//nolint:`。 |
| **`P2-T1`** | **`xops ssh` 迁移至 `cliflag` 并前置同步 `cli_i18n_r2_ext_test.go:90-107`（`R-M3`/`R-M4`/`R-M14`/`R-N6`/`R-N7`）**：重写 `sshfmt/ssh_parse.go` 委托 `cliflag.Parse(clispec.SSH(), args)`，在回放业务 `Occurrences` **之前**检查 `parsed.ShowHelp` 并调用 `clikit.ResolveHelpCommon(clispec.SSH(), args, clikit.CommonFlags{})`（`R-N7`）；为 `SSHCommandArgs` 补齐 `Common clikit.CommonFlags`（保留旧字段兼容）；在**单趟** `for _, occ := range parsed.Occurrences` 中按出现顺序回放 `Common`/`Diag`/`CLIOptions`/`TTY`/`-M`/`Forwards`/`Privilege`/`Remember`；`ssh_run.go` 早退切 `rt.EffectiveJSONForSpec(clispec.SSH(), args)`（`R-N6`）与 `WithCommon`/`EffectiveJSONFromCommon`；**前置同步更新 `internal/entry/cli/cli_i18n_r2_ext_test.go:90-107`**（`assertSSHShortClusterHelp` 断言 `ssh -hl --lang=zh` 返 `ExitUsage` + `stdout` 空 + `factoryCalls==0` + 中文报错，并补 `ssh -h --lang=zh` 与 `ssh node1 -h --lang=zh` 返 `ExitOK` 零触盘中文帮助；严禁触碰 `:349-363`，`R-M14`）。 | `internal/entry/cli/cmdssh/ssh_run.go`, `internal/entry/cli/cmdssh/internal/sshfmt/{ssh_parse,ssh_validate}.go`, `internal/entry/cli/cli_i18n_r2_ext_test.go` | 覆盖 `ssh node1 -vvv`、`ssh node1 -p2222 uname -a`、`ssh node1 -G --json`、`ssh node1 -- -z`、`ssh -- -host cmd`、`-M -o ControlMaster=no -M`、`-v -q -v`、11 长别名、`-vh`/`-hl` 拒绝、`Global.JSON=true` + `--json=false --badflag` 纯文本早退、`ssh -h --lang zh`/`ssh node1 -h --lang zh`/`ssh --port abc -h`/`ssh --lang fr -h` 矩阵与 `cli_i18n_r2_ext_test.go:90-107` 全绿。 |
| **`P2-T2`** | **`xops exec` 迁移至 `cliflag` 并闭环 `--shell <file\|-> -- <args...>`、`--symlink-policy` 与 `R-B8`/`R-M6`/`R-M13`/`R-N6`/`R-N7`**：<br>① `sshfmt/exec_parse.go` & `exec_parse_priv.go`：`ExecArgs` 增 `ScriptArgs []string`、`SymlinkPolicy pathalg.SymlinkPolicy`、`HasSymlinkPolicy bool`、`HasDash bool`；`cliflag.Parse` 返回后、回放业务 `Occurrences` **之前**检查 `parsed.ShowHelp` 并调用 `clikit.ResolveHelpCommon(clispec.Exec(), args, clikit.CommonFlags{})`（`R-N7`）；`execParseState` 维护显式 `hasPosTarget bool` + `strings.TrimSpace` 并分离 `explicitTargets`，严格落实 `R-B2`（`--symlink-policy <reject\|follow_operator_source>`）、`R-B6` 与 **`R-M13`**（`resolveExecTargets` 三步序：`hasPosTarget && hasFinalInc` 无条件互斥报 `KeyCLIExecPosTargetConflictSelector`、`hasPosTarget && posTarget == ""` 立即报 `KeyCLIExecMissingTarget` 物理阻断落入 `--` 提升、`!hasPosTarget` 允许 `--` 首词提升时必验 `strings.TrimSpace(afterDash[0]) != ""`；同步拦截 `--exclude-* -- cmd` 误提升与显式 `--` 空命令）；<br>② `cmdssh/exec_script.go`：脚本模式下先读 `#!` shebang 再叠 `--interpreter`/`--dialect`/`--login`，仅当 `parsed.Dialect.IsSome()` 时设 `outOverride = Some(prof)`（未传 `--dialect` 传 `None` 由 `core` `R-M6` 自动继承 `Node > Global` 外层方言）；将 `parsed.SymlinkPolicy`（默认 `SymlinkReject`）传入 `rt.ReadLocalInput`，将 `parsed.ScriptArgs` 原样传入 `execution.CommandPlanSpec.Argv`；<br>③ `cmdssh/exec.go` & `exec_batch.go`：早退切 `rt.EffectiveJSONForSpec(clispec.Exec(), args)`（`R-N6`）与 `WithCommon`/`EffectiveJSONFromCommon`，维持 `cmdssh/exec.go:59-62` 对 `PlanKindScript` 显式置 `stdin = nil`（不转发宿主 `os.Stdin`，严禁按 `!IsStdinTTY()` 拒绝，`R-B8`），验证单机 `Exec`/`ExecPrivileged` 与批量 `BatchExec`（普通+提权）全链路透传 `Argv`。 | `internal/entry/cli/cmdssh/internal/sshfmt/exec_parse*.go`, `internal/entry/cli/cmdssh/exec*.go` | 覆盖 4 类空串/空白目标与 `--` 提升反例（`exec "" -- rm -rf /tmp/x`、`exec "" --nodes n1 reboot`、`exec "   " id`、`exec -- "" id` / `exec -- "   " id`，`R-M13`）；单机/批量/提权 `--shell <file\|-> -- <args...>`（含 `""` 空参、含空格/单引号/`\n`/`-v`/`--flag`、NUL 拒绝、>1024 参拒绝，`R-N5`）；`--dialect csh --shell bash.sh` 保 `#!/bin/bash`；`--all --all=false`、`--exclude-nodes web1 -- uname -a`、`cat data \| exec node1 -- grep -v x`、csh 脚本带参拒绝、`--symlink-policy`、`Global.JSON=true` + `--json=false --badflag` 与 `ResolveHelpCommon` 矩阵全绿。 |
| **`P2-T3`** | **`xops tunnel` 与 `xops mux` 迁移至 `cliflag`（`R-M13`/`R-N6`/`R-N7`）**：重写 `sshfmt/{tunnel,mux}_parse.go` 与 `cmdssh/{tunnel,mux}.go`；`tunnel` 经 `OptionalSubcommand`（含 `help`）修复 `tunnel -p 2222 local ...` 并在 `finalizeTunnelArgs` 对 `out.Target` 做 `strings.TrimSpace` 归一化；`mux` 合并 `-f`/`--daemon`、`--socket`/`--control-path`；两命令解析器均在回放业务 `Occurrences` **之前**检查帮助短路（`tunnel` 含 `parsed.Subcommand == "help"`）并调用 `clikit.ResolveHelpCommon`（`tunnel` 无参/仅通用标志空帮助保留在回放后校验，`R-N7`），入口解析早退统一改用 `rt.EffectiveJSONForSpec(spec, args)`（`R-N6`）。 | `internal/entry/cli/cmdssh/{tunnel,mux}.go`, `internal/entry/cli/cmdssh/internal/sshfmt/{tunnel,mux}_parse.go` | `tunnel` 前置 SSH 短/长标志 + 可选子命令 + 空参帮助 + `tunnel -p abc help` / `tunnel -p 2222 help --lang fr` + `Target` 去空白测试；`mux` 全部 12 动作词、长别名、`mux start --port abc -h`、`mux -h --lang fr` / `mux help --lang fr` 与 `EffectiveJSONForSpec` 回归全绿。 |

**Gate G2**（按 `R-M14` 升格全覆盖 `internal/entry/cli/...` 全部 13 包，确保 Phase 2 提交可二分全绿）：
```bash
go run ./scripts/ci/verify.go --stage=xopsvet
go run ./scripts/ci/verify.go --stage=root --pkg=./internal/entry/cli/...
```

---

### Phase 3：其余全部 `xops` 命令与 `cmd/xops-migrate` 全面统一

| 任务 ID | 工作包内容 | 目标路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`P3-T1`** | **`cmdtransfer`（`scp` / `sftp`）迁移至 `cliflag`（`R-N6`/`R-N7`）**：重写 `scp_parse.go` 与 `sftp.go`；补 10 项 OpenSSH 长别名；统一 `--quiet` 与 `-q`（同步设 `diag.Quiet` 与静音进度条）；`scp` `-I`/`--ifile` 按 `FlagValue` 并在绑定器报 `KeyCLISCPIFileForbidden`；`sftp` 经 `OptionalSubcommand`（含 `help`、`--` 后禁子命令、单次跃迁禁重入 `sftp ls ls /etc`）；两命令解析早退一律切 `rt.EffectiveJSONForSpec(spec, args)`（`R-N6`），帮助短路（含 `sftp` `parsed.Subcommand == "help"`）于业务回放前经 `clikit.ResolveHelpCommon` 收口（`R-N7`）。 | `internal/entry/cli/cmdtransfer/{scp_parse,scp,sftp}.go` | `cmdtransfer` prod LOC `< 2,750`；`scp`/`sftp` 全套回归 + 长别名/目标后选项/`sftp -P 2222 help`/`sftp -- help`/`sftp ls ls /etc`/`EffectiveJSONForSpec`/`ResolveHelpCommon` 测试全绿。 |
| **`P3-T2`** | **`cmdasset`（`hosts` / `creds` / `config`）迁移至 `cliflag`（`R-B4`/`R-N6`/`R-N7`）**：将 `hosts`（含 `resolve`/`probe` 8 项 SSH 长别名与 3 级 `profiles`）、`creds`/`vault`（21 动作词）、`config`（`formats`/`import`）全面迁移至 `cliflag.Parse`；**全部 30+ 处叶命令报错早退改用 `rt.EffectiveJSONForSpec(leafSpec, args)`（彻底消除 `"hosts:probe"` 伪键并保留三态 `JSONExplicit`，`R-N6`）**，帮助短路统一于业务回放前经 `clikit.ResolveHelpCommon` 收口（`R-N7`）；收敛 `assetfmt/parse*.go` 样板代码（注：`hosts list` 迁移将翻转 `cli_i18n_r2_ext_test.go:349-363`，由 `P3-T3` 在 Gate G3 前同步收口以避开并行改同文件冲突）。 | `internal/entry/cli/cmdasset/**` | `cmdasset` 与 `assetfmt` prod LOC 双双回落至 `< 2,800`；全套资产/凭据/导入测试通过，新增 `--`、`hosts probe/resolve` 长别名、3 级 `hosts profile ls` 与 `EffectiveJSONForSpec`/`ResolveHelpCommon` 测试。 |
| **`P3-T3`** | **`cmdops`（`playbook` / `doctor` / `audit` / `mcp` / `tui`）与 `internal/entry/cli/app.go` 迁移（`R-B5`/`R-M4`/`R-M7`/`R-M14`/`R-N6`/`R-N7`）**：<br>① `playbook` 迁入 `clispec.Playbook()`（8 项 SSH 长别名 + 6 项 `PlaybookPrivilegeFlagDefs()`）；`doctor`/`audit`/`mcp`/`tui` 全迁 `cliflag.Parse` + `rt.EffectiveJSONForSpec(spec, args)`（`R-N6`）+ 业务回放前 `clikit.ResolveHelpCommon` 收口（`R-N7`）；<br>② `app.go` 根前缀（`RootPrefix` 保留 `xops --help ssh`、`--help --lang zh`、`-V --lang zh` 与未知根前缀路由）、`help`（保留 `xops help ssh -h`）与 `version`（多余位置参数保留 `KeyCLIVersionInvalidArg`）接入 `clispec`；<br>③ 同步更新 `cli_i18n_r2_ext_test.go:349-363`（该断言随 `P3-T2` 迁移 `hosts list` 翻转，由本任务在 Gate G3 前同步收口：`--badflag` 报 `KeyCLIUnknownLongFlag` + 补 `--kind` 缺值测试）；新增校验 `App.dispatchCommand` 与 `clispec.Root()` 100% 闭合的单元测试。 | `internal/entry/cli/cmdops/**`, `internal/entry/cli/{app.go,cli_i18n_r2_ext_test.go}` | `internal/entry/cli/...` 全包测试通过；`clikit_ext_test.go:122,362`、`cli_i18n_ext_test.go:34-40`、`unified_exec_ext_test.go:38` 全绿。 |
| **`P3-T4`** | **`cmd/xops-migrate` 本地解析对齐与缺陷修复（ADR-018 隔离，`R-M8`）**：<br>① 修复 `cmd/xops-migrate/main.go:134-209` 3 处缺陷（`gFlags.jsonOut` 覆写 `pre.jsonOut=false`、`-V --badflag` 丢弃 `rest`、`runHelp` 解析 `--lang`/`--json`/`--` 与多余参数）；<br>② 修复 `cmd/xops-migrate/flags.go`：`scanPreFlags` 对齐 `-i<path>`/`-o<path>` 与 `-h` 短簇、`parseVersionFlags`/`parseConfigCmdFlags` 补 `--` 与独立 `-h` 禁混写、布尔文法收敛至 `true/1/yes`/`false/0/no`；<br>③ `cmd_playbook.go` 补 `-i<path>`/`-o<path>` 紧贴值与独立 `-h` 禁混写。 | `cmd/xops-migrate/{main.go,flags.go,cmd_playbook.go,cmd_test.go}` | `xopsvet/archbound` 验证 `LayerCmdMigrate` 零越界；`cmd/xops-migrate` 全套单测与 E2E 全绿。 |

**Gate G3**：
```bash
go run ./scripts/ci/verify.go --stage=all
```

---

### Phase 4：真实 `sshd` 端到端回归、`core/v1.5.1` 锁版、文档/Skill 同步与全门禁收官

| 任务 ID | 工作包内容 | 目标路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`P4-T1`** | **真实 `sshd` E2E 回归验证（独立新文件，`R-B8`/`R-N4`）**：新建 `cmd/xops/openssh_sshd_argparser_e2e_unix_test.go`（`//go:build unix`，确保 `openssh_sshd_mux_e2e_unix_test.go` 维持 `<= 500 LOC`），接入 `TestRealOpenSSH` 实测：<br>① `xops ssh node1 -vvv`（stderr debug3 诊断）、`xops ssh node1 --port <p> --user <u> echo ok`、`xops ssh node1 -G --json`；<br>② 单机与批量 `xops exec --shell <local.sh> node1 -- "hello world" "-v" "a'b"`、`xops exec --nodes n1,n2 --shell <local.sh> -- arg1 arg2`（**显式验证 `R-B1`/`R-B8` 每节点脚本严格仅执行一次**）与 `cat script.sh \| xops exec --shell - node1 -- arg1 arg2`，实测远端精确还原 `$1`/`$2`/`$3`/`$#`；<br>③ `xops exec --shell <symlink.sh> node1` 默认 `SymlinkReject` 拒绝与 `--symlink-policy follow_operator_source`（`R-B2`）成功执行实测；<br>④ **ControlMaster 复用脚本实测（`R-B8`）**：经 XOps ControlMaster（`mux` / `muxstream`）连接真实 `sshd` 执行 `PlanKindScript`（含 `xops exec --shell <local.sh> node1 -- arg1 arg2`），实测服务端按需不建 `io.Pipe()`、脚本仅执行一次、参数准确还原且无挂起/无泄漏。 | `cmd/xops/openssh_sshd_argparser_e2e_unix_test.go`, `cmd/xops/openssh_sshd_mux_e2e_unix_test.go` | 真实本地环回 `sshd`（直连 + mux ControlMaster）`-race -shuffle=on -count=1` 实测全绿。 |
| **`LOCK`** | **`core/v1.5.1` 锁版里程碑**（待 `P4-T1` 收敛且经用户确认后执行）：对 `core/` 打本地 `core/v1.5.1` Tag，更新根 `go.mod` 锁定 `github.com/wentf9/xops-cli/core v1.5.1`，执行 `--gowork-off` 三模块独立验收（绝不未经授权 `git push`）。 | `go.mod` | `verify.go --stage=all --gowork-off` 全绿。 |
| **`P4-T2`** | **帮助文案、双语用户文档、Skill 与架构文档同步（`R-B8`/`R-M5`）**：<br>① 仅更新 `internal/i18n/locales/{en,zh}/cli_help.yaml`（**严禁将帮助文案写入 `rootcatalog`**，保留 `catalog_test.go:379-405` 全部锚点并增补 `--port`/`--symlink-policy` 断言，注明 `exec --shell <file>` 独占远端 stdin 传输脚本正文、不转发本机 `os.Stdin`）；<br>② 同步双语用户文档（`docs/reference/index.md`、`docs/en/reference/index.md`、`docs/guide/**`、`docs/en/guide/**`）与 `skills/xops-agent/**`（显式说明 `exec --shell <file>` 不透传本机标准输入，传参用 `-- <args...>`，透传标准输入用无 `--shell` 远端命令，`R-B8`）；<br>③ 同步更新 `docs/development/v2-architecture-rfc.md`（登记 ADR-022）、`docs/development/v2-feature-diff.md`、`AGENTS.md`（更新 `internal/entry/cli` 结构、锁版 `core/v1.5.1` 与全仓双语词条总数 **`1,974 -> 1,978`** = Core 1,008 + Root 970）及本规范/计划状态。 | `internal/i18n/locales/{en,zh}/cli_help.yaml`, `internal/i18n/catalog_test.go`, `docs/**`, `skills/xops-agent/**`, `AGENTS.md` | `npm run docs:check`、`npm run docs:build`、`internal/i18n` 双射与锚点校验全绿；所有源码简体中文注释同步完毕。 |
| **`P4-T3`** | **全量体量与复杂度复检**：核查全仓改动包 prod `<= 3,000 LOC`、逻辑单文件 `<= 500 LOC`、`*_spec.go <= 800 LOC`、`gocognit <= 15`、0 `//nolint:`、0 `replace`。 | 全仓复检 | 全部工程红线 0 违例。 |

**Gate G4（最终收官全量门禁）**：
```bash
go run ./scripts/ci/verify.go --stage=all
go run ./scripts/ci/verify.go --stage=cross
go run ./scripts/ci/verify.go --stage=dst
# 锁定 core/v1.5.1 后追加：
go run ./scripts/ci/verify.go --stage=all --gowork-off
npm run docs:check
npm run docs:build
python3 -m unittest discover -s scripts -p test_ci_changes.py -v
```

---

## 4. 风险清单与缓解措施

| 风险项 | 潜在影响 | 缓解措施 |
| :--- | :--- | :--- |
| **`R-B1` / `R-B8` 全仓 `PlanKindScript` 独占 stdin 改动波及多传输与旧版 mux daemon** | 跨传输契约分裂、`muxstream` 遇 typed-nil 或旧 `v1.5.0` daemon 挂死、单测桩失败 | `P0-T0` 同步在 `ports`/TCK、`session` 5 入口、`remotesess`/`nativemux`/`muxstream`/`priv`/`sim` 全链路统一落地；`muxstream` 客户端保 `closeEmptyStdin=true` 发 `SessMsgStdinEOF` 兼容 `v1.5.0` daemon，服务端按需建 `io.Pipe()`、传无类型 `var inR io.Reader`、参数收紧为 `*io.PipeWriter` 且拒越权 `SessMsgStdinData`；`P4-T1` 真实 `sshd` 直连与 mux ControlMaster 双实测兜底。 |
| **`cmdasset`/`assetfmt`/`cmdtransfer` 临界包超 3,000 LOC** | 触发体量硬红线 | 核心引擎与静态表落位 `cliflag`/`clispec`；既有包先删手写循环再接声明式调用，逐 Phase 核查 LOC。 |
| **`cliflag` 复杂函数超 `gocognit <= 15`** | `golangci-lint` 失败 | 按 `R-N3` 拆 6 小文件，每函数 `<= 35 LOC`；`StopPolicy` 与短簇 4 步表采用独立小状态机函数。 |
| **`PreScan` 与 `Parse` 发生细微语义分叉** | 错误输出 `--json` 或 `--lang` 错判、直调与 `App.Run` 帮助路径分叉 | 共用 `clispec` 树与同一词法子函数，落实 `R-M9`（双轨无条件值等价 `res == best`）、`R-M10`（`StopPolicy.IsValid()` 失败关闭 + `index.longs` 门控 + `clispec` 父节点 `AllowCommon: true`）、`R-M11`（`"help"` 规范约束 + `OptionalSubcommand` 单跳封顶）、`R-N6`（含 `*Runtime` 解析早退全走 `rt.EffectiveJSONForSpec` 保留三态 `JSONExplicit`）与 `R-N7`（全命令业务回放前与 `PrepareSubcommand` 帮助分支统一经 `clikit.ResolveHelpCommon` 收口）；由收紧后的 `FuzzParseAndPreScan` + `lang_scan_parity_ext_test.go` + `help_json_spec_ext_test.go` 共同守门。 |
| **跨平台差异（Windows 路径与四平台交叉）** | 交叉编译或 `xopsvet` 告警 | `cliflag`/`clispec` 纯内存零 `os`/`filepath`；本地脚本路径沿用 `OperatorReadFS`，终验过 `verify.go --stage=cross` 四平台门禁。 |
