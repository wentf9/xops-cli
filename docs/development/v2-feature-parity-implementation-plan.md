# XOps v2 剩余全功能对等与交互体验补齐分阶段实施计划

> **关联设计规范**：[XOps v2 剩余全功能对等与交互体验补齐设计规范（ADR-020）](./v2-feature-parity-design.md)  
> **关联工程宪法**：[AGENTS.md](../../AGENTS.md) · [Architecture RFC](./v2-architecture-rfc.md) · [v1 vs v2 功能差异分析](./v2-feature-diff.md) · [ADR-019 实施计划](./v2-openssh-compat-implementation-plan.md) · [本地多平台 CI 指南](./v2-local-multiplatform-ci.md)  
> **基线与计划状态**：起步基线 `refactor/v2-architecture`（锁 `core/v1.3.2` @ `71c4e51d`） · **已实施完成（Phase P0–P5 全量交付，`core/v1.4.0` 打标 `38574219` / 根 `go.mod` 锁版 `c1d75cde`，0 `replace`）**

> [!IMPORTANT]
> **执行铁律、渐进兼容、双路对抗评审与锁版时机（v1.2 校准）**
> 1. **工程宪法与工具链铁律**：全流程严守 **Go 1.27+**（`CGO_ENABLED=0`）、三模块永久 0 `replace`、外层不设 `GOWORK=off`（由 `scripts/ci/verify.go` 隔离管控）、0 新增第三方生产依赖、10 大 `xopsvet` 分析器零放宽、非特权包与全仓测试 0 `//nolint:`、改逻辑必同步简体中文注释。
> 2. **Phase P0 零语义预拆解前置门禁（v1.1 扩容）**：编码任何业务特性前，先行对 **14 个逼近红线包**（含 `core/osfs` 2,969、`core/ports/tck` 2,825、`core/internal/sim` 2,630 / `sim/memtree` 2,698）执行纯结构重构，为受改包腾出充足安全余量（`core/osfs >= 100–250 LOC`，其余目标包 `>= 500 LOC`）；同时严守 `core/events`、`core/internal/pool`、`core/domain/{fsm,pathalg,execution}` **`+0 LOC`** 零增长承诺。
> 3. **Phase P1–P2 渐进增量兼容与词库双射时机（v1.1 修正）**：
>    - P1–P2 聚焦 `core/` 模块内部演进，全过程保持 **`go.work` 下根模块零编译破坏**——所有新增出站扩展端口均采用**具名可选接口**（`ports.PrivilegedStreamPort`、`ports.PrivilegedRemoteFSPort`、`ports.VaultMaintenancePort`、`ports.PermissionTightener`），新增不可变值对象落位 `core/ports/portval` 经精确类型别名零破坏重导出；
>    - **`Gate GP3` 词库双射铁律**：因 `Gate GP3` 在 `go.work` 下运行 `verify.go --stage=all`（触发 `internal/i18n/catalog_test.go:TestEmbeddedCatalogBijectionAndFallbackParity` 强校验 `CoreKeys + RootKeys` 与 YAML 100% 双射），**P1–P3 引入的全部 `CoreKeys` 与 `RootKeys` 必须在 `P3-T3`（`Gate GP3` 之前）同步补齐 `internal/i18n/locales/{en,zh}/*.yaml`**；`P4-T3` 增量补齐 P4（`sftpshell` + `tui`）词条并完成 `internal/i18n` 直接导入兄弟叶包 `rootcatalog/{cli,tui,sftp,vault}` 收口（0 `xopsvet` 变更）。
> 4. **多模块锁版时机（`core/v1.4.0` 延后至 `P5-T1` 实测后）**：`Gate GP1`–`GP4` 均在 `go.work` 联合环境下验收，**严禁提前打 `core/v1.4.0` Tag**；必须待 **`P5-T1`** 完成 Linux/macOS/Windows/FreeBSD 原生与真实 `sshd`/Docker 端到端实测并收敛全部 `core/` 边界修复后，再统一打 **`core/v1.4.0`** Tag、更新根 `go.mod`（0 `replace`）并执行 `verify.go --stage=all --gowork-off` 与 `--stage=cross --gowork-off`，随后推进 `P5-T2` 文档与 Skill 收口及 `Gate GP5` 终验。
> 5. **每阶段双路独立对抗评审与架构熔断机制**：
>    - 每个 Phase 过闸前必须接受 **双路独立对抗评审（Carbon High + Neon XHigh）**，所有 `[Blocker]` 与 `[Major]` 清零复验方能进入下一 Phase；
>    - 若实施期间触发包体量突破 2,850 LOC 预警线、单逻辑文件逼近 500 LOC、任何 `xopsvet` 白名单扩张企图或跨层不变量冲突，**立即熔断停工**，由双路架构师出具书面校准裁决并同步回写 ADR-020 设计文档后方可恢复编码。

---

## 1. 分阶段实施总图（Phase P0 – Phase P5，16 工作包，6 道硬门禁 + 锁版里程碑）

```mermaid
flowchart TD
    P0A["P0-T1: core/ 临界包预拆 (session/sessplan/osfs+osfsutil/tck/sim/observability/transfer/credential/engine)"] --> GP0{"Gate GP0: 零行为变更 + verify(xopsvet/all/cross) + FreeBSD + 双路评审"}
    P0B["P0-T2: 根模块临界包预拆 (cmdssh/cmd/xops/clikit/tui/sftpshell)"] --> GP0

    GP0 --> P1A["P1-T1: 渐进端口契约/osfs Tightener/secret TOTP/tck/sim (PrivilegedStream/RemoteFS/VaultMaint/PermissionTightener)"]
    GP0 --> P1B["P1-T2: sshnet 提权流与提权 SFTP (priv readyToken + sftp stdout READY帧/stderr排空/7路径探测)"]
    P1A --> GP1{"Gate GP1: verify(core+cross) + FreeBSD + secrettaint/linearlease预验 + 双路评审"}
    P1B --> GP1

    GP1 --> P2A["P2-T1: 会话/传输/批处理用例 (RelayPreparedStream/session单租约RemoteSpill/批量exec顺序prompt/批量scp+防自拷贝中继/StatTree/LocalFsOp)"]
    GP1 --> P2B["P2-T2: 凭据运维/资产入库/可观测用例 (Vault 6项运维/DoctorFix 4白名单/3实体CAS Upsert/EnrollTOTP/Docker ps)"]
    P2A --> P2C["P2-T3: MCP 4项增强与 Engine 封板 (exec折叠+透传RemoteSpillSpec/file行号+StatTree+fuzzy_indent/transfer upload+download/tunnel list+幂等+TTL)"]
    P2B --> P2C
    P2C --> GP2{"Gate GP2: verify(core+cross+dst) + FreeBSD + 50轮竞态 + 双路评审"}

    GP2 --> P3A["P3-T1: 宿主与组合根 (offline 6项运维+gen0+LockShared / sys.ResolveSelfExecutable / cmd/xops 最前置--kdf-helper与双路径接线)"]
    GP2 --> P3B["P3-T2: CLI 提权/批处理/脚本/进度条 (clikit提权+lang_scan / progressui / ssh+scp+sftp+批量exec / scp中继 / exec --shell)"]
    P3A --> P3C["P3-T3: CLI 资产/凭据/修复 + P1-P3 i18n 双射同步 (hosts probe/verify/--remember/creds运维+enroll/doctor --fix + locales YAML)"]
    P3B --> P3C
    P3C --> GP3{"Gate GP3: go.work verify(all+cross) + FreeBSD + 双路评审"}

    GP3 --> P4A["P4-T1: sftpshell 纯Go行编辑器与全量受门控命令 (单行WithRaw/lineedit/complete/history/glob/cp/ll/后序lrm/!与shell)"]
    GP3 --> P4B["P4-T2: TUI 全功能管理与观测工作台 (tuiform纯byte掩码/tuiview/tuitheme/3实体CRUD/多选标签/Docker日志/搜索高亮)"]
    P4A --> P4C["P4-T3: P4 i18n 双语双射收口与 internal/i18n 直导 rootcatalog 兄弟叶包"]
    P4B --> P4C
    P4C --> GP4{"Gate GP4: go.work 全仓 verify(all+cross+dst) + FreeBSD + FuzzLineEdit + 双路评审"}

    GP4 --> P5A["P5-T1: 四平台原生/真实sshd/Docker E2E 与本地 KVM 多平台 CI 验收"]
    P5A --> LOCK{"锁版里程碑: 打 core/v1.4.0 Tag + 根 go.mod 锁版 + verify --gowork-off"}
    LOCK --> P5B["P5-T2: RFC ADR-020登记 + AGENTS.md + v2-feature-diff + 中英双语用户文档与 skills/xops-agent 收口"]
    P5B --> GP5{"Gate GP5: verify(all+cross+dst --gowork-off) + FreeBSD + docs:check/build + test_ci_changes"}
```

---

## 2. 分阶段工作包、并行波次与硬门禁明细

### Phase P0：零语义包/文件预拆解（纯结构重构，零行为变更）

> **并行波次建议（`workspace:"share"`）**：`P0-T1`（独占 `core/**`）与 `P0-T2`（独占根模块 `internal/entry/**` + `cmd/xops/**`）文件集 100% 物理互斥，单波次双工并行零冲突。

| 任务 ID | 前置依赖 | 工作包内容 | 目标模块 / 包路径 | 并行安全边界与验收重点 |
| :--- | :---: | :--- | :--- | :--- |
| **`P0-T1`** | 无 | **`core/` 临界包零语义预拆解（v1.1 补齐 `osfs`/`tck`/`sim`）**：① `core/osfs`（2,969 → `<= 2,850`，释放 `>= 100–250 LOC`）：下沉纯校验/权限辅助至既有 `core/osfs/internal/osfsutil`（0 特权白名单扩张、0 `xopsvet` 变更）；② `core/ports/tck`（2,825 → `<= 2,200`）：按 `archbound/rules.go:122` 下沉公共断言与夹具辅助至 `core/ports/tck/internal/...`（外置测试继续导入精确 `core/ports/tck`）；③ `core/internal/sim`（2,630）与 `sim/memtree`（2,698）：下沉可拆分桩逻辑至既有 `sim/simports` 留足余量；④ `core/internal/usecase/session`（2,984 → `<= 2,250`）与 `internal/sessplan`（2,908 → `<= 2,400`）：拆 `service.go`（484）、`mux_control.go`（389），将提权/探测辅助下沉至既有 `internal/sessrt`（1,593 LOC）或兄弟叶包 `internal/sesspriv`；⑤ `core/internal/usecase/observability`（2,864 → `<= 2,250`）：新建 `internal/obsprobe`，预拆 `gui.go`（435）、`streams.go`（428）；⑥ `core/internal/usecase/transfer`（2,845 → `<= 2,150`）：新建 `internal/xfrcore`，预拆 `scp_upload.go`（446）、`stream_transfer.go`（443）、`scp_download.go`（414）；⑦ `core/engine`（2,787 → `<= 2,200`）：下沉至 `internal/{assembly,engineutil}`，预拆 `facade_spec.go`（471）、`session_transfer.go`（369）；⑧ `core/internal/usecase/credential`（2,691 → `<= 2,250`）：下沉至 `internal/credutil`，预拆 `vault_control.go`（453）、`doctor.go`（368）；⑨ 同步预拆 `usecase/automation`（`playbook.go` 485、`batch_exec.go` 402）与 `mcpruntime/tools`（`tool_transfer.go` 395、`tool_nodes.go` 378）。 | `core/{osfs,ports/tck,internal/{sim,usecase/{session,observability,transfer,credential,automation},mcpruntime/tools},engine}/**` | `core/osfs` 留出 `>= 100–250 LOC`、其余目标包留出 `>= 500 LOC` 余量，受拆单文件 `<= 380 LOC`；严守 `sealed*()` 与 `WriteCanonical` 同包铁律；0 `xopsvet`/`.golangci.yml` 修改；0 对外 API 与行为变更。 |
| **`P0-T2`** | 无 | **根模块临界包零语义预拆解**：① `internal/entry/cli/cmdssh`（2,982 → `<= 2,200`）：下沉格式化/校验辅助至 `internal/sshfmt`，预拆 `ssh_run.go`（493）、`ssh_parse.go`（401）、`exec_parse.go`（392）；② `cmd/xops`（2,855 → `<= 2,200`）：下沉接线辅助至 `cmd/xops/internal/*`，预拆 `vault_wire.go`（401）；③ `internal/entry/cli/clikit`（2,838 → `<= 2,250`）：下沉纯选项解析工具至 `clikit/internal/optkit`，预拆 `flags.go`（388）、`hooks.go`（372）；④ `internal/entry/tui`（2,794 → `<= 1,800`）：新建 `internal/{tuitheme,tuiform,tuiview}` 下沉主题与纯视图渲染，预拆 `model.go`（448）、`controller.go`（434）、`view.go`（400）；⑤ `internal/entry/sftpshell`（1,948）：预拆 `commands_ops.go`（478）与 `parser.go`（475）。 | `internal/entry/cli/{cmdssh,clikit}/**`, `internal/entry/{tui,sftpshell}/**`, `cmd/xops/**` | 各目标包留出 `>= 500 LOC` 余量（`tui <= 1,800`），受拆单文件 `<= 380 LOC`；`tui/internal/**` 仅导 `bubbletea/v2` + `lipgloss/v2`；0 对外 CLI 行为与测试回归。 |

**`Gate GP0` 硬验收命令与通过标准**：
```sh
go run ./scripts/ci/verify.go --stage=xopsvet
go run ./scripts/ci/verify.go --stage=all
go run ./scripts/ci/verify.go --stage=cross
(cd core && GOWORK=off GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...)
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...
```
- **通过标准**：5 条命令全退 `0`；LOC 巡检确认所有受拆包达标；通过双路独立对抗评审（Carbon High + Neon XHigh）。

---

### Phase P1：`core/` 渐进端口、`osfs` 最小权限修复、`secret` TOTP 与 `sshnet/{priv,sftp}` 提权底座（纯 `core/`）

> **并行波次建议（`workspace:"share"`）**：`P1-T1` 先行落地端口/值对象/`osfs`/`secret`/`tck`/`sim` 并预登记本阶段及 P2 共享 `CoreKeys`；`P1-T2` 依赖 `P1-T1` 后实现 `sshnet/{priv,sftp}`（开工前先对 `WithPrivilegedStream` 最小骨架执行 `secrettaint`/`linearlease` 预验）。

| 任务 ID | 前置依赖 | 工作包内容 | 目标模块 / 包路径 | 验收重点 |
| :--- | :---: | :--- | :--- | :--- |
| **`P1-T1`** | `GP0` | **渐进端口、`osfs.PermissionTightener`、`secret.WithCanonicalOTPAuthURI`、`tck`/`sim` 与 `CoreKeys`**：① `core/ports/portval` + `core/ports`（精确类型别名零破坏重导出）：新增专用 **`PrivilegeStreamRequest`**（`Mode: InteractiveShell \| SFTPServer`，无伪造 `CommandPlan`）、具名可选接口 **`PrivilegedStreamPort`** / **`PrivilegedStreamHandle`**（仅方法级 `//xops:syncclosure` + 参数级 `//xops:borrowed`，`Signal(ctx, string) error`）、**`PrivilegedRemoteFSPort`**（仅方法级 `//xops:syncclosure`）、**`VaultMaintenancePort`**（`Inspect` / `Rewrap(ctx, req, currentPass, newPass)` / `Reencrypt(ctx, req, pass)` / `Clone` / `Restore` / `Prune` 及 12 个不可变值对象）、**`PermissionTightener`**（`TightenOwnerOnly`）；② `core/osfs` 实现 `PermissionTightener`（Unix `O_NOFOLLOW` + `uid == euid` `Fchmod(0700/0600)`；Windows Owner-Only DACL，保持 `< 3,000 LOC` 且 0 特权白名单变更）；③ `core/domain/secret` 新增 **`WithCanonicalOTPAuthURI`**（在 `secret.Do` 内直接读 `box.raw` 避开 `box.Use`，纯 Go RFC 4648 Base32 校验不导入 `"encoding/base32"`）；④ 扩展 `core/ports/tck`（`VaultMaintenanceFixture`/`PrivilegedStreamFixture`/`PermissionTightenerFixture`）与 `core/internal/sim` 确定性桩；⑤ 在 `core/domain/i18n` 与 `corecatalog/*` 预登记 P1 及 P2 公共 `CoreKeys`。 | `core/ports/**`, `core/osfs/**`, `core/domain/{secret,i18n}/**`, `core/internal/sim/**` | `core/osfs < 3,000 LOC`、`core/ports` 净增 `<= 150 LOC`、`core/events`/`pool`/`domain/{fsm,pathalg,execution}` `+0 LOC`；0 匿名断言；`go.work` 根模块零编译破坏；`tck` 与 `i18nguard` 规则 1–5 0 违例。 |
| **`P1-T2`** | `P1-T1` | **`sshnet/priv` 零启发式提权流与 `sshnet/sftp` 提权 `sftp-server`**：① `core/internal/sshnet/priv/stream.go` 实现 `Escalator.WithPrivilegedStream`：`stdinPipe := sess.StdinPipe()` 严守局部获取（满足 `secrettaint` `isAllowedPrivEscalationWrite`）；交互模式全部经 `/bin/sh -c` 包装先输出 128-bit `readyToken` 再 `exec` 目标登录 Shell（零提示符猜测）；退出回调后适配器通过 `atomic.Bool` 强制失效流句柄；② 非 PTY SFTP 模式仅放行 `sudo`（`-S`/`-n`）与 `doas -n`（交互 `su`/`doas` 或 `Defaults requiretty` 失败关闭返 `KeyPrivSFTPRequiresSudoOrNoPass`），在 **`stdout`** 上紧邻 `exec` 前输出 `XOPS_PRIV_SFTP_READY:<rand>\n`（按 7 路径标准表含 `/usr/local/libexec/sftp-server` 与 `/opt/homebrew/libexec/sftp-server` 或 `--sftp-server` 探测），剥离前置 MOTD/rc 噪音入 `diagBuf` 并拼接 `io.MultiReader(bytes.NewReader(tail), stdoutPipe)`；③ `core/internal/sshnet/sftp/privileged.go` 实现 `PrivilegedRemoteFSOpener`（合法导入 `sshnet/priv`，回调内调 `sftp.OpenStream` 并在 `conc.Nursery` 中持续排空 `stderr` 防窗口死锁，退出后 `atomic.Bool` 失效 `rfs`）。 | `core/internal/sshnet/{priv,sftp}/**`, `core/domain/i18n/**` | `secrettaint` 与 `linearlease` 0 违例、0 `//nolint:`；内存回环单测验证 128-bit `readyToken` 防 MOTD 欺骗、`stdout` 定界剥离前置噪音、`stderr` 排空防死锁、非 PTY `su`/`doas` 拒载、7 路径探测与 `goleak` 零泄漏。 |

**`Gate GP1` 硬验收命令与通过标准**（纯 `core/` 阶段，不打 Tag）：
```sh
go run ./scripts/ci/verify.go --stage=core
go run ./scripts/ci/verify.go --stage=cross
(cd core && GOWORK=off GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...)
(cd core && GOWORK=off go test -race -shuffle=on -count=20 ./internal/sshnet/priv/... ./internal/sshnet/sftp/... ./osfs/... ./domain/secret/...)
```
- **通过标准**：全部命令退出码 `0`；`core/events`/`core/internal/pool`/`core/domain/{fsm,pathalg,execution}` 保持 `+0 LOC`；通过双路独立对抗评审（Carbon High + Neon XHigh）。

---

### Phase P2：`core/` 用例服务、`mcpruntime` 细粒度能力与 `core/engine` 封板（纯 `core/`）

> **并行波次建议（`workspace:"share"`）**：Wave 1 并行执行 `P2-T1`（独占 `usecase/{session,transfer,automation}` + 独立 `corecatalog/usecase/p2_session_transfer.go`）与 `P2-T2`（独占 `usecase/{credential,inventory,observability}` + 独立 `corecatalog/usecase/p2_cred_inv_obs.go`），文件集 100% 互斥；Wave 2 待两者合入后执行 `P2-T3`（独占 `mcpruntime/**` + `core/engine/**` + `CoreKeys` 聚合冻结）。

| 任务 ID | 前置依赖 | 工作包内容 | 目标模块 / 包路径 | 验收重点 |
| :--- | :---: | :--- | :--- | :--- |
| **`P2-T1`** | `GP1` | **会话、传输与批处理核心用例（分支 A + B + D + F-exec 核心）**：① `usecase/session`（含 `sessrt`）：新增 `sessrt.RelayPreparedStream` 承接交互提权流（预查 `termPort.Size()`、回调内 `WithRawTerminal` + 立即 `ResizePTY` + `EscapeFilter` + `relayOutputMux`，`floor.Join(RiskDangerous)`）；`mux_dial.go` 遇 `hasPrivilege && wantPTY && UsesDirectNativeTTY` 按 `auto/autoask` 回退直连、`-S`/`yes` 返 `ErrUnsupported`；新增受门控 `ExecLocalCommandInShell`（要求 `ExplicitCLI: true && Process != nil`）；新增可选 **`RemoteSpillSpec`** 支持 `Exec`/`ExecPrivileged`/`BatchExec` 在**同一 `gate.WithAuthorized[CapExecute]` → `pool.WithLease` 作用域内**经 `(*pool.Lease).OpenRemoteFS` 完成前置 `Canonicalize` 绑定（`rfs.RealPath(".")` + `<$HOME>/.cache/xops-mcp/exec-<artifact_id>.log` + `BaseRisk >= RiskModerate`）与执行后同租约 `rfs.Lstat` 防软链 + `rfs.MkdirAll` + `rfs.WriteFileAtomic`（`0600`，`<= 10 MiB`）并返回非致命 `(SpillPath, SpillError)`；② `usecase/transfer`：注入 `PrivilegedRemoteFSPort`；`WithoutOperatorReadFS()` 同步置 **`disallowLocalFsOp = true`**；新增 `BatchSCPUpload`（聚合审批 + `--fail-fast`）、`RelayRemoteTransfer`（复用 `pool.WithMultiLease` 内置排序去重 + 两阶段防同 `(dev,ino)`/子树重叠自拷贝 + 双端 Round-2 规范化与双计划 `OperationBinding` + 嵌套提权 + `MaxConnsPerHop` 提示）、`CopyRemoteFile`、单租约 **`StatTree`**、`LocalFsOp`（`ExplicitCLI: true`，`ScopedLocalOnly` 锁 `sandboxRoot` 否则锚 `s.localDir` 父目录 + `SymlinkReject` + `ProtectedMatcher` + 后序 `lrm -r`）与补丁 `fuzzy_indent`（多命中严格 fail-closed 返冲突行号）；③ `usecase/automation`：开放批量 `exec` 提权（并发走 `PasswordRef`/节点继承/免密；`--prompt-password` 严格在 `PromptSecret` 回调内**单协程顺序循环 `0 n.Go`**）与批量 `PlanKindScript`。 | `core/internal/usecase/{session,transfer,automation}/**`, `core/domain/i18n/internal/corecatalog/usecase/p2_session_transfer.go` | `core/events`/`pool` `+0 LOC`；批量 `--prompt-password` `linearlease` 0 违例与 0 TTY 抢占；`RemoteSpillSpec` 验证 `strict_agent` 单次审批闭环（含 `/root/.cache` 前置升格 `RiskDangerous` 与后置 I/O 失败非致命保留 `ExecutionOutcome`）；中继防自拷贝/子树重叠与零临时文件测试；`StatTree` 单租约单审计验证；`LocalFsOp` MCP 纵深拒绝与后序 `lrm -r` 测试。 |
| **`P2-T2`** | `GP1` | **凭据维护、资产入库、`doctor --fix` 与 Docker 可观测用例（分支 C + E + F 核心）**：① `usecase/credential`：经 `VaultControlRouter.ControlFor` → 具名 `VaultMaintenancePort` 实现 `InspectVault`（`CapInspect`）及 `RewrapVault`（含切换 `key_file` 联动 CAS 更新 `config.yaml`）/ `ReencryptVault` / `CloneVault` / `RestoreVault` / `PruneVault`（均 `CapMutate` + `RiskDangerous`）；为 `Service` 装配 `ScopedRootFS`、`KeySignerPort`（`InspectPrivateKeyFingerprint`）、`AuditReconcileFunc` 与路径实现 **`DoctorFix`**（`--dry-run` + `CapMutate` + 4 类确定性安全修复白名单）；② `usecase/inventory`：新增单次 CAS 3 实体原子 **`UpsertManagedNodeBundle`**（`Host`+`Identity`+`Node`）、`RememberTarget`（仅显式 CLI，零明文密码、拒覆写同名节点）与 `EnrollTOTP`（调用 `secret.WithCanonicalOTPAuthURI`）/ `EnrollChallenge`；③ `usecase/observability`：新增 **`ListDockerContainers`**（`CapInspect` 只读 `docker ps --no-trunc --format ...` + 容器名正则严校，零 `/var/log/*.log` 扫描）。 | `core/internal/usecase/{credential,inventory,observability}/**`, `core/domain/i18n/internal/corecatalog/usecase/p2_cred_inv_obs.go` | `doctor` 默认 0 写副作用断言与 4 类白名单边界测试；3 实体 CAS 冲突原子回滚测试；`EnrollTOTP` 零明文落盘；`ListDockerContainers` 恶意容器名过滤测试。 |
| **`P2-T3`** | `P2-T1`, `P2-T2` | **`mcpruntime` 4 项增强与 `core/engine` 门面封板**：① `protocol/schemas_spec.go` + `tool_exec.go`：`terminal_exec` 增 `max_inline_bytes`、`spill_mode`（默认 `"local_artifact"` 走 `ScopedRootFS(artifactRoot)`；`"remote_cache"` 直接透传 `RemoteSpillSpec` 交由 `P2-T1` `usecase/session` 在单作用域 `gate`+`lease` 内完成前置绑定与后置落盘，零二次调用 `r.transfer`，非致命 `spill_error` 保留 `ExecutionOutcome` 与折叠预览并返回 `artifact_id`）；② `tool_file.go`：`read` 增行号切片、`stat` 接入单租约 `StatTree`（`tree_depth 0..2` + `max_entries`）、`patch` 接入 `fuzzy_indent` 与 `.json` `encoding/json/v2` `lint_warning`；③ `tool_transfer.go`：新增一次性沙箱动作 **`action: "upload" | "download"`**（`recursive: false|true`，`r.transferRoot.IsNone()` fail-closed，走 `SCPUpload` `NewScopedUploadSource`/`SCPDownload` + `SymlinkReject`）；④ `tool_tunnel.go` + `doc.go` + `server.go`：向 `RegistryConfig` 注入 `Clock`，增 `action: "list"`、256 条有界 `request_id` 幂等表（含并发在途锁、`specDigest` 绑定 5 维防漂移、`ReusedExisting` 与已关闭句柄语义）、`ttl_seconds uint64` + `conc.Nursery` 托管回收（在 `Server.Close` 与 `ClearTrackedHandles` 确定性清理并写审计/事件）；⑤ `core/engine` + `internal/assembly`：装配 `PrivilegedRemoteFSOpener` 与 `DoctorFix` 依赖，暴露全部新门面方法（MCP 侧物理不挂载 `RememberTarget`/`LocalFsOp`/`ExecLocalCommandInShell`），冻结 `CoreKeys` 并扩充 DST 场景。 | `core/internal/mcpruntime/**`, `core/engine/**`, `core/domain/i18n/**` | MCP 物理隔离验证（`OperatorReadFS == nil`/`Interaction == nil`/`DisallowForwardAgent == true`/`disallowLocalFsOp == true`）；`remote_cache` `strict_agent` 零二次审批死锁且落盘失败不丢执行结果；`tunnel` 虚拟时钟 TTL 回收 + `goleak` 0 泄漏；10,000 种子 DST 全绿。 |

**`Gate GP2` 硬验收命令与通过标准**（纯 `core/` 封板验证，**不提前打 `core/v1.4.0` Tag**）：
```sh
go run ./scripts/ci/verify.go --stage=core
go run ./scripts/ci/verify.go --stage=cross
go run ./scripts/ci/verify.go --stage=dst
(cd core && GOWORK=off GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...)
(cd core && GOWORK=off go test -race -shuffle=on -count=50 ./conc/... ./internal/foundation/... ./internal/mcpruntime/tools/...)
```
- **通过标准**：全部命令退出码 `0`；10,000 种子 DST 全绿；50 轮竞态 0 失败；`go.work` 根模块零编译破坏；通过双路独立对抗评审（Carbon High + Neon XHigh）。

---

### Phase P3：宿主适配器、`cmd/xops` 接线、CLI 主干与 P1–P3 双语词库同步（根模块）

> **并行波次建议（`workspace:"share"`，v1.1 修正消除文件冲突）**：
> - **Wave 1** 双路并行：`P3-T1`（独占 `internal/host/**` + `cmd/xops/**`）∥ `P3-T2`（独占 `internal/entry/cli/{progressui,clikit,cmdssh,cmdtransfer}`）；
> - **Wave 2** 待 Wave 1 合入后执行 `P3-T3`（独占 `internal/entry/cli/{cmdasset,cmdops}`、向 `cmdssh`/`cmdtransfer`/`clikit` 补挂 `--remember`，并集中同步 P1–P3 `internal/i18n/locales/{en,zh}/*.yaml` 确保 `Gate GP3` 100% 双射通过）。

| 任务 ID | 前置依赖 | 工作包内容 | 目标模块 / 包路径 | 验收重点 |
| :--- | :---: | :--- | :--- | :--- |
| **`P3-T1`** | `GP2` | **`offline.Vault` 6 项运维 + `sys.ResolveSelfExecutable` + `cmd/xops` `--kdf-helper` 接线**：① `internal/host/vault/offline` 实现 `ports.VaultMaintenancePort`（`Inspect`/`Rewrap`/`Reencrypt`/`Clone`/`Restore`/`Prune`）：兼容 `generation == 0`、`PutAndVerify`/`Delete` 持 `vault.meta.lock` `LockShared` 与 `Reencrypt`/`Rewrap` `LockExclusive` 互斥、内存 `v.generation` 过期检测、`Reencrypt` 紧凑函数守 `tracesOnlyToSafeAEAD` 0 违例、`Prune` 严禁删活跃 `.lock`；② `internal/host/sys` 导出 `ResolveSelfExecutable() (string, error)`（四平台原生可用零 cgroup 硬依赖，自动识别 `*.test` 回退进程内）；③ `cmd/xops/main.go` 在 **`i18n.LoadCatalog()` 之前**最前置分发 `--kdf-helper` → `helper.ServeArgon2idWorker(stdin, stdout)`；`cmd/xops/vault_wire.go` 在 `:92` 与 `:276` **双构造路径**注入 `KDFProcess` + `ports.NewProcessSpec(...)`；并在 `cmd/xops/internal/*` 备妥 `sftpshell` 窄适配器（`RawTerminal` + `HistoryStore`）。 | `internal/host/vault/offline/**`, `internal/host/sys/**`, `cmd/xops/**` | `offline` 通过 `tck.VaultMaintenanceFixture`、`generation == 0` 升级与崩溃恢复注入测试、50 轮读写/维护并发 `-race` 测试、`secrettaint`/`osboundary` 0 违例；`--kdf-helper` 零词库分配单测全绿。 |
| **`P3-T2`** | `GP2` | **CLI 统一提权、`scp` 批量/中继、纯 Go 进度条与 `exec` 脚本模式（分支 A + B）**：① 新建 `internal/entry/cli/progressui`（纯 Go ANSI 进度条，订阅 `events.TransferProgressEvent`，仅写 `stderr`，`--json`/`-q`/`--no-progress`/非 TTY 静默）；② `clikit` 抽离统一提权选项解析并同步更新 `clikit/lang_scan.go`（含 `scanSSHOrExecPre` 登记 `--shell` 与全量提权/SFTP 前置标志）及解析器/预扫描一致性表测；③ `cmdssh`：`ssh` 接入统一提权选项（单命令 + 交互 PTY 交接）；`exec` 解除 `exec_parse.go:385-387` 批量提权禁令（`--prompt-password` 自动单协程顺序执行并提示）、新增前置 `--shell <file\|->` 与无位置命令非 TTY stdin 自动脚本模式（严保位置命令 stdin 透传）；④ `cmdtransfer`：`scp` 接入统一选择器批量上传、双远端纯内存直转（含可选 `--src-privilege`/`--dst-privilege`）、提权选项、`--sftp-server` 与进度条；`sftp` 15 个单步命令与交互入口接入提权与 `--sftp-server`。 | `internal/entry/cli/{progressui,clikit,cmdssh,cmdtransfer}/**` | 0 新增外部依赖；`progressui` 零污染 `--json` `stdout`；`exec` 5 态消歧矩阵全绿；`scp` 拒 `--ifile`；`lang_scan` 一致性测试全绿。 |
| **`P3-T3`** | `P3-T1`, `P3-T2` | **CLI 资产探测/入库/Vault 运维/MFA/`doctor --fix` + P1–P3 双语词库双射同步（分支 C + F CLI）**：① `cmdasset`：新增 `hosts probe [--all/--tags/--nodes] [--privilege] [--save] [--json]`、`hosts add-node --verify`、`creds {inspect, rewrap, reencrypt, clone, restore, prune} [--store <name>]` 与 `creds {enroll-totp, enroll-challenge}`；② `cmdssh`/`cmdtransfer`/`clikit`：`ssh`/`scp`/`sftp` 新增显式 CLI 专属 `--remember [--alias <name>]`（同步 `lang_scan.go`）；③ `cmdops`：`doctor` 新增 `--fix [--dry-run] [--yes] [--json]`（默认严格只读）；④ **同步补齐 P1–P3 引入的全部 `CoreKeys` 与 `RootKeys` 在 `internal/i18n/locales/{en,zh}/*.yaml` 的双语词条**，确保 `Gate GP3` `TestEmbeddedCatalogBijectionAndFallbackParity` 100% 通过。 | `internal/entry/cli/{cmdasset,cmdops,cmdssh,cmdtransfer,clikit}/**`, `internal/i18n/**` | 全新增命令支持确定性 `--json` 输出与退出码契约；`doctor` 不带 `--fix` 零写盘断言；`cross_layer_render_test.go` 与 `enLoc.RenderError(err) == err.Error()` 全绿；`i18nguard` 规则 1–5 0 违例。 |

**`Gate GP3` 硬验收命令与通过标准**（`go.work` 联合校验，含 100% i18n 双射）：
```sh
go run ./scripts/ci/verify.go --stage=all
go run ./scripts/ci/verify.go --stage=cross
(cd core && GOWORK=off GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...)
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...
```
- **通过标准**：全部命令退出码 `0`；全仓 `xopsvet` 与 `internal/i18n` 双射 0 违例；通过双路独立对抗评审（Carbon High + Neon XHigh）。

---

### Phase P4：交互式工作台（`sftpshell` + `tui`）与 P4 双语词库/`rootcatalog` 分包收口

> **并行波次建议（`workspace:"share"`）**：Wave 1 并行执行 `P4-T1`（独占 `internal/entry/sftpshell/**` + `cmd/xops` 对应钩子）∥ `P4-T2`（独占 `internal/entry/tui/**`）；Wave 2 由 `P4-T3` 集中补齐 P4 `internal/i18n/**` 双语词条并完成 `rootcatalog` 兄弟叶包拆分收口。

| 任务 ID | 前置依赖 | 工作包内容 | 目标模块 / 包路径 | 验收重点 |
| :--- | :---: | :--- | :--- | :--- |
| **`P4-T1`** | `GP3` | **`sftpshell` 纯 Go 行编辑器与全量受门控命令（分支 D）**：① 新建 `sftpshell/internal/{lineedit,complete,history}`：纯 Go UTF-8 字素/列宽编辑、Bracketed Paste、`Ctrl+R` 反向搜索、命令/远端/本地 Tab 补全、500 行持久化历史（`--no-history` 可关）、动态 `sftp:<cwd>> ` 提示符与非 TTY batch 遇错即停；② 严守**单行 `RawTerminal.WithRaw` 退场后再派发命令**（零嵌套 raw 死锁）且严禁将 `borrowed` `term` 存结构体或捕获入 `n.Go`（先提取 `resizeCh := term.ResizeEvents()`）；③ 经具名可选 `ExtendedShellClient` 保持 `TransferClient` 测试桩兼容，补齐 `glob`（上限 1,000）、远端 `cp`、`ll`/多列 `ls`、覆写确认（`-f`）、`progressui` 进度条、`lmkdir`/`lrm`(后序递归)/`lcp`/`lmv`（走 `Engine.LocalFsOp`）、`!`/`lexec`（走 `Engine.ExecLocalCommandInShell`）、`shell`/`exec`（走 `Engine.InteractiveSSH`/`Exec`）。 | `internal/entry/sftpshell/**`, `cmd/xops/**` | `sftpshell` 0 `os`/0 `osfs`/0 `ports`/0 `host/**`、0 新增外部依赖；`FuzzLineEditVTParser` 精确 Fuzz 全绿；`linearlease` 0 违例；安全对抗单测确认本地写与 `!`/`exec` 100% 过 `gate` + `blocked_patterns` + `ScopedRootFS`。 |
| **`P4-T2`** | `GP3` | **`tui` 全功能管理与观测工作台（分支 E）**：① 在 `tui/internal/{tuitheme,tuiform,tuiview}` 纯 `bubbletea/v2` + `lipgloss/v2` 实现明暗自适应主题（`tea.BackgroundColorMsg`）、彩色进度条、文本与纯 `[]byte` 掩码输入控件（零 `string` 转换、submit/cancel/ESC 全路径 `clear(buf)`）、3 实体节点 CRUD 表单、批量标签弹窗与日志源选择器；② 经具名可选接口保持 `EngineClient` 测试桩兼容，接线单次 CAS `UpsertManagedNodeBundle`（含 `Ctrl+T` 异步 `ProbeShell`）、`d` 确认删除、多选 `Space`/`a`/`v` + 批量标签 `g`、`Ctrl+L`/`Ctrl+U` Vault 加解锁（走 `Engine.VaultUnlockFromBytes` 零白名单扩张）、监控 `p`/`Space` 暂停与 `s`/`o` 升降序；③ 日志视图实现手动路径 + `Engine.ListDockerContainers` 容器选择器 + 滚屏与 `/`/`f`/`h` 搜索过滤高亮（**零 `/var/log/*.log` 自动扫描**），全视图保持大写 `L` 双语热切。 | `internal/entry/tui/**` | `tui` 根包 `<= 2,500 LOC`、单文件 `<= 500 LOC`；`archbound` 确认仅导 `bubbletea/v2` + `lipgloss/v2`；全交互流无头 Elm 单元测试与 `-race` 全绿；静态断言零 `/var/log/*.log` 枚举。 |
| **`P4-T3`** | `P4-T1`, `P4-T2` | **P4 双语词库双射收口与 `rootcatalog` 兄弟叶包拆分（0 `xopsvet` 变更）**：补齐 `sftpshell` 与 `tui` 全部新增 `RootKeys` 在 `internal/i18n/locales/{en,zh}/*.yaml` 中的双语词条；若 `internal/i18n/internal/rootcatalog` 逼近 2,700 LOC，遵循 `tools/xopsvet/analyzers/archbound/rules.go:94-105`，改为由 **`internal/i18n` 直接导入**兄弟叶包 `internal/i18n/internal/rootcatalog/{cli,tui,sftp,vault}`（每包生产仅导 `"slices"`，`rootcatalog` 本身不路由子包，0 `xopsvet` 变更）并在 `keys_root_spec.go` 汇总；全量验证双射与跨层渲染。 | `internal/i18n/**` | `cross_layer_render_test.go`、`TestEmbeddedCatalogBijectionAndFallbackParity` 与 `enLoc.RenderError(err) == err.Error()` 全绿；`i18nguard` 规则 1–5 0 违例。 |

**`Gate GP4` 硬验收命令与通过标准**（`go.work` 全仓联合验收，**仍不提前打 `core/v1.4.0` Tag**）：
```sh
go run ./scripts/ci/verify.go --stage=all
go run ./scripts/ci/verify.go --stage=cross
go run ./scripts/ci/verify.go --stage=dst
(cd core && GOWORK=off GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...)
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...
go test -run='^$' -fuzz='^FuzzLineEditVTParser$' -fuzztime=5s ./internal/entry/sftpshell/internal/lineedit
```
- **通过标准**：全部命令退出码 `0`；通过双路独立对抗评审（Carbon High + Neon XHigh）。

---

### Phase P5：四平台 E2E、`core/v1.4.0` 锁版、RFC/宪法与双语文档/Skill 收口

| 任务 ID | 前置依赖 | 工作包内容 | 目标模块 / 路径 | 验收重点 |
| :--- | :---: | :--- | :--- | :--- |
| **`P5-T1`** | `GP4` | **四平台原生 / 真实 `sshd` / Docker 端到端与本地 KVM CI 验收（锁版前收敛全部 `core/` 修复）**：① Linux 原生实测：真实本地 `sshd` 验证 `ssh --sudo` 交互 PTY、`scp --sudo`/`sftp --sudo` 提权 `sftp-server` 读写（含 MOTD 噪音抗干扰）、`scp` 批量与纯内存直转、批量 `exec --sudo` & `--shell`/stdin 脚本、真实编译二进制 `--kdf-helper` 子进程隔离、`offline.Vault` 6 项运维（含 `generation == 0` 升级与 `reencrypt` 崩溃恢复）、`sftpshell` 真 PTY 行编辑与门控、TUI 无头+TTY 冒烟、真实 Docker 容器 `ListDockerContainers` + 日志流、`doctor --fix`、MCP 4 项细粒度能力 E2E；② 本地 KVM 多平台 CI（参照 `./scripts/local-ci/run.sh --gate g5`）实测 macOS、Windows（ConPTY + Windows `--kdf-helper` + `PermissionTightener` DACL + 旁路锁）与 FreeBSD（零 cgroup `--kdf-helper` + `/usr/libexec/sftp-server` & `/usr/local/libexec/sftp-server`）；③ 实测中暴露的所有 `core/` 边角修复均在锁版前收敛并复过 `GP4`。 | `cmd/xops/*_e2e*_test.go`, 本地 KVM / 原生 Runner | 按平台诚实原则记录四平台真实执行结果，零虚假宣称；所有 `core/` 缺陷在锁版前 100% 清零。 |
| **锁版里程碑** | `P5-T1` | **正式锁定 `core/v1.4.0`（仅在 `P5-T1` 全绿后执行）**：确认 `core/` 无剩余修复后打 **`core/v1.4.0`** Git Tag，更新根 `go.mod` 锁定 `github.com/wentf9/xops-cli/core v1.4.0`（永久 0 `replace`），立即执行三模块 `GOWORK=off` 独立全量验收。 | `core/go.mod`, `go.mod` | `verify.go --stage=all --gowork-off` 与 `--stage=cross --gowork-off` 100% 全绿。 |
| **`P5-T2`** | 锁版里程碑 | **RFC、工程宪法、差异分析与中英双语文档/Skill 收口**：① `docs/development/v2-architecture-rfc.md` 正式登记 **ADR-020**；② `AGENTS.md` 更新 `core/v1.4.0` 版本、最新双语词条总数与文档导航头；③ `docs/development/v2-feature-diff.md` 更新 6 大分支补齐状态；④ 同步中英双语用户文档（`docs/reference/index.md`、`docs/en/reference/index.md`、`docs/reference/mcp/**`、`docs/guide/{ssh,transfer,vault,tui,mcp,doctor}*.md`、`docs/en/guide/**`、`README*.md`）与 `skills/xops-agent/**`（含新 CLI 标志、MCP `terminal_exec` 折叠/`file` 行号与单租约树与模糊补丁/`transfer` `upload`+`download`/`tunnel` `list`+`request_id`+`ttl_seconds` 契约）。 | `docs/**`, `AGENTS.md`, `README*.md`, `skills/xops-agent/**` | `npm run docs:check`、`npm run docs:build` 与 `test_ci_changes.py` 全绿；中英双语页面 100% 目录/章节对齐。 |

**`Gate GP5` 最终发布验收命令**：
```sh
go run ./scripts/ci/verify.go --stage=all --gowork-off
go run ./scripts/ci/verify.go --stage=cross --gowork-off
go run ./scripts/ci/verify.go --stage=dst
(cd core && GOWORK=off GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...)
GOWORK=off GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...
npm run docs:check
npm run docs:build
python3 -m unittest discover -s scripts -p test_ci_changes.py -v
```
- **最终通过标准**：全部 8 条验收命令退出码 `0`；三模块 0 `replace`、0 `xopsvet` 违例、0 新增三方依赖；通过最终双路独立对抗评审（Carbon High + Neon XHigh）。
