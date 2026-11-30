# XOps v2 SSH 与 OpenSSH 兼容性补齐分阶段实施计划

> **关联设计规范**：[XOps v2 SSH 与 OpenSSH 兼容性全量补齐设计规范（ADR-019）](./v2-openssh-compat-design.md)  
> **关联工程宪法**：[AGENTS.md](../../AGENTS.md) · [Architecture RFC](./v2-architecture-rfc.md) · [v1 vs v2 功能差异分析](./v2-feature-diff.md) · [本地多平台 CI 指南](./v2-local-multiplatform-ci.md)  
> **计划状态**：**已实施完成（v2.2 — Phase S0–S5 全量闭环，初锁 `core/v1.3.0` @ `e97817fe`，经多平台修复升级锁定 `core/v1.3.1` @ `7bfe86e5` 并经原生 Mux 活跃会话计数 happens-before 修复锁定 `core/v1.3.2` @ `71c4e51d`，已正式登记 ADR-019 至 [Architecture RFC](./v2-architecture-rfc.md)）**

> [!IMPORTANT]
> **执行铁律、渐进兼容与锁版时机**
> 1. 全流程严守 **Go 1.27+**（`CGO_ENABLED=0`）、三模块 0 `replace`、外层不设 `GOWORK=off`（由 `scripts/ci/verify.go` 管控）与全量过闸纪律；
> 2. **Phase S0** 为纯零语义变更 LOC 与临近 500 行单文件预拆解，先行消除逼近 3,000 LOC 的包容量与单文件瓶颈（含 `LayerCoreOSFSUnixIPC` 对称注册与 `option/optval`、`ports/portval`、`sim/simports` 零破坏叶包抽离）；
> 3. **Phase S1–S3 渐进增量兼容原则**：S1–S3 聚焦 `core/` 模块内部演进，但必须保持 **`go.work` 下根模块源码零编译破坏**——保留既有访问器/构造器（如 `ForwardAgent() bool`/`WithForwardAgent(bool)`），全部新增出站端口扩展能力均以**具名可选接口**（`CanonicalOpenSSHConfigSource`、`SecretPromptCapable`、`SuspendableTerminalHandle`、`NativeTTYFDProvider`、`SubsystemRemoteSession`、`DirectTTYRemoteSession`、`MuxServeOptionsPort`）增量暴露，确保 `Gate GS1`–`GS3` 执行 `verify.go --stage=core` + `verify.go --stage=cross` + FreeBSD 交叉编译全绿；同时每阶段同步 `corecatalog` 并过 `i18nguard` 规则 1–5（双语 YAML 双射由 `S4-T2` 集中收口并由 `GS4` `--stage=all` 验证）；
> 4. **延后至 `S5-T1` 实测后锁 `core/v1.3.0`**：`Gate GS4` 仅执行 `go.work` 联合验收（不提前打 Tag）；待 **`S5-T1`** 完成 Linux/macOS/Windows/FreeBSD 原生与真实 `sshd` 端到端实测并收敛全部 `core/` 边界修复后，再正式打 **`core/v1.3.0`** Tag、更新根 `go.mod` 并执行 `verify.go --stage=all --gowork-off`，随后推进 `S5-T2` 与 `GS5` 终验；
> 5. 全部 10 大 `xopsvet` 分析器**零安全/特权护栏放宽**（`AllowOSFSPrimitives`、`AllowNolint`、`AllowSecretPlaintext` 与 `osboundary` 零扩张；S0-T1 仅为 `core/osfs` 登记与既有 `winpipe` 1:1 对称、0 `"os"`/0 `osboundary`/0 `//nolint:` 的窄子层 **`LayerCoreOSFSUnixIPC`** `core/osfs/internal/unixipc`，并同步 `.golangci.yml` 与 `AGENTS.md` §2/§4 为四层 OSFS TCB；`option/optval`、`ports/portval`、`sim/simports`、`tunframe`、`sshfmt`、`sessplan`、`sessrt`、`invresolve` 均 0 `xopsvet` 变更）、非特权包（含 `core/osfs/internal/{osfsutil,unixipc}`）与全仓测试文件 0 `//nolint:`、改逻辑必同步简体中文注释。

---

## 1. 阶段依赖拓扑（Phase S0 – Phase S5，16 工作包，6 道硬门禁 + 锁版里程碑）

```mermaid
flowchart TD
    S0A["S0-T1: 核心临界包预拆与四层OSFS校准 (unixipc+osfsutil/option-optval/ports-portval/sim-simports/session/inventory/engine/sshnet)"] --> GS0{"Gate GS0: 零行为变更拆解 + verify(xopsvet/all/cross) + FreeBSD"}
    S0B["S0-T2: 根模块临界包与单文件预拆解 (cmdssh/cmd/xops wire+hooks/clikit lang_scan/sys interact)"] --> GS0

    GS0 --> S1A["S1-T1: E1+E2+A2+B1 域模型 (57项/AdHoc双态/ForwardAgentSpec/AuthAgent指纹/Plan冻结/E3分词)"]
    GS0 --> S1B["S1-T2: 渐进兼容端口契约 (CanonicalResolver/CanonicalSource/SecretPromptCapable/DiagnosticSink/通道快照/具名可选接口)"]
    GS0 --> S1C["S1-T3: D1+D3 core/osfs+unixipc 最小特权原语 (OpenNullDevice/单FD SendUnixFD+RecvUnixFD/TerminalSizeOfFD)"]
    S1A --> GS1{"Gate GS1: verify(core+cross) + FreeBSD + 单包精确Fuzz"}
    S1B --> GS1
    S1C --> GS1

    GS1 --> S2A["S2-T1: P0 A1+A3 转发引擎 (L3 4B AF+严校验+小窗仿真/L2 ErrUnsupported/-R防SSRF/-D Unix)"]
    GS1 --> S2B["S2-T2: B1+B2+E3 拨号与认证 (统一pubkey管线/惰性AlgorithmSigner+TOCTOU+暂停deadline/PEM回调/先分词ProxyCommand)"]
    GS1 --> S2C["S2-T3: A2+C1+C3 传输数据面 (ForwardAgent路由+Disallow开关+先Cancel关闭+通道排空/StartSubsystem/DiagnosticSink)"]
    GS1 --> S2D["S2-T4: D2+D3+A1-mux 引擎 (XOpsCOpenTUN单包帧/HELLO+ForwardAgent+Subsystem+conninfo+channels/多文件SCM_RIGHTS)"]
    S2A --> GS2{"Gate GS2: verify(core+cross) + FreeBSD + FuzzTUNFrame"}
    S2B --> GS2
    S2C --> GS2
    S2D --> GS2

    GS2 --> S3A["S3-T1: usecase/inventory + v2.2渐进契约 (两轮DNS+AdHoc隔离 / MuxServeOptionsPort+ConfineUnixRoot / plan.WithoutLeafControlPolicy / osfs.ConfineRoot)"]
    GS2 --> S3B["S3-T2: usecase/session + mux + gate (删TUN旁路/sessrt.relayOutputMux/5x4自定义Agent路由/单实例MuxServeOptions/floor.Join/C2先gate后lease)"]
    GS2 --> S3C["S3-T3: mcpruntime隔离加固 + core/engine装配 (独立MCPSession/MCP -L+-D Unix+TCP回环+ScopedRootFS预检/原生Mux作用域门控闭环/CoreKeys冻结)"]
    S3A --> GS3{"Gate GS3: verify(core+cross+dst) + FreeBSD + 50轮竞态"}
    S3B --> GS3
    S3C --> GS3

    GS3 --> S4A["S4-T1: internal/host (openssh canonical与!canonical+ssh -G差分 / sys Resolver+Askpass+Suspend+writeMu+TCK+DetachSelf / yamlcodec)"]
    GS3 --> S4B["S4-T2: internal/entry + cmd/xops (clikit三元组与7调用方+lang_scan/无损-v/-q/-W/-f/hooks透传Stdin/i18n双语100%双射)"]
    S4A --> S4C["S4-T3: internal/migrate 联动 (5项canonicalize_*与ForwardAgentYAML直迁/清理废弃符号词条与E2E)"]
    S4A --> GS4{"Gate GS4: go.work 三模块 verify(all+cross+dst) + FreeBSD"}
    S4B --> GS4
    S4C --> GS4

    GS4 --> S5A["S5-T1: 四平台原生/真实sshd E2E验收 (TUN L3/SCM_RIGHTS双向/SSH_ASKPASS/-f后台/Windows ConPTY+NamedPipe)"]
    S5A --> LOCK{"锁版里程碑: 打 core/v1.3.0 Tag + 根 go.mod 锁版 + verify --gowork-off"}
    LOCK --> S5B["S5-T2: RFC ADR-019登记与INV-D2修订 + AGENTS.md + 双语用户文档(ssh/migration)与skills同步"]
    S5B --> GS5{"Gate GS5: verify(all+cross+dst --gowork-off) + FreeBSD + docs:check/build + test_ci_changes"}
```

---

## 2. 分阶段工作包与验收门禁明细

### Phase S0：临界包与临界单文件零语义预拆解

| 任务 ID | 工作包内容 | 目标模块 / 包路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`S0-T1`** | **核心模块临界包与临界单文件预拆解（零行为变更，含熔断 #1/#2、`ports` 扩容与 `sessrt` 解耦）**：① **`core/osfs`（2,949 → ~2,837，熔断 #1）**：在 `tools/xopsvet`（`vetutil/pkgclass.go`、`archbound/{rules,rules_stdlib,rules_external,symbols}.go` 及正负用例）、`.golangci.yml`（`osfs-internal-decoupling` + 对称 `osfs-winpipe-decoupling`/`osfs-unixipc-decoupling`）与 `AGENTS.md`（§2/§4 四层最小特权 OSFS TCB）登记对称窄内部子层 **`core/osfs/internal/unixipc`**（`LayerCoreOSFSUnixIPC`，与 `winpipe` 1:1 镜像，`AllowOSFSPrimitives=false`、0 `osboundary` 变更、0 `//nolint:`、**0 `"os"`/`"os/*"`**、0 `unsafe`/`syscall`/`reflect`/`path/filepath`/`x/sys/windows`、0 反向导入 `osfs`/`winpipe`/`osfsutil`，仅放行 `core/{domain,ports}`、`x/sys/unix` 与过全部四道 `checkOSFSNetSymbols` 防线的 `"net"`）；下沉零特权逻辑至 `core/osfs/internal/osfsutil`（`BorrowedReader`/`BorrowedWriter`、UID/权限校验、`EffectiveSocketFilePerm`；`ParsedWindowsACE` 留于 `core/osfs/winsec.go` 保持公开 `go doc` 字段可见）并下沉 `BorrowedUnixListener`/`RunUnixRawControl`/`CloseUnixListenerSafe` 至 `core/osfs/internal/unixipc/listener.go`（腾出 ~163 行余量）；② **`core/domain/option`（2,947 → ~2,340，熔断 #2）**：抽离内聚非封闭值对象（`Forward*`/`Tunnel*`/`Control*`/`IdentityAgent*`/`PreferredAuthList`/`EscapeChar*`/`RemoteCommand*`/`Env*` 及 JSON/Text 编解码）至无环公开叶包 **`core/domain/option/optval`**（`LayerCoreDomain`，原生可导入 `internal/optparse`，0 `xopsvet`/`.golangci.yml` 变更），在 `option` 以精确别名 `type X = optval.X`、`const C = optval.C`、`var ErrX = optval.ErrX` 与单行 `func` 转发器零破坏重导出（封闭和类型 `ProxyRoute` 留原包，`//xops:opaque`/`//xops:failclosed` 仅保留于 `optval` 原定义，改写 `parse_solver_test.go` 中的 `new(T)` 为 `var dst T`）；同步预拆 `optparse/forward.go`（471）与 `optparse/spec_table.go`（402）；③ **`core/ports`（2,588 → ~2,085，前置扩容）**：抽离内聚非枚举值对象（`SecretPromptRequest*`/`ConfirmRequest*`/`TextPromptRequest*`/`ApprovalDecisionResponse`/`LocalIdentityInfo*`/`ProcessSpec*`/`ProcessResult*`/`TerminalSize`/`Revision`/`InventorySnapshot`/`DurabilityOutcome`/`JournalGenerationSnapshot`/`OpenSSHVirtualHost*` 及 JSON 编解码）至无环公开叶包 **`core/ports/portval`**（`LayerCorePorts`，导入 `internal/portscheck`，0 `xopsvet`/`.golangci.yml` 变更），原位保留全部 12 枚举与全部端口接口（`//xops:syncclosure`/`//xops:borrowed`），经精确别名/哨兵/单行转发器零破坏重导出（腾出 ~915 行余量）；同步预拆 `ports/transport.go`（254 → `transport.go` + `mux.go`）、`portscheck/validate.go`（431）与 `tck/downstream.go`（411）；④ `core/internal/usecase/session`（2,944）：将纯无状态规划/格式化/策略构建下沉至 **`internal/sessplan`**（保持 ~2,010 行、~990 行余量承接 S3-T2 `EscapeFilter` 与 `SSHPolicyPlan` 扩展），并将并发运行期驱动（`ManagedPTY`/`ManagedMuxMaster`）独立抽入无环兄弟叶包 **`core/internal/usecase/session/internal/sessrt`**（`LayerCoreUsecase`，0 `xopsvet`/`.golangci.yml` 变更），同步预拆 `mux.go`（463）、审视 `escalate_probe.go`（490）；⑤ `core/internal/usecase/inventory`（2,887）：新建无环叶包 `internal/invresolve` 并拆 `resolve.go`（423）（留意 `pending_enroll.go` 461 / `crud.go` 453）；⑥ `core/engine`（2,749 → 下沉至 `internal/{assembly,engineutil}`）、`core/internal/sim`（2,697 → 抽离至无环子包 **`core/internal/sim/simports`**，与既有 `sim/memtree` 路径一致，补齐 **`type ProcessHandler = simports.ProcessHandler`** 别名、保留 `SimShellProbe.ProbeShell` 的 `//xops:borrowed` 且 `//xops:opaque`/`failclosed` 仅标于 `simports` 原定义）、`core/domain/inventory`（2,640 → 留余量）与 `core/internal/gate`（2,495）；⑦ 同步预拆临界单文件 `sshnet/dial/transport_conn.go`（427）、`sshnet/dial/remotesess/session.go`（427）、`sshnet/forward/forwarder.go`（474）、`sshnet/mux/server.go`（482）与 **`sshnet/mux/muxstream/session_client.go`（412）**；⑧ 核查 `core/events`（2,960，C3 改走 `ports.DiagnosticSink` 不动其 `Severity` 枚举）。 | `tools/xopsvet/**`, `.golangci.yml`, `AGENTS.md`, `core/{osfs,ports,events,domain/{option,inventory},internal/{sim,gate,usecase/{session,inventory},sshnet/{dial,forward,mux}},engine}/**` | 拆后各目标包留足安全余量（`osfs` ~2,837、`option` ~2,411、`ports` ~2,107、`sessplan` ~2,010 + `sessrt` ~545），受改单文件 `<= 380 LOC`；严守 `sealed*()` 与 `WriteCanonical` 同包铁律、`unixipc`/`osfsutil` 零 `osboundary`/零 `"os"`/0 `//nolint:`、`//xops:opaque`/`failclosed` 仅标原定义；零对外 API 与行为变更。 |
| **`S0-T2`** | **根模块临界包与临界单文件预拆解（零行为变更）**：① `internal/entry/cli/cmdssh`（2,649 → 增 `internal/sshfmt` 叶包）；② `cmd/xops` 同步预拆 **`wire.go`（473）** 与 **`hooks.go`（389 → `hooks.go` + `hooks_mux.go`）** 为内聚装配与钩子文件；③ `internal/entry/cli/clikit`（2,365 → 拆 `lang_scan.go` 440 为选项表与扫描器文件）；④ `internal/host/sys/interact/interaction.go`（434 → 预拆以承接 `askpass*.go` 与 `CanPromptSecret`）；⑤ 审视 `internal/host/store/yamlcodec`（2,354）留足 57 项扩展余量。 | `internal/entry/cli/{cmdssh,clikit}/**`, `cmd/xops/**`, `internal/host/sys/interact/**`, `internal/host/store/yamlcodec/**` | 目标包 `<= 2,400 LOC`，预拆单文件 `<= 380 LOC`，全仓测试零回归。 |

**`Gate GS0` 硬验收**：
```sh
go run ./scripts/ci/verify.go --stage=xopsvet
go run ./scripts/ci/verify.go --stage=all
go run ./scripts/ci/verify.go --stage=cross
(cd core && GOWORK=off GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...)
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...
```

---

### Phase S1：`core/` 领域模型、渐进兼容端口契约与 `core/osfs` 原语（纯 `core/`）

| 任务 ID | 工作包内容 | 目标模块 / 包路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`S1-T1`** | **E1 + E2 + A2 + B1 领域代数升级（渐进兼容）**：① `core/domain/option/optval` 新增 5 项 `Canonicalize*` 值对象与 `ForwardAgentSpec`（`//xops:opaque`/`//xops:failclosed` 仅标原定义），并在 `core/domain/option` 经精确类型别名、常量与单行构造转发器零破坏重导出（总计 57 项，`MaxDots <= 64`，`OriginManaged` 不透出误导性规范化策略；保留原 `ForwardAgent() bool`/`WithForwardAgent(bool)` 兼容访问器并新增 `ForwardAgentSpec()`/`WithForwardAgentSpec`；完工后 `option` 收口于 ~2,500–2,585 LOC）；② `option/solver.go` 新增渐进兼容的 `ResolveEffectivePolicyWithOptions`（接受零值 `false` 的 `AllowFullAdHocTier4 bool` 开关，保留原 `ResolveEffectivePolicy` 默认 `false` 兼容）：仅 **CLI `OriginAdHoc`**（`AllowFullAdHocTier4==true`）开放完整 Tier-4，**`OriginManaged` 与 MCP `OriginAdHoc`** 保持安全裁剪；③ 扩展 `inventory.AuthAgent` 支持可选允许指纹列表与 `IdentitiesOnly` 语义（支撑 `S2-T2`）；④ `core/domain/plan` 保持 `TransportPolicySpec.forwardAgent bool` 参与 `HopDigest` 按启用/禁用类别隔离（防 Mux 碎片化，核验既有 `StripForIntermediateHop()` 与 `EffectivePolicy.ForIntermediateHop()` 剥离末跳策略），支持将规范化结果冻结进 `SealedConnectionPlan`；⑤ 在 `optparse` 抽离 `E3`/`C2` 共享**先引号感知分词与原始模板元字符拦截、再单词元单遍无重叠展开**解析器，并为 `LocalCommand` 单独白名单放行 `%T`（`AllowedLocalCmdPercentTokens` + `TokenContext.TunnelDevice`）；⑥ 同步补齐本阶段 `corecatalog` 键过 `i18nguard` 规则 4/5。 | `core/domain/{option,inventory,plan,i18n}/**` | 57 项选项幺半群属性测试与单包精确 Fuzz；`digestcover` 0 违例；CLI `OriginAdHoc` vs MCP `OriginAdHoc` vs `OriginManaged` 矩阵单测；`E3` 含空格 `%d`/含 `$` 值注入负例单测；`go.work` 根模块零编译破坏。 |
| **`S1-T2`** | **A3 + B3 + C1 + C3 + D2 + E1 渐进兼容端口与快照契约**：① `core/ports/system.go` 新增只读 `CanonicalResolverPort`、轻量可取消只写 **`DiagnosticSink`**（`Emit(ctx context.Context, rec DiagnosticRecord)`，禁持锁调用、不动 `core/events` `Severity`）、具名可选接口 **`SuspendableTerminalHandle`**（`Suspend() error`）与 **`NativeTTYFDProvider`**（借真实 TTY FD）；② `core/ports/store.go` 新增具名可选接口 **`CanonicalOpenSSHConfigSource`**（`Tier4ResolveOptions{CanonicalPass bool}` + 辅助 `ports.ResolveTier4WithOptions`）；③ `core/ports/interaction.go` 保持 `CanInteract() bool` 严格代表真实 TTY，新增具名可选 **`SecretPromptCapable`**（`CanPromptSecret() bool` + `ports.CanPromptSecret`），并在 `core/ports/portval` 的 `SecretPromptRequestSpec`/`ConfirmRequestSpec`（经 `core/ports` 重导出）新增零值 `false` 的 `AllowAskpass bool`；④ `core/ports/{transport,mux}.go` 扩展 `ForwardSpec`（反向动态 `-R` `IsReverseDynamic()` 与 `-D` Unix）、`ExecStreams.ForwardAgent`、具名可选 **`SubsystemRemoteSession`**（`StartSubsystem`）、`MuxActionConnInfo`/`MuxActionChannels` 及不可变 `MuxConnInfo` 与 **`ActiveChannelSnapshot` 接口/DTO**（`DiagnosticRecord`/`MuxConnInfo`/`ActiveChannelSnapshot` 等非枚举不可变值对象与 JSON 编解码可落位于 `core/ports/portval` 并在 `core/ports` 零破坏重导出，提前解耦 `S2-T4` 与 `S3-T2` `~#`）；⑤ 同步扩展 `core/ports/tck`、`core/internal/sim`（含 `SimCanonicalResolver`）与 `corecatalog`（过 `i18nguard` 4/5）。 | `core/ports/**`, `core/internal/sim/**`, `core/domain/i18n/**` | `tck` 零回归；新增值对象全带 `valid bool` 零值最严与 `failclosed`；全用具名接口（0 `noimplicit` 匿名断言）；`go.work` 根模块零编译破坏。 |
| **`S1-T3`** | **D1 + D3 `core/osfs` + `core/osfs/internal/unixipc` 最小特权原语（紧余量管控）**：① 在精确 `core/osfs` 主包独占实现 `OpenNullDevice() (*os.File, error)`（Unix `/dev/null` + `S_IFCHR` 校验、Windows `\\.\NUL` + `FILE_TYPE_CHAR` 校验）与薄公开入口 `core/osfs/unixfd.go`（强制经 **`f.SyscallConn().Control(...)`** 借用原始 FD，**严禁调用 `f.Fd()`** 防止清除 `O_NONBLOCK`，且仅在精确 `core/osfs` 内经 `os.NewFile` 包装返回所有权；**严控 `core/osfs` 薄包装新增 `<= 110 LOC`**，避免逼近 3,000 行红线）；② 在 `S0-T1` 登记的零 `"os"`/零 `osboundary`/零 `//nolint:` 窄内部子层 **`core/osfs/internal/unixipc/{scm_unix,scm_other}.go`** 承接全部重逻辑实现单 FD 控制消息原语 **`SendFD` / `RecvFD` / `CloseFD`**（1B `\x00` 载荷、非 `//xops:borrowed` 闭包、对每个解析 FD 立即 `unix.CloseOnExec`、`MSG_CTRUNC` 检测、Darwin `CmsgSpace` 余量、异常多余 FD 全部关闭、读写 deadline）与 **`TerminalSize`**（`unix.IoctlGetWinsize` `TIOCGWINSZ`）；0 安全/特权护栏放宽。 | `core/osfs/**`, `core/domain/i18n/**` | Linux/macOS/FreeBSD `socketpair` 回环单测（含单 FD 传递、`O_NONBLOCK` 保持、多余 FD 拒载并关闭、`MSG_CTRUNC`/超时/断连零 FD 泄漏）；`unixipc` 0 `"os"`/0 `//nolint:`；Windows 交叉编译零告警且返 `ErrUnsupported`。 |

**`Gate GS1` 硬验收**（实际对 `core/` 运行 10 大 `xopsvet` 分析器、跨平台校验与单包精确锚定 Fuzz）：
```sh
go run ./scripts/ci/verify.go --stage=core
go run ./scripts/ci/verify.go --stage=cross
(cd core && GOWORK=off GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...)
(cd core && GOWORK=off go test -run='^$' -fuzz='^FuzzParseOption$' -fuzztime=5s ./domain/option)
(cd core && GOWORK=off go test -run='^$' -fuzz='^FuzzAlgoPolicy$' -fuzztime=5s ./domain/option)
(cd core && GOWORK=off go test -run='^$' -fuzz='^FuzzResolveEffectivePolicy$' -fuzztime=5s ./domain/option)
(cd core && GOWORK=off go test -run='^$' -fuzz='^FuzzParseDigestsAndHandleID$' -fuzztime=5s ./domain/plan)
(cd core && GOWORK=off go test -run='^$' -fuzz='^FuzzSealedConnectionPlanJSON$' -fuzztime=5s ./domain/plan)
```

---

### Phase S2：`core/internal/sshnet` 协议层全量补齐（纯 `core/`）

> [!TIP]
> **S2 开工前置微校验**：正式展开 `S2-T2` 与 `S2-T3` 前，先对 `lazyPassphraseSigner` 与 `agent_forward.go` 最小骨架执行一次 `verify.go --stage=core --pkg=./internal/sshnet/dial/...`，提前确认 `secrettaint` 与 `linearlease` 0 违例。

| 任务 ID | 工作包内容 | 目标模块 / 包路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`S2-T1`** | **P0 A1 TUN 协议修复 + A3 转发引擎**：① 抽离零特权共享叶包 **`core/internal/sshnet/tunframe`**（`wire.go` + `mux_bridge.go`，`LayerCoreSSHNetOther`，**0 `xopsvet`/`.golangci.yml` 变更**）统一 OpenSSH `tun@openssh.com` L3 `[4B BE AF][IPv4/IPv6]`（`AF_INET=2`, `AF_INET6=24`）编解码与字节流拆帧状态机：IPv4 严校 `ihl >= 5 && totalLen >= ihl*4`、IPv6 拒 `payloadLen == 0`、RX 失步/畸形 fail-closed 拆隧道、TX 严校包长与 `<= 32768B`；`forward/tun_frame.go` 复用 `tunframe`（保留 `^FuzzTUNFrame$` 门禁入口）并补**小远端窗口切分仿真测试**覆盖 `remoteWin.reserve` 已知残余风险；`forwarder.go` 对 L2 `TUNModeEthernet` 显式返回 `ports.ErrUnsupported`；② 新增 `forward/reverse_socks5.go` 实现 `-R` 反向动态 SOCKS5（客户端本机解析并**默认拒绝 loopback/link-local 目标防 SSRF**、单转发并发上限、遵守 `AddressFamily`）；③ `forward/forwarder.go` 打通 `-D` 本地 Unix Socket SOCKS5（`osfs.WithSocketSlot` 验对端凭证与 `StreamLocalBindUnlink`）。 | `core/internal/sshnet/{forward,tunframe}/**`, `core/domain/i18n/**` | `^FuzzTUNFrame$` 精确 Fuzz（半包/粘包/IPv4 坏头/IPv6 jumbogram/非法 AF/RX 必拆）；小窗口仿真测试；`-R` SSRF 拦截与 `-D` Unix 竞态及 `goleak` 全绿。 |
| **`S2-T2`** | **B1 + B2 + E3 拨号、统一认证管线与 `ProxyCommand`**（依赖 `S1-T1` `AuthAgent` 扩展）：① `dial/auth.go` 在 `d.readFS != nil` 时由 `Dialer` 统一编排 `pubkey` 管线（消除 `KeySignerPort` 优先短路）：完成 `-cert.pub` 自动发现、`IdentitiesOnly=yes`（含仅 `.pub` 硬件密钥配 agent、MCP 空指纹返回 0 agent 密钥）、agent 优先、证书配对与指纹去重，以及 `BatchMode` 无绑定加密私钥返回 `ErrSignerUnavailable` 跳过；② `dial/keysigner/lazy_passphrase.go` 实现 **`ssh.AlgorithmSigner`/`MultiAlgorithmSigner`**（RSA SHA-2 与证书算法映射）、解密后强制指纹一致性核验防 TOCTOU、提示期暂停握手 deadline、`AllowAskpass: true`、3 次失败/取消不阻断后续认证方法、严守 `INV-F1` 绝不回退；老式缺 `.pub` PEM 经 **`ssh.PublicKeysCallback`** 延后至主机密钥校验后弹窗；③ `dial/dialer.go` 接入 `E3` 先分词后单词元展开解析器，`hostkey_cb.go` 检 `ports.CanPromptSecret` + `AllowAskpass: true`。 | `core/internal/sshnet/dial/**`, `core/domain/i18n/**` | 全认证组合矩阵（含 `INV-F1`、RSA SHA-2、TOCTOU 掉包拒绝、3 次口令失败后回落密码/KI、仅 `.pub` 硬件密钥、MCP 0 agent 密钥、`BatchMode` 跳过）；`secrettaint` 0 违例。 |
| **`S2-T3`** | **A2 `ForwardAgent` + C1 `Subsystem` + C3 专用无损诊断埋点**：① `dial.Config` 增 `DisallowForwardAgent bool`；`dial/chanconn/agent_forward.go` 实现连接级 **`AgentForwardRouter`**（将 `"default"`/`"SSH_AUTH_SOCK"`/`"$SSH_AUTH_SOCK"` 统一归一化为默认继承、对 `"none"` 失败关闭返 `ports.ErrInvalidArgument`；强制共享 `TransportConn` 上所有并发活跃 `epoch` 绑定至**单一相同的解析后有效 `Option[inventory.AgentSpec]`**，并发冲突立即失败关闭返回 `ports.ErrPermissionDenied`，末个 `epoch` 撤销时清空以便顺序异路径会话继续复用连接池；单连接并发上限、**持续排空 `HandleChannelOpen` 通道**防阻塞 `-R`、每通道 abort watchdog）并修复 `TransportConn.Close()` 先调 `c.lifeNursery.Cancel(ports.ErrClosed)` 再等 `<-c.waitDone`；② `remotesess.Session` 实现 `ports.SubsystemRemoteSession`（`StartSubsystem`）、校验 `ExecStreams.EscapeChar` 非法值、在 `ActivateAgentForward` 返错时硬中止会话启动并发送 `auth-agent-req@openssh.com`；③ 向 `sshnet/{dial,hostkey,forward,mux}` 显式注入可选 `ports.DiagnosticSink` 发射 1–3 级脱敏诊断记录（零明文、不修改 `core/events`）。 | `core/internal/sshnet/{dial,hostkey,forward,mux}/**`, `core/domain/i18n/**` | Agent `epoch` 撤权、并发冲突 `AgentSpec` 返回 `ErrPermissionDenied` 与顺序异路径复用、`"none"` 拒绝、`DisallowForwardAgent` 硬拒绝、阻塞本地 socket 时 `Close()` 零死锁、`HandleChannelOpen` 并发压测不阻塞 `-R`；`Subsystem` 与诊断脱敏单测。 |
| **`S2-T4`** | **D2 + D3 + A1-mux 多路复用与原生 `SCM_RIGHTS` 互操作**：① 在 `core/ports/transport.go` 渐进新增具名可选接口 **`ports.DirectTTYRemoteSession`**（`UsesDirectNativeTTY() bool` + `ports.UsesDirectNativeTTY`）与 **`ports.ExecStreams.EscapeChar`**（`algebraic.Option[option.EscapeCharSpec]`，全 `RemoteSession` 实现校验非法值）；② `mux/muxstream/wire_codec.go` 与 `session_{client,server}.go` 升级 `HELLO` 能力协商，补齐 `ForwardAgent` 扩展、`SessMsgStartSubsystem`、`-D` Unix 与反向动态 `-R` 编解码，落地 `conninfo`/`channels`（实现 `S1-T2` `ActiveChannelSnapshot`），并将 TUN 帧编解码统一迁入共享叶包 **`core/internal/sshnet/tunframe`**（保持 `mux/muxstream < 2,800` LOC），在 `mux/server_dispatch.go:handleOpenTUN` 经 `tunframe` 执行 **`XOpsCOpenTUN` `[4B len][4B AF][IP pkt]` 双向桥接与 `remoteTUN` L3 字节流拆帧**；③ `TryDialMuxClient`、`mux.Server` 与 `nativemux` 强制执行精确 **`ControlMaster` `ForwardAgent` 复用矩阵**（未绑定 `-A` Master `BoundAgent=None` 仅受 `-a`/`default` 并拒自定义路径返 `ErrPermissionDenied`；已绑定 Master 仅受 `-a` 与精确同路径；出站原生 OpenSSH Master `!supportsXOps` 仅受 `-a`/`default` 并在 `CheckForwardAgentCompat` 与 `nativemux` 双重拒自定义路径返 `ErrUnsupported`；入站原生 `WantAgent` 缺绑定时传归一化 `"default"`）；④ D3 原生互操作落位 `mux/nativemux`（每文件 `<= 500 LOC`），经单 FD `osfs.{SendUnixFD,RecvUnixFD}` 实现 `NEW_SESSION`（3 FD）/`NEW_STDIO_FWD`（2 FD）与 `SIGWINCH` + `osfs.TerminalSizeOfFD`（无 `MUX_C_TERM_CHNG`）；`*nativemux.RemoteSession` 实现 `DirectTTYRemoteSession`，在 `beginStart` 遇 `PTY.IsSome()` 且已领管道/传 `streams.{Stdin,Stdout,Stderr}` 时失败关闭，将 `EscapeChar` 编码进 `MUX_C_NEW_SESSION`（非 PTY 或 `None`/`Disabled` 写 `EscapeCharNone`），`readCtrlLoop` 退出无条件关闭输出管道与 `stdinPipeR`；入站预留 `AllowNativeUncheckedSessions` + `OnAuthorizeNativeSession`/`OnAuthorizeNativeStdioFwd`、拒 X11、校验 Master `ForwardAgent`。 | `core/ports/transport.go`, `core/internal/sshnet/{mux,tunframe}/**`, `core/domain/i18n/**` | Unix 单 FD `SCM_RIGHTS` 双向回环（3 FD/2 FD/PTY/`SIGWINCH`）、`DirectTTYRemoteSession` 管道互斥与 `EscapeChar` 线缆编码测试、`tunframe` 分片/粘包/超长/坏头拆帧零粘包、`ControlMaster` 5×4 `ForwardAgent` 矩阵全覆、旧版 Master 未知 opcode 返 `ErrUnsupported`、X11 拒绝、FD 零泄漏与 `goleak` 全绿。 |

**`Gate GS2` 硬验收**：
```sh
go run ./scripts/ci/verify.go --stage=core
go run ./scripts/ci/verify.go --stage=cross
(cd core && GOWORK=off GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...)
(cd core && GOWORK=off go test -run='^$' -fuzz='^FuzzTUNFrame$' -fuzztime=5s ./internal/sshnet/forward)
```

---

### Phase S3：`core/` 用例服务、门控、MCP 隔离与引擎装配（纯 `core/` 封板）

| 任务 ID | 工作包内容 | 目标模块 / 包路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`S3-T1`** | **资产解析两轮 DNS 规范化、冻结计划与 v2.2 渐进底层契约**：① `usecase/inventory` 实现总预算 `5s`、CNAME 最大 `8` 跳防环的两轮 `CanonicalizeHost`（仅 `AllowDNSResolve && (OriginOpenSSHVirtual || (OriginAdHoc && AllowFullAdHocTier4))`，跳过 `OriginManaged` 与 MCP `OriginAdHoc`，经 `ports.ResolveTier4WithOptions` 传 `CanonicalPass=true` 对齐 `post_canon=1`），并将规范 FQDN/终点冻结进 `SealedConnectionPlan` 防两步审批重查漂移；② `ResolveTargetRequest` 接入零值 `false` 的 `AllowFullAdHocTier4 bool` 透传至 `ResolveEffectivePolicyWithOptions`，且在 `!AllowFullAdHocTier4` 时**阻断 `core/internal/usecase/inventory/resolve_hop.go:62-66` 将非 IP `OriginAdHoc` 升级为 `OriginOpenSSHVirtual`**；③ `core/internal/usecase/inventory/internal/invresolve/auth_compile.go` 按 `S1-T1` 扩展在 `IdentitiesOnly=yes` 下保留 `AuthAgent` 允许指纹列表；接入 `DiagnosticSink` 埋点（零持锁调用）；④ **v2.2 S3-Q1/Q2/Q4a/Q4b 渐进底层补齐**：(a) `core/ports/{mux_serve,mux}.go` 新增不可变 `ports.MuxServeOptions`、具名可选端口 **`ports.MuxServeOptionsPort`**（`ServeWithOptions`）与辅助函数 **`ports.ServeMuxWithOptions`**（不兼容降级遇 `DisallowNativeMux || ForwardBindOptions.IsSome()` fail-closed 返回 `ports.ErrUnsupported`）；(b) `core/domain/plan` 新增 **`SealedConnectionPlan.WithoutLeafControlPolicy()`**（仅剥离末跳 `ControlPolicy`、100% 保留中间跳 `0..n-2` 与前缀 `HopDigest`）；(c) `core/ports/system.go` 明示 `TerminalHandle.Write` 须支持与 `Relay` 并发调用，`core/ports/tck` 新增渐进开关 **`TerminalFixture.VerifyConcurrentWrite`**（S3 对 `SimTerminalPort` 启用）；(d) `core/ports/session.go`（+ `portscheck`）为 `ForwardBindOptions` 新增渐进可选字段 **`ConfineUnixRoot`**（纳入 `ApprovalEnvelope` 绑定）并经 `core/internal/sshnet/forward` 透传至 **`core/osfs.SocketSlotOptions.ConfineRoot`**（纯段数学辅助落位 `osfsutil`；Unix 经 `os.OpenRoot` + `stepDirChainUnix` `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` + 持锁 `dirFD` 上 **`unix.Linkat(stageFD, "s", dirFD, base, 0)`** 零 TOCTOU 发布并禁未暂存长路径回退，Windows 经 `os.OpenRoot` + `OBJ_DONT_REPARSE` 阻断软链/重解析点逃逸）；(e) `core/internal/sshnet/dial/dialer.go:63` 收紧 `disallowForwardAgent: d.disallowForwardAgent || !hop.Transport().ForwardAgent()`。 | `core/internal/usecase/inventory/**`, `core/domain/{plan,i18n}/**`, `core/ports/**`, `core/osfs/**`, `core/internal/sshnet/{dial,forward}/**`, `core/internal/sim/**` | CNAME 8 跳/环路截断、`MaxDots`、`FallbackLocal`、`ProxyJump` 阻断 `yes` 但 `always` 生效、两步审批摘要零漂移、MCP `AllowFullAdHocTier4=false` 下 `t4.HostName` 不升级 `OpenSSHVirtual` 仿真测试；MCP/离线零调 `CanonicalResolverPort`；`WithoutLeafControlPolicy` 前缀比特一致单测；`osfs.ConfineRoot` 软链逃逸（`<root>/sub -> /outside` 与嵌套目录）与未暂存长路径拒载测试；`SimTerminalPort` `VerifyConcurrentWrite` `-race` 通过。 |
| **`S3-T2`** | **会话用例、单实例 ControlMaster、5×4 自定义 Agent 路由与单写者终端中继**：① **删除 `usecase/session/forward.go:141-210` `startDirectTUNBridge` 生产旁路**，100% TUN 收归 `ForwarderPort`；② **v2.2 S3-Q1 单实例监听策略**：`core/internal/sshnet/mux` 实现 `ServeWithOptions`，使 `muxServerState` 按监听实例持有独立 `(NodeID, Endpoint, PlanDigest)`、`MasterMeta`（`User`/`HopCount`/`Persist`，`PersistRemaining` 内部计算）、单调受限 `ForwardAgentPolicy`（叠加引擎级 `DisallowForwardAgent` 上限）、`DisallowNativeMux` 与 `ForwardBindOptions`（取代 `server_control.go:83` 硬编码默认绑定选项）；`usecase/session`（`mux.go`/`sessplan`/`sessrt`）透传 `MuxServeOptions` 经 `ports.ServeMuxWithOptions` 启动监听；③ **v2.2 S3-Q2 自定义路径 `ForwardAgent` 零碎片化路由与半格风险抬升**：`usecase/session` 在 `Pool.WithLease` 前经 `tryDialMuxClientDetailed` 按真实解析后的 `Option[inventory.AgentSpec]` 校验 5×4 矩阵——兼容命中直接在 `muxConn` 上执行会话（`defer muxConn.Close()`，零 `Pool` 缓存污染），`ControlMaster=auto/autoask` 不兼容回退或无 Master 自定义 `AgentSpec` 经 `plan.WithoutLeafControlPolicy()` 走 `Pool.WithLease` 直连（**`core/internal/pool` 零新增 LOC、零 `context.WithValue`、零每路径 `HopDigest` 碎片化**）；全会话/隧道/Mux 门控统一按半格 **`floor.Join(...)`** 单调抬升风险（任何启用态 `ForwardAgent` 与 `-R` 反向动态抬升至 `RiskDangerous`，**严禁 `req.Risk.OrElse(floor)` 降级风险下界**），MCP/Playbook 配置继承 `ForwardAgent` 裁剪为 `Disabled` + 诊断；④ **v2.2 S3-Q4a 原始终端并发写串行化与 `EscapeFilter`**：在 `usecase/session/internal/sessplan` 实现 `C1` `EscapeFilter`（`~^Z` 必检 `CanSuspendProcessGroup()` + `ports.SuspendableTerminalHandle`，`~#` 消费 `ActiveChannelSnapshot`，`~?` 接受 CLI 预渲染文案），并在 `usecase/session/internal/sessrt` 通过纯内存单写者 **`relayOutputMux`** 串行化远端输出与 `EscapeFilter` 本地提示（零 `term.Relay` 期间并发 `term.Write`、零 `//xops:borrowed` 结构体捕获、零无缓冲管道死锁，退场后同步 `DrainNotices`）；`wantPTY && ports.UsesDirectNativeTTY(sess)` 严守先 `starter` 再 `WithRawTerminal` 的 `termios` 时序；⑤ 落地 `RunStdioForward`（`-W`，`CapTunnel` + `CloseWrite`）、`RunSubsystem`（`-s`，`CapExecute`）、独立 `ExecuteLocalCommand`（`C2`：严格守 **`gate.WithAuthorized` 包裹 `pool.WithLease`**）、批量 `-O forward/cancel`（单批次聚合审批 + 逐条审计 + `ExitOnForwardFailure` LIFO 回滚）、`conninfo`/`channels`（`CapInspect`）及 `SSHPolicyPlan` D1 投影。 | `core/internal/usecase/session/**`, `core/internal/sshnet/mux/**`, `core/internal/gate/**`, `core/domain/i18n/**` | 验证无 `startDirectTUNBridge` 残留；单引擎双并发 ControlMaster 独立 `ForwardAgent`/`conninfo`/`ForwardBindOptions` 隔离测试；5×4 自定义路径矩阵全覆（含 `no`/`auto`/`autoask` 与 `pool` +0 LOC）；`floor.Join` 防降级测试；`EscapeFilter` 逐字节分片 + `relayOutputMux` `-race` 并发压测与 `INV-E1` 拦截；`DirectTTYRemoteSession` 时序测试；`LocalCommand` `PATH` TOCTOU/黑名单/嵌套序测试；批量 `-O` 聚合审批与 LIFO 回滚闭环。 |
| **`S3-T3`** | **MCP 纵深沙箱加固、入站原生 `nativemux` 作用域门控闭环与 `core/engine` 装配冻结**：① **v2.2 S3-Q1 + S3-Q4b MCP 纵深隔离**：`core/engine/internal/assembly/services.go` 恒构建独立 `MCPSession`（`DisallowForwardAgent=true`、`DisallowNativeMux=true`、`ForcedMuxForwardBindOptions=Some(GatewayPortsNo, StreamLocalBindUnlink=false)`）与受限 `MCPForwarder`（彻底移除 `GlobalOptions` 静态烘焙）；`mcpruntime/tools/internal/toolutil.EnforceMCPForwardPolicy` **同时约束 `-D` 与 `-L` 本地 Unix 路径至 `{TransferRoot, ArtifactRoot}`**、**拒绝非回环本地 TCP 绑定（`""`/`*`/`0.0.0.0`/`::`/非回环地址）**，并在 **`control_mux`（`mux_action=forward`）物理拒绝本地 Unix 转发**（代理侧统一走 `start_forward`）；审批前经既有 **`ScopedRootFS`** 预检非软链（零 `OperatorReadFS`）并下发 `ForwardBindOptions.ConfineUnixRoot` → `osfs.SocketSlotOptions.ConfineRoot` 内核级防软链逃逸；同时保持 `DisallowForwardAgent=true`（配置继承裁剪 + 诊断，显式请求拒绝）、物理拒绝 `-R` 反向动态 SOCKS5 / `LocalCommand` / `ForkAfterAuth`、`AllowFullAdHocTier4=false`、`AllowDNSResolve=false`、`AllowNativeUncheckedSessions=false`；② **v2.2 S3-Q2 引擎透传**：`core/engine/ssh.go`（`Exec`/`InteractiveSSH`/`RunSubsystem`）默认透传 `resolved.Policy().ForwardAgentSpec()` 与 `IdentityAgent()`；③ **v2.2 S3-Q3 入站原生 `nativemux` 作用域门控闭环**：升级入站原生授权钩子为 `//xops:syncclosure` 同步作用域回调 **`AuthorizeSessionScope` / `AuthorizeStdioScope`**（`WithAuthorizedNativeSession` / `WithAuthorizedNativeStdioFwd`），携带来自 S3-Q1 的单实例 `(NodeID, Endpoint, PlanDigest)` 写入 `security.OperationBindingSpec`（确保 `DirectOperator` 下 `NodeOverrides` 拒绝规则 100% 生效），完整包裹 `RecvFDs`、上游会话/`-W` 通道执行与退场，`gate.WithAuthorized` 仅在真实执行结束后通过 `auth.ReportOutcome(outcome)` 落盘真实终态并移除 `.lock` 登记（维持 O(1) 崩溃对账），进入前被拒维持回复 `MUX_S_PERMISSION_DENIED` + 排空 FD；`core/engine/engine.go:64` 解耦 **`allowNative := profile == gate.PolicyProfileDirectOperator`**（不再因 CLI `DisallowForwardAgent=true` 误关非代理入站原生会话）；`core/engine/automation_obs_mcp.go`（`NewMCPServer`）仅在校验与 `registerChild` 注册成功后调用 `MarkMCPAttached()`；④ 装配 `CanonicalResolverPort`、`DiagnosticSink` 与 `mux` `Terminal: in.Terminal`，暴露新引擎入口并冻结本版 `CoreKeys`（`i18nguard` 1–5 0 违例）。 | `core/internal/mcpruntime/**`, `core/engine/**`, `core/internal/sshnet/mux/**`, `core/domain/i18n/**` | 10,000 种子 DST 覆盖新增路径；MCP 对抗测试（试探 `ForwardAgent`/`Host * ForwardAgent yes`/`-R`/越权 `-L` 与 `-D` Unix/软链逃逸/非回环 TCP/`control_mux` 本地 Unix/`LocalCommand`/原生 Mux/AdHoc `ProxyCommand` 与 `t4.HostName` 升级均精准处置）；入站原生 Mux 验证 `AuditPhaseFinalized` 严格晚于会话/`-W` 退场、`.lock` 实时存续、`NodeOverrides` 与 `blocked_patterns` 阻断、`DisallowForwardAgent=true` 不误关 `DirectOperator` 非代理原生会话。 |

**`Gate GS3` 硬验收**（纯 `core/` 模块 `GOWORK=off` 独立过闸 + 跨平台 + 10k DST + 50 轮竞态）：
```sh
go run ./scripts/ci/verify.go --stage=core
go run ./scripts/ci/verify.go --stage=cross
go run ./scripts/ci/verify.go --stage=dst
(cd core && GOWORK=off GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...)
(cd core && GOWORK=off go test -race -shuffle=on -count=50 ./conc/... ./internal/foundation/...)
```

---

### Phase S4：宿主适配器、CLI/MuxDaemon、`xops-migrate` 联动与 Workspace 联合验收

> [!NOTE]
> **显式任务依赖**：`S4-T3`（`internal/migrate`）显式依赖 `S4-T1`（`yamlcodec` 57 项选项与 `ForwardAgentYAML` 编解码），必须在 `S4-T1` 完成后再实施或合入；`S4-T2` 可与 `S4-T1` 协同并行并统一收敛 `internal/i18n` 双语词库。

| 任务 ID | 工作包内容 | 目标模块 / 包路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`S4-T1`** | **宿主基础设施适配（`openssh` / `sys` / `yamlcodec`）**：① `internal/host/openssh` 解析 5 项 `Canonicalize*`（`MaxDots <= 64`）与 `ForwardAgentSpec`、实现 `CanonicalOpenSSHConfigSource`、更新 `match.go:189-191,240-242` 支持 `Match canonical`、**`Match !canonical`** 与 `post_canon=1`（保 `!exec`/未知条件 fail-closed），并构建受控核心键白名单+值归一化的 `ssh -G` 差分套件；② `internal/host/sys` 实现 `CanonicalResolverPort`、`interact/askpass*.go`（实现 `SecretPromptCapable`，严格遵守 `AllowAskpass` 使 Vault 解锁与 `PromptApproval` 物理不可走 askpass，实时探测 TTY，Windows `#!` 经 `osfs.NewOperatorReadFS().WithOperatorRead` 读首行 `<= 512B` 并拒相对路径与 `exec.ErrDot`）、`terminal_unix.go` 互斥锁可重入 raw/cooked 切换（实现 `SuspendableTerminalHandle` 与 `NativeTTYFDProvider`，**`WithNativeTTYFiles` 严守回调安全与无死锁可重入**——raw/cooked 锁仅守护 `tcsetattr` 转换、绝不跨越用户闭包持锁，非 TTY 失败关闭返 `ErrUnsupported` 且合法处理 `stderr == nil`）、**`terminal_relay.go` 为 `terminalHandle.Write` 增互斥锁 `writeMu` 串行化并发写（v2.2 S3-Q4a，同步在 `internal/host/sys/sys_ext_test.go` 启用 `TerminalFixture{VerifyConcurrentWrite: true}`）**，以及 **`DetachedMuxSpawner` + `DetachSelf`**（弃用 `ExtraFiles`，经 `~/.xops/run/` `osfs.WithSocketSlot` + `DialUnixVerified` 0600 `AF_UNIX` 握手、`osfs.OpenNullDevice()`、Unix `SIGHUP` + 认证后 `Setsid`、Windows `CREATE_BREAKAWAY_FROM_JOB` + 结构体字段 `LazyProc` `FreeConsole` 与父进程防僵尸回收）；③ `internal/host/store/yamlcodec` 扩展 5 项 `canonicalize_*` 与 **`ForwardAgentYAML`**（读双兼容 `!!bool`/`!!str`，写规范 `Disabled->false`/`Default->true`/`CustomPath->string`）。 | `internal/host/{openssh,sys,store/yamlcodec}/**` | `ssh -G` 差分套件（含 `!canonical`）全绿；`askpass` 跨平台单测（含 Windows `#!` 相对路径/`ErrDot` 拒绝、Vault/`PromptApproval` 拒走 askpass）；`WithNativeTTYFiles` 并发/可重入与非 TTY 失败关闭单测；`sys_ext_test.go` `TerminalFixture{VerifyConcurrentWrite: true}` `-race` 并发写全绿；`DetachedMuxSpawner`/`DetachSelf` 跨平台单测与 0 `xopsvet` 违例；`yamlcodec` 往返与旧 v2 `forward_agent: true/false` 零变化测试。 |
| **`S4-T2`** | **入站 CLI / `muxdaemon` / `cmd/xops` 与 `internal/i18n`**：① `clikit/sshopts.go` 将 `ApplyCommonSSHShortOption` 升级为 `(handled, consumedRest bool, err error)` 并同步更新**全部 7 处调用方**（`cmdssh/{ssh_parse,exec_parse,tunnel,mux}`、`cmdtransfer/{sftp,scp_parse}`、`cmdops/playbook_parse`），补齐 `-D` Unix 与反向动态 `-R` 解析；② 同步更新 **`clikit/lang_scan.go`**（含 `-c`/`-e`/`exec -S`/`mux --detached-handshake` 及 `scp`/`sftp` 各自列表）并新增**「解析器 vs 预扫描」一致性表驱动测试**；③ `cmdssh` 补齐 `-A/-a/-g/-n/-c/-4/-6/-e/-s/-G`、`exec -S`、CLI 请求置 `AllowFullAdHocTier4=true`、专用有界可取消 **`DiagnosticWriter`**（`-v/-vv/-vvv/-q` 确定性排空至 `stderr`、满缓冲有界退化可见 `debug: dropped N diagnostic events` 提示防卡死热路径、多主机 `[<host>]` 前缀、`-v`/`-q` 末次覆写、零 `stdout` 污染）、`-W` 模板与互斥、CLI 预渲染本地化 `~?` 帮助注入、`-f`（含 `ssh -f host cmd` 与配置级转发）与显式 CLI `ssh` 专属 `ControlMaster=auto + ControlPersist` 自动后台拉起（离线 Vault 锁态强制走交互脱离）、批量 `-O forward/cancel` 与 `-O conninfo\|channels`；④ `entry/muxdaemon` 将后台脱离握手逻辑独立落位于新建 **`muxdaemon/handshake.go`**（保持既有 `runner.go` 392 行不追加膨胀），联动 `cmd/xops/hooks_mux.go`（`S0-T2` 自 `hooks.go:214` 拆出）接入 `--detached-handshake <sock>` 与注入的 `DetachSelf`（交互脱离透传真实 `req.Stdin`，TUN 就绪后调 `ExecuteLocalCommand`）；`cmd/xops` 装配 `CanonicalResolver`、`DetachedMuxSpawner`、`DetachSelf`、`DiagnosticSink` 与 MCP `DisallowForwardAgent=true`；⑤ 补齐全部 `CoreKeys`/`RootKeys` 双语 YAML 词条达成 100% 双射。 | `internal/entry/{cli/{clikit,cmdssh,cmdtransfer,cmdops},muxdaemon}/**`, `cmd/xops/**`, `internal/i18n/**` | `cross_layer_render_test.go` 与 `enLoc.RenderError(err) == err.Error()` 全绿；`i18nguard` 规则 1–5 0 违例；`-4A`/`-4p 2222`/`-6P 2222` 不吞短簇与解析器/预扫描一致性测试全绿；`--json` 与 `-v` 并发零 `stdout` 污染。 |
| **`S4-T3`** | **`xops-migrate` 无损联动升级与废弃项清理**（显式依赖 `S4-T1`；**紧余量预警：`internal/migrate/transform` 现 2,902 LOC、仅余 98 行，新增直迁逻辑与删除废弃死分支须同步收口严控 `< 3,000 LOC`**）：① `internal/migrate/legacyschema/ssh_options_spec.go`（53 项 `ssh_options` + 4 项目标指令 = 57 项）标记 5 项 `canonicalize_*` 为 `SupportedInV2: true`；② `internal/migrate/transform` 无损直迁 5 项 `canonicalize_*` 与自定义路径 `ForwardAgent`（复用 `S4-T1` `ForwardAgentYAML`），清理已废弃的 `IncompatCanonicalizeOption` 与 `IgnoreCanonicalize` 死字段；③ 同步清理 `internal/i18n/{keys_migrate_spec.go,internal/rootcatalog,locales/{en,zh}/migrate.yaml}`（`KeyMigrateTransformCanonicalizeIgnored` 与 `--allow-lossy` 帮助文案）、`internal/migrate/wizard` 交互步骤及 `cmd/xops-migrate/{e2e_test.go,wire_secret_test.go}`、`legacyschema`/`transform` 回归测试。 | `internal/migrate/**`, `cmd/xops-migrate/**`, `internal/i18n/**` | 含 `Canonicalize*`（含 `MaxDots > 16` 旧配置）与 `ForwardAgent` 路径的旧样本 `xops-migrate plan/apply` 零阻断、Dry-Load 全绿；`internal/i18n` 双射与 `xops` 零链接 `internal/migrate` 全绿。 |

**`Gate GS4` 硬验收**（`go.work` 全仓联合验收；**此处不打 `core/v1.3.0` Tag，先进入 `S5-T1` 四平台真实环境实测**）：
```sh
go run ./scripts/ci/verify.go --stage=all
go run ./scripts/ci/verify.go --stage=cross
go run ./scripts/ci/verify.go --stage=dst
(cd core && GOWORK=off GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...)
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...
```

---

### Phase S5：原生多平台 E2E、`core/v1.3.0` 锁版、文档与发布收口

| 任务 ID | 工作包内容 | 目标模块 / 包路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`S5-T1`** | **原生多平台与真实 `sshd` 端到端验收（锁版前收敛全部 `core/` 修复）**：① Linux/macOS 原生实测 L3 TUN 4B OpenBSD AF 互通（含经 ControlMaster 复用零粘包）、`xops`↔`/usr/bin/ssh` 双向 `SCM_RIGHTS` ControlMaster 复用（含真实 PTY、`SIGWINCH` 缩放与 `direct_operator` 审计/黑名单拦截）、`xops ssh -G` vs `/usr/bin/ssh -G` 白名单归一化差分、`-f`（含 `ssh -f host cmd` 与配置级转发）/`ControlPersist` 跨进程脱离（含离线 Vault 锁态交互脱离与父进程无僵尸）、`-W` 作 `ProxyCommand`、`ForwardAgent`、`SSH_ASKPASS`（验证 Vault 解锁与 `PromptApproval` 拒走 askpass）与 `~.`/`~^Z`/`~#`/`~?` 转义；② Windows 原生实测 ConPTY、`openssh-ssh-agent` Named Pipe 转发、`AF_UNIX` 握手套接字 + `DETACHED_PROCESS`/`CREATE_BREAKAWAY_FROM_JOB`/`FreeConsole` 后台化与 Windows `SSH_ASKPASS` shebang；③ FreeBSD 交叉/原生构建验证。 | 本地 KVM / 原生 Runner（参照 `./scripts/local-ci/run.sh --gate g5`） | 按平台诚实原则记录真实执行结果，零虚假宣称；所有在实测中暴露的 `core/` 边角修复均在锁版前收敛过闸。 |
| **锁版里程碑** | **正式锁定 `core/v1.3.0`（仅在 `S5-T1` 全绿后执行）**：在确认 `core/` 无剩余修复后打 **`core/v1.3.0`** Git Tag，更新根 `go.mod` 锁定 `github.com/wentf9/xops-cli/core v1.3.0`（0 `replace`），并立即执行三模块 `GOWORK=off` 独立校验。 | `core/go.mod`, `go.mod` | `verify.go --stage=all --gowork-off` 与 `--stage=cross --gowork-off` 全绿。 |
| **`S5-T2`** | **架构 RFC、工程宪法与双语用户文档/Skill 收口**：① `docs/development/v2-architecture-rfc.md` 正式登记 **ADR-019** 并**显式修订第 404 行 `INV-D2`**（准确反映 CLI `OriginAdHoc` 开放完整 Tier-4、MCP `OriginAdHoc` 与 `OriginManaged` 保持安全裁剪）；② `AGENTS.md` 更新 `core/v1.3.0` 版本与最新词条计数；③ 更新 `docs/development/v2-feature-diff.md` 状态标记已补齐项；④ 同步中英双语用户文档（重点更新 `docs/guide/ssh.md` 第 50 行 52→57 项与运行边界、`docs/guide/migration.md` 第 119 行 7→6 类残余不兼容项、`docs/en/guide/{ssh,migration}.md`、`docs/reference/{index,config,mcp}/**`、`README*.md`）与 `skills/xops-agent/**`（含 `ForwardAgent` / MCP `-R` 拒绝与 `-D` Unix 受控目录 / `-G` / `-v` 等最新契约）。 | `docs/**`, `README*.md`, `AGENTS.md`, `skills/xops-agent/**` | `npm run docs:check`、`npm run docs:build` 与 `test_ci_changes.py` 全绿；中英双语页面 100% 对齐。 |

**`Gate GS5` 最终验收**：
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
