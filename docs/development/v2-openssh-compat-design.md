# XOps v2 SSH 与 OpenSSH 兼容性全量补齐设计规范（ADR-019）

> **关联架构文档**：[工程宪法（AGENTS.md）](../../AGENTS.md) · [XOps v2 全新架构定稿规范（RFC）](./v2-architecture-rfc.md) · [能力回补与迁移规范（ADR-018）](./v2-migration-design.md) · [v1 vs v2 全量功能差异分析](./v2-feature-diff.md) · [本规范配套分阶段实施计划](./v2-openssh-compat-implementation-plan.md)  
> **核验基线**：旧版基线 `feat/openssh-compatibility`（`ee77ac49`）→ 起步 v2 基线 `refactor/v2-architecture`（`e8e72201`，锁 `core/v1.2.1`）→ 实施完成基线 `e97817fe`（锁 `core/v1.3.0`，2026-11-30）→ 多平台 CI 修复锁版基线 `7bfe86e5`（锁 `core/v1.3.1`，2026-11-30）→ 原生 Mux 活跃会话计数修复锁版基线 `71c4e51d`（锁 `core/v1.3.2`，2026-11-30）  
> **文档状态**：**已实施完成（v2.2 — Phase S0–S5 全量闭环，初锁 `core/v1.3.0` @ `e97817fe`，经多平台修复升级锁定 `core/v1.3.1` @ `7bfe86e5` 并经原生 Mux 活跃会话计数 happens-before 修复锁定 `core/v1.3.2` @ `71c4e51d`，已正式登记 ADR-019 至 [架构 RFC](./v2-architecture-rfc.md)）**

> [!IMPORTANT]
> **架构宪法与零退让安全底线**
> 本规范涵盖全部 5 大能力簇共 15 项 SSH / OpenSSH 兼容性补齐决策，但**零妥协恪守既有工程宪法**：
> 1. **0 新增三方依赖**：`core/go.mod` 与根 `go.mod` 不引入任何新外部库；
> 2. **0 `xopsvet` 安全与特权护栏放宽**：不新增明文白名单包、不扩张 `AllowOSFSPrimitives` / `AllowNolint` / `AllowSecretPlaintext` 白名单、不放宽 `osboundary` / `linearlease` / `secrettaint` / `noimplicit`：
>    - 原始 OS 路径/空设备句柄创建（`OpenNullDevice`）、`f.SyscallConn().Control(...)` 借用原始 FD 与 `os.NewFile` 严格独占于精确 `core/osfs` 主包（`LayerCoreOSFS`）；`AF_UNIX` 监听器辅助、`SCM_RIGHTS` 单 FD 控制消息封包与 `TIOCGWINSZ` 尺寸查询拆入对称窄内部子层 **`core/osfs/internal/unixipc`**（`LayerCoreOSFSUnixIPC`，与既有 `core/osfs/internal/winpipe` 1:1 镜像，**`AllowOSFSPrimitives=false`、0 `//nolint:`、0 `"os"`/`"os/*"`、0 `unsafe`/`syscall`/`reflect`/`path/filepath`/`x/sys/windows`、0 反向导入 `osfs`/`winpipe`/`osfsutil`**，仅放行 `core/{domain,ports}`、`x/sys/unix` 与过全部四道 `checkOSFSNetSymbols` 防线的 `"net"`，并联动 `.golangci.yml` 与 `AGENTS.md` §2/§4 同步为四层最小特权 OSFS TCB）；
>    - `core/domain/option/optval` 与 `core/ports/portval` 均属既有公开包树（`LayerCoreDomain` / `LayerCorePorts`）内无环叶包，经精确类型别名（`type X = ...`）零破坏重导出，**0 `xopsvet` 与 `.golangci.yml` 变更**；
>    - D1 彻底弃用 `ExtraFiles`/`--detached-ready-fd`/`os.NewFile`，改用 `osfs.WithSocketSlot` + `DialUnixVerified` 四平台同构握手套接字与 `host/sys` `DetachSelf` 回调；
>    - B3 Windows `#!` shebang 经 `osfs.NewOperatorReadFS().WithOperatorRead` 有界只读，并在 `core/ports/interaction.go` 显式拆分 `CanPromptSecret` 与 `AllowAskpass` 契约；
>    - C1 `EscapeFilter` 落位于 `usecase/session/internal/sessplan`（严守 `archbound`），新增可选端口能力统一采用**具名可选接口**（严守 `noimplicit` 与 `go.work` 渐进兼容）；
> 3. **0 安全边界倒退**：不放宽 `INV-F1`（已登记 Vault 加密私钥绝不回退交互口令）、不破坏 `OriginManaged` 与 MCP `OriginAdHoc` 的 Tier-4 安全隔离、不破坏 MCP `OperatorReadFS == nil` / `Interaction == nil` / `DisallowForwardAgent == true` 物理隔离、零 Shell 注入（`ProxyCommand` 与 `LocalCommand` 先词法分词与原始模板元字符拦截，再单词元单遍无重叠展开）。

---

## 0. 双路评审与架构熔断双路校准记录（v2.1 / v2.2）

本版设计规范完整吸收两路源码级独立对抗评审的全部 `[Blocker]`、`[Major]` 与关键 `[Minor]` / `[Suggestion]`，并结合 Phase S0 源码级容量核查补充架构熔断双路校准裁决，核心裁决如下：

1. **D1 跨进程后台化重构**：弃用 `ExtraFiles`/`--detached-ready-fd` 与 `os.NewFile`，统一采用 `core/osfs.WithSocketSlot` + `DialUnixVerified` 在 `~/.xops/run/` 建立一次性 `0600` Owner-Only `AF_UNIX` 握手通道（四平台同构，传递全量非机密启动规格并回传就绪/失败 JSON）；新增 `core/osfs.OpenNullDevice()`；将子进程脱离动作（stdio 重定向、Unix `SIGHUP` + 认证后 `Setsid`、Windows 结构体字段 `LazyProc` `FreeConsole` + `CREATE_BREAKAWAY_FROM_JOB`）抽为 `internal/host/sys` `DetachSelf` 经 `cmd/xops` Hooks 注入 `muxdaemon`；`cmd/xops/hooks_mux.go:14` 交互脱离透传真实 `req.Stdin` 且离线 Vault 锁态强制走交互脱离；`ControlMaster=auto + ControlPersist` 自动后台拉起仅限显式 CLI `ssh`，并补齐 `ssh -f host cmd`、配置级转发与防僵尸回收。
2. **D3 `SCM_RIGHTS` 与 `PROTOCOL.mux` v4 对齐**：精确 `core/osfs` 主包独占 `OpenNullDevice`、经 `f.SyscallConn().Control(...)`（严禁 `f.Fd()` 清掉 `O_NONBLOCK`）借用原始 FD 与 `os.NewFile` 包装（薄入口 `core/osfs/unixfd.go`），委托对称零 `"os"`/零 `osboundary`/零 `//nolint:` 窄子层 `core/osfs/internal/unixipc/{scm_unix,scm_other}.go` 实现拥有所有权且强制 `FD_CLOEXEC` 的单 FD 原语 `SendUnixFD` / `RecvUnixFD`（1B `\x00` 载荷、非 `//xops:borrowed` 闭包，含立即 `unix.CloseOnExec`/`MSG_CTRUNC`/Darwin `CmsgSpace`/多余 FD 关闭/deadline）+ `TerminalSizeOfFD`；严格按 OpenSSH `NEW_SESSION` 3 FD、`NEW_STDIO_FWD` 2 FD 实现，删除不存在的 `MUX_C_TERM_CHNG` 改为 `SIGWINCH` + `TIOCGWINSZ` 中继；出站 PTY 经具名可选接口 `ports.NativeTTYFDProvider` 借用真实 TTY FD，并以渐进兼容契约 `ports.DirectTTYRemoteSession`（`UsesDirectNativeTTY() bool`）+ `ports.ExecStreams.EscapeChar`（`algebraic.Option[option.EscapeCharSpec]`）联动：`nativemux.RemoteSession` 实现 `DirectTTYRemoteSession`、在 `PTY.IsSome()` 下拒用管道/流并编码 `MUX_C_NEW_SESSION.EscapeChar`、`usecase/session/relay.go` 先调 `starter`（确保原生 Master `tcgetattr` 捕获 cooked `termios`）再入 `WithRawTerminal` 中继 `SIGWINCH` 并等待退出；入站原生会话由 `core/engine/internal/assembly/dialer.go` 装配 `AllowNativeUncheckedSessions`（仅 `direct_operator && !isMCP`）且**强制经引擎注入的 `gate.WithAuthorized[CapExecute]`（或 `CapTunnel`）审计与 `blocked_patterns` 校验**，拒 `want_x11_forwarding`，`want_agent_forwarding` 须 Master 自身开启；`native_unix` 预拆为多文件每文件 `<= 500` 行。
3. **P0 A1 TUN 全链路修复**：删除 `usecase/session/forward.go:141-210` 的 `startDirectTUNBridge` 生产旁路，100% 收归 `ForwarderPort`；升级 `XOpsCOpenTUN` 为 `[4B len][4B AF][IP pkt]` 长度前缀单包帧修复 `mux/server_dispatch.go` 粘包；补齐 IPv4 `ihl>=5 && totalLen>=ihl*4`、拒 IPv6 `payloadLen==0`、RX 失步/畸形 fail-closed 拆隧道与 TX 包长校验，并将 `x/crypto/ssh` `remoteWin.reserve` 窗口切分列为已知残余风险加小窗口仿真测试。
4. **B1/B2 认证管线统一与惰性口令硬化**：`d.readFS != nil` 时由 `Dialer` 统一编排 `pubkey` 管线（消除 `KeySignerPort` 优先短路）；`S1-T1` 扩展 `inventory.AuthAgent` 允许指纹列表；支持仅 `.pub` 硬件密钥配 agent；MCP `IdentitiesOnly=yes` 无指纹返 0 agent 密钥；`BatchMode` 无绑定加密私钥返 `ErrSignerUnavailable` 跳过；`lazyPassphraseSigner` 强制实现 `ssh.AlgorithmSigner`/`MultiAlgorithmSigner`、解密后核验指纹防 TOCTOU、提示期暂停握手 deadline、3 次失败/取消不阻断后续认证方法；老式缺 `.pub` PEM 经 `ssh.PublicKeysCallback` 延后至主机密钥校验之后弹窗。
5. **B3 `SSH_ASKPASS` 能力解耦**：修正“零 `core/` 变更”措辞；在 `core/ports/interaction.go`（+ `tck`/`sim`）保持 `CanInteract() bool` 严格代表真实控制 TTY，新增具名可选 `CanPromptSecret() bool` 能力与请求级默认关闭 `AllowAskpass bool` 开关（仅 SSH 认证与主机密钥确认开启，Vault 解锁与 `PromptApproval` 严禁走 askpass）；Windows `#!` 经 `OperatorReadFS` 读首行 `<= 512B` 并拒相对解释器与 `exec.ErrDot`。
6. **A2 `ForwardAgent` 纵深防御与复用一致性**：`engine.Config`/`dial.Config` 增 `DisallowForwardAgent bool`（MCP 恒 `true`）；MCP/Playbook 下来自配置的 `ForwardAgent` 裁剪为 `Disabled` + 诊断告警（仅显式请求拒绝）；明确 `ForwardAgent=yes` 继承 `IdentityAgent`、自定义路径覆写之；`HopDigest` 仅按启用/禁用类别隔离防复用碎片化，`muxstream` 会话帧补 `ForwardAgent` 与 `Subsystem` 扩展并经 `HELLO` 协商与 Master 兼容性核验；`TransportConn.Close()` 先取消 `lifeNursery` 再等 `waitDone` 并持续排空 `HandleChannelOpen`。
7. **E1/E2/E3/C2 语义与安全闭环**：E1 扩展 `ports.OpenSSHConfigSource` 支持 `CanonicalPass`、规范化结果冻结进 `SealedConnectionPlan` 防审批漂移、对齐 `post_canon=1` 与 `!canonical`、限制 CNAME `<= 8` 跳防环与 5s 预算、`OriginManaged` 不透出误导性规范化策略、`MaxDots <= 64` 兼容旧配置；E2 增零值 `false` 的 `ResolveTargetRequest.AllowFullAdHocTier4`（仅 CLI 置 `true`、MCP 恒 `false` 且阻断 `core/internal/usecase/inventory/resolve_hop.go:62-66` 隐式升级 `OpenSSHVirtual`）并在 `S5-T2` 同步修订 RFC `INV-D2`；E3/C2 改为先引号感知分词与原始模板元字符拦截再单词元单遍无重叠展开，`optparse` 为 `LocalCommand` 单独白名单放行 `%T`，且 `LocalCommand` 严格守 `gate` 包裹 `pool.WithLease` 嵌套序（按解析后绝对可执行路径与模板预授权并过黑名单，TUN 启动后校验有界 `%T`，覆盖交互/单命令/`-N`/`muxdaemon`）。
8. **C1/C3/A3 架构纠偏与无损诊断**：C1 `EscapeFilter` 移至 `usecase/session/internal/sessplan`（覆盖直连与 `muxstream`）、`~^Z` 必检 `CanSuspendProcessGroup()`（`INV-E1`）+ 具名 `ports.SuspendableTerminalHandle` + 可重入 raw/cooked 切换、`~?` 由 CLI 预渲染注入；C3 同步 `clikit/lang_scan.go` 与 `ApplyCommonSSHShortOption` 三元组返回（联动全部 7 调用方防 `-4`/`-6` 吞短簇）、`-v/-vvv/-q` 改用专用有界可取消诊断通道（`DiagnosticSink.Emit(ctx, rec)` 禁持锁调用、满缓冲有界退化可见 `dropped N` 提示、退出前确定性排空、带 `TraceID`/主机前缀、绝不扩 `core/events` `Severity` 枚举）、明确 `ssh -G` 57 项输出与差分白名单归一化；A3 `-W` 延迟模板展开并补互斥、修正 `-R` 反向动态 SOCKS5 本地解析 SSRF 说明（默认拒 loopback/link-local + 并发上限 + `AddressFamily`）、MCP `-D` Unix 限受控目录并强制 `StreamLocalBindUnlink=no`、同步升级 `clikit/sshopts.go` 与 `muxstream/wire_codec.go`。
9. **实施计划、门禁、渐进兼容与锁版时机**：修复 `GS1`/`GS2` 改跑 `--stage=core` + `--stage=cross` + FreeBSD 交叉编译与单包精确锚定 Fuzz；`core/v1.3.0` 锁版时机延后至 `S5-T1` 实测通过之后；明确 S1–S3 渐进兼容 API 保持 `go.work` 根模块可编译；补齐 Phase S0 临界包与单文件预拆清单、`ForwardAgentYAML` 写回规范与 `xops-migrate` 废弃符号/词条/测试清理。

### v2.1 Phase S0 架构熔断双路校准裁决

Phase S0 正式动工前的源码级体量核查触发两处 3,000 LOC 熔断及 `core/ports` 前置扩容需求，经两路架构师独立审计并综合裁决如下：

1. **熔断 #1（`core/osfs` 2,949 LOC → 四层最小特权 OSFS TCB：`osfs` + `winpipe` + `unixipc` + `osfsutil`）**：实测源码确认 `core/osfs/internal/osfsutil` 真实生产体量为 **1,661 LOC**（仅统计非测试生产文件），`core/osfs` 剩余可下沉零特权代码仅 **~46–60 LOC**（`BorrowedReader`/`BorrowedWriter`、UID/权限校验、`EffectiveSocketFilePerm`；`ParsedWindowsACE` 保持原位定义于 `core/osfs/winsec.go` 维持公开 `go doc` 清晰），不足以单独承载 S1-T3。在**零安全/特权护栏放宽**前提下，注册既有 `core/osfs/internal/winpipe`（`LayerCoreOSFSWinPipe`）的 1:1 Unix 孪生窄内部子层 **`core/osfs/internal/unixipc`**（`LayerCoreOSFSUnixIPC`）：`AllowOSFSPrimitives=false`（0 `osboundary` 变更）、`AllowNolint=false`（0 `//nolint:`）、**0 `"os"`/`"os/*"`**（较 `winpipe` 更严）、0 `unsafe`/`syscall`/`reflect`/`path/filepath`/`x/sys/windows`、0 反向导入 `osfs`/`winpipe`/`osfsutil`，仅放行 `core/{domain,ports}`、`golang.org/x/sys/unix` 与过全部四道 `checkOSFSNetSymbols` 防线的 `"net"`，并同步 `.golangci.yml`（`osfs-unixipc-decoupling` 与对称补全 `osfs-winpipe-decoupling`）与 `AGENTS.md` §2/§4。S0-T1 下沉零特权逻辑至 `osfsutil` 并下沉 `BorrowedUnixListener`/`RunUnixRawControl`/`CloseUnixListenerSafe` 至 `unixipc/listener.go`，`core/osfs` 降至 **~2,837 LOC**（~163 行余量）；S1-T3 仅在精确 `core/osfs` 保留薄包装（`OpenNullDevice`、`f.SyscallConn().Control(...)`（严禁 `f.Fd()`）与 `os.NewFile`，严控新增 `<= 110 LOC`），将 `SCM_RIGHTS` 单 FD 封包与 `TIOCGWINSZ` 重逻辑落位 `unixipc/{scm_unix,scm_other}.go`。
2. **熔断 #2（`core/domain/option` 2,947 LOC → 无环公开叶包 `core/domain/option/optval` + 精确类型别名）**：实测 `core/domain/option/internal/optparse` 已达 **2,224 LOC**，剩余可剥离无方法辅助仅 **~16–35 LOC**。改为将内聚非封闭值对象（`Forward*`/`Tunnel*`/`Control*`/`IdentityAgent*`/`PreferredAuthList`/`EscapeChar*`/`RemoteCommand*`/`Env*` 及 JSON/Text 编解码）抽离至无环公开叶包 **`core/domain/option/optval`**（`LayerCoreDomain`，原生受 Go `internal` 规则放行导入 `core/domain/option/internal/optparse`，**0 `xopsvet` 与 `.golangci.yml` 变更**），在 `core/domain/option` 经精确类型别名 `type X = optval.X`、`const C = optval.C`、`var ErrX = optval.ErrX` 与单行 `func` 构造转发器零破坏重导出（封闭和类型 `ProxyRoute` 留原包；`//xops:opaque`/`//xops:failclosed` 仅保留于 `optval` 原定义，不重复标注别名；同步将 `parse_solver_test.go` 中的 `new(T)` 改为 `var dst T`）；同步在 S0-T1 预拆 `optparse/forward.go`（471）与 `optparse/spec_table.go`（402）。`core/domain/option` 在 S0-T1 降至 **~2,340 LOC**，S1-T1 将 `Canonicalize*` 与 `ForwardAgentSpec` 值对象落位于 `option/optval` 并重导出后收口于 **~2,500–2,585 LOC**。
3. **`core/ports` 前置扩容（2,588 LOC → 无环公开叶包 `core/ports/portval` + 精确类型别名 + `mux.go` 预拆）**：S1-T2 新增契约（含中文注释、`//xops:opaque`/`failclosed`、防御拷贝与 JSON 编解码）约 **380–443 LOC**，将把 `core/ports` 推至 3,000 行红线边缘。采用同构零 `xopsvet` 变更模式新建公开叶包 **`core/ports/portval`**（`LayerCorePorts`，导入 `core/ports/internal/portscheck`），迁移内聚非枚举值对象（`SecretPromptRequest*`/`ConfirmRequest*`/`TextPromptRequest*`/`ApprovalDecisionResponse`/`LocalIdentityInfo*`/`ProcessSpec*`/`ProcessResult*`/`TerminalSize`/`Revision`/`InventorySnapshot`/`DurabilityOutcome`/`JournalGenerationSnapshot`/`OpenSSHVirtualHost*` 及 JSON 编解码），原位保留全部 12 枚举与全部端口接口（`//xops:syncclosure`/`//xops:borrowed`），经精确类型别名、哨兵重导出与单行构造转发器零破坏重导出，使 `core/ports` 降至 **~2,085 LOC**（~915 行余量）；S0-T1 同步预拆 `core/ports/transport.go`（→ `transport.go` + `mux.go`）、`portscheck/validate.go`（431）与 `tck/downstream.go`（411）。
4. **跨组互校与 S0 评审收口项（S0 / S3 / S4）**：① S0-T1 新增预拆 `core/internal/sshnet/mux/muxstream/session_client.go`（412 LOC）；② `core/internal/usecase/session` 将并发运行期资源驱动（`ManagedPTY`/`ManagedMuxMaster`，546 LOC）独立落位于无环兄弟叶包 **`core/internal/usecase/session/internal/sessrt`**（`LayerCoreUsecase`，0 `xopsvet`/`.golangci.yml` 变更，无环依赖 `session -> sessrt -> sessplan`），使 **`internal/sessplan`** 保持纯无状态规划/校验/投影职责（2,008 LOC，预留 992 行余量承接 S3-T2 `EscapeFilter` 与 `SSHPolicyPlan` 扩展）；③ `core/internal/sim` 采用与既有 `core/internal/sim/memtree` 一致的路径 **`core/internal/sim/simports`**（而非双层 `internal/simports`），补齐 `type ProcessHandler = simports.ProcessHandler` 别名，保留 `SimShellProbe.ProbeShell` 的 `//xops:borrowed` 标注，`//xops:opaque`/`//xops:failclosed` 仅保留在 `simports` 原定义；④ S0-T2 同步预拆 `cmd/xops/wire.go`（473）与 **`cmd/xops/hooks.go`（389 → `hooks.go` + `hooks_mux.go`）**；⑤ S4-T2 `internal/entry/muxdaemon/runner.go`（392 LOC）不直接追加，后台脱离握手逻辑独立落位于新建 **`muxdaemon/handshake.go`**。

### v2.2 Phase S3 架构熔断双路校准裁决

Phase S3 实施评审暴露出单实例 ControlMaster 策略隔离、自定义路径 `ForwardAgent` 路由、入站原生 `nativemux` 作用域审计生命周期、原始终端并发写串行化及 MCP 转发防软链逃逸 5 项架构级边界缺口；经两路架构师独立审计并综合裁决如下（全项 0 `xopsvet`/`.golangci.yml` 放宽、0 新增 `//nolint:`、0 新增三方依赖、S3 零根模块修改）：

1. **S3-Q1（单实例 ControlMaster 服务策略与 MCP 隔离）**：
   - 在 `core/ports/{mux_serve,mux}.go` 新增渐进兼容具名可选端口 **`ports.MuxServeOptionsPort`**（`ServeWithOptions`）、不可变值对象 **`ports.MuxServeOptions`** 与辅助函数 **`ports.ServeMuxWithOptions`**（底层实现不支持 `MuxServeOptionsPort` 且请求含 `DisallowNativeMux` 或 `ForwardBindOptions.IsSome()` 时 fail-closed 返回 `ports.ErrUnsupported`）；
   - `muxServerState` 按监听实例持有独立 `NodeID`/`Endpoint`/`PlanDigest`、`MasterMeta`（`User`/`HopCount`/`Persist`，`PersistRemaining` 在内部计算）、单调受限 `ForwardAgentPolicy`（叠加引擎级不可变 `DisallowForwardAgent` 上限）、`DisallowNativeMux` 与 `ForwardBindOptions`（取代 `GlobalOptions` 静态烘焙至单例 `mux.Config` 及 `core/internal/sshnet/mux/server_control.go:83` 硬编码默认绑定选项）；
   - `core/engine/internal/assembly/services.go` 恒构建独立 `MCPSession`（`DisallowForwardAgent=true`、`DisallowNativeMux=true`、`ForcedMuxForwardBindOptions=Some(GatewayPortsNo, StreamLocalBindUnlink=false)`）与受限 `MCPForwarder`；`core/internal/sshnet/dial/dialer.go:63` 同步收紧 `disallowForwardAgent: d.disallowForwardAgent || !hop.Transport().ForwardAgent()` 纵深防御。
2. **S3-Q2（自定义路径 `ForwardAgent` 零碎片化路由与 5×4 矩阵闭环）**：
   - 在 `core/domain/plan` 新增 **`SealedConnectionPlan.WithoutLeafControlPolicy()`**（仅剥离末跳 `ControlPolicy` 恢复默认禁用态并重算末跳 `HopDigest`/`PlanDigest`，100% 保留中间跳 `0..n-2` 规格与前缀 `HopDigest`）；
   - `core/internal/usecase/session` 在 `Pool.WithLease` 之前经 `tryDialMuxClientDetailed` 按真实解析后的 `Option[inventory.AgentSpec]` 校验 5×4 矩阵：兼容命中则直接在 `muxConn` 上执行会话（`defer muxConn.Close()`，零 `Pool` 缓存污染）；`ControlMaster=auto/autoask` 不兼容回退或无存活 Master 且使用自定义 `AgentSpec` 时，通过 `plan.WithoutLeafControlPolicy()` 走 `Pool.WithLease` 直连（**`core/internal/pool` 零新增 LOC、零 `context.WithValue`、零每路径 `HopDigest` 碎片化**）；
   - `core/engine/ssh.go`（`Exec`/`InteractiveSSH`/`RunSubsystem`）默认透传 `resolved.Policy().ForwardAgentSpec()` 与 `IdentityAgent()`，且任何启用态 `ForwardAgent` 均按风险半格 **`floor.Join(...)`** 单调抬升至 `RiskDangerous`（全会话/隧道/Mux 门控统一严禁 `req.Risk.OrElse(floor)` 降级风险下界）。
3. **S3-Q3（入站原生 `nativemux` 作用域门控闭环与目标身份绑定）**：
   - 将入站原生授权钩子升级为 `//xops:syncclosure` 同步作用域回调 **`AuthorizeSessionScope` / `AuthorizeStdioScope`**（`WithAuthorizedNativeSession` / `WithAuthorizedNativeStdioFwd`），携带来自 S3-Q1 的单实例 `(NodeID, Endpoint, PlanDigest)` 写入 `security.OperationBindingSpec`（确保 `PolicyProfileDirectOperator` 下 `NodeOverrides` 拒绝规则 100% 生效）；
   - 作用域回调完整包裹 `RecvFDs`、上游会话/`-W` 通道执行与退场，`gate.WithAuthorized` 仅在真实执行结束后通过 `auth.ReportOutcome(outcome)` 落盘真实终态并移除 `~/.xops/run/<ProcessInstanceID>.lock` 登记（维持 O(1) 崩溃对账），进入前被拒维持回复 `MUX_S_PERMISSION_DENIED` + 排空 FD；
   - `core/engine/engine.go:64` 解耦 `allowNative := profile == gate.PolicyProfileDirectOperator`（不再因 CLI `DisallowForwardAgent=true` 误关非代理入站原生会话）；`core/engine/automation_obs_mcp.go` 仅在 `mcpruntime.NewServer` 校验与 `registerChild` 注册成功后调用 `MarkMCPAttached()`。
4. **S3-Q4a（原始终端并发写串行化与端口契约）**：
   - Phase S3 立即在 `core/internal/usecase/session/internal/sessrt` 通过纯内存单写者 **`relayOutputMux`** 串行化远端输出与 `EscapeFilter` 本地提示（零 `term.Relay` 期间并发 `term.Write`、零 `//xops:borrowed` 结构体捕获、零无缓冲管道死锁，退场后同步 `DrainNotices`）；
   - 在 `core/ports/system.go` 明示 `TerminalHandle.Write` 须支持与 `Relay` 并发调用，并在 `core/ports/tck` 新增渐进开关 **`TerminalFixture.VerifyConcurrentWrite`**（S3 对 `SimTerminalPort` 启用；`S4-T1` 为 `internal/host/sys/terminal_relay.go` 增 `writeMu` 后同步启用）。
5. **S3-Q4b（MCP 本地转发沙箱与内核级防软链逃逸纵深加固）**：
   - `core/internal/mcpruntime/tools/internal/toolutil.EnforceMCPForwardPolicy` 同时约束 **`-D` 与 `-L`** 本地 Unix 路径至 `{TransferRoot, ArtifactRoot}`、拒绝非回环本地 TCP 绑定（`""`/`*`/`0.0.0.0`/`::`/非回环地址），并在 `control_mux`（`mux_action=forward`）物理拒绝本地 Unix 转发（代理侧统一走 `start_forward`）；
   - 双层防软链逃逸：(a) `mcpruntime/tools` 审批前经既有 `ScopedRootFS` 预检非软链（零 `OperatorReadFS`）；(b) `ports.ForwardBindOptions` 新增渐进可选字段 **`ConfineUnixRoot`**（纳入 `ApprovalEnvelope` 绑定）透传至 `sshnet/forward` → `core/osfs.SocketSlotOptions.ConfineRoot`，在 Unix 经 `os.OpenRoot` + `stepDirChainUnix`（`O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`）+ 持锁 `dirFD` 上 **`unix.Linkat(stageFD, "s", dirFD, base, 0)`**（零 TOCTOU，禁未暂存长路径回退），在 Windows 经 `os.OpenRoot` + `OBJ_DONT_REPARSE` 阻断软链/重解析点逃逸。

---

## 1. 已拍板设计决策总表（5 簇 15 项）

| 编号 | 能力簇 | 决策主题 | 最终定稿方案 |
| :---: | :--- | :--- | :--- |
| **E1** | 选项与策略 | 5 项 `Canonicalize*` 与两轮 DNS | 扩充 `OptionLayer` 至 57 项；经可注入 `ports.CanonicalResolverPort`（5s 总预算、CNAME `<= 8` 跳防环）**仅对 OpenSSH 虚拟/CLI 临时目标在连接解析期触发两轮 DNS 与 `Match canonical`（含 `post_canon=1` 与 `!canonical`）**，并将规范化结果冻结进 `SealedConnectionPlan`；`OriginManaged` 不透出误导性规范化策略，MCP 及离线 `xops hosts resolve` 默认零 DNS 副作用；`MaxDots <= 64` 兼容旧配置并联动 `xops-migrate` 无损直迁。 |
| **E2** | 选项与策略 | Tier-4 (`~/.ssh/config`) 裁剪边界 | 仅对 **CLI `OriginAdHoc`** 开放完整 Tier-4 继承（使直连 `10.0.0.5` 命中 `Host 10.0.0.*` / `Host *`）；**`OriginManaged` 与 MCP `OriginAdHoc` 继续维持安全裁剪**（`OriginManaged` 严守 `INV-D2` 仅保留 `Mux ∪ Transport`；MCP `OriginAdHoc` 至少剥离 `ProxyCommand`/`LocalExec`/`Forward`/`Auth`），并在 `S5-T2` 显式修订 RFC `INV-D2`。 |
| **E3** | 选项与策略 | `ProxyCommand` 执行语义 | 保持默认**零 Shell 直接 `exec`**（经 `ProcessPort.DialStdio`）；**先引号感知词法分词并在原始模板拦截未加引号 Shell 元字符，再对每个词元单遍无重叠展开 `%` / `$ENV` / `~`**，剥离行首未加引号 `exec`；遇真 Shell 元字符时 fail-closed 并明确提示改用 `sh -c '...'`。 |
| **B1** | 认证与证书 | `IdentitiesOnly=yes` 与 `-cert.pub` | `d.readFS != nil` 时由 `Dialer` 统一编排 `pubkey` 管线（避免 `KeySignerPort` 短路）：① `inventory.AuthAgent` 扩展允许指纹过滤，支持仅 `.pub` 硬件密钥配 agent，MCP 下 `IdentitiesOnly=yes` 且无指纹返 0 agent 密钥；② 自动旁路发现 `<key>-cert.pub`（缺失静默跳过）；③ 显式与旁路证书均与本地私钥及 `ssh-agent` 签名器配对并按指纹去重；`BatchMode` 无绑定加密私钥返 `ErrSignerUnavailable` 跳过。 |
| **B2** | 认证与证书 | 加密私钥连接期交互输口令 | 严格守护 `INV-F1`（已绑定 Vault `KeyPassphraseBinding` 绝不回退交互）；无绑定加密私钥在非 `BatchMode` 且 `CanPromptSecret()` 为真时，经实现 `ssh.AlgorithmSigner`/`MultiAlgorithmSigner` 的 **`lazyPassphraseSigner`** 延迟解密（解密后强校验公钥指纹防 TOCTOU、提示期暂停握手 deadline、最多 3 次失败/取消不阻断后续认证方法、零明文常驻）；老式缺 `.pub` PEM 经 `ssh.PublicKeysCallback` 延迟到主机密钥校验后弹窗；MCP / `BatchMode` 绝不弹窗。 |
| **B3** | 认证与证书 | `SSH_ASKPASS` 外部程序钩子 | 在 `core/ports/interaction.go`（+ `tck`/`sim`）保持 `CanInteract() bool` 严格指真实控制 TTY（供 `gate` 审批/`PromptApproval`/`vault_control`/`key_enroll`/`ConfirmMuxMaster`），新增具名可选 `CanPromptSecret() bool` 与请求级默认 `false` 的 `AllowAskpass` 开关；`internal/host/sys/interact` 接入 `SSH_ASKPASS`/`SSH_ASKPASS_REQUIRE`/`DISPLAY`/`WAYLAND_DISPLAY`/`SSH_ASKPASS_PROMPT` 仅服务 SSH 认证与主机密钥确认（**Vault 解锁与 `PromptApproval` 严禁走 askpass**）；Windows `#!` 经 `OperatorReadFS` 读首行 `<= 512B` 并拒相对解释器与 `exec.ErrDot`。 |
| **A1** | 隧道与转发 | TUN/TAP (`-w`) 线缆协议修复（P0） | 删除 `usecase/session/forward.go:141-210` `startDirectTUNBridge` 生产旁路，100% 走 `ForwarderPort`；L3 `point-to-point` 补齐 OpenSSH `tun@openssh.com` **4B 大端 OpenBSD AF 帧头（`AF_INET=2`, `AF_INET6=24`）** 与严格 IP 校验（IPv4 `ihl>=5 && totalLen>=ihl*4`、拒 IPv6 `payloadLen==0`、RX 失步/畸形 fail-closed 拆隧道、TX 包长校验）；升级 `XOpsCOpenTUN` 为 `[4B len][4B AF][IP pkt]` 修复 `mux` 粘包；L2 `ethernet` fail-closed 返 `ports.ErrUnsupported`；记录 `x/crypto/ssh` `remoteWin.reserve` 切分残余风险并配小窗口仿真测试。 |
| **A2** | 隧道与转发 | `ForwardAgent` (`-A`/`-a`/`-o`) | 扩展域值为 `ForwardAgentSpec`（`Unset \| Disabled \| Default \| CustomPath`），`ForwardAgent=yes` 继承 `IdentityAgent`、自定义路径覆写之；`engine.Config`/`dial.Config` 增 `DisallowForwardAgent bool`（`dialer.go` 叠加 `!hop.Transport().ForwardAgent()`，MCP 恒 `true` 且 `assembly` 恒建独立 `MCPSession`）；MCP/Playbook 下来自配置的 `ForwardAgent` 裁剪为 `Disabled` + 诊断（仅显式请求拒绝）；`HopDigest` 按启用/禁用类别隔离，`muxServerState` 按监听实例经 `ports.MuxServeOptionsPort` 持有独立策略，`usecase/session` 在 `Pool.WithLease` 前经 `tryDialMuxClientDetailed` 校验 5×4 矩阵并在不兼容回退/无 Master 自定义路径时经 `plan.WithoutLeafControlPolicy()` 走直连（`pool` +0 LOC）；`TransportConn.Close()` 先取消 `lifeNursery` 再等 `waitDone` 并持续排空 `HandleChannelOpen`；启用态按半格 `floor.Join` 单调抬升 `RiskDangerous`（禁 `OrElse` 降级）。 |
| **A3** | 隧道与转发 | `-W` / `-R` 反向动态 / `-D` Unix | `-W host:port` 模板延迟展开 `%h`/`%p`、补与 `-N`/`-f`/`-O` 互斥、走 `CapTunnel` + `CloseWrite`；`-R [bind:]port` 反向动态 SOCKS5 标 `RiskDangerous`、**客户端本机解析并默认拒绝 loopback/link-local 防 SSRF** + 并发上限 + `AddressFamily` 约束；`-D /unix.sock` 经 `osfs.WithSocketSlot` 验对端凭证；**MCP `EnforceMCPForwardPolicy` 同时将 `-D` 与 `-L` 本地 Unix 限受控目录、拒绝非回环本地 TCP 绑定、物理拒绝 `-R` 反向动态 SOCKS5 与 `control_mux` 本地 Unix 转发，并经审批前 `ScopedRootFS` 预检 + `ForwardBindOptions.ConfineUnixRoot` → `osfs.SocketSlotOptions.ConfineRoot`（Unix `os.OpenRoot`/`stepDirChainUnix`/`unix.Linkat`、Windows `OBJ_DONT_REPARSE`）双重防软链逃逸且强制 `StreamLocalBindUnlink=no`**；`-W` 仅限 CLI；同步升级 `clikit/sshopts.go` 与 `muxstream/wire_codec.go`。 |
| **C1** | 会话与 CLI | `EscapeChar` 运行时与 `-s` Subsystem | `EscapeFilter` 落位于 `usecase/session/internal/sessplan`（覆盖直连与 `muxstream`），支持 5 组序列（`~~`、`~.`、`~^Z` 必检 `CanSuspendProcessGroup()` + 具名 `ports.SuspendableTerminalHandle` + 可重入 raw/cooked 切换、`~#` 复用活跃通道快照、`~?` 由 CLI 预渲染注入）；`sessrt` 以纯内存单写者 `relayOutputMux` 串行化远端输出与本地提示（零 `Relay` 期间并发 `term.Write`、退场 `DrainNotices`）并在 `ports.TerminalHandle.Write` + `tck.TerminalFixture.VerifyConcurrentWrite` + `S4-T1` `sys.terminalHandle.writeMu` 确立并发写契约；补齐 `-s` / `SessionType=subsystem`（具名 `SubsystemRemoteSession` + `muxstream` 扩展，纳入 `CapExecute` 门控审计）。 |
| **C2** | 会话与 CLI | `LocalCommand` / `PermitLocalCommand` | 仅限显式 CLI `ssh`（覆盖交互/单命令/`-N`/`muxdaemon`，中间跳/MCP/Playbook/SFTP/SCP 物理禁止）且须 `PermitLocalCommand=yes`；复用 `E3` 先分词后单词元展开，并在 `optparse` 单独白名单放行 `%T`；**严格守 `gate.WithAuthorized` 包裹 `pool.WithLease` 嵌套序**（先按解析后绝对可执行路径与模板预授权并全 Profile 过 `blocked_patterns`、`strict_*` 标 `RiskDangerous`，TUN 启动后校验有界 `%T`）。 |
| **C3** | 会话与 CLI | OpenSSH 短选项、`-v/-vvv/-q` 与 `-G` | 补齐短选项并同步 `clikit/lang_scan.go`（加一致性表测）与 `ApplyCommonSSHShortOption` 三元组返回（联动全部 7 调用方防 `-4`/`-6` 吞尾部短簇）；`-v/-vv/-vvv/-q` 采用**专用有界无损诊断通道**（退出前确定性排空、带 `TraceID`/主机前缀、仅写 `stderr`、不扩 `core/events` `Severity` 枚举），明确 `-v`/`-q` 互斥与子命令范围；`ssh -G` 输出 57 项建模键集并定差分白名单归一化规则。 |
| **D1** | Mux 多路复用 | `-f` / `ForkAfterAuthentication` / `ControlPersist` 跨进程后台化 | 彻底弃用 `ExtraFiles`/`--detached-ready-fd`；统一采用 `core/osfs.WithSocketSlot` + `DialUnixVerified` 在 `~/.xops/run/` 建一次性 `0600` Owner-Only `AF_UNIX` 握手通道（四平台同构）+ `core/osfs.OpenNullDevice()`；子进程脱离动作抽为 `internal/host/sys` `DetachSelf` 经 `cmd/xops` Hooks 注入 `muxdaemon`；`cmd/xops/hooks_mux.go:14` 交互脱离透传真实 `req.Stdin` 且离线 Vault 锁态强制走交互脱离；`ControlMaster=auto + ControlPersist` 自动后台拉起仅限显式 CLI `ssh`，覆盖 `ssh -f host cmd`、配置级转发与防僵尸回收。 |
| **D2** | Mux 多路复用 | `-O` 批量转发与扩展控制命令 | 单次 `-O forward` / `-O cancel` 接受多条转发（顺序提交 + `ExitOnForwardFailure` 失败 LIFO 回滚 + 聚合批次审批与逐条审计）；补回 **`-O conninfo`** 与 **`-O channels`**（`CapInspect` + `--json`，支撑 `C1` `~#`；经 `xops-stream-mux@xops.dev` `HELLO` 能力协商，不支持时清晰返 `ports.ErrUnsupported`）；经渐进兼容 **`ports.MuxServeOptionsPort`** 按监听实例下发 `MasterMeta`、`ForwardAgentPolicy`、`DisallowNativeMux` 与 `ForwardBindOptions`（取代 `server_control.go:83` 硬编码默认绑定与 `GlobalOptions` 静态烘焙）。 |
| **D3** | Mux 多路复用 | Unix 原生 OpenSSH `SCM_RIGHTS` 互操作 | 精确 `core/osfs`（薄入口 `unixfd.go`，独占 `f.SyscallConn().Control` 与 `os.NewFile`）委托零 `"os"`/零 `osboundary`/零 `//nolint:` 窄子层 `core/osfs/internal/unixipc` 提供单 FD 拥有所有权且强制 `FD_CLOEXEC` 原语 `SendUnixFD` / `RecvUnixFD` + `TerminalSizeOfFD`；严格按 OpenSSH `PROTOCOL.mux` v4 线缆格式（`NEW_SESSION` 3 FD、`NEW_STDIO_FWD` 2 FD、`SIGWINCH`+`TIOCGWINSZ` 窗口中继，无虚构 `MUX_C_TERM_CHNG`）；出站 PTY 经具名可选接口借真实 TTY FD；入站原生会话由 `Engine.New` 解耦 `allowNative := profile == PolicyProfileDirectOperator`（MCP 恒 `DisallowNativeMux=true` 且 `NewMCPServer` 仅成功注册后 `MarkMCPAttached()`）且**必经 `//xops:syncclosure` 作用域回调 `AuthorizeSessionScope`/`AuthorizeStdioScope` 携带单实例 `(NodeID, Endpoint, PlanDigest)` 完整包裹 `RecvFDs`、执行与退场，在 `gate.WithAuthorized` 内落盘真实终态与 `.lock` O(1) 崩溃对账并强制 `NodeOverrides`/黑名单校验**，拒 X11、校验 Master `ForwardAgent`；`native_unix` 预拆多文件每文件 `<= 500` 行；Windows 保持 `xops-stream-mux@xops.dev`。 |

---

## 2. 分簇架构设计与精确契约

### 2.1 簇 E：选项代数、两轮 DNS 规范化与 `ProxyCommand` 边界

#### E1：5 项 `Canonicalize*` 选项与可注入 `ports.CanonicalResolverPort`

1. **领域值对象（`core/domain/option/optval` + `core/domain/option` 零破坏重导出 + `core/domain/option/internal/optparse`）**：
   - 新增 5 个已注册 `OptionKey`（总选项数 52 → **57**；其值对象 `CanonicalizeMode`/`CanonicalDomains`/`CNAMEPermittedRule`/`CanonicalizePermittedCNAMEs` 落位于无环公开叶包 `core/domain/option/optval` 且 `//xops:opaque`/`//xops:failclosed` 仅标注于原定义，在 `core/domain/option` 以精确类型别名 `type X = optval.X`、常量与单行构造转发器零破坏重导出）：
     - `KeyCanonicalizeHostname`（`CanonicalizeHostname`）：封闭枚举 `CanonicalizeMode`（`Unset`/`No`/`Yes`/`Always`，零值 `No` 语义）；
     - `KeyCanonicalDomains`（`CanonicalDomains`）：不可变域名后缀列表（`none` 清空，拒绝空标签/非法字符/超限）；
     - `KeyCanonicalizeMaxDots`（`CanonicalizeMaxDots`）：有界非负整数（默认 `1`，宽松上限 **`<= 64`**，防止阻断合法旧配置）；
     - `KeyCanonicalizeFallbackLocal`（`CanonicalizeFallbackLocal`）：布尔（默认 `true`）；
     - `KeyCanonicalizePermittedCNAMEs`（`CanonicalizePermittedCNAMEs`）：不可变 `[]CNAMEPermittedRule`（`source_pattern_list:target_pattern_list`，`none` 清空）。
   - **`OriginManaged` 一致性约束**：将 5 项 `Canonicalize*` 归入 `OptionClassTarget`（不随 `FilterForNonOpenSSHOrigin()` 从 Tier-4 透传至 `OriginManaged`），且在 `ResolveEffectivePolicy` 中对 `OriginManaged` 显式钳位不启用规范化策略，确保 `ssh -G` / `hosts resolve` 展示与实际运行期 100% 一致，绝不向 `OriginManaged` 透出误导性 `canonicalizehostname yes`。
2. **出站端口与纯函数协同（`core/ports` + `internal/host/sys` + `internal/host/openssh`）**：
   - 在 `core/ports/system.go` 新增最小只读端口 `CanonicalResolverPort`：
     ```go
     type CanonicalResolverPort interface {
         LookupHost(ctx context.Context, host string) ([]string, error)
         LookupCNAME(ctx context.Context, host string) (string, error)
     }
     ```
   - 在 `core/ports/store.go` 扩展 `OpenSSHConfigSource` 以接收规范化轮次选项（采用渐进兼容的具名可选接口 `CanonicalOpenSSHConfigSource` + `Tier4ResolveOptions{CanonicalPass bool}` 及辅助函数 `ports.ResolveTier4WithOptions`，同步更新 `core/ports/tck/store.go`、`core/internal/sim/store_host.go` 与 `internal/host/openssh`），保证 `go.work` 期间零破坏。
   - `internal/host/sys` 提供基于 `net.DefaultResolver` 的真实实现；`core/internal/sim` 提供零网络确定性 `SimCanonicalResolver`（含延迟、CNAME 链、环路与故障注入）。
   - **触发、预算、防环与冻结规则（`core/internal/usecase/inventory/resolve.go`）**：
     - `ResolveTargetRequest` 新增显式布尔开关 `AllowDNSResolve bool`（零值 `false` 失败关闭！）：
       - 真实连接路径（CLI `xops ssh`/`exec`/`scp`/`sftp`/`tunnel`/`mux`/`playbook`、`ssh -G`）设为 `true`；
       - MCP 全部路径与离线 `xops hosts resolve` 默认设为 `false`（CLI `hosts resolve` 可提供显式 `--resolve-dns` 开关）。
     - 仅当 `AllowDNSResolve && origin ∈ {OriginOpenSSHVirtual, OriginAdHoc} && !isIPOrLocalhost(target)`（且非 MCP `OriginAdHoc`）时执行最多两轮规范化：
       - **有界预算与 CNAME 防环**：单次目标解析（含多跳 `ProxyJump` 全跳板链共享）总 DNS 预算上限 **`5s`**；`LookupCNAME` 维护已访问规范名集合执行循环检测，最大追链跳数上限 **`8` 跳**（超限或遇环立即 fail-closed 按 `CanonicalizeFallbackLocal` 处置）；
       - **OpenSSH `post_canon=1` 与 `!canonical` 对齐**：命中 `CanonicalDomains` 或合规 `CanonicalizePermittedCNAMEs`（或触发第二轮规范化重算）后，向 `OpenSSHConfigSource` 传递 `CanonicalPass: true` 执行 Pass-2（及 `final` 轮次均保持 `post_canon=1` 语义，严格对齐 OpenSSH）；更新 [internal/host/openssh/match.go:189-191,240-242](../../internal/host/openssh/match.go#L189-L191) 支持 `Match canonical` 与取反 **`Match !canonical`**（同时保持 `!exec` 与未知条件 100% fail-closed 绝不取反放行）；
       - **冻结进 `SealedConnectionPlan`**：Pass-2 求解得到的规范 FQDN 与解析终点立即冻结入不可变 `HopSpec` / `SealedConnectionPlan`（参与 `WriteCanonical` 与 `PlanDigest`），确保两步审批（`ApprovalEnvelope`）第二阶段复用已冻结计划，绝不重查 DNS 导致摘要漂移；
       - `CanonicalizeHostname=yes` 且已存在 `ProxyJump`/`ProxyCommand` 时按 OpenSSH 规范跳过 DNS（除非设为 `always`）；规范化失败且 `CanonicalizeFallbackLocal=no` 时返回显式 `i18n.Sentinel` 错误。
3. **`xops-migrate` 联动（`internal/migrate/{legacyschema,transform,wizard}`）**：
   - `legacyschema/ssh_options_spec.go`（53 项 `ssh_options` 登记项 + 4 项目标指令 = 57 项）将 5 项 `canonicalize_*` 的 `SupportedInV2` 改为 `true`；
   - `transform/options_transform.go` 将 5 项合法 `canonicalize_*` 无损直迁写入 v2 `config.yaml` 的 `options:` / `node.options:`，清理废弃的 `IncompatCanonicalizeOption` 与 `IgnoreCanonicalize` 死字段；同步清理 `internal/i18n/{keys_migrate_spec.go,internal/rootcatalog,locales/{en,zh}/migrate.yaml}`（含 `--allow-lossy` 帮助文案）与 `cmd/xops-migrate/{e2e_test.go,wire_secret_test.go}`、`transform`/`wizard` 回归测试（7 类残余不兼容项收敛为 6 类，保留 `--allow-lossy` 标志兼容其余类别）。

#### E2：CLI `OriginAdHoc` 开放完整 Tier-4、`OriginManaged` 与 MCP `OriginAdHoc` 保持安全裁剪

- **显式零值封闭开关与 `resolve_hop.go:62-66` 防升级约束**：
  - 参照 `E1` 的 `AllowDNSResolve`，在 `ResolveTargetRequest` 新增零值 `false`（失败关闭）的显式开关 **`AllowFullAdHocTier4 bool`**，一路透传至渐进兼容求解入口 `option.ResolveEffectivePolicyWithOptions`（保留原 `ResolveEffectivePolicy` 默认 `false` 兼容，**CLI 路径显式置 `true`，MCP 路径恒为 `false`**）；
  - 当 `AllowFullAdHocTier4 == true`（仅 CLI `OriginAdHoc`）时，允许完整继承 Tier-4（使 `xops ssh 10.0.0.5` 完整命中 `~/.ssh/config` 中 `Host 10.0.0.*` / `Host *.corp` / `Host *` 的 `User`/`Port`/`HostName`/`IdentityFile`/`ProxyJump`/`Forward*`/`Control*` 等全部选项）；
  - **`OriginManaged` 继续严守 `INV-D2`** 仅从 Tier-4 继承 `OptionClassMux ∪ OptionClassTransport`；
  - **MCP 下的 `OriginAdHoc`**（`mcpruntime/tools/toolutil/params.go` 构造的 `adhoc-*` 目标，因 `AllowFullAdHocTier4 == false`）**继续维持严格安全裁剪**（`FilterForNonOpenSSHOrigin()`，至少物理剥离 `ProxyCommand`、`LocalExec`、`Forward` 与 `Auth` 类选项），且**同步收紧 [core/internal/usecase/inventory/resolve_hop.go:62-66](../../core/internal/usecase/inventory/resolve_hop.go#L62-L66)**：当 `!AllowFullAdHocTier4` 时，**禁止将命中 `t4.HostName().IsSome()` 的非 IP `OriginAdHoc` 自动升级为 `OriginOpenSSHVirtual`**，彻底阻断 Agent 指定任意主机经 `Host *` 触发 `ProxyCommand`/`ForwardAgent`/`IdentityFile` 的本机执行与凭据扩大面。
- 在 `S5-T2` 显式同步修订 [docs/development/v2-architecture-rfc.md:404](./v2-architecture-rfc.md#L404) 的 `INV-D2` 原文，精确记录 CLI `OriginAdHoc`、MCP `OriginAdHoc` 与 `OriginManaged` 三态裁剪规则。

#### E3：`ProxyCommand` 零 Shell 先分词后展开与 Fail-Closed 诊断

- 抽离纯函数解析器（位于 `core/domain/option/internal/optparse` 供 `ProxyCommand` 与 `C2 LocalCommand` 共用），严格按以下两阶段顺序执行（杜绝先展开再分词导致的空格拆词、argv 注入及二次变量展开漏洞）：
  1. **阶段 1（原始模板引号感知词法分词与元字符拦截）**：
     - 对原始命令模板执行 `splitCommandTokens`（识别单引号、双引号与反斜杠转义，跟踪每个词元段是否为单引号字面段）；
     - 仅对**原始模板中未加引号区域**检测真 Shell 元字符（`|`, `&&`, `||`, `;`, `>`, `<`, `` ` ``, `$(`, `&`）→ 立即 fail-closed 返回结构化错误（附明确双语提示建议显式包装为 `sh -c '...'`）；
     - 若首个词元为原始未加引号的精确关键字 `exec` 且后续非空，自动剥离前导 `exec` 以直接兼容 `ProxyCommand exec ssh -W %h:%p bastion`。
  2. **阶段 2（单词元单遍无重叠展开）**：
     - 对每个词元独立执行**单遍无重叠扫描**：展开 OpenSSH `%` 令牌（展开结果校验不含控制字符，且**绝不再参与分词或 `$VAR` 二次展开**）、对词元首部未加引号 `~`/`~/...` 展开家目录（经 `EnvPort`），以及对非单引号段的 `$VAR`/`${VAR}` 展开环境变量；
     - `ProxyCommand` 沿用既有令牌白名单（**拒绝 `%T`**），而 `LocalCommand` 单独放行 `%T`（见 C2）。

---

### 2.2 簇 B：密钥、证书、Agent 协同与 `SSH_ASKPASS`

#### B1：`IdentitiesOnly=yes` 协同 `ssh-agent`、`<key>-cert.pub` 自动发现与统一管线

1. **域模型扩展（`S1-T1`，`core/domain/inventory` + `core/internal/usecase/inventory/internal/invresolve/auth_compile.go`）**：
   - 扩展 `inventory.AuthAgent` 值对象支持不可变可选允许指纹列表（`allowedFingerprints []inventory.KeyFingerprint` + `identitiesOnly bool` 标志，保留原构造器与 `WriteAuthMethodCanonical` 确定性摘要以保持增量兼容）；
   - `invresolve/auth_compile.go` 在 `IdentitiesOnly=yes` 时**不再跳过 `AuthAgent`**，而是保留 `AuthAgent` 并将显式 `IdentityFile`/`CertificateFile` 及 `IdentitiesOnly=true` 一并编译进 `HopSpec`（受 `HopDigest` 绑定）。
2. **统一 `pubkey` 签名器编排管线（`core/internal/sshnet/dial/auth.go` + `dial/keysigner`）**：
   - **消除 `KeySignerPort` 优先短路**：明确当 `d.readFS != nil`（直接 CLI/操作员路径）时，由 `Dialer` 直接统一编排 `pubkey` 签名器管线（不再先调 `d.keySigner.ListPublicKeys` 短路退出），合并处理同一跳板上的 `AuthPrivateKey` 与 `AuthAgent`；仅当 `d.readFS == nil && d.keySigner != nil`（如 MCP 或自定义测试桩）时走 `d.keySigner`。
   - **证书自动发现**：加载全部显式 `CertificateFile`；对每条显式 `IdentityFile` 路径 `<p>`（排除已以 `-cert.pub` 结尾者），在 `d.readFS != nil` 时自动只读探测同目录 `<p>-cert.pub`（`ErrNotFound` 静默跳过，格式损坏 fail-closed）。
   - **`IdentitiesOnly=yes` 过滤与仅 `.pub` 硬件密钥支持**：
     - 对每个显式 `IdentityFile` `<p>`，若 `<p>` 本身以 `.pub` 结尾（如硬件密钥/YubiKey/1Password 仅保留 `~/.ssh/hw.pub` 无本地私钥文件）直接解析公钥；否则依次尝试① 读 `<p>.pub`、② 读 `<p>`（未加密私钥直接取公钥；OpenSSH 加密私钥从 `ssh.PassphraseMissingError.PublicKey` 免口令取公钥），叠加所有已加载证书的底层 `cert.Key`，构造允许指纹集合 `allowedFPs`；
     - 调用 `SSHAgentPort.ListAgentKeys`：若 `IdentitiesOnly=true`，仅保留指纹命中 `allowedFPs` 的 agent 密钥；若某 `.pub` 条目已命中 agent，缺失对应本地私钥文件**不报错**（100% 对齐 OpenSSH）；
     - **MCP `IdentitiesOnly=yes` 强语义**：MCP 下 `d.readFS == nil`，当 `IdentitiesOnly=true` 且 `allowedFPs` 为空时，**明确返回 0 个 agent 密钥**（绝不放行全部 agent 密钥）。
   - **证书配对与指纹去重**：按 OpenSSH 优先级（显式 `IdentityFile` 优先匹配 agent 签名器 → 本地私钥/惰性签名器 → 非 `IdentitiesOnly` 下剩余 agent 密钥）逐一经 `AttachMatchingCert` 配对证书并按公钥/证书指纹全局去重，确保已在 agent 中的密钥绝不重复呈递或错误触发磁盘私钥解密。
   - **`BatchMode` 未绑定加密私钥行为**：当 `BatchMode=yes` 且私钥无 Vault 绑定（`PassphraseBinding().IsNone()`）又需口令解密时，统一返回 **`ErrSignerUnavailable`** 跳过该密钥并继续尝试后续签名器/认证方法（取代现状 `KeyKeySignerPassphraseReq` 硬失败，完整对齐 OpenSSH）。

#### B2：未绑定加密私钥的惰性交互口令解密（零明文常驻 + 严守 `INV-F1`）

- 仅当 `AuthPrivateKey.PassphraseBinding().IsNone()`（无 Vault 绑定）、`!hop.Transport().BatchMode()` 且 `d.interaction != nil && ports.CanPromptSecret(d.interaction)` 时触发：
  - **已绑定 `KeyPassphraseBinding` 的私钥 100% 维持原有 `INV-F1` 硬门控，绝不回退交互弹窗**。
  - **惰性 `lazyPassphraseSigner`**（位于 `core/internal/sshnet/dial/keysigner`，属 `LayerCoreSSHNetDial`）：
    - 构造期不持有私钥字节与口令，仅保存 `pubKey ssh.PublicKey`（来自 `<key>.pub` 或 `PassphraseMissingError.PublicKey`）、`advertisedPubFP`、`keyPath`、`readFS`、`interaction`、`pauseDeadline` 钩子与重试上限（3 次）；
    - **必须实现 `ssh.AlgorithmSigner` 与 `ssh.MultiAlgorithmSigner`**（含 `SignWithAlgorithm` 及 `AttachMatchingCert` 所需的 `underlyingCertSignAlgo` 映射），确保 RSA 密钥在 OpenSSH `>= 8.8` 上正常协商 `rsa-sha2-256`/`rsa-sha2-512` 而不退化为已废弃 `ssh-rsa`；
    - `PublicKey()` 立即返回公钥供 `x/crypto/ssh` 发 `SSH_MSG_USERAUTH_REQUEST(publickey, FALSE)` 探测；服务端拒绝时 `Sign`/`SignWithAlgorithm` 永不被调用，零打扰弹窗；
    - 仅当服务端回 `SSH_MSG_USERAUTH_PK_OK` 时，`SignWithAlgorithm` 在**暂停握手 `ConnectTimeout` deadline** 的窗口内经 `OperatorReadFS` 读入私钥入 `secret.WithBytes` → 循环最多 3 次调用 `interaction.PromptSecret`（设置 `AllowAskpass: true`）→ 在双层 `SecretBox.Use` 同步闭包内调用 `ssh.ParsePrivateKeyWithPassphrase` → **强制核验 `FingerprintOfSSHKey(decrypted.PublicKey()).Equal(advertisedPubFP)`**（防探测与签名窗口期磁盘掉包 TOCTOU）→ 立即用瞬态 `ssh.AlgorithmSigner` 签名并退出闭包 `clear()` 清零全部明文缓冲 → 恢复握手 deadline；
    - **3 次输错或用户取消不阻断后续认证方法**：鉴于 `x/crypto/ssh` 在 `Signer.Sign` 返回非 nil 错误时会直接中止整个 `ssh.NewClientConn` 握手，不得让单把加密私钥的口令失败阻断其余公钥/密码/Keyboard-Interactive 方法——通过将惰性密钥拆分为可独立尝试的认证项或受控跳过策略（在 S2 开工前以实测确认 `x/crypto/ssh` 行为并辅以 `secrettaint`/`linearlease` 预验），保证 3 次口令失败或取消后平滑流转至下一认证方法；
    - **老式加密 PEM 缺 `.pub`（`PassphraseMissingError.PublicKey == nil`）**：绝不在 `compileAuthLeaf`（主机密钥校验之前）预弹窗，也不常驻解密后私钥；改为注册 **`ssh.PublicKeysCallback`** 延迟至 SSH 主机密钥校验通过后的用户认证阶段按需弹窗（同样暂停握手 deadline、设置 `AllowAskpass: true`、限制 3 次重试且失败不阻断后续方法）。
  - 全部代码 0 `//nolint:`、0 `secrettaint` 放宽。

#### B3：`SSH_ASKPASS` 外部程序钩子（`core/ports/interaction.go` + `internal/host/sys/interact`）

1. **`core/ports/interaction.go` 与 `core/ports/portval/interaction.go` 正交能力拆分（同步更新 `tck` 与 `sim`）**：
   - 保持 `InteractionPort.CanInteract() bool` **严格代表真实控制 TTY**，供 `core/internal/gate/approval.go:200`、`PromptApproval`、`vault_control`、`key_enroll`、`ConfirmMuxMaster` 独占使用，确保无 TTY 时 `gate` 精确回退至 `NoElicitFallback`（如两步 `ApprovalChallenge`）而绝不被 `SSH_ASKPASS` 击穿；
   - 新增具名可选接口 `ports.SecretPromptCapable`（方法 `CanPromptSecret() bool`，辅以包级辅助 `ports.CanPromptSecret(ui InteractionPort) bool`：已实现则调 `CanPromptSecret()`，否则回退 `CanInteract()`），在具备真实 TTY 或合规 `SSH_ASKPASS` 条件时返回 `true`，专供 SSH 认证（`dial/auth.go`、`auth_ki.go`、`lazyPassphraseSigner`）与主机密钥确认（`hostkey_cb.go`）探测；
   - 在位于 `core/ports/portval/interaction.go`（经 `core/ports` 零破坏重导出）的 `SecretPromptRequestSpec` 与 `ConfirmRequestSpec` 新增默认零值 `false`（失败关闭）的 **`AllowAskpass bool`** 字段（及对应只读访问器 `AllowAskpass() bool`）：
     - 仅 SSH 密码、私钥口令、Keyboard-Interactive 质询与主机密钥确认显式置 `AllowAskpass: true`；
     - **离线 Vault 主口令解锁（`vault_control`）、`key_enroll`、`ConfirmMuxMaster` 与全部 `PromptApproval` 恒为 `AllowAskpass == false`**，在类型与运行期双重硬禁止走 `SSH_ASKPASS`（即使 `SSH_ASKPASS_REQUIRE=force` 也绝不送入 askpass）。
2. **宿主实现（`internal/host/sys/interact/askpass*.go`）**：
   - **触发判定（对齐 OpenSSH `read_passphrase`）**：读取 `SSH_ASKPASS` 与 `SSH_ASKPASS_REQUIRE`（`never`/`prefer`/`force`/空）；`never` 禁用；`force` 强制走 askpass（仅当请求 `AllowAskpass() == true`）；`prefer` 需 `DISPLAY` 或 `WAYLAND_DISPLAY` 非空；默认模式下仅当无控制 TTY 且 `DISPLAY`/`WAYLAND_DISPLAY` 非空时触发；实时探测控制 TTY（不依赖构造期一次性缓存）；
   - **Windows `#!` shebang 零 `osboundary` 放宽**：通过 `osfs.NewOperatorReadFS().WithOperatorRead` 有界读取脚本首行（`<= 512B`），严格解析解释器路径，**拒绝任何相对解释器路径与 `exec.ErrDot`**（仅允许规范绝对路径，彻底防 Windows CWD/PATH 劫持）；
   - **能力映射与内存零化**：`PromptSecret`（`AllowAskpass == true`）设置 `SSH_ASKPASS_PROMPT=""`，读 stdout 首行（有界 64 KiB）后立即封装入 `secret.WithBytes` 并 `clear(raw)`；`Confirm`（仅主机密钥确认 `AllowAskpass == true`）设置 `SSH_ASKPASS_PROMPT=confirm`，退出码 0 视为同意；MCP 因 `Interaction == nil` 物理不可达。

---

### 2.3 簇 A：TUN 协议帧修复、`ForwardAgent` 与 `-W`/`-R`/`-D`

#### A1：TUN L3 OpenSSH `tun@openssh.com` 全链路帧修复（P0）与 L2 诚实拒载

1. **删除生产直通旁路（`core/internal/usecase/session/forward.go:141-210`）**：
   - 彻底删除 `startDirectTUNBridge` 生产旁路（`if spec.Direction() == ports.ForwardTUN && s.cfg.TUNDevice != nil`），使 CLI `-w`、`xops tunnel tun` 与 `muxdaemon` **100% 统一经由 `ForwarderPort`**（`core/internal/sshnet/forward`）建隧道，杜绝旁路裸 `io.Copy` 与误放行 L2 `ethernet`。
2. **L3 `point-to-point` 协议帧引擎（`core/internal/sshnet/forward/tun_frame.go`）**：
   - 本地 `TUNDevicePort`（Linux `IFF_TUN|IFF_NO_PI`、macOS `utun` 剥离 Darwin 4B 头）统一向上交付裸 IPv4/IPv6 包。
   - **Local → Remote（TX）**：每次从 `localDev.Read` 读取单个完整 IP 包，严格校验：
     - IPv4（首字节高 4 位 `== 4`）：`len(pkt) >= 20`、`ihl := pkt[0] & 0x0f` 满足 **`ihl >= 5`**、`totalLen := uint16(pkt[2:4])` 满足 **`totalLen >= uint16(ihl)*4 && int(totalLen) == len(pkt)`**，前置 4B 大端 `openSSHAFInet = 2`；
     - IPv6（首字节高 4 位 `== 6`）：`len(pkt) >= 40`、`payloadLen := uint16(pkt[4:6])` **严格拒绝 `payloadLen == 0`**（不接受 jumbogram）、校验 **`40 + int(payloadLen) == len(pkt)`**，前置 4B 大端 `openSSHAFInet6 = 24`；
     - 校验 **`4 + len(pkt) <= maxTunnelWirePayloadBytes (32768)`**；非法版本或包长异常记录诊断告警并丢弃该畸形本地包（不污染远端帧边界），合规包单次写全至 `remoteTUN`。
   - **Remote → Local（RX）**：维护有界字节流缓冲（上限 `4 + 40 + 65535 = 65579B`，受 `maxTunnelWirePayloadBytes` 约束），严格按 OpenSSH `tun@openssh.com` 状态机逐包拆帧：
     1. 读满 4B 大端 AF 头（校验精确为 `2` 或 `24`）；
     2. 若 `AF_INET (2)`：读满 20B IPv4 基础头，校验 `ver == 4`、**`ihl >= 5`**、**`totalLen >= ihl*4`** 且 `4 + totalLen <= maxTunnelWirePayloadBytes`；
     3. 若 `AF_INET6 (24)`：读满 40B IPv6 基础头，校验 `ver == 6`、**拒绝 `payloadLen == 0`**，计算 `totalLen = 40 + payloadLen` 且 `4 + totalLen <= maxTunnelWirePayloadBytes`；
     4. 读满剩余载荷后剥离 4B AF 头，单次完整写入 `localDev.Write`；
     5. **RX 失步/畸形 fail-closed 拆隧道**：因字节流无帧分隔符，任一步出现非法 AF/版本/头部长度/超限即判定流失步，**立即返回错误拆断隧道**（绝不尝试丢弃续读）。
3. **共享零特权 L3/Mux 帧叶包与复用防粘包升级（`core/internal/sshnet/tunframe` + `mux/server_dispatch.go`）**：
   - 抽离零特权共享叶包 **`core/internal/sshnet/tunframe`**（`wire.go` + `mux_bridge.go`，自动归类 `LayerCoreSSHNetOther`，**0 `xopsvet`/`.golangci.yml` 变更**），统一 `forward` 与 `mux` 的 OpenSSH `tun@openssh.com` L3 `[4B BE AF][IPv4/IPv6]` 字节流拆帧状态机与校验逻辑，并替代 `mux/muxstream/tun_frame_codec.go` 使 `mux/muxstream` 稳控于 **`2,800` 行以下**安全余量；
   - 将 `XOpsCOpenTUN` 在 `AF_UNIX` 复用的流协议升级为带长度前缀的单包帧 **`[4B big-endian frameLen][4B OpenBSD AF][IP pkt]`**，在 `mux/server_dispatch.go:handleOpenTUN` 经 `tunframe` 双向桥接：客户端→远端逐帧校验后整包写入 `upstream.OpenTUN`，远端→客户端基于共享 L3 拆帧器将 `remoteTUN` 字节流精确重组为单包帧写回客户端（失步/畸形 fail-closed 双向拆断），彻底消除 `SpliceStreamsStrict` 粘包、拆包及半包破坏 OpenSSH `sshd` `datagram=1` 语义的问题。
4. **L2 `ethernet` 诚实失败关闭与已知残余风险**：
   - 在 `forward/forwarder.go`、`usecase/session` 与 `internal/host/sys/tun` 对 `TUNModeEthernet` 显式返回包装 `ports.ErrUnsupported` 的结构化错误；
   - **已知残余风险声明**：上游 `golang.org/x/crypto/ssh` 的 `channel.WriteExtended` 受 `remoteWin.reserve` 约束（`may return less than requested`），在远端窗口极度受限时单次写入可能被切分为多条 `SSH_MSG_CHANNEL_DATA`，而在 OpenSSH `datagram=1` 模式下可能造成数据报截断；遵循 ADR-016 不 fork `x/crypto/ssh` 原则，将此列为已知残余风险，并在 `S2-T1` 与 §4 补充**小窗口仿真测试**覆盖该边界。

#### A2：`ForwardAgent`（`yes|no|$ENV|/path`）运行时、纵深防御与复用一致性

1. **域值扩展与渐进兼容（`core/domain/option/optval` + `core/domain/option` 零破坏重导出 + `core/domain/plan` + `yamlcodec`）**：
   - `OptionLayer` 新增不可变封闭值对象 **`ForwardAgentSpec`**（4 态：`Unset` / `Disabled(no)` / `Default(yes)` / `CustomPath($ENV | /path)`，定义于无环公开叶包 `core/domain/option/optval` 并在 `core/domain/option` 经精确类型别名与单行构造转发器零破坏重导出）；为维持 `S1`–`S3` 期间 `go.work` 根模块零编译破坏，保留原有 `ForwardAgent() bool` 与 `WithForwardAgent(bool)` 兼容访问器/构造辅助，并新增 `ForwardAgentSpec()` / `WithForwardAgentSpec(ForwardAgentSpec)`；
   - **`ForwardAgent=yes` 与 `IdentityAgent` 协同规则（对齐 OpenSSH）**：
     - `ForwardAgent=Default(yes)` 转发当前跳板生效的 **`IdentityAgent`**（若 `IdentityAgent` 为 `none` 则无法转发报错/告警，未设置时回退环境 `SSH_AUTH_SOCK` / 平台默认 agent）；
     - `ForwardAgent=CustomPath($ENV | /path)` 显式**覆写** `IdentityAgent`，仅对转发通道拨号该指定 socket；
   - **`HopDigest` 按启用/禁用类别隔离防碎片化**：`plan.TransportPolicySpec` 维持既有 `forwardAgent bool` 字段（[core/domain/plan/transport.go:44,114,267](../../core/domain/plan/transport.go#L44)）及 `StripForIntermediateHop()` 中间跳强制清零为 `false`——启用（`Default`/`CustomPath`）统一投影为 `true`、禁用投影为 `false`，使连接池与 `VerifyDialedMuxConn` 既严格隔离“允许转发”与“禁止转发”两类连接，又不因不同自定义 socket 路径造成连接池/Mux 碎片化；
   - **`yamlcodec` 读写规范**：`ForwardAgentYAML` 读取时双兼容 `!!bool`（`true`/`false`）与 `!!str`（`"yes"`/`"no"`/`"$VAR"`/`"/path"`），写出时采用确定性规范格式：**`Disabled -> false`、`Default -> true`、`CustomPath -> string`**，确保既有 v2 `config.yaml` 零格式抖动与 `dryload` 100% 往返一致。
2. **协议层运行时与关闭安全（`core/internal/sshnet/dial` + `core/ports/transport.go`）**：
   - `ports.ExecStreams` 新增 `ForwardAgent algebraic.Option[inventory.AgentSpec]`（仅末跳显式 CLI 会话在策略允许时填充）；
   - `dial.Config` 与 `engine.Config` 新增不可变开关 **`DisallowForwardAgent bool`**（MCP 组合根强制置 `true`，从底层物理封堵即便注入了 `Agent` 用于认证也绝不允许代理转发）；`core/internal/sshnet/dial/dialer.go:63` 同步收紧 **`disallowForwardAgent: d.disallowForwardAgent || !hop.Transport().ForwardAgent()`** 形成逐跳纵深防御；
   - `TransportConn` 维护并发安全的连接级 Agent 转发路由器 **`AgentForwardRouter`**（位于 `core/internal/sshnet/dial/chanconn`，受 `lifeNursery` 监管）：
     - **关键词归一化与单活跃目标不变量**：因 SSH `auth-agent@openssh.com` 线缆不携带会话 ID，路由器将 `"default"` / `"SSH_AUTH_SOCK"` / `"$SSH_AUTH_SOCK"`（大小写不敏感）统一归一化为默认继承目标（`IdentityAgent=none` 时拒绝/跳过，否则继承连接默认 `AgentSpec`），并将 `"none"` 失败关闭拒绝为 `ports.ErrInvalidArgument`（绝不按相对路径拨号）；**同一共享 `TransportConn` 上所有并发活跃 `epoch` 必须绑定至完全一致的解析后有效 `Option[inventory.AgentSpec]`**——若并发新会话请求的解析目标与当前活跃目标冲突，`ActivateSession` 立即失败关闭返回 `ports.ErrPermissionDenied`（阻断跨会话代理套接字劫持），待最后一个活跃 `epoch` 撤销后清空绑定目标，从而允许顺序执行的异路径会话继续复用连接池连接（维持 `HopDigest` 防碎片化）；
     - 对 `HandleChannelOpen("auth-agent@openssh.com")` 注册常驻消费协程**持续排空通道**（避免未读入站通道堵塞 `-R` 等其他远端入站通道）：若 `DisallowForwardAgent == true`、当前连接无活跃授权 `epoch` 令牌或达到单连接并发代理通道上限（如 `32`），一律立即 `Reject(ssh.Prohibited)`；
     - 合规入站通道调用 `SSHAgentPort.DialAgent(ctx, activeSpec)`（Unix 走 `osfs.DialUnixVerified`，Windows 走 `osfs.DialWindowsNamedPipeVerified`），为每条通道挂 abort watchdog 全双工桥接；会话结束立即撤销该会话 `epoch` 授权；
     - **`TransportConn.Close()` 防死锁顺序**：修改 `core/internal/sshnet/dial/transport_conn.go:128-150`，先调用 **`c.lifeNursery.Cancel(ports.ErrClosed)`** 立即中断全部在途本地 agent 拨号与桥接，再等待 `<-c.waitDone` 并 `c.lifeNursery.Close()`；
   - `remotesess.Session` 在 `Start`/`StartShell`/`StartSubsystem` 前，若 `streams.ForwardAgent.IsSome()` 且 `!DisallowForwardAgent`，先激活 `AgentForwardRouter` epoch（返回非 nil 冲突/非法错误则立即中止会话启动），再发送 `ch.SendRequest("auth-agent-req@openssh.com", true, nil)`（服务端拒绝时记诊断告警不阻断会话）。
3. **单实例 ControlMaster 策略、零碎片化路由与 5×4 复用矩阵（`core/ports` + `core/domain/plan` + `mux` + `usecase/session`）**：
   - **单实例监听策略下发（v2.2 S3-Q1）**：`core/ports/{mux_serve,mux}.go` 新增渐进兼容可选端口 **`ports.MuxServeOptionsPort`**（`ServeWithOptions`）、不可变值对象 **`ports.MuxServeOptions`** 与辅助函数 **`ports.ServeMuxWithOptions`**（不兼容降级时若含 `DisallowNativeMux` 或 `ForwardBindOptions.IsSome()` 则 fail-closed 返回 `ports.ErrUnsupported`）。每个 `muxServerState` 按监听实例独立持有单调受限的 `ForwardAgentPolicy`（叠加引擎级不可变 `DisallowForwardAgent` 上限，彻底取代从 `GlobalOptions` 静态烘焙进单例 `mux.Config`）、`(NodeID, Endpoint, PlanDigest)`、`MasterMeta`、`DisallowNativeMux` 与 `ForwardBindOptions`。
   - `muxstream` 在 `HELLO` 携带扩展能力版本，在会话启动帧（`SessMsgStart*`）新增 **`ForwardAgent`**（启用状态 + 有效 socket 规格）与 **`Subsystem`** 扩展字段；`ForwardAgentPolicy.BoundAgent` 若为 `"default"` / `"SSH_AUTH_SOCK"` / `"$SSH_AUTH_SOCK"` 统一归一化为未绑定默认态（`BoundAgent=None`）；
   - **自定义路径零碎片化双路路由（v2.2 S3-Q2）**：在 `core/domain/plan` 新增 **`SealedConnectionPlan.WithoutLeafControlPolicy()`**（仅剥离末跳 `ControlPolicy` 恢复默认禁用态并重算末跳 `HopDigest`/`PlanDigest`，100% 保留中间跳 `0..n-2` 规格与前缀 `HopDigest`）。`core/internal/usecase/session` 在 `Pool.WithLease` 之前经 `tryDialMuxClientDetailed` 按真实解析后的 `Option[inventory.AgentSpec]` 校验下表 5×4 矩阵：
     - **兼容命中**：直接在校验通过的 `muxConn` 上执行会话（`defer muxConn.Close()`），零 `Pool` 缓存污染；
     - **`ControlMaster=auto/autoask` 不兼容回退或无存活 Master 且使用自定义 `AgentSpec`**：经 `plan.WithoutLeafControlPolicy()` 走 `Pool.WithLease` 直连（所有直连自定义路径共享同一末跳直连 `HopDigest` 并由 `AgentForwardRouter` 仲裁，实现 **`core/internal/pool` 零新增 LOC、零 `context.WithValue`、零每路径 `HopDigest` 碎片化**）；
     - 显式 `WithMuxConn` 或 `ControlMaster=no` 不兼容则直接返回对应错误；入站原生客户端连接 XOps Master 在 `WantAgent=true && BoundAgent=None` 时统一传入归一化 `"default"`，严禁传入字面量 `"$SSH_AUTH_SOCK"`：

     | Master 模式 | 乘客 `-a`（`None`） | 乘客 `-A` / 默认继承（`"default"` / `"SSH_AUTH_SOCK"` / `"$SSH_AUTH_SOCK"`） | 乘客自定义路径 `/path/a.sock` |
     | :--- | :--- | :--- | :--- |
     | **XOps Master 禁用 / `DisallowForwardAgent`** | **允许**（不发请求、无 `epoch`） | **拒绝**（`ports.ErrPermissionDenied`） | **拒绝**（`ports.ErrPermissionDenied`） |
     | **XOps Master 未绑定 `-A`（`BoundAgent=None`）** | **允许**（不发请求、无 `epoch`） | **允许**（归一化为 `"default"`） | **拒绝**（`ports.ErrPermissionDenied`，防自定义路径漂移） |
     | **XOps Master 已绑定路径（`BoundAgent=Some(m)`）** | **允许**（不发请求、无 `epoch`） | **拒绝**（`ports.ErrPermissionDenied`；入站原生 `ssh -A` 映射至 `m`） | **仅 `a == m` 允许**，否则 **拒绝**（`ports.ErrPermissionDenied`） |
     | **XOps 旧版 Master（无 `CapXOpsForwardAgent`）** | **允许** | **拒绝**（`ports.ErrUnsupported`） | **拒绝**（`ports.ErrUnsupported`） |
     | **出站原生 OpenSSH Master（`!supportsXOps`，`PROTOCOL.mux` v4）** | **允许**（`WantAgent=false`） | **允许**（`WantAgent=true`） | **拒绝**（`ports.ErrUnsupported`，于 `CheckForwardAgentCompat` 与 `nativemux` 双重拦截） |

4. **安全门控、单调风险半格与 MCP/Playbook 隔离策略（`core/engine` + `core/internal/usecase/session` + `core/internal/gate` + `mcpruntime`）**：
   - **独立 `MCPSession` 与受限 `MCPForwarder`（v2.2 S3-Q1）**：`core/engine/internal/assembly/services.go` 恒构建独立 `MCPSession`（`DisallowForwardAgent=true`、`DisallowNativeMux=true`、`ForcedMuxForwardBindOptions=Some(GatewayPortsNo, StreamLocalBindUnlink=false)`）与受限 `MCPForwarder`，消除复用 `out.Session` 的别名路径；
   - **配置继承 vs 显式请求区分**：在 MCP 与 Playbook 路径下，来自 `~/.ssh/config`（如 `Host * ForwardAgent yes`）或保存配置的继承 `ForwardAgent` 自动**裁剪为 `Disabled`** 并输出结构化诊断告警（不破坏正常连接）；**仅当调用方显式请求开启 `ForwardAgent`** 时在 `usecase`/`mcpruntime` 硬拒绝（返回 `ports.ErrUnsupported` / `DecisionDeny`）；
   - **默认透传与风险半格单调抬升（v2.2 S3-Q2）**：`core/engine/ssh.go`（`Exec`/`InteractiveSSH`/`RunSubsystem`）默认透传 `resolved.Policy().ForwardAgentSpec()` 与 `IdentityAgent()`；任何启用态 `ForwardAgent` 均按风险半格 **`floor.Join(...)`** 单调抬升至 **`RiskDangerous`**（`strict_operator` 触发确认/审批，`direct_operator` 记录审计明细），且**全会话/隧道/Mux 门控统一严禁 `req.Risk.OrElse(floor)` 降级风险下界**。

#### A3：`-W host:port` Stdio 转发、`-R` 反向动态 SOCKS5 与 `-D` Unix Socket

1. **`-W host:port` Stdio 转发**：
   - `cmdssh/ssh_parse.go` 将 `SSHCommandArgs.StdioForward` 改为**原始模板字段**（不在解析期急切调 `netaddr.ParseHostPort`，从而完整支持 `-W %h:%p`），并补充 `-W` 与 `-N`、`-f`、`-O` 及远端命令参数的互斥校验；
   - `usecase/session` 新增 `RunStdioForward(ctx, StdioForwardRequest)`：在目标解析完成并展开 `%h`/`%p`（及校验 `netaddr.ParseHostPort`）后，强制经 `gate.WithAuthorized[CapTunnel]` 绑定最终目标 `host:port`，经 `pool.WithLease` 打开 `lease.DialTCP(ctx, target)`（或经 `Mux` `OpenStdioForward`），以 `conc.Nursery` 双向桥接 `stdin`/`stdout` 并正确传播单向半关闭 `CloseWrite()`，退出码遵循 `0` / `255`；移除 `cmdssh/ssh_run.go:27-29` 的 `ErrUnsupported` 短路。
2. **`-R [bind:]port` 反向动态 SOCKS5**：
   - `ports.ForwardSpec` 允许 `ForwardRemote` 搭配 `targetKind == ForwardEndpointInvalid && targetAddr == ""` 表示反向动态 SOCKS5（`portscheck` 显式校验合法性并提供 `IsReverseDynamic() bool` 访问器）；同步升级 `clikit/sshopts.go`、`sessplan/ssh_policy.go` 与 `muxstream/wire_codec.go` 完整编解码反向动态规格；
   - `core/internal/sshnet/forward/reverse_socks5.go`：远端 `ListenTCP` 接受入站连接后复用 `forward/socks5.go` RFC 1928 `CONNECT` 握手解析目标地址，**在客户端本机执行 DNS 解析与拨号**并双向转发；
   - **SSRF 与安全约束**：明确标注本模式由**客户端本机解析并连接目标**，存在远端进程借反向代理探测客户端本机/内网的 SSRF 风险——因此：① **默认拒绝 `loopback`（`127.0.0.0/8`, `::1`, `localhost`）与 `link-local`（`169.254.0.0/16`, `fe80::/10`）目标**（含域名解析后的 IP 二次校验，防 DNS 重绑定）；② 强制单转发**并发连接数上限**；③ 严格遵循会话 **`AddressFamily`（`-4`/`-6`）** 拨号约束；④ `usecase/session` 强制标 **`RiskDangerous`**；⑤ **`mcpruntime/tools/tool_tunnel.go` 物理拒绝**反向动态 SOCKS5（返回 `ports.ErrUnsupported` / `DecisionDeny`）。
3. **`-D /path/to/socks.sock` Unix Socket SOCKS5 与 MCP 本地转发防软链逃逸沙箱（v2.2 S3-Q4b）**：
   - `ports.ForwardSpec`、`clikit/sshopts.go` 与 `muxstream/wire_codec.go` 全面支持 `ForwardDynamic` + `ForwardEndpointUnix`；`forward/forwarder.go` 经 `osfs.WithSocketSlot` 绑定本地 Unix 套接字（验 `StreamLocalBindMask`/`Unlink` 与对端凭证）后接入 `socks5.go`；
   - **MCP 本地转发策略收紧（`mcpruntime/tools/internal/toolutil.EnforceMCPForwardPolicy`）**：
     - **同时约束 `-D` 与 `-L` 本地 Unix 路径**至受控目录 `{TransferRoot, ArtifactRoot}`，并强制 `GatewayPortsNo` 与 **`StreamLocalBindUnlink=no`**（禁止 MCP 删除既有路径）；
     - **拒绝非回环本地 TCP 绑定**（`-L`/`-D` 禁止 `""`/`*`/`0.0.0.0`/`::`/非回环地址）；
     - 在 **`control_mux`（`mux_action=forward`）物理拒绝本地 Unix 转发**（代理侧受限本地 Unix 转发统一走 `start_forward`，避免外部既有 Master 绕过 `StreamLocalBindUnlink=false` 与沙箱根约束）；
   - **双层内核级防软链逃逸**：
     - **(a) 审批前 `ScopedRootFS` 预检**：`mcpruntime/tools` 在触发审批前经既有 `ports.ScopedRootFS`（零 `OperatorReadFS`）沿路径前缀与叶节点执行非软链预检；
     - **(b) 内核句柄级强制锚定**：`ports.ForwardBindOptions` 新增渐进可选字段 **`ConfineUnixRoot`**（纳入 `ApprovalEnvelope` 参数绑定）经 `sshnet/forward` 透传至 `core/osfs.SocketSlotOptions.ConfineRoot`；在 Unix 经 `os.OpenRoot` + `stepDirChainUnix`（`O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`）+ 持锁 `dirFD` 上 **`unix.Linkat(stageFD, "s", dirFD, base, 0)`** 发布套接字（零 TOCTOU，且启用 `ConfineRoot` 时禁止未暂存长路径回退），在 Windows 经 `os.OpenRoot` + `OBJ_DONT_REPARSE` 阻断软链/重解析点逃逸。

---

### 2.4 簇 C：交互会话转义、`Subsystem`、`LocalCommand`、短选项与诊断

#### C1：`EscapeChar` 5 组经典转义序列与 `-s` / `SessionType=subsystem`

- **`EscapeChar` 运行时与原始终端并发写串行化（`core/internal/usecase/session/internal/sessplan/escape.go` + `core/internal/usecase/session/internal/sessrt` + `core/ports/system.go` + `internal/host/sys`）**：
  - 为严格遵守 `archbound`（`LayerCoreUsecase` 禁导 `core/internal/sshnet/**`）、同时覆盖**直连会话与 `MuxTransportConn` 复用会话**，将流式状态机 `EscapeFilter`（`LineStart` → `SawEscape` → `Normal`）落位于 `core/internal/usecase/session/internal/sessplan`，在 `core/internal/usecase/session/internal/sessrt/relay.go` 包裹传给 `TerminalHandle.Relay` 的本地输入流（仅交互式 PTY 会话且 `EscapeCharSpec` 非 `none` 时挂载），完整实现 5 组序列：
    1. `~~`：透传字面转义字符；
    2. `~.`：立即触发会话本地断连回调，写本地提示并返回哨兵退出码 `255`；
    3. `~^Z`（Unix）：前置**强制核验 `TerminalPort.CanSuspendProcessGroup() == security.VerdictAllow`**（严守 `INV-E1`，防孤儿进程组 `SIGTSTP` 永久挂起；非允许时输出拒绝提示并保持会话）；通过**具名可选接口 `ports.SuspendableTerminalHandle`**（定义 `Suspend() error`，避免匿名接口断言触 `noimplicit`）执行挂起；将 `internal/host/sys/terminal_unix.go` 的 `sync.Once` 改造为**互斥锁保护的可重入 raw/cooked 切换器**（`cooked -> SIGTSTP -> SIGCONT -> raw -> ResizePTY -> 终态清理`）；Windows 打印不支持提示继续会话；
    4. `~#`：回调 `Session` 查询统一抽象的活跃转发/通道快照接口（在 `S1-T2` 提前冻结契约，与 `D2` 共享）输出至本地终端；
    5. `~?`：**守 `core/` 零运行期 `Locale` 宪法**——本地化帮助表由 `internal/entry/cli` 在展示边界经 `internal/i18n.Localizer` 预渲染后注入会话请求（`core/` 仅留规范英文 fallback）。
  - **原始终端单写者串行化与端口并发写契约（v2.2 S3-Q4a）**：
    - Phase S3 立即在 `core/internal/usecase/session/internal/sessrt` 通过纯内存单写者 **`relayOutputMux`** 串行化远端输出与 `EscapeFilter` 本地提示（作为唯一 `remoteOut` 送入 `term.Relay`，实现 `term.Relay` 期间**零并发 `term.Write`**、零 `//xops:borrowed` 结构体捕获、零无缓冲管道死锁；在 `Relay` 退场后同步调用 **`DrainNotices`** 兜底刷出残留提示）；
    - 在 `core/ports/system.go` 明示 **`TerminalHandle.Write` 须支持与 `Relay` 并发调用**，并在 `core/ports/tck` 新增渐进开关 **`TerminalFixture.VerifyConcurrentWrite`**（S3 对 `SimTerminalPort` 启用；`S4-T1` 为 `internal/host/sys/terminal_relay.go` 增 `writeMu` 后同步启用）。
  - **原生 OpenSSH Master（`DirectTTYRemoteSession`）转义委派边界**：在 `core/ports/transport.go` 渐进新增具名可选接口 **`ports.DirectTTYRemoteSession`**（`UsesDirectNativeTTY() bool`，辅以 `ports.UsesDirectNativeTTY(sess RemoteSession) bool`）与 **`ports.ExecStreams.EscapeChar`**（`algebraic.Option[option.EscapeCharSpec]`，零值 `None` 零破坏兼容；各 `RemoteSession` 校验非法值返 `ports.ErrInvalidArgument`）。直连 SSH 与 `muxstream`（`UsesDirectNativeTTY() == false`）经本机 `sessplan.EscapeFilter` 完整支持全部 5 组序列（含 `~^Z` 与本地化 `~?`）；出站原生 OpenSSH Master 交互 PTY 会话（`wantPTY && ports.UsesDirectNativeTTY(sess)`）由 `sessrt/relay.go` 跳过 `ClaimSessionPipes` / `EscapeFilter` / `term.Relay`，改为通过 `streams.EscapeChar` 透传至 `MUX_C_NEW_SESSION.EscapeChar` 交由原生 Master 原生处理 `~~` / `~.` / `~#` / `~?`（本机 `~^Z` 挂起与 XOps 本地化 `~?` 仅适用于直连 SSH 与 `muxstream`，对齐 `/usr/bin/ssh` 客户端语义）。
- **`-s` / `SessionType=subsystem`**：
  - 在 `core/ports/transport.go` 定义具名可选接口 **`ports.SubsystemRemoteSession`**（`StartSubsystem(ctx context.Context, subsystem string, streams ExecStreams) error`，保持 `go.work` 渐进兼容），由 `remotesess.Session`、`muxstream.RemoteSession`（新增 `SessMsgStartSubsystem` 帧）、`sim` 与 `tck` 实现；
  - 解除 `cmdssh/ssh_policy_prep.go:163` 与 `core/internal/usecase/session/internal/sessplan/ssh_policy_exec.go:59-60` 拒绝分支；强制经 `gate.WithAuthorized[CapExecute]` 绑定子系统名（`RiskModerate`，交互/非交互均支持），支持 `xops ssh -s host netconf` 及 `-o SessionType=subsystem`（直连与 `ControlMaster` 复用均通）。

#### C2：`LocalCommand` / `PermitLocalCommand` 零 Shell 受控运行与嵌套序守护

- 仅当 **显式 CLI `ssh`**（`ExplicitCLI == true`，覆盖交互 Shell、单条远端命令、**`-N` 无命令转发**及 **`muxdaemon` 后台守护**；中间跳/MCP/Playbook/SFTP/SCP 100% 物理不可触发）、末跳策略满足 `PermitLocalCommand() == true` 且 `LocalCommand().IsSome()` 时触发：
  1. **`%T` 专属白名单**：在 `core/domain/option/internal/optparse` 设立仅限 `LocalCommand` 的 `AllowedLocalCmdPercentTokens`（新增 `%T` 放行，同步在 `TokenContext` 增 `TunnelDevice string`），保持 `ProxyCommand` 等其他上下文仍拒 `%T`；
  2. **严格遵守 `gate.WithAuthorized` 包裹 `pool.WithLease` 嵌套序与防 `PATH` TOCTOU**：
     - **租约前预授权（Outer Gate）**：在 `pool.WithLease` 之前先对 `LocalCommand` 模板执行 `E3` 阶段 1 词法分词与原始元字符拦截，解析并冻结首个词元（可执行文件）的**绝对路径**（杜绝审批与执行间的 `PATH` TOCTOU），将绑定后的模板/解析路径与参数传入 `gate.WithAuthorized[CapExecute]`（全 Profile 必过 `blocked_patterns` 黑名单，`strict_*` 固定抬升 **`RiskDangerous`**，两步审批与冻结计划一致）；
     - **连接/TUN 就绪后受控执行**：SSH 握手与转发/TUN 启动取得真实 `BoundAddr()` 网卡名（无 TUN 时为 `"NONE"`）后，校验 `%T` 值为合法有界网卡名枚举/字符集（无控制/注入字符），在 `E3` 阶段 2 完成单词元单遍无重叠展开（再次确认最终展开命令满足 `blocked_patterns` 约束），最后经注入的 `ports.ProcessPort` 同步执行（受 `ctx` 取消监管，非零退出按 OpenSSH 语义输出告警或失败关闭）；
     - 独立导出 `ExecuteLocalCommand` 用例方法，由 `cmdssh`（交互/单命令/`-N`）与 `muxdaemon` 在 TUN 启动后统一调用。

#### C3：OpenSSH 短选项、专用无损 `-v/-vvv/-q` 诊断与 `ssh -G`

- **短选项补齐、预扫描同步与三元组防吞簇（`clikit/{sshopts.go,lang_scan.go}` + 7 处调用方）**：
  - 共享 SSH 短选项（`ssh`/`scp`/`sftp`/`exec`/`tunnel`/`mux`/`playbook`）：补 `-c <cipher>`（→ `Ciphers`）、`-4`（→ `AddressFamily=inet`）、`-6`（→ `AddressFamily=inet6`）；`exec` 额外补 `-S <ctl_path>`；
  - `ssh` 专属短选项：补 `-A`（→ `ForwardAgent=yes`）、`-a`（→ `ForwardAgent=no`）、`-g`（→ `GatewayPorts=yes`）、`-n`（→ `StdinNull=yes`）、`-e <char|none>`（→ `EscapeChar`）、`-s`（→ `SessionType=subsystem`）、`-G`（打印展开后生效配置并零拨号退出 0）；
  - **`ApplyCommonSSHShortOption` 签名升级**：改为返回 **`(handled, consumedRest bool, err error)`**，并同步更新全部 **7 处调用方**（`cmdssh/{ssh_parse,exec_parse,tunnel,mux}`、`cmdtransfer/{sftp,scp_parse}`、`cmdops/playbook_parse`），确保无参布尔标志 `-4`/`-6` 返回 `consumedRest=false`，绝不静默吞掉 `-4A`、`-4t`、`-4p 2222`、`-6P 2222` 等短选项簇尾部标志；
  - **`clikit/lang_scan.go` 全量同步**：同步登记全部新增有参/无参选项（含共享及 `scp`/`sftp` 分支 `-c`、`ssh` `-e`、`exec` `-S`、`mux` `--detached-handshake` 等），并新增**「解析器 vs 预扫描」一致性表驱动测试**防止后续漂移。
- **`-v/-vv/-vvv/-q` 专用有界无损诊断通道（不扩 `core/events` `Severity`、零全局 logger）**：
  - **互斥与子命令范围**：`ssh`、`scp`、`sftp`、`exec`、`tunnel`、`mux` 统一支持 `-v`（可累加至 3 级 `-vv`/`-vvv`）与 `-q`；采用确定性按序末次覆写规则（`-q` 置 `quiet=true, verbosity=0`，后续 `-v` 置 `quiet=false` 并累加 `verbosity`，反之亦然，行为清晰无歧义）；
  - **专用有界可取消无损通道（取代 `SystemBus` `DropAndCount`）**：鉴于 `core/events` 当前已 2,960 LOC（仅余 40 行，且 `Severity` 仅单级 `SeverityDebug`）且 `SystemBus` 会丢事件且无退出排空保序，**不修改 `core/events` `Severity` 枚举**；改为在 `core/ports` 定义轻量只写接口 **`ports.DiagnosticSink`**（**`Emit(ctx context.Context, rec DiagnosticRecord)`**，携带 `Level 1..3`、`Scope`、`TraceID`、`HostLabel` 与脱敏规范文本），经显式配置注入 `usecase/inventory`、`sshnet/{dial,hostkey,forward,mux}` 与 `engine`（默认 `nil` 零开销），并**明确禁止在持内部互斥锁期间调用 `Emit`**；
  - CLI 侧在 `-v > 0` 时装配带独立有界缓冲的 `DiagnosticWriter`（受 `conc.Nursery` 监管）：正常速率下保序无损按 `debug1:` / `debug2:` / `debug3:`（多主机 `exec` 自动附 `[<host>]` 前缀，可选附 `TraceID`）**仅写入 `stderr`**（绝不污染 `--json` 或管道 `stdout`）；若下游 `stderr` 管道无人读取导致缓冲满载，写入响应 `ctx.Done()` / 有界退让绝不卡死 `sshnet` 握手回调或 `relay` 热路径，并在恢复/退出排空时输出显式可见的 **`debug: dropped N diagnostic events`** 提示行，命令退出前确定性关闭与排空确保尾部诊断与最终错误保序输出；所有诊断字段严禁含明文凭据。
- **`ssh -G [options] <target>` 与差分预言机规范**：
  - 调用 `Engine.ResolveTarget`（按 E1 传入 `AllowDNSResolve: true`）取得 `EffectivePolicy` 后，按 OpenSSH `ssh -G` 规范全小写 `key value` 逐行输出 XOps 建模的 **57 项展开配置**（支持 `--json` 结构化视图），零网络拨号（除按 E1 配置触发的必要 DNS 规范化外）；
  - 与系统 `/usr/bin/ssh -G` 的自动化差分验证明确限定为：**仅比对 XOps 已建模的受控核心键白名单子集**（OpenSSH 原生输出约 90 项）并执行**值归一化**（排除随 OpenSSH 版本漂移的默认 `ciphers`/`macs`/`kexalgorithms`/`hostkeyalgorithms` 算法清单差异，仅校验显式配置覆盖与核心策略语义 100% 一致）。

---

### 2.5 簇 D：ControlMaster 跨进程后台化、`-O` 增强与 `SCM_RIGHTS` 互操作

#### D1：`-f` / `ForkAfterAuthentication` / `ControlPersist` 四平台同构跨进程脱离

1. **受控系统原语与握手通道（0 `xopsvet` 放宽、0 `ExtraFiles`）**：
   - 彻底弃用 `Cmd.ExtraFiles`、`--detached-ready-fd <fd>` 与 `os.NewFile`；
   - 在 `core/osfs` 新增最小受控原语 **`OpenNullDevice() (*os.File, error)`**（Linux/macOS/FreeBSD 打开 `/dev/null`，Windows 打开 `NUL`），供 `internal/host/sys` 重定向空设备；
   - **四平台同构 `AF_UNIX` 一次性握手通道**：父进程经 `core/osfs.WithSocketSlot` 在 `~/.xops/run/` 建立一次性 `0600` Owner-Only（Windows Owner-Only DACL + 同 SID 校验）`AF_UNIX` 握手套接字并传入子进程路径参数（`--detached-handshake <sock>`）；子进程启动后经 `core/osfs.DialUnixVerified` 回连父进程，先读取非机密 JSON 启动规格（完整透传 `--config`、`--policy`、`--ssh-config`、`--lang`、`-F`、`-o`、目标、转发、远端命令等，**严禁传递任何明文凭据或 token**），待认证、监听与初始转发就绪（或建连失败）后回传 JSON 就绪/失败回执（`{"ready":true,"pid":...}` 或结构化错误码与消息，辅以 `ControlPath` `HELLO` 存活校验）。
2. **`DetachSelf` 回调注入与两态脱离生命周期（`internal/host/sys` + `cmd/xops` + `muxdaemon`）**：
   - 在 `internal/host/sys` 实现 `DetachedMuxSpawner` 与子进程侧 **`DetachSelf`**（0 `init()`、0 包级可变 `var`），经 `cmd/xops` Hooks 注入 `internal/entry/muxdaemon`（保持 `internal/entry/muxdaemon` 100% 零 `os`/`syscall` 导入）：
     - **非交互模式**（`BatchMode=yes` 或已确认无 TTY 交互需求，且离线 Vault 已解锁或无需交互解锁）：父进程直接以 Unix `SysProcAttr{Setsid: true}` / Windows `CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS | CREATE_BREAKAWAY_FROM_JOB` 派生，子进程 stdio 经 `osfs.OpenNullDevice()` 重定向至空设备；
     - **需 TTY 交互模式**（含需要密码/私钥口令/KI/主机密钥交互，或**离线 Vault 处于未解锁状态**时强制进入本分支）：
       - `cmd/xops/hooks_mux.go:14`（`runMuxDaemonSubEntry`）在交互脱离模式下**透传真实 `req.Stdin`**（取代硬编码 `strings.NewReader("")`）；
       - 子进程启动即由 `DetachSelf` 在 Unix 忽略 `SIGHUP`（`signal.Ignore(syscall.SIGHUP)`），Windows 派生带 `CREATE_BREAKAWAY_FROM_JOB`；
       - 认证、`ControlPath` 监听及初始转发/命令前置就绪后，`muxdaemon` 触发 `OnReady` → 调用 `DetachSelf` 将 stdio 重定向至 `osfs.OpenNullDevice()`，Unix 执行 **`Setsid`** 脱离控制终端，Windows 经**结构体字段持有**的 `windows.LazyProc` 调用 **`FreeConsole`**（满足 `noimplicit` 零包级变量）→ 经握手套接字回传就绪 JSON；
     - **父进程防僵尸回收**：当父进程随后退出（`-f`）直接释放；当父进程作为 mux 乘客长驻（`ControlMaster=auto + ControlPersist`）时，`DetachedMuxSpawner` 通过受管后台回收/脱离机制（或显式异步 `Wait` 回收退出状态）防止脱离的子进程在父进程存活期内成为僵尸进程。
3. **触发范围矩阵与 `ssh -f` 契约收敛**：
   - **`ControlMaster=auto + ControlPersist` 自动后台拉起仅限显式 CLI `xops ssh`**：当显式 CLI `ssh` 解析到 `ControlMaster ∈ {auto, autoask, yes, ask}` 且 `ControlPersist != no` 且无存活 Master 时，即使未传 `-M` 亦经 D1 拉起后台 Master 并随后作为乘客 `DialMux` 附着；**`exec` / `playbook` / `scp` / `sftp` 仅透明附着既有存活 Master，绝不自动拉起后台守护进程**（防止多主机并发触发 N 守护风暴与 `ControlPath` 竞争）；
   - **`ssh -f` 与 `ForkAfterAuthentication=yes`**：解除 `sessplan/ssh_policy.go:41-43` 与 `cmdssh/ssh_parse.go:328-333` 的过严限制——除 `-f -N` / `-f -M` / CLI `-L/-R/-D/-w` 外，完整支持 **`xops ssh -f host cmd`**（后台执行远端命令）以及**仅在配置文件中声明转发**的 `xops ssh -f host`；MCP 及非 CLI 路径仍 fail-closed 拒绝。

#### D2：单次 `-O forward/cancel` 批量转发 + `-O conninfo` / `-O channels`

- **单实例监听策略与 `-O` 转发绑定选项隔离（v2.2 S3-Q1）**：
  - 在 `core/ports/{mux_serve,mux}.go` 新增渐进兼容可选端口 **`ports.MuxServeOptionsPort`**（`ServeWithOptions`）、不可变值对象 **`ports.MuxServeOptions`** 与辅助函数 **`ports.ServeMuxWithOptions`**（对不支持新接口的旧实现，若请求含 `DisallowNativeMux` 或 `ForwardBindOptions.IsSome()` 则 fail-closed 返回 `ports.ErrUnsupported`）；
  - `muxServerState` 按监听实例持有独立 `NodeID`/`Endpoint`/`PlanDigest`、`MasterMeta`（`User`/`HopCount`/`Persist`，`PersistRemaining` 由监听器内部基于末次活跃时间动态计算）、单调受限 `ForwardAgentPolicy`（叠加引擎级 `DisallowForwardAgent` 上限）、`DisallowNativeMux` 与 `ForwardBindOptions`——彻底取代 `core/internal/sshnet/mux/server_control.go:83` 硬编码 `ports.DefaultForwardBindOptions()` 与 `GlobalOptions` 静态烘焙；
  - `MCPSession` 恒经 `ForcedMuxForwardBindOptions=Some(GatewayPortsNo, StreamLocalBindUnlink=false)` 与受限 `MCPForwarder` 启动监听，且 `control_mux`（`mux_action=forward`）在 MCP 侧物理拒绝本地 Unix 转发（代理侧统一走 `start_forward`）。
- **批量多条转发**：
  - `internal/entry/cli/cmdssh/ssh_control.go:72-77` 与 `cmdssh/mux.go` 放开 `-O forward` / `-O cancel` 接受多条 `-L`/`-R`/`-D`/`-w` 规格，在 `usecase/session/mux_control.go` 顺序提交；
  - **审批与回滚契约**：在 `strict_*` 下，单次批量 `-O forward` 生成**单份聚合 `ApprovalEnvelope`**（按确定性顺序绑定该批次全部转发规格，避免重复弹窗疲劳），同时对每条转发独立记录 `AuditSink` 提交与撤销明细；`forward` 模式下遵循 `ExitOnForwardFailure` 遇错 **LIFO 回滚**本批次已成功转发。
- **`-O conninfo`、`channels` 与协议能力协商**：
  - 在 `core/ports/mux.go`（`S0-T1` 自 `transport.go` 拆出）扩展 `MuxControlAction` 新增 `MuxActionConnInfo` 与 `MuxActionChannels`，同步定义不可变快照结构体 `MuxConnInfo` 与 `ActiveChannelSnapshot`（可落位于 `core/ports/portval` 并在 `core/ports` 零破坏重导出，在 `S1-T2` 冻结并供 `C1` `~#` 复用）；
  - 扩展 `xops-stream-mux@xops.dev` `HELLO` 能力版本/特性位，新增两个只读查询 opcode（受 `CapInspect` 门控与只读审计），对旧版 Master 或不支持扩展的原生 OpenSSH Master 将未知 opcode 清晰映射为 `ports.ErrUnsupported`：
    - `conninfo`：按单实例 `muxServerState` 持有元数据返回 Master PID、远端端点、用户、多跳数、`HopDigest`、启动/空闲时长与内部计算的 `ControlPersist` 剩余策略；
    - `channels`：返回当前活跃会话数、各活跃转发规格与连接数快照；
  - CLI `ssh -O conninfo|channels` 与 `xops mux info|channels` 均支持人类文本与 `--json` 输出。

#### D3：Unix 原生 OpenSSH `SCM_RIGHTS` 双向互操作

1. **最小特权 `core/osfs` + `core/osfs/internal/unixipc` 单 FD 原语（`core/osfs/unixfd.go` + `core/osfs/internal/unixipc/{scm_unix,scm_other}.go`）**：
   - 严守 `xopsvet/osboundary` 与 `linearlease`（**非 `//xops:borrowed` 闭包**，直接移交拥有所有权且强制 `FD_CLOEXEC` 的句柄，使 `conc.Nursery.Go` 可并发泵送 stdin/stdout/stderr），**0 安全与特权护栏放宽**：原始空设备创建（`OpenNullDevice`）、`f.SyscallConn().Control(...)` 借用 FD 与 `os.NewFile` 严格独占于精确 `core/osfs` 主包（`LayerCoreOSFS`），`SCM_RIGHTS` 控制消息封包与 `TIOCGWINSZ` 委托给与 `winpipe` 1:1 对称的窄子层 **`core/osfs/internal/unixipc`**（`LayerCoreOSFSUnixIPC`，`AllowOSFSPrimitives=false`、0 `//nolint:`、**0 `"os"`/`"os/*"`**、仅 `core/{domain,ports}` + `x/sys/unix` + 过四道防线的 `"net"`）：
     - `SendUnixFD(conn *net.UnixConn, f *os.File) error`：`core/osfs/unixfd.go` 强制经 **`f.SyscallConn().Control(func(fd uintptr) { ... })`** 借用原始 FD（**严禁调用 `f.Fd()`**，防止永久清除管道/TTY 的 `O_NONBLOCK` 标志），委托 `unixipc.SendFD(conn, int(fd))` 单次 `WriteMsgUnix` 发送 **1 字节 `\x00` 载荷 + 1 枚 FD**（`unix.UnixRights`，受连接 deadline 约束与 `EINTR` 重试）；
     - `RecvUnixFD(conn *net.UnixConn) (*os.File, error)`：委托 `unixipc.RecvFD(conn)` 按 OpenSSH `mm_receive_fd` 规范单次 `ReadMsgUnix` 接收 **1 字节 `\x00` + 1 枚 FD**，内建 `MSG_CTRUNC` 检测、Darwin `CmsgSpace` 余量处理与读取 deadline 约束，对每个解析出的 FD **立即设置 `unix.CloseOnExec`**，若对端异常夹带多枚 FD 或帧畸形则经 `unixipc.CloseFD` **全部关闭并报错**（零 FD 泄漏与耗尽风险）；校验通过后仅在精确 `core/osfs` 主包内经 `os.NewFile` 包装并转移唯一 `*os.File` 所有权给调用方（若返回 `nil` 则经 `unixipc.CloseFD` 回收）；
     - `TerminalSizeOfFD(f *os.File) (ports.TerminalSize, error)`：`core/osfs/unixfd.go` 经 `f.SyscallConn().Control` 借用 FD 并委托 `unixipc.TerminalSize(int(fd))` 调用 `unix.IoctlGetWinsize`（`TIOCGWINSZ`，因 `sshnet/mux` 被 `archbound` 禁导 `x/sys/unix`），供原生 Master 在收到 `SIGWINCH` 后查询传入 TTY FD 尺寸。
2. **严格对齐 OpenSSH `PROTOCOL.mux` v4 线缆格式与多文件拆解（`core/internal/sshnet/mux/`）**：
   - 因旧基线 `mux_rights_unix.go` 超过 1,300 行，实施时直接预拆为多文件（每文件 `<= 500 LOC`）：`native_wire_unix.go`（线缆常量与编解码）、`native_client_unix.go`（出站回落）、`native_server_unix.go`（入站服务）、`native_other.go`（非 Unix 桩返回 `ports.ErrUnsupported`）；
   - **出站（`xops` 客户端 → 原生 OpenSSH Master）**：`DialMux` 在 `MUX_MSG_HELLO` 未协商出 `xops-stream-mux@xops.dev` 时，在 Unix 自动回落标准 `PROTOCOL.mux` v4：
     - `OpenSession`：先发长度前缀帧 `MUX_C_NEW_SESSION`（`0x10000002`，含 `tty`/term/cmd/env/subsystem/`want_agent_forwarding`/`escape_char` 等标志），随后紧跟 **3 条独立 1-FD `SendUnixFD`**（stdin/stdout/stderr）；**交互式 PTY 会话通过具名可选 `ports.NativeTTYFDProvider` 接口借用真实控制 TTY FD**（绝不用 `os.Pipe` 替代 TTY 丢失尺寸与终端语义），仅非 PTY/无头会话（如 `OpenRemoteFS` SFTP 或 `-T`）使用管道；接收 `MUX_S_SESSION_OPENED`（`0x80000006`）、`MUX_S_TTY_ALLOC_FAIL`（`0x80000008`）与 `MUX_S_EXIT_MESSAGE`（`0x80000004`）；**窗口变更通过向 Master PID 发送 `SIGWINCH` 中继**（彻底删除不存在的 `MUX_C_TERM_CHNG`）；
       - **`DirectTTYRemoteSession` 与 `nativemux` 失败关闭契约**：`*nativemux.RemoteSession` 实现 `ports.DirectTTYRemoteSession`（`UsesDirectNativeTTY() bool`）；在 `beginStart` 中，当 `streams.PTY.IsSome()` 时若未配置 `NativeTTYFDProvider` 或已获取任意会话管道/传入非空 `streams.{Stdin,Stdout,Stderr}`（含脚本输入），立即失败关闭；`MUX_C_NEW_SESSION.EscapeChar` 在非 PTY 或 `streams.EscapeChar` 为 `None`/`Disabled` 时固定编码 `EscapeCharNone`（`0xffffffff`），仅在原生 PTY 且启用的字符下写入对应字节；`readCtrlLoop` 所有退出路径无条件关闭输出管道与 `stdinPipeR`（防管道悬挂）；
       - **`sessrt/relay.go` `termios` 时序契约**：`RunRawTerminalSession` 检测到 `wantPTY && ports.UsesDirectNativeTTY(sess)` 时跳过 `ClaimSessionPipes` / `EscapeFilter` / `term.Relay`，**先调用 `starter` 完成 `MUX_C_NEW_SESSION` 握手**（确保原生 OpenSSH Master 对仍处于 cooked 态的本地 `/dev/tty` 执行 `tcgetattr` 生成正确的 `pty-req` 模式），**再进入 `termPort.WithRawTerminal`** 并在其中经 `conc.RunScoped` 转发 `term.ResizeEvents()` → `sess.ResizePTY`（向 Master 发 `SIGWINCH`）同时等待 `sess.Wait`（退出无条件恢复终端；无头 `-tt` 或 `OpenPTY` 遇 `UsesDirectNativeTTY` 提前失败关闭返回 `ports.ErrUnsupported`）；
     - `OpenStdioForward`（`-W`）：先发 `MUX_C_NEW_STDIO_FWD`（`0x10000008`），随后紧跟 **2 条独立 1-FD `SendUnixFD`**（stdin/stdout）；
     - `OpenRemoteFS`（SFTP）：通过 `MUX_C_NEW_SESSION`（`subsystem=true, cmd="sftp"`）+ 3 枚管道 FD 直连原生 Master 复用 SFTP。
   - **入站（原生 OpenSSH 客户端 → `xops` Master，v2.2 S3-Q3 作用域门控闭环）**：
     - **解耦入站原生允许条件与 MCP 附着时机**：`core/engine/engine.go:64` 解耦为 **`allowNative := profile == gate.PolicyProfileDirectOperator`**（不再因 CLI `DisallowForwardAgent=true` 误关非代理入站原生会话，`strict_operator`/`strict_agent` 恒 `false` 并直接回送 `MUX_S_PERMISSION_DENIED`）；叠加单实例 `MuxServeOptions.DisallowNativeMux`（`MCPSession` 恒 `true`），且 `core/engine/automation_obs_mcp.go`（`NewMCPServer`）**仅在 `mcpruntime.NewServer` 校验与 `registerChild` 注册成功后**调用 `e.nativeMuxAuth.MarkMCPAttached()`；
     - **`//xops:syncclosure` 作用域门控闭环与真实目标身份绑定**：将入站原生授权钩子升级为同步作用域回调 **`AuthorizeSessionScope` / `AuthorizeStdioScope`**（`mux.Config` 对应 **`WithAuthorizedNativeSession` / `WithAuthorizedNativeStdioFwd`**），携带来自 S3-Q1 的单实例 **`(NodeID, Endpoint, PlanDigest)`** 写入 `security.OperationBindingSpec`（确保 `DirectOperator` 下 `NodeOverrides` 拒绝规则 100% 生效）；回调在 `gate.WithAuthorized[CapExecute]`（`NEW_STDIO_FWD` 走 `CapTunnel`）内**完整包裹 `RecvFDs`、上游会话/`-W` 通道执行与退场**，仅在真实执行结束后通过 **`auth.ReportOutcome(outcome)`** 落盘真实终态并移除 `~/.xops/run/<ProcessInstanceID>.lock` 登记（维持 O(1) 崩溃对账）；若在进入执行闭包前被策略拒绝（含 `NodeOverrides`、`blocked_patterns`、`NeedApproval`、`Halted` 或 MCP 附着），一律立即回送 **`MUX_S_PERMISSION_DENIED`（`0x80000002`）** 并排空 3/2 枚 FD，彻底杜绝零审计、提前消账或绕过黑名单/节点覆盖规则；
     - **标志位硬化**：收到 `want_x11_forwarding != 0` 一律拒绝（`MUX_S_PERMISSION_DENIED`）；收到 `want_agent_forwarding != 0` 仅当单实例 Master 自身已启用 `ForwardAgent` 且未受引擎级 `DisallowForwardAgent` 禁止时方允许转发；
     - 严格按 `NEW_SESSION` 逐条接收 **3 枚 FD**、`NEW_STDIO_FWD` 逐条接收 **2 枚 FD**，监听本地 `SIGWINCH` 后经 `osfs.TerminalSizeOfFD` 对 TTY FD 做 `TIOCGWINSZ` 并转发 `ResizePTY` 至上游，通道退出回送 `MUX_S_EXIT_MESSAGE`。
   - Windows 平台保持纯流式 `xops-stream-mux@xops.dev` + `-O proxy`，`unixipc/scm_other.go` 与 `native_other.go` 返回 `ports.ErrUnsupported`。

---

## 3. 受影响模块与 LOC 预算前置核查

实施前已实测全部受影响及临界包当前生产代码行数（硬红线：单包 `<= 3,000 LOC`，逻辑单文件 `<= 500 LOC`，声明式 `*_spec.go`/`*_codec.go` `<= 800 LOC`，`gocognit <= 15`）：

| 目标包 | 当前生产 LOC | 余量 | Phase S0 预拆解与容量管控策略 |
| :--- | :---: | :---: | :--- |
| `core/events` | 2,960 | **40** | **红线预警**：C3 诊断改走独立 `ports.DiagnosticSink` 通道、**不扩 `Severity` 枚举**，避免冲破 3,000 行上限；S0 按需审查辅助逻辑留出安全余量 |
| `core/osfs` | 2,949 | **51** | **必拆（熔断 #1；S1-T3/S3-Q4b 紧余量预警）**：实测 `core/osfs/internal/osfsutil`（当前生产 **1,661 行**）仅余 ~46–60 行零特权逻辑可下沉（`BorrowedReader`/`BorrowedWriter`、UID/权限校验、`EffectiveSocketFilePerm`；`ParsedWindowsACE` 保持原位定义于 `core/osfs/winsec.go` 以保障公开 `go doc` 字段可见）；注册与 `winpipe` 1:1 对称的窄内部子层 **`core/osfs/internal/unixipc`**（`LayerCoreOSFSUnixIPC`，0 `osboundary` 变更、0 `//nolint:`、**0 `"os"`/`"os/*"`**，仅 `core/{domain,ports}` + `x/sys/unix` + 过四道防线的 `"net"`，联动 `.golangci.yml` 四层解耦与 `AGENTS.md` §2/§4），S0-T1 再下沉 `BorrowedUnixListener`/`RunUnixRawControl`/`CloseUnixListenerSafe` 至 `unixipc/listener.go` 使 `core/osfs` 降至 **~2,837 行**（~163 行余量）；**S1-T3 严控 `core/osfs` 薄包装新增 `<= 110 行`**（仅留 `OpenNullDevice` + `unixfd.go` `f.SyscallConn().Control`/`os.NewFile`），将 `SCM_RIGHTS` 与 `TIOCGWINSZ` 重逻辑全部落位 `unixipc/{scm_unix,scm_other}.go`；**v2.2 S3-Q4b** 将 `SocketSlotOptions.ConfineRoot` 相对段纯数学辅助下沉 `osfsutil`，内核级 `os.OpenRoot`/`stepDirChainUnix`/`unix.Linkat` 与 Windows `OBJ_DONT_REPARSE` 收口于 `< 3,000 行` |
| `core/domain/option` | 2,947 | **53** | **必拆（熔断 #2）**：实测 `internal/optparse`（当前 **2,224 行**）仅余 ~16–35 行可下沉无方法辅助；S0-T1 将内聚非封闭值对象（`Forward*`/`Tunnel*`/`Control*`/`IdentityAgent*`/`PreferredAuthList`/`EscapeChar*`/`RemoteCommand*`/`Env*` 及 JSON/Text 编解码）抽离至无环公开叶包 **`core/domain/option/optval`**（`LayerCoreDomain`，原生可导 `internal/optparse`，0 `xopsvet`/`.golangci.yml` 变更），在 `option` 以 `type X = optval.X`、常量/哨兵重导出与单行构造转发器零破坏重导出（`ProxyRoute` 留原包、`//xops:opaque`/`failclosed` 仅标原定义、改写 `parse_solver_test.go` `new(T)` 为 `var dst T`）；同步预拆 `optparse/forward.go`（471）与 `optparse/spec_table.go`（402）。S0-T1 降至 **~2,340 行**，S1-T1 新增值对象落位 `optval` 后收口于 **~2,500–2,585 行** |
| `core/internal/usecase/session` | 2,944 | **56** | **必拆**：将纯无状态规划/格式化/策略构建下沉至 **`internal/sessplan`**（约 ~2,010 行、预留 **~990 行余量**承接 S3-T2 `EscapeFilter` 与 `SSHPolicyPlan` 扩展），并将有状态并发运行期驱动（`ManagedPTY`/`ManagedMuxMaster` 及 v2.2 S3-Q4a 纯内存单写者 `relayOutputMux`）独立拆入无环兄弟叶包 **`core/internal/usecase/session/internal/sessrt`**（`LayerCoreUsecase`，0 `xopsvet`/`.golangci.yml` 变更）；v2.2 S3-Q2 借 `plan.WithoutLeafControlPolicy()` 与会话层被动复用预检使 `core/internal/pool` 保持 **+0 LOC**；同步预拆 **`mux.go`（463 行）** 与审视 `escalate_probe.go`（490 行） |
| `internal/migrate/transform` | 2,902 | **98** | **S4-T3 紧余量预警（S0 零触碰）**：S4-T3 新增 5 项 `canonicalize_*` 与 `ForwardAgentYAML` 直迁的同时删除 `IncompatCanonicalizeOption`/`IgnoreCanonicalize` 死分支（净增量近零），实施时严密监控保持 `< 3,000 行` |
| `core/internal/usecase/inventory` | 2,887 | **113** | **必拆**：将纯目标/认证/规范化逻辑下沉至无环叶包 `internal/invresolve`；同步预拆 **`resolve.go`（423 行）**（另留意 `pending_enroll.go` 461 / `crud.go` 453） |
| `core/engine` | 2,749 | 251 | 下沉装配辅助至 `core/engine/internal/{assembly,engineutil}`（承接 `CanonicalResolver`、`DisallowForwardAgent`、`WithAuthorizedNativeSession`/`WithAuthorizedNativeStdioFwd`、独立 `MCPSession` + 受限 `MCPForwarder`、`DiagnosticSink`） |
| `core/internal/sim` | 2,697 | 303 | S0-T1 抽离适配桩至无环子包 **`core/internal/sim/simports`**（与既有 `core/internal/sim/memtree` 路径规范一致，补齐 **`type ProcessHandler = simports.ProcessHandler`** 别名，保留 `SimShellProbe.ProbeShell` 的 `//xops:borrowed` 标注，`//xops:opaque`/`//xops:failclosed` 仅保留在 `simports` 原定义），承接 `SimCanonicalResolver`、`SecretPromptCapable`、`Subsystem` 与 `CanonicalOpenSSHConfigSource` |
| `cmd/xops` | 2,679 | 321 | S0-T2 同步预拆 **`wire.go`（473 行）** 与 **`hooks.go`（389 行 → `hooks.go` + `hooks_mux.go`）** 为内聚子文件，为 `CanonicalResolver` / `DetachedMuxSpawner` / `DetachSelf` 与 `muxdaemon` 交互脱离留余量 |
| `internal/entry/cli/cmdssh` | 2,649 | 351 | S0-T2 拆出 `internal/entry/cli/cmdssh/internal/sshfmt`（承接 `-G` 格式化、`-v` 渲染、`conninfo`/`channels` 输出） |
| `core/domain/inventory` | 2,640 | 360 | 为 `S1-T1` `AuthAgent` 允许指纹列表扩展预留余量，按需下沉校验辅助 |
| `core/ports` | 2,588 | 412 | **必拆（S0 前置扩容）**：S1-T2 增量约 380–443 行；同构采用 0 `xopsvet` 变更无环公开叶包 **`core/ports/portval`**（`LayerCorePorts`，导入 `internal/portscheck`）迁移内聚非枚举值对象（`SecretPromptRequest*`/`ConfirmRequest*`/`TextPromptRequest*`/`ApprovalDecisionResponse`/`LocalIdentityInfo*`/`ProcessSpec*`/`ProcessResult*`/`TerminalSize`/`Revision`/`InventorySnapshot`/`DurabilityOutcome`/`JournalGenerationSnapshot`/`OpenSSHVirtualHost*` 及 JSON 编解码），全部 12 枚举与全部端口接口留原包并经精确别名/哨兵/单行转发器零破坏重导出，S0-T1 降至 **~2,085 行**（~915 行余量）；同步预拆 `ports/transport.go`（254 → `transport.go` + `mux.go`）与 `portscheck/validate.go`（431） |
| `core/internal/gate` | 2,495 | 505 | 严控增量，为 `ForwardAgent`/`-R`/`LocalCommand`/原生 Mux 门控评估留余量 |
| `core/ports/tck` | 2,400 | 600 | S0-T1 预拆 **`tck/downstream.go`（411 行）**；S1-T2 同步补齐新增端口与具名可选接口契约夹具 |
| `internal/entry/cli/clikit` | 2,365 | 635 | S0-T2 预拆 **`lang_scan.go`（440 行）** 为选项表与扫描器双文件，同步承接 `sshopts.go` 升级 |
| `internal/host/store/yamlcodec` | 2,354 | 646 | 承接 5 项 `canonicalize_*` 与 `ForwardAgentYAML` 读写规范 |
| `core/internal/sshnet/dial` | 2,313 | 687 | S0-T1 预拆 **`transport_conn.go`（427 行）** 与 **`remotesess/session.go`（427 行）**，承接 `agent_forward.go`、`lazy_passphrase.go` 与 `StartSubsystem` |
| `core/internal/sshnet/mux` | 1,676 | 1,324 | S0-T1 预拆 **`server.go`（482 行）** 与 **`muxstream/session_client.go`（412 行）**；S2-T4 将 `muxstream` TUN 帧编解码迁入共享叶包 `core/internal/sshnet/tunframe`（使 `mux/muxstream` 稳控于 **`< 2,800` 行**）；D3 原生 `SCM_RIGHTS` 独立落位 `mux/nativemux` 多文件（每文件 `<= 500` 行） |
| `core/internal/sshnet/tunframe` | 新建（~370） | ~2,630 | S2 抽离的零特权共享 L3 TUN + Mux 帧叶包（`wire.go` + `mux_bridge.go`，`LayerCoreSSHNetOther`，**0 `xopsvet`/`.golangci.yml` 变更**），统一 `forward` 与 `mux` 的 `[4B BE AF][IPv4/IPv6]` 字节流拆帧，将 `mux/muxstream` 保持在 `2,800` 行以下 |
| `core/internal/sshnet/forward` | 1,144 | 1,856 | S0-T1 预拆 **`forwarder.go`（474 行）**，新增 `tun_frame.go`（复用共享叶包 `core/internal/sshnet/tunframe` 并保留 `^FuzzTUNFrame$` 门禁入口）/ `reverse_socks5.go` |
| `internal/entry/muxdaemon` | 731 | 单文件告警 | **`runner.go`（392 行）**：S4-T2 后台脱离握手逻辑独立新建 **`muxdaemon/handshake.go`**，不向 `runner.go` 追加 |
| `internal/host/sys/interact` | — | 单文件告警 | S0-T2 预拆 **`interaction.go`（434 行）**，为 `askpass*.go` 与 `CanPromptSecret`/`AllowAskpass` 留足余量 |

---

## 4. 验证策略与平台诚实验收矩阵

1. **核心数学与协议确定性验证（`core/` 独立 `GOWORK=off`）**：
   - `core/domain/option`：57 项选项幺半群结合律/单位元/吸收律属性测试与单包精确锚定 Fuzz（`FuzzParseOption`/`FuzzAlgoPolicy`/`FuzzResolveEffectivePolicy`，覆盖 `Canonicalize*`、`ForwardAgentSpec`、CLI vs MCP `OriginAdHoc`、`E3` 先分词后展开与 `%T` 专属白名单）。
   - `core/domain/plan`：`FuzzParseDigestsAndHandleID`/`FuzzSealedConnectionPlanJSON` 与 `digestcover` 验证（确认 `SealedConnectionPlan` 冻结规范化结果、`HopDigest` 按 `ForwardAgent` 启用/禁用类别隔离、`StripForIntermediateHop` 剥离全部末跳策略、`WithoutLeafControlPolicy` 仅剥离末跳 `ControlPolicy` 且比特级保留中间跳 `0..n-2` 前缀 `HopDigest`）。
   - `core/internal/sshnet/forward`：L3 TUN OpenBSD AF 帧编解码精确锚定 Fuzz（`^FuzzTUNFrame$`：半包、粘包、IPv4 `ihl<5`/`totalLen<ihl*4`、IPv6 `payloadLen==0`、超长包、非法 AF/版本、RX 失步必拆隧道）+ **小远端窗口切分仿真测试** + L2 `ErrUnsupported` 负例；`-R` 反向动态 SOCKS5（含默认拒 loopback/link-local SSRF、并发上限与 `AddressFamily`）与 `-D`/`-L` Unix Socket 回环及 `ConfineUnixRoot` / `osfs.SocketSlotOptions.ConfineRoot` 软链逃逸对抗测试（`<root>/sub -> /outside` 与嵌套子目录）。
   - `core/internal/sshnet/dial`：S2 开工前先行 `secrettaint`/`linearlease` 预验；B1 统一 `pubkey` 管线（`IdentitiesOnly=yes` + 仅 `.pub` 硬件密钥 + `-cert.pub` + agent 配对 + MCP 空指纹 0 agent 密钥 + `BatchMode` 跳过未绑定加密私钥）；B2 `lazyPassphraseSigner`（`ssh.AlgorithmSigner`/`MultiAlgorithmSigner` RSA SHA-2、解密后指纹防 TOCTOU、提示期暂停握手 deadline、3 次失败/取消平滑回退后续认证方法、老式 PEM `PublicKeysCallback` 主机密钥后弹窗、`INV-F1` 绝不回退）；A2 `auth-agent-req@openssh.com` epoch 隔离、`DisallowForwardAgent || !hop.Transport().ForwardAgent()` 硬阻断、`HandleChannelOpen` 持续排空与 `TransportConn.Close()` 先取消防死锁测试。
   - `core/internal/sshnet/mux`：D2 批量 `-O forward/cancel` 聚合审批/LIFO 回滚、`conninfo`/`channels`（含 `HELLO` 能力协商与 `XOpsCOpenTUN` 长度前缀单包防粘包）及单引擎多监听实例独立 `MuxServeOptions`（`ForwardAgent`/`MasterMeta`/`ForwardBindOptions`/`DisallowNativeMux`）隔离测试；D3 Unix 单 FD `SCM_RIGHTS`（3 FD `NEW_SESSION` / 2 FD `NEW_STDIO_FWD` / 多余 FD 关闭 / `MSG_CTRUNC` / `SIGWINCH`+`TIOCGWINSZ`）+ `strict_*`/MCP 拒入站原生会话 + `direct_operator` 下入站原生会话必经 `AuthorizeSessionScope`/`AuthorizeStdioScope` 在执行结束后落盘 `AuditPhaseFinalized` 与 `.lock` 消账、`NodeOverrides` 与 `blocked_patterns` 校验、`DisallowForwardAgent=true` 不误杀非代理入站原生会话 + 拒 X11 对抗测试；`usecase/session` 5×4 自定义路径 `ForwardAgent` 矩阵全覆与 `sessrt.relayOutputMux` + `tck.TerminalFixture.VerifyConcurrentWrite` `-race` 并发测试。
   - 10,000 种子 DST（`verify.go --stage=dst`）与并发 50 轮 `-race -shuffle=on`。
2. **宿主与真实 OpenSSH 差分验收（在锁定 `core/v1.3.0` 前完成）**：
   - **`ssh -G` 差分预言机**：`xops ssh -G` 与系统 `/usr/bin/ssh -G` 按受控核心键白名单与值归一化逐项比对（覆盖 `Match final`、`Match canonical`/`!canonical`、`Host 10.0.0.*` 通配、`Canonicalize*`，排除 OpenSSH 版本漂移的默认算法列表与未建模扩展键）；
   - **解析器 vs 预扫描一致性表测**：验证 `clikit/lang_scan.go` 与各子命令解析器 100% 对齐，且 `-4A`/`-4p 2222`/`-6P 2222` 不吞尾部短选项；
   - **真实 `sshd` 端到端集成测试**：Linux/macOS 原生验证 L3 TUN 互通（含经 ControlMaster 复用）、`ForwardAgent` 多跳与末跳、`-W` 作 `ProxyCommand`、`-f`（含 `ssh -f host cmd` 与配置级转发）/`ControlPersist` 真跨进程脱离（含离线 Vault 锁态交互脱离与父进程无僵尸）、与系统 `/usr/bin/ssh` 双向 `SCM_RIGHTS`（含真实 PTY 与 `SIGWINCH` 缩放）、`SSH_ASKPASS`（含 Vault 解锁与 `PromptApproval` 拒绝走 askpass）与 `~.`/`~^Z`（含 `INV-E1`）/ `~#` / `~?` 转义；
   - **Windows 原生靶机验收**：ConPTY 交互、Windows Named Pipe `openssh-ssh-agent` + `ForwardAgent`、`AF_UNIX` 一次性握手通道 + `DETACHED_PROCESS`/`CREATE_BREAKAWAY_FROM_JOB`/`FreeConsole` 后台化、Windows `SSH_ASKPASS`（`OperatorReadFS` 读 `#!` shebang + 拒相对解释器/`ErrDot`）、Windows `AF_UNIX` Mux + `xops-stream-mux@xops.dev`；
   - **FreeBSD 交叉编译与发布验收**：除 `verify.go --stage=cross`（Windows/macOS）外显式校验 `GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0`，确保 4 平台 8 产物 `CGO_ENABLED=0` 全绿。
3. **联动与终验**：
   - `xops-migrate` 旧基线样本 E2E 回归（验证 `canonicalize_*` 与字符串 `ForwardAgent` 无损直迁、`ForwardAgentYAML` 写回规范、废弃符号与 `migrate.yaml` 清理）；
   - `tools/xopsvet` 10 大分析器全仓 0 违例（含 `verify.go --stage=core`、`--stage=cross`、`--stage=all --gowork-off` 与 `i18nguard` 规则 1–5）；
   - `npm run docs:check`、`npm run docs:build`、`test_ci_changes.py` 与 `skills/xops-agent/**` 双语/契约同步。
