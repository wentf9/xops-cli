# XOps v2 全新架构分阶段实施计划（Implementation Plan）

> **关联架构宪法**：[XOps v2 全新架构定稿规范（Architecture RFC）](./v2-architecture-rfc.md)（ADR-001 – ADR-012）  
> **计划状态**：已定稿并持久化（**尚未启动编码**；严禁在审批动工前修改 Go 业务源码）  
> **执行铁律**：Go 1.26+ · 三模块 `GOWORK=off` 独立可构建 · **先筑 `xopsvet` 护栏再写业务代码** · 逐阶段过硬门禁 · 严禁新旧双轨补丁

---

## 1. 实施总策略与工作区切换规程

### 1.1 分支与 Clean-Room 切换协议

为彻底杜绝“顺手拷贝旧代码”或“在新旧架构间架设临时兼容垫片”，编码启动时严格执行以下仓库协议：

1. **隔离重构分支**：从定稿基线新建独立分支 `refactor/v2-architecture`（绝不在 `master` 或 `feat/openssh-compatibility` 上直接操作，旧基线代码随时可通过 `git show <base-sha>:<path>` 只读查阅领域细节）。
2. **Commit 0 干净清场**：在 `refactor/v2-architecture` 的首个提交中，清零旧 Go 业务源码树（旧 `cmd/`、`pkg/`、`core/`、`internal/`），**保留**治理文档（`docs/development/`）、跨平台验证脚本骨架（`scripts/validation/`、`deploy/macos-vm/`）与 CI/Makefile 入口模板；随即在最终规范导入路径（`github.com/wentf9/xops-cli/core` 与 `github.com/wentf9/xops-cli`）上初始化三模块工作区，**避免任何二次路径迁移**。
3. **护栏前置原则**：在 `Phase 0` 完整建成并自测通过 `tools/xopsvet` 8 大分析器前，**禁止进入 `Phase 1` 编写任何领域代码**。此后每个阶段提交必须 100% 满足本阶段门禁（`Gate G0` – `Gate G5`）方可进入下一阶段。
4. **体量与复杂度红线**：单包生产代码上限 **3,000 LOC**、单文件上限 **500 LOC**、`gocyclo <= 15`、安全原语白名单包外 **0 行内 `//nolint`**。

### 1.2 阶段依赖拓扑与并行泳道

```mermaid
flowchart TD
    G0_START["分支初始化与 Clean-Room 清场 (P0-T1)"] --> P0_VET_A["P0-T2: xopsvet 规则组 A<br/>(archbound/noimplicit/osboundary/nolintban)"]
    G0_START --> P0_VET_B["P0-T3: xopsvet 规则组 B<br/>(sumexhaust/failclosed/digestcover/linearlease/secrettaint)"]
    G0_START --> P0_CONC["P0-T4: foundation/conc & trace<br/>(Nursery/Actor/TraceID)"]
    P0_VET_A --> GATE0{"Gate G0: 护栏与地基全绿"}
    P0_VET_B --> GATE0
    P0_CONC --> GATE0

    GATE0 --> P1_A["P1-T1: algebraic + secret + netaddr"]
    P1_A --> P1_B["P1-T2: pathalg 路径/软链/受保护路径"]
    P1_A --> P1_C["P1-T3: option 四层幺半群"]
    P1_A --> P1_D["P1-T4: security 格/Authorized[C]/信封"]
    P1_B --> P1_E["P1-T5: execution + inventory DAG + plan Merkle"]
    P1_C --> P1_E
    P1_D --> P1_E
    P1_E --> P1_F["P1-T6: playbook AST + 5 大纯 FSM"]
    P1_F --> GATE1{"Gate G1: 纯数学内核全绿"}

    GATE1 --> P2_A["P2-T1: core/ports + tck 契约套件"]
    GATE1 --> P2_B["P2-T2: core/osfs 三平台句柄安全原语"]
    GATE1 --> P2_C["P2-T3: core/events 作用域双层事件流"]
    P2_A --> P2_D["P2-T4: internal/gate 能力门控与审计闭环"]
    P2_C --> P2_D
    P2_A --> P2_E["P2-T5: internal/pool Actor Merkle 池 + SlotMap"]
    P2_C --> P2_E
    P2_D --> P2_F["P2-T6: internal/sim 确定性仿真器 + 10k 种子 DST"]
    P2_E --> P2_F
    P2_B --> GATE2{"Gate G2: 运行时引擎与 DST 全绿"}
    P2_F --> GATE2

    GATE2 --> P3_A["P3-T1: usecase/inventory + credential"]
    GATE2 --> P3_B["P3-T2: usecase/session (PTY/Exec/Priv/Mux/Fwd)"]
    GATE2 --> P3_C["P3-T3: usecase/transfer (SCP/SFTP/File/HTTP10G)"]
    P3_A --> P3_D["P3-T4: usecase/automation + observability"]
    P3_B --> P3_D
    P3_C --> P3_D
    P3_D --> P3_E["P3-T5: internal/mcpruntime + core/engine 门面"]
    P3_E --> GATE3{"Gate G3: 全部用例与 MCP 仿真全绿"}

    GATE2 --> P4_A["P4-T1: sshnet/{dial,hostkey,priv,probe}"]
    GATE2 --> P4_B["P4-T2: sshnet/{sftp,forward,mux}"]
    GATE2 --> P4_C["P4-T3: host/{store,openssh,audit}"]
    GATE2 --> P4_D["P4-T4: host/{vault,sys}"]
    GATE3 --> GATE4{"Gate G4: 全部真实适配器 TCK + 原生三平台全绿"}
    P4_A --> GATE4
    P4_B --> GATE4
    P4_C --> GATE4
    P4_D --> GATE4

    GATE4 --> P5_A["P5-T1: entry/cli (全部子命令 + --json/--policy)"]
    GATE4 --> P5_B["P5-T2: entry/tui + entry/sftpshell"]
    GATE4 --> P5_C["P5-T3: entry/mcpcmd + entry/muxdaemon + cmd/xops"]
    P5_A --> P5_D["P5-T4: CI/Makefile/双语文档/Skill 收口"]
    P5_B --> P5_D
    P5_C --> P5_D
    P5_D --> GATE5{"Gate G5: 最终发布验收"}
```

> **并行加速点**：`Phase 4`（真实基础设施适配器）仅依赖 `core/ports`、`core/domain`、`core/osfs` 与 `tck`，因此在 `Gate G2` 通过后可与 `Phase 3`（用例服务与 MCP 运行时）**双轨并行开发**，显著缩短总工期且互不干扰。

---

## 2. 分阶段任务清单与验收门禁

### Phase 0：多模块工作区、自建编译器护栏与并发地基

**目标**：建立物理隔离的三模块骨架、完整落地 `tools/xopsvet` 全部 8 大静态分析器与并发/追踪白名单包，使第一行领域代码从诞生起就运行在机器强护栏之下。

| 任务 ID | 工作包内容 | 目标路径 / 产物 | 关键不变量与 ADR |
| :--- | :--- | :--- | :--- |
| **`P0-T1`** | **工作区初始化与工具链配置**：建立 `go.work`、`go.mod`、`core/go.mod`、`tools/xopsvet/go.mod`；重构 `.golangci.yml`（`gocyclo: 15`，启用 `govet`/`staticcheck`/`errcheck`/`errorlint`/`copyloopvar`/`unused`）；更新 `Makefile` 骨架（新增 `vet`、`test-all`、`dst`、`verify-modules`，`build` 指向 `./cmd/xops`）。 | `go.work`, `go.mod`, `core/go.mod`, `tools/xopsvet/go.mod`, `.golangci.yml`, `Makefile` | ADR-001, ADR-002 |
| **`P0-T2`** | **`xopsvet` 规则组 A（边界与隐式消除）**：实现 `archbound`（强制 §2.3 六边形有向无环图矩阵）、`noimplicit`（禁 `init()`、禁可变包级 `var`、禁白名单外 `context.WithValue`/`ctx.Value`、禁匿名接口断言 `x.(interface{...})`）、`osboundary`（符号级封禁白名单外裸 OS 文件/锁/ACL/env/exec 及对 `RemotePath` 调 `filepath.*`）、以及 `nolintban`（白名单外 0 行内 `//nolint`）。 | `tools/xopsvet/analyzers/{archbound,noimplicit,osboundary,nolintban}/**` | ADR-001, ADR-003, ADR-011 |
| **`P0-T3`** | **`xopsvet` 规则组 B（类型安全、所有权与污点分析）**：实现 `sumexhaust`（基于 `go/types` 强制 `sealed*()` 和类型 `type switch` 穷尽与 fail-closed `default`）、`failclosed`（禁局部 `error` 吞噬为裸 `bool`、禁包外字面量构造 `//xops:opaque`、零值最严检查）、`digestcover`（编译期核查 `//xops:canonicalhash` 结构体全字段覆盖 `WriteCanonical`）、`linearlease`（`go/ssa` 追踪 `//xops:borrowed` 零逃逸、`//xops:mustclose` 全路径释放、禁白名单外裸 `go`）、`secrettaint`（`go/ssa` 阻断 `SecretBox` 流入事件/审计/日志/错误/计划/摘要）。 | `tools/xopsvet/analyzers/{sumexhaust,failclosed,digestcover,linearlease,secrettaint}/**`, `tools/xopsvet/cmd/xopsvet/main.go` | ADR-008, ADR-009, ADR-011 |
| **`P0-T4`** | **结构化并发与只读追踪白名单包**：实现 `conc.Nursery`（任务派生、错误汇聚、作用域退出强制 `Cancel+Wait`）、`conc.Actor[Msg]`（单所有权有界邮箱循环与优雅停止）、`conc.CtxMutex`（基于通道的可取消锁，彻底取代 1ms `Ticker` 轮询）；实现 `trace`（只读 `TraceID`/`OpID` 上下文绑定）。 | `core/internal/foundation/conc/**`, `core/internal/foundation/trace/**` | ADR-009, ADR-011 |

**Gate G0 硬验收命令与标准**：
```sh
cd tools/xopsvet && GOWORK=off go test -race -count=1 ./...
cd tools/xopsvet && GOWORK=off go build -o ../../bin/xopsvet ./cmd/xopsvet
cd core && GOWORK=off go vet -vettool=../bin/xopsvet ./... && GOWORK=off go test -race -shuffle=on -count=50 ./internal/foundation/...
```
- **通过标准**：8 大分析器均含完整的 `analysistest` 正例（违规必报）与反例（合规零误报）；`conc` 通过 `-count=50 -race` 且 `goleak` 0 泄漏。

---

### Phase 1：纯函数数学领域核（`core/domain/**`）

**目标**：实现 100% 纯函数、零 I/O、零并发、零 `context`、零 `reflect` 的数学与业务领域内核，把一切业务与安全规则编码为不可构造非法状态的代数类型与纯状态机。

| 任务 ID | 工作包内容 | 目标路径 / 产物 | 验证重点 |
| :--- | :--- | :--- | :--- |
| **`P1-T1`** | **代数基元、机密盒与网络端点**：`Option[T]`、`Result[T]`、`NonEmpty[T]`、`FirstWins[T]`；`SecretBox`（私有切片、`Use` 借用、`Wipe` `clear()` 零化、无 `String`/序列化）；`Endpoint` / `HostPort` / `CanonicalHost`（规范化 `(Host, Port[1..65535])`，零值无效且 `Equal==false`）。 | `core/domain/{algebraic,secret,netaddr}/**` | 零值表、机密零化、`secrettaint` 污点单测 |
| **`P1-T2`** | **路径、符号链接与受保护路径代数**：`RemotePath`、`RemoteName`、`LocalRootedDest`、`ValidateLocalComponent`（Win32 保留设备名含 `COM¹–LPT³`、NTFS ADS、尾随点空格、控制字符）；符号链接策略 `(b)` + NFC/NFD 与 `cases.Fold`/`SimpleFold` 同级碰撞拒绝；OS 无关 $O(\|P\|\cdot\|S\|)$ UTF-8 `ProtectedPathMatcher`（POSIX 保真 + Win32 `\\?\`/`\\.\`/`\??\`/UNC/ADS 逻辑或）。 | `core/domain/pathalg/**` | 幂等律、路径逃逸/碰撞 Fuzz、跨 OS 路径表驱动测试 |
| **`P1-T3`** | **四层 OpenSSH 选项幺半群与纯求解器**：唯一 `ParseOption`；`PathList`（三态+`none` 吸收）、`AlgoPolicy`（自同态复合，解析期拒裸修饰符）、`ProxyRoute`（双槽遮蔽和类型）、`ControlPolicy`（含字面量路径标记）、`EnvFilter`（`SendEnv -PATTERN`）；`OptionLayer` 与单一纯入口 `ResolveEffectivePolicy(origin, endpoint, t1, t2, t3, t4)` + 白名单 token 编码器。 | `core/domain/option/**` | 幺半群结合律/左右单位元/吸收律属性测试 + 往返 Fuzz |
| **`P1-T4`** | **安全格、不可伪造能力令牌与审批信封**：`Verdict` 交半格、`RiskLevel` / `Decision` 并半格、`Policy` 评估器（`NodeOverrides` 格折叠，顺序无关）；`Capability` 幻影类型（`CapInspect`/`CapExecute`/`CapFileRead`/`CapFileMut`/`CapTransfer`/`CapTunnel`/`CapMutate`）与私有 witness `Authorized[C]`（仅 `core/internal/gate` 经内部受控桥接工厂签发）；`ApprovalEnvelope`（绑定 Tool/Action/Node/CanonicalScope/SnapshotDigest/PolicyDigest）与 `CanonicalScopeEscalated`（含 `Protected-A -> Protected-B` 软链重定向判定）。 | `core/domain/security/**` | 有界格交换/结合/幂等/单调律、零值全最严测试 |
| **`P1-T5`** | **命令计划、资产图 DAG 与 Merkle 连接计划**：`CommandPlan` 编译器（`server`/`bash`/`sh`/`zsh`/`fish`/`csh`/`tcsh`/`powershell`/`pwsh`/`cmd` 与 `LaunchDialect`/`LoginMode` 约束、64KiB/16MiB 限额、POSIX Bourne 强校验）+ `ExecutionOutcome` 和类型；`Host`/`Identity`/`Node`/`AuthMethod` 和类型（`AuthPrivateKey` 结构强制口令绑定指纹）/`NodeOrigin` 和类型/跨命名空间 `ProxyJump` Tarjan DAG 校验器与 `ValidateGraph`；`HopSpec`/`SealedConnectionPlan`/`WriteCanonical` Merkle `HopDigest`（零反射）+ `ManagedHandle[K]`。 | `core/domain/{execution,inventory,plan}/**` | `digestcover` 0 违例、Tarjan 跨命名空间环路属性测试、命令载荷 Fuzz |
| **`P1-T6`** | **Playbook 判别式 AST 与 5 大纯 Mealy 状态机**：`Playbook` vNext AST、`StepAction` 和类型（`StepShell\|StepScript\|StepCopy\|StepTemplate\|StepEnsure`）与纯 `FoldPlaybookReport`；`core/domain/fsm` 实现 `VaultSagaFSM`、`ApprovalFSM`、`TransferFSM`、`EnsureFSM`、`PendingEnrollFSM`（纯 `Transition(S, I) -> (S', []Effect, []Event)`）。 | `core/domain/{playbook,fsm}/**` | 全状态转换表遍历、非法转移 fail-closed 覆盖、`sumexhaust` 0 违例 |

**Gate G1 硬验收命令与标准**：
```sh
cd core && GOWORK=off go build ./domain/...
cd core && GOWORK=off go vet -vettool=../bin/xopsvet ./domain/...
cd core && GOWORK=off go test -race -shuffle=on -count=1 ./domain/...
# 对所有 Fuzz* 目标执行基线语料 + 短时随机 Fuzz 冒烟
cd core && GOWORK=off go test -run='^$' -fuzz=. -fuzztime=5s ./domain/pathalg ./domain/option ./domain/execution ./domain/security
```
- **通过标准**：`core/domain/**` 零 IO/并发/反射导入；`xopsvet` 0 违例；全部代数律与 5 大 FSM 转移全绿。

---

### Phase 2：出站端口契约、TCK、`core/osfs` 与核心运行时引擎

**目标**：建立六边形出站契约与通用 TCK、完成跨平台句柄优先 `core/osfs`、构建三支柱中的「事件流 + 能力门控 + Actor Merkle 连接池」以及确定性仿真器 `sim`，在零真实网络条件下用万级随机种子验证并发安全。

| 任务 ID | 工作包内容 | 目标路径 / 产物 | 验证重点 |
| :--- | :--- | :--- | :--- |
| **`P2-T1`** | **出站端口接口与通用契约测试套件（TCK）**：定义 `InventoryStore`（显式 Tx/CAS Revision/`DurabilityOutcome`）、`JournalStore`、`SecretVault`、`KeySignerPort`、`HostTrustPort`、`DialerPort`、`MuxSocketPort`、`RemoteFSPort`（仅暴露类型化 `Download`/`UploadExact`/`ReadValidatedDir`/`InspectPath`/`Stat`/`Lstat`/`CreatePrivateExclusive`/`RemoveAll`/`RemoteCopy`）、`ProcessPort`、`TerminalPort`、`Clock`、`Entropy`、`AuditSink`、`InteractionPort`；为每个核心端口编写可复用的 `tck.RunXxxSuite`。 | `core/ports/**`, `core/ports/tck/**` | 端口零具体库依赖（禁 `x/crypto/ssh`、`pkg/sftp`）；TCK 编译通过 |
| **`P2-T2`** | **三平台句柄安全 OS 原语（`core/osfs`）**：统一收拢句柄优先文件读写（`OpenRegular`/`ReadAllBounded`/`CreateExclusive` `0600` 或 Windows Owner-Only SD）、`OpenLockedContext`（锁后 `SameFile` 校验与有界重试，无忙轮询）、`AtomicReplace`（含父目录 sync 与 `DurabilityOutcome`）、`SocketSlot`（统一目录锁 + 固定释放序）、Windows 句柄级 DACL/ACE 与 `>=248` UTF-16 `\\?\` 超长路径规范化 + `AF_UNIX` 对端令牌校验、Unix 对端 UID 校验。 | `core/osfs/**` | 通过 `tck.RunHandleFSSuite`；Linux/Windows/macOS 交叉编译 + 原生测试 |
| **`P2-T3`** | **作用域化双层事件流（`core/events`）**：定义 Sealed `Event` 和类型（执行、传输、连接池、安全审计、监控指标、日志流、协议诊断）；实现每调用隔离的 `OperationStream`（`BlockWithContext` 与 `CoalesceLatest` 背压、确定性 EOF 关闭）、同步强一致 `AuditDispatcher` 与有界非阻塞 `SystemBus`（`DropAndCount`）。 | `core/events/**` | 慢消费者不阻塞测试、`secrettaint` 零泄密、关闭确定性 |
| **`P2-T4`** | **统一能力门控（`core/internal/gate`）**：实现 `CapabilityGate` 与 `WithAuthorized[C]` Bracket：策略格评估（支持 `StrictAgentProfile` 与 `DirectOperatorProfile`）、驱动 `ApprovalFSM`（两阶段路径规范化 + `RecursivePaths` 展开 + 信封绑定校验）、同步前置 `Audit(Authorized)`、无条件 `defer` 终态 `Audit(Executed\|Error)` 与不可重试 `AuditPostWriteError`。 | `core/internal/gate/**` | 零孤儿审计不变量、审批重放/跨节点/软链重定向对抗测试 |
| **`P2-T5`** | **Single-Owner Actor Merkle 连接池（`core/internal/pool`）**：单 Actor 循环管理 Merkle Hop DAG、在途拨号合并、父代 `Epoch` CAS 与级联退役、`Nursery` 监督下的 90ms 有界跳板拆断、独立每跳 KeepAlive、`WithLease` 作用域借用闭包（无 `Close()` 暴露）、跨请求 `ManagedHandle[K]` Generational SlotMap（PTY/Tunnel/Transfer/MuxMaster）、外部 `ControlPath` 复用抽象。 | `core/internal/pool/**` | 零互斥锁死锁、陈旧代拒绝毒化、`linearlease` 0 逃逸 |
| **`P2-T6`** | **确定性仿真框架（`core/internal/sim`）与万级种子 DST**：实现 `SimClock`、`SeededRand` 与可编程故障注入的 `SimStore`/`SimVault`/`SimTransport`/`SimRemoteFS`/`SimAudit`（全部先过 `core/ports/tck`！）；编写 5 大全局不变量校验器（0 孤儿审计、0 悬空引用、0 `goleak`、0 未零化 `SecretBox`、0 池残留租约），运行 10,000+ 种子并发交错仿真。 | `core/internal/sim/**`, `core/internal/pool/dst_test.go`, `core/internal/gate/dst_test.go` | 单种子 100% 复现、10,000+ 种子零违例、`-race -shuffle=on` |

**Gate G2 硬验收命令与标准**：
```sh
cd core && GOWORK=off go build ./...
GOOS=windows GOARCH=amd64 sh -c 'cd core && GOWORK=off go build ./...'
GOOS=darwin  GOARCH=amd64 sh -c 'cd core && GOWORK=off go build ./...'
cd core && GOWORK=off go vet -vettool=../bin/xopsvet ./...
cd core && GOWORK=off go test -race -shuffle=on -count=1 ./...
cd core && GOWORK=off XOPS_DST_SEEDS=10000 go test -race -count=1 -run '^TestDST_' ./internal/pool ./internal/gate
```
- **通过标准**：三平台交叉编译通过；`core/osfs` 与 `sim` 全部通过 `core/ports/tck`；10,000 种子 DST + `goleak` 0 失败；`xopsvet` 0 违例。

---

### Phase 3：统一用例服务层、MCP 运行时与 `core/engine` 公开门面

**目标**：在无宿主环境中建成全部 6 大权威用例服务、MCP stdio/Streamable HTTP 运行时与 `core/engine` 极简公开装配层，并在 `sim` 下完成全业务端到端确定性仿真。

| 任务 ID | 工作包内容 | 目标路径 / 产物 | 业务覆盖 |
| :--- | :--- | :--- | :--- |
| **`P3-T1`** | **`InventoryService` & `CredentialService`**：Host/Identity/Node CAS CRUD、全图 DAG 校验、5 位置引用计数安全删除、OpenSSH 批量导入、配置 `Doctor` 诊断与 CAS 修复、统一目标解析（含 `CanonicalizeHostname` 与 `NodeOrigin` 分类）、`WithPendingEnrollment`（驱动 `PendingEnrollFSM`）；`CredentialService` 驱动 `VaultSagaFSM`（Vault 先写回读 → 配置 CAS → 旧引用 GC / `UncertainDurability` 停机）与 `SecretBox` 租约签发。 | `core/internal/usecase/inventory/**`, `core/internal/usecase/credential/**` | 资产/凭据全生命周期、首连先验后存、离线库锁与恢复 |
| **`P3-T2`** | **`SessionService`**：单次不可变 `CommandPlan` 执行、交互式 PTY 会话、`sudo`/`sudo-rs`/`su` 提权编排、两阶段有界 Shell 探针与结果缓存、跨请求持久 PTY（`ManagedHandle` 读写轮询关闭）、端口转发（`-L`/`-R`/`-D`/`-W`/StreamLocal/TUN）、ControlMaster `-O`（`check`/`exit`/`stop`/`forward`/`cancel`/`proxy`）与 `ControlPersist` 移交。 | `core/internal/usecase/session/**` | SSH 单点、提权、探测、转发、多路复用、MCP 持久终端/隧道 |
| **`P3-T3`** | **`TransferService`**：单机/批量并行分片 `scp` 上传下载（断点续传、`--no-clobber`、`Lstat` 悬空软链检查、单次容器展开 + `UploadExact`、符号链接策略 `(b)`）、交互式 SFTP 工作区原语、远端文件原子 `read`/`write`/`patch`/`stat`（含所有权保留与语法 Lint 警告）、MCP HTTP 10 GiB 流式传输与崩溃恢复（驱动 `TransferFSM`）。 | `core/internal/usecase/transfer/**` | SCP、SFTP Shell、MCP `file` & `transfer` (stdio + HTTP 10GiB) |
| **`P3-T4`** | **`AutomationService` & `ObservabilityService`**：并行批量 `exec`（标签/列表/文件/排除过滤器、并发度控制、`OperationStream` 输出流与 `--out-dir` 落盘）；声明式 Playbook 执行器（脚本与配置不可变快照预加载、Dry-Run、`on_error: stop\|abort_all\|continue`、驱动 `EnsureFSM`、纯函数 `FoldPlaybookReport`）；TUI 指标采集流、远端/Docker 日志流、POSIX Bourne 强校验的远端 GUI 桌面操作。 | `core/internal/usecase/automation/**`, `core/internal/usecase/observability/**` | `xops exec`、`xops play`、TUI 监控/日志、MCP `gui` |
| **`P3-T5`** | **MCP 协议运行时（`core/internal/mcpruntime`）与 `core/engine` 门面**：stdio & Streamable HTTP 传输（Bearer Token/Origin/Host 准入、会话截止与优雅停机）、7 个强类型判别式 MCP Tool（`nodes`/`terminal_exec`/`terminal_session`/`file`/`transfer`/`tunnel`/`gui`）、Elicitation 交互审批往返、所有动作强制先过 `resolve -> gate -> enter` 再暴露 `not_found`、独立 Python 传输脚本规范源；封装 `core/engine` 极简公开构造器（含 `NewEngine`、`NewMCPRuntime`、`NewSimHarness`）。 | `core/internal/mcpruntime/**`, `core/engine/**` | MCP 双模全工具、外部 `xops-mcp` 宿主消费唯一入口 |

**Gate G3 硬验收命令与标准**：
```sh
cd core && GOWORK=off go build ./...
cd core && GOWORK=off go vet -vettool=../bin/xopsvet ./...
cd core && GOWORK=off go test -race -shuffle=on -count=1 ./...
cd core && GOWORK=off golangci-lint run --max-issues-per-linter=0 --max-same-issues=0 ./...
```
- **通过标准**：`core/` 全包 0 宿主依赖；全部 6 大用例与 MCP 7 工具在 `sim` 下通过端到端仿真、对抗审批/软链重定向/孤儿审计/未知状态禁重试回归测试、以及事件流黄金轨迹断言；`xopsvet` & `golangci-lint` 0 issues。

---

### Phase 4：真实协议适配器（`core/internal/sshnet/*`）与 CLI 本机宿主适配器（`internal/host/*`）

**目标**：实现对接真实网络、真实文件系统、真实加密库与三平台操作系统内核的全部出站基础设施适配器，每个子包严格控制在 500 行/文件、3,000 行/包以内，全部通过 `core/ports/tck` 契约验收。

| 任务 ID | 工作包内容 | 目标路径 / 产物 | 关键安全与平台要点 |
| :--- | :--- | :--- | :--- |
| **`P4-T1`** | **SSH 核心传输、主机信任、提权与探针**：`sshnet/dial`（`x/crypto/ssh` 拨号、认证/OTP/Keyboard-Interactive 仅经 `SecretBox.Use` 消费、`ProxyJump` 代理信道有界关闭）；`sshnet/hostkey`（`HostKeyCallback` 与 `HostKeyAlgorithms` 共享单一加锁 `O_NOFOLLOW` `knownHostsDB` 快照，支持 `VerifyHostKeyDNS`）；`sshnet/priv`（随机 `-p` 标记 + 显式提示正则 + 脱敏诊断）；`sshnet/probe`（有界两阶段只读方言/解释器探针）。 | `core/internal/sshnet/{dial,hostkey,priv,probe}/**` | `secrettaint` 0 违例、零未连接 panic、`tck.RunDialerSuite` |
| **`P4-T2`** | **SFTP、端口转发与 `PROTOCOL.mux` v4**：`sshnet/sftp`（实现 `RemoteFSPort`，全仓唯一调用 `*pkgsftp.Client.ReadDir` 的受控封装 + `UploadExact`/分片续传/SFTP DEBUG2-3 脱敏流追踪）；`sshnet/forward`（`-L`/`-R`/`-D` SOCKS5/`-W` stdio/Unix StreamLocal/Linux&macOS TUN）；`sshnet/mux`（`PROTOCOL.mux` v4 线缆编解码、`MuxServer`/`MuxClient`、`SocketSlot` 固定序释放、引用计数 `agentForwardEpoch`、有界排空）。 | `core/internal/sshnet/{sftp,forward,mux}/**` | `tck.RunRemoteFSSuite`、`PROTOCOL.mux` v4 线缆一致性测试 |
| **`P4-T3`** | **CLI 本机 YAML vNext 存储、OpenSSH 解析器与审计 Sink**：`host/store`（YAML vNext 严格反序列化拒绝未知字段、写入与加载双端 `ValidateGraph`、经 `core/osfs.OpenLockedContext` + `AtomicReplace` 实现跨进程 CAS 与 `DurabilityOutcome`、结构化 CRC WAL Journal）；`host/openssh`（`~/.ssh/config` 只读解析器含 `Include`/`Match`/规范化、虚拟节点源、`ControlPersist` 移交规格）；`host/audit`（Fail-Closed 原子 JSONL `AuditSink`）。 | `internal/host/{store,openssh,audit}/**` | 通过 `tck.RunInventoryStoreSuite` / `RunJournalSuite` / `RunAuditSuite` + 真机 `ssh -G` 差分矩阵 |
| **`P4-T4`** | **本机 Vault vNext 与跨平台系统适配器**：`host/vault`（Argon2id 隔离 KDF Helper + XChaCha20-Poly1305 AEAD + `core/osfs` dirfd 原子保险库、macOS/Windows/Linux 原生 Keychain、外部 Helper 协议）；`host/sys`（Linux/macOS PTY + Windows ConPTY、Windows 10+ Job Object Console Output Relay、`ProcessStdioConn` 跨平台进程拨号、SSHFP DNS、POSIX 孤儿进程组 `suspend` 判定）。 | `internal/host/{vault,sys}/**` | 通过 `tck.RunVaultSuite`；原生 Linux `sudo`/fish/zsh、Windows ConPTY/DACL/长路径、macOS 原生 CI |

**Gate G4 硬验收命令与标准**：
```sh
cd core && GOWORK=off go test -race -shuffle=on -count=1 ./...
GOWORK=off go build ./internal/host/...
GOWORK=off go vet -vettool=./bin/xopsvet ./internal/host/...
GOWORK=off go test -race -shuffle=on -count=1 ./internal/host/...
# 真机 OpenSSH ssh -G 差分对比 + 离线 Vault 并发/断电模拟验证
go test -tags=integration -race -count=1 ./internal/host/openssh ./internal/host/vault
```
- **通过标准**：所有真实适配器 100% 通过 `core/ports/tck`；`ssh -G` 差分测试全绿；Linux 原生 + Windows/macOS 原生 CI Runner 验证通过（不以交叉编译冒充原生验证）。

---

### Phase 5：极薄入站驱动器、唯一组合根与发布级收口

**目标**：构建极薄且零业务逻辑的 5 个驱动适配器与唯一组合根 `cmd/xops`，更新 CI/Makefile/中英文文档与 Agent Skill，完成三模块独立验收。

| 任务 ID | 工作包内容 | 目标路径 / 产物 | 关键边界约束 |
| :--- | :--- | :--- | :--- |
| **`P5-T1`** | **极薄 CLI 驱动器（`internal/entry/cli`）**：按业务域拆分为独立薄命令文件（`ssh`/`exec`/`scp`/`sftp`/`play`/`host`/`identity`/`credential`/`config`/`init`/`mcp`/`tui`/`version`），每个命令严禁结构体嵌入复用状态，仅做 `Flag -> Typed Request -> core/engine UseCase -> Event Renderer`；统一提供人类可读终端渲染（进度条、`-vvv` 诊断、`--stream`、`--out-dir`）与 `--json` 结构化事件流输出，支持 `--policy` 显式启用安全护栏。 | `internal/entry/cli/**` | `archbound` 验证零 `internal/host/*` 与 `core/osfs` 导入；无 70 字段巨型 Option 结构体 |
| **`P5-T2`** | **TUI 工作台与交互式 SFTP Shell**：`internal/entry/tui`（Bubble Tea v2 界面仅订阅 `OperationStream`/`SystemBus` 投影为 `tea.Msg`，覆盖资产 CRUD + 在线验连、终端接管、实时指标监控、远端/Docker 日志流、Vault 锁控，移除一切直接持锁与后台协程管理）；`internal/entry/sftpshell`（行编辑/Tab 补全/历史搜索纯 UI 层，所有文件与远端 `exec` 100% 委派给 `TransferService`/`SessionService`）。 | `internal/entry/tui/**`, `internal/entry/sftpshell/**` | `entry/tui` 与 `entry/sftpshell` 零 `host/*`、零 `osfs`、零裸 `go` |
| **`P5-T3`** | **MCP 入口、`ControlPersist` 守护入口与唯一组合根**：`internal/entry/mcpcmd`（stdio / Streamable HTTP 监听装配与信号处理）；`internal/entry/muxdaemon`（后台常驻主控套接字进程入口）；`cmd/xops`（全仓唯一 `main.go` + `wire.go`，零 `init()`、零全局单例、显式构造并按 `Entry -> Engine/UseCases -> Pool -> Vault -> Store -> Audit -> Sys/Relay` 严格逆序关闭）。 | `internal/entry/mcpcmd/**`, `internal/entry/muxdaemon/**`, `cmd/xops/**` | 全仓 `noimplicit` 0 违例；`goleak` 验证优雅退出 0 残留 |
| **`P5-T4`** | **CI、构建系统与双语文档同步收口**：更新 `.github/workflows/ci.yml`（三模块 `GOWORK=off` 矩阵、`xopsvet` 门禁、10k DST 作业、Linux/Windows/macOS 原生测试、原生 `sudo`/fish/zsh 回归、移除旧 `scripts/check_core.py`）；更新 `Makefile`（`build`/`release`/`vet`/`dst`/`ci`）；按 v2 契约重写 `README{,_en}.md`、`docs/{,en/}{guide,reference,troubleshooting}/**`、`AGENTS.md` 与 `skills/xops-agent/`。 | `.github/workflows/**`, `Makefile`, `AGENTS.md`, `README*.md`, `docs/**`, `skills/xops-agent/**` | `npm run docs:check` 全绿；移除所有过时脚本与旧 fixture |

**Gate G5 最终发布级验收门禁**：
```sh
# 1. 构建编译器护栏并对其自身跑全量测试
(cd tools/xopsvet && GOWORK=off go test -race -count=1 ./... && GOWORK=off go build -o ../../bin/xopsvet ./cmd/xopsvet)

# 2. 独立模块 GOWORK=off 构建、xopsvet、golangci-lint、全量 -race -shuffle=on 测试
(cd core && GOWORK=off go build ./... && GOWORK=off go vet -vettool=../bin/xopsvet ./... && GOWORK=off golangci-lint run --max-issues-per-linter=0 --max-same-issues=0 ./... && GOWORK=off go test -race -shuffle=on -count=1 ./...)
GOWORK=off go build ./...
GOWORK=off go vet -vettool=./bin/xopsvet ./...
GOWORK=off golangci-lint run --max-issues-per-linter=0 --max-same-issues=0 ./...
GOWORK=off go test -race -shuffle=on -count=1 ./...

# 3. 确定性仿真门禁 (DST)
(cd core && GOWORK=off XOPS_DST_SEEDS=10000 go test -race -count=1 -run '^TestDST_' ./...)

# 4. 三平台交叉编译与 lint 静态校验（原生运行时行为由 GitHub Actions Windows/macOS Runner 最终验收）
GOOS=windows GOARCH=amd64 GOWORK=off go build ./...
GOOS=darwin  GOARCH=amd64 GOWORK=off go build ./...
GOOS=windows GOARCH=amd64 golangci-lint run --max-issues-per-linter=0 --max-same-issues=0 ./...
GOOS=darwin  GOARCH=amd64 golangci-lint run --max-issues-per-linter=0 --max-same-issues=0 ./...

# 5. 双语文档与 CLI 帮助契约检查
npm run docs:check
```

---

## 3. 关键技术风险登记与前置缓解措施

| 风险项 | 潜在影响 | 缓解策略与验证方式 |
| :--- | :--- | :--- |
| **R1：`xopsvet` 的 `go/ssa` 分析器（`linearlease`/`secrettaint`）出现误报或分析过慢** | 拖慢本地开发反馈或阻断合法闭包/接口写法 | 在 `P0-T3` 阶段先用微型基准语料库对 `go/ssa` 单包耗时压测（目标全仓 < 5s）；`linearlease` 与 `secrettaint` 基于精确类型标注（`//xops:borrowed`/`*secret.SecretBox`）剪枝，不盲扫无关类型。 |
| **R2：Windows 原生内核行为差异（ConPTY、Owner-Only DACL、`\\?\` 长路径、AF_UNIX 对端令牌）** | Linux 交叉编译通过但 Windows 运行失败 | `P2-T2` 与 `P4-T4` 交付后第一时间在 GitHub Actions `windows-latest` 原生 Runner 执行 `core/osfs` 与 `internal/host/sys` TCK，绝不拖延到 Phase 5。 |
| **R3：macOS 原生行为差异（`kqueue`/非阻塞管道/Keychain/Unix 套接字）** | Linux 通过但 macOS 异常 | 利用仓库现有 `deploy/macos-vm`（Docker-OSX）与 GitHub Actions `macos-latest` 在 Phase 2/4 同步验证。 |
| **R4：Actor 连接池在高并发大流量（如 `exec --task 100` 或 10GiB HTTP 传输）下成为瓶颈** | 吞吐下降或控制面延迟 | Actor **仅处理元数据状态转移（纳秒级内存操作）**，所有 TCP/SSH 握手、数据面读写、KeepAlive 探测、SFTP 分片流均在 `Nursery` 工人协程中并发执行，绝不在 Actor 循环内做任何阻塞 I/O，并在 `P2-T5` 加入高并发基准测试。 |
| **R5：多模块 `go.work` 掩盖独立模块缺失依赖或 `replace` 泄漏** | 本地通过但外部 `xops-mcp` 拉取 `core` 失败 | 每个阶段 Gate 与 CI 均强制执行 `GOWORK=off` 独立构建/测试 + `go mod tidy` 零 diff 检查，严禁在提交的 `go.mod` 中写入长期本地 `replace` 指向失效路径（开发期使用 `go.work`，发布 `core/v2` tag 后 CLI 锁定语义化版本）。 |
| **R6：Bubble Tea TUI 终端接管（挂起 TUI -> 交互 SSH PTY -> 恢复 TUI）与事件流生命周期竞争** | 终端状态错乱或残留协程 | `entry/tui` 接管 SSH 会话前显式暂停监控/日志的 `OperationStream` 订阅并等待 `Nursery` 排空，通过 `TerminalPort` 原子切换 raw mode，结束后重新订阅流。 |

---

## 4. 持久化进度跟踪清单（Execution Checklist）

> 启动编码后每完成一项即勾选并记录对应 Commit SHA 与门禁验证证据。

- **Phase 0：多模块工作区、编译器护栏与并发地基**
  - [ ] `P0-T1`：Clean-Room 分支清场、`go.work`、3 个 `go.mod`、`.golangci.yml`、`Makefile`
  - [ ] `P0-T2`：`xopsvet` 规则组 A（`archbound`、`noimplicit`、`osboundary`、`nolintban`）+ `analysistest`
  - [ ] `P0-T3`：`xopsvet` 规则组 B（`sumexhaust`、`failclosed`、`digestcover`、`linearlease`、`secrettaint`）+ `analysistest`
  - [ ] `P0-T4`：`foundation/conc`（`Nursery`、`Actor`、`CtxMutex`）与 `foundation/trace`
  - [ ] **`Gate G0`**：护栏自测 + 并发地基 `-count=50 -race` + `goleak` 通过
- **Phase 1：纯函数数学领域核（`core/domain/**`）**
  - [ ] `P1-T1`：`domain/{algebraic,secret,netaddr}`
  - [ ] `P1-T2`：`domain/pathalg`（路径、软链策略 `(b)`、折叠碰撞、受保护路径）
  - [ ] `P1-T3`：`domain/option`（四层 OpenSSH 选项幺半群 + `ResolveEffectivePolicy`）
  - [ ] `P1-T4`：`domain/security`（有界格、`Authorized[C]`、`ApprovalEnvelope`）
  - [ ] `P1-T5`：`domain/{execution,inventory,plan}`（`CommandPlan`、Tarjan DAG、Merkle `HopDigest`）
  - [ ] `P1-T6`：`domain/{playbook,fsm}`（判别式 Playbook AST + 5 大纯 Mealy FSM）
  - [ ] **`Gate G1`**：`GOWORK=off` + `xopsvet` 0 违例 + 代数律/属性/Fuzz 全绿
- **Phase 2：出站端口、TCK、`core/osfs` 与核心运行时引擎**
  - [ ] `P2-T1`：`core/ports` + `core/ports/tck`
  - [ ] `P2-T2`：`core/osfs`（Linux/Windows/macOS 句柄/锁/DACL/超长路径/`SocketSlot`）
  - [ ] `P2-T3`：`core/events`（Sealed `Event`、`OperationStream`、`AuditDispatcher`、`SystemBus`）
  - [ ] `P2-T4`：`core/internal/gate`（`CapabilityGate`、两阶段审批、零孤儿审计 Bracket）
  - [ ] `P2-T5`：`core/internal/pool`（Actor Merkle 连接池、`WithLease`、Generational SlotMap）
  - [ ] `P2-T6`：`core/internal/sim` + 10,000 种子 DST 与 5 大全局不变量校验
  - [ ] **`Gate G2`**：三平台交叉编译 + `osfs`/`sim` TCK + 10k 种子 DST + `goleak` 0 泄漏
- **Phase 3：统一用例服务层与 MCP 运行时**
  - [ ] `P3-T1`：`usecase/{inventory,credential}`
  - [ ] `P3-T2`：`usecase/session`
  - [ ] `P3-T3`：`usecase/transfer`
  - [ ] `P3-T4`：`usecase/{automation,observability}`
  - [ ] `P3-T5`：`core/internal/mcpruntime` + `core/engine` 公开门面
  - [ ] **`Gate G3`**：全用例 + MCP 7 工具端到端仿真、对抗回归、黄金轨迹与 `xopsvet`/`golangci-lint` 0 issues
- **Phase 4：真实协议适配器与本机宿主基础设施**
  - [ ] `P4-T1`：`core/internal/sshnet/{dial,hostkey,priv,probe}`
  - [ ] `P4-T2`：`core/internal/sshnet/{sftp,forward,mux}`
  - [ ] `P4-T3`：`internal/host/{store,openssh,audit}`
  - [ ] `P4-T4`：`internal/host/{vault,sys}`
  - [ ] **`Gate G4`**：全部真实适配器通过 `tck` + `ssh -G` 差分 + 三平台原生 CI
- **Phase 5：极薄入口、唯一组合根与发布收口**
  - [ ] `P5-T1`：`internal/entry/cli`（含 `--json` 与 `--policy`）
  - [ ] `P5-T2`：`internal/entry/{tui,sftpshell}`
  - [ ] `P5-T3`：`internal/entry/{mcpcmd,muxdaemon}` + `cmd/xops` 组合根
  - [ ] `P5-T4`：CI、Makefile、双语文档、`AGENTS.md` 与 `skills/xops-agent` 同步收口
  - [ ] **`Gate G5`**：三模块 `GOWORK=off` + `xopsvet` 0 违例 + `golangci-lint` 0 issues + 10k DST + 三平台原生 CI + `npm run docs:check` 全绿
