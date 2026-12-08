# XOps v2 全新架构定稿规范（Architecture RFC）

> **状态**：架构定稿（等待离线审阅后启动 Phase 0 实施）  
> **审查基线**：`feat/openssh-compatibility` @ `b15df20`（2026-11-23）  
> **实施约束**：Go 1.26+ · **零历史兼容包袱** · **禁止打补丁** · **显式大于隐式** · **类型即证明** · **机器强制取代人为约定**

---

## 0. 已拍板架构决策总表（ADR 001–012）

以下 12 项顶层架构决策已全部对齐锁定，作为 Phase 0–5 不可违背的设计宪法：

| 编号 | 决策域 | 最终定稿方案 |
| :--- | :--- | :--- |
| **ADR-001** | **模块物理隔离** | 采用 **Go Multi-Module Workspace**（`core/go.mod` + CLI 根 `go.mod` + `tools/xopsvet/go.mod`），以 Go 编译器与模块系统物理强制隔离核心与宿主。 |
| **ADR-002** | **多模块职责切分** | 完整无宿主六边形核心入 `core/`（领域核、端口契约/TCK、Actor 连接池、事件流、能力护栏、通用用例服务、MCP 运行时、纯 SSH/SFTP/Mux/OSFS 适配器）；CLI 宿主仅保留本机配置存储、本机 Vault、OpenSSH 解析器、CLI/TUI/SFTPShell 入口与组合根。 |
| **ADR-003** | **`core/` 对外暴露面** | 极简公开契约面 + 实现全锁 `core/internal/`：`core/` 仅公开 `core/domain/...`、`core/ports`（含 `tck`）、`core/events`、`core/osfs` 与 `core/engine`；Actor 连接池、SSH/SFTP 线缆实现、护栏内部状态机全锁入 `core/internal/`。 |
| **ADR-004** | **OpenSSH 集成边界** | 保留完整核心 OpenSSH 体验（`~/.ssh/config` 实时只读虚拟节点、四层选项幺半群、`ProxyJump`/`ProxyCommand`、`ControlMaster`/`ControlPersist`），全部收拢为单一纯代数求解与统一 `NodeOrigin` 和类型。 |
| **ADR-005** | **业务能力范围** | 保留全部现有业务能力（SSH/Mux/转发含 TUN、SCP/SFTP Shell、Batch Exec、Playbook、TUI 含监控与日志流、MCP 含 stdio/HTTP/Transfer/Tunnel/GUI、离线 Vault/Keychain/Helper），全部按新架构干净重写。 |
| **ADR-006** | **零兼容契约重塑** | 全面重塑配置文件（YAML vNext）、离线 Vault 格式、判别式 Playbook YAML、强类型判别式 MCP Tool Schema 与干净 CLI 参数体系；仅标准 OpenSSH 短参数（`-p/-l/-i/-J/-L/-R/-D/-o/-O/-M/-S`）保持与 `ssh` 一致的肌肉记忆。 |
| **ADR-007** | **持久化底层选型** | 零 CGO 纯 Go 静态单二进制：静态配置资产采用人类可读、Git 友好的 **YAML vNext**（句柄原子替换 + 跨进程目录锁 + 写入边界全图校验）；凭据 Saga Journal、MCP 传输断点恢复与审计采用独立结构化 **WAL/JSONL**。 |
| **ADR-008** | **安全能力门控范围** | 全入口统一经 `CapabilityGate` 签发编译期能力证明 `Authorized[Cap]`，按显式 `PolicyProfile` 分层：MCP 默认 `StrictAgentProfile`（风险格 + 受保护路径 + 两阶段规范化 + 信封审批 + 强制审计）；CLI/TUI/Playbook 默认 `DirectOperatorProfile` 且支持显式开启高危拦截与审计。 |
| **ADR-009** | **连接池所有权模型** | **双模式零裸指针所有权**（Rust Scoped Borrow + Generational SlotMap）：单次请求全部经作用域闭包 `WithLease(ctx, plan, func(ctx, BorrowedSession))`；跨请求长会话（MCP 持久 PTY、Tunnel、HTTP 分阶段 Transfer、ControlMaster）由池内 Actor 托管，对外仅暴露不可伪造世代句柄 `Handle(id, gen)`。 |
| **ADR-010** | **事件流与背压模型** | **作用域化双层事件流**：每次用例调用拥有独立隔离的 `OperationStream`（随调用结束确定性关闭，单主机慢渲染不阻塞并发主机，支持纯函数 `Fold` 归约）；审计走同步强一致 `AuditSink`；池与诊断走有界非阻塞 `SystemBus`。 |
| **ADR-011** | **自建编译器护栏策略** | **包级安全原语白名单 + 白名单外 100% 禁止行内 `//nolint`**（裸 OS/syscall 仅限 `core/osfs`，裸 `go` 仅限 `foundation/conc`，`context.WithValue` 仅限 `foundation/trace`，`os.Getenv`/`exec.Command` 仅限 `sys`）；一切特权操作必须封装为安全原语并过 TCK。 |
| **ADR-012** | **实施推进节奏** | 本阶段完成定稿 RFC 落地与审阅，随后按 Phase 0 → Phase 5 逐阶段干净重建，绝不在新旧代码间搭建补丁或兼容桥。 |

---

## 1. 现状架构诊断摘要（为什么必须彻底重构）

在基线 `b15df20` 上，仓库共有生产代码 **157,496 LOC**、测试代码 **296,952 LOC**。即便经历了 P0–P7 与 W0–W19 共 20 轮独立对抗审计（见 [invariants.md](./governance/invariants.md)），同类变体缺陷仍持续出现，根本症结在于 8 个无法靠打补丁根治的架构级结构病灶：

| 结构性病灶 | 实测量化与源码证据 | 必然导致的缺陷模式 |
| :--- | :--- | :--- |
| **1. 包级物理隔离失效** | `core/ssh` 单包 **47,157 LOC（107 文件）**、导出 **122 类型 / 704 函数**、**136 处裸 `go` / 72 把锁 / 280 channel / 63 处 `reflect`**；`cmd` 直接 import 26 个内部包；`pkg/config` 单包 18,966 LOC import 14 个包。 | 内部私有状态全包裸奔；外部调用方绕过高阶流程直插底层实现。 |
| **2. 可变贫血结构体与假和类型** | `core/ssh/types_api.go:ClientConfig`（34 字段含明文）与 `ConnectionConfig`（31 字段）镜像并存；`pkg/playbook/types.go:Step`（5 互斥可空字段）、`core/mcp/runtime/tool_tunnel.go:TunnelPolyInput`（11 字段大杂烩）、`cmd/ssh.go:SshOptions`（72 字段且被 `ExecOptions`/`ScpOptions` 结构体嵌入）。 | 非法状态在编译期可随意构造；不得不靠 639 行语法测试 `p7_clientconfig_guard_test.go` 与运行时反射 `panic`（`hop_digest.go:73`）补救。 |
| **3. 入口层承载编排导致多路径漂移** | `cmd/ssh.go`（3,652 行）、`cmd/sftpshell/shell.go`（3,172 行）、`cmd/scp.go`（2,232 行）、`cmd/exec.go`（1,685 行）、`pkg/adapter/policy_solver.go`（2,144 行）、`pkg/config/target.go`（2,875 行）；MCP 同时存在 `core/mcp/sshexec` 与 `internal/mcphost/host.go` 两套后端包装。 | 修复 `cmd/ssh.go` 规范化后，`cmd/exec.go`/`cmd/scp.go` 立刻漂移（如 `L3-20-L1`）。 |
| **4. 隐性约定、鸭子嗅探与 `ctx` 偷渡** | `core/ssh/connector.go:157-162` 隐式嗅探 `SecretResolver`/`CredentialRecorder`；`internal/mcphost/host.go:45,78,214,224` 匿名接口断言；`core/mcp/guardrail/context.go:21-48` 用 `context.WithValue` 偷渡 `Policy` 与无类型 `any` 信封；`cmd/utils/credential_runtime.go:12` 安装全局单例；`pkg/logger/log.go:31` 在 `init()` 中初始化全局可变状态。 | 函数签名隐藏关键前置条件，组合方式微调即悄无声息降级或失守。 |
| **5. 连接池分裂与 6 锁层级死锁风险** | `core/ssh/connector.go:24-76` 同时混杂 `c.pool`、`c.plans`（每计划新建嵌套子 `*Connector`）与 `c.masters`；`connPool.mu -> Connector.kaMu -> PooledClient.kaMu` + `lifecycleMu`/`probeMu`/`evictMu` 靠注释维持锁序；`PlanConnection` 暴露裸 `*Client` 指针；`pkg/config/repository.go:191-212` 用 1ms `Ticker` 轮询 `TryLock`。 | AB-BA 死锁、陈旧代拨号毒化、租约泄露与 goroutine 泄漏反复出现。 |
| **6. 观测与审计机制割裂** | 6 套互不兼容机制并行（`DiagnosticObserver`、`ProgressCallback`、`playbook.EventListener`、`AuditSink`、`tui` 内部消息、`exec` 自定义流），审计终态靠人工散点补写。 | 孤儿 `"authorized"` 审计记录（W19）、UI 阻塞传输、状态不可回放测试。 |
| **7. 安全逃生口与语法级脆弱检查** | `guardrail.go:90` 遇 `g == nil` 静默放行；`FileSession.Do(*pkgsftp.Client)` 暴露底层 SFTP 指针；`p7_security_predicate_analyzer_test.go` 依赖函数名前缀正则；生产代码残留 43 处 `//nolint:forbidigo` 与 19 处 `//nolint:gocyclo`。 | 安全边界随时可被一处 `//nolint` 或新命名绕过。 |
| **8. 持久化迁移细节侵入运行时域** | `pkg/config` 中 7 个 `migration*.go`、Schema v1/v2 分支、OpenSSH 解析、文件锁、凭据事务与目标解析纠缠在同一包中。 | 任一配置规则调整都引发全仓级联回归。 |

---

## 2. 三模块六边形架构与物理边界

### 2.1 Go Multi-Module 工作区拓扑

仓库采用标准 Go Multi-Module Workspace（根 `go.work` 仅用于本地协同开发；CI 同时执行各模块独立 `GOWORK=off` 构建测试，确保发布态零隐式耦合）：

```text
xops-cli/
├── go.work                                 # 本地多模块协同 (use ., ./core, ./tools/xopsvet)
├── go.mod                                  # 模块 1: github.com/wentf9/xops-cli (CLI 宿主应用，仅依赖 core 公开契约)
├── cmd/xops/                               # 【唯一组合根】main.go + wire.go（零 init、零全局单例、确定性逆序关闭）
├── internal/
│   ├── host/                               # 【CLI 出站基础设施适配器】实现 core/ports，仅依赖 core/{domain,ports,osfs}
│   │   ├── store/                          # YAML vNext 原子 CAS 存储 + 全图校验写入边界 + WAL Journal
│   │   ├── openssh/                        # ~/.ssh/config 只读解析器 + 虚拟节点源 + ControlPersist 守护规格
│   │   ├── vault/                          # 离线 AEAD 加密库(Argon2id + XChaCha20-Poly1305/dirfd) + OS Keychain + Helper
│   │   ├── sys/                            # 跨平台 PTY/ConPTY + Windows JobObject ConsoleRelay + ProcDialer + SSHFP DNS
│   │   └── audit/                          # Fail-Closed 原子 JSONL 审计 Sink
│   └── entry/                              # 【CLI 入站驱动适配器】零业务逻辑，严禁 import internal/host/*
│       ├── cli/                            # 极薄 Cobra 命令壳（Flags -> Typed Request -> core/engine -> Stream Renderer）
│       ├── tui/                            # Bubble Tea 工作台（ViewModel + OperationStream/SystemBus -> tea.Msg 投影）
│       ├── sftpshell/                      # 交互式 SFTP 行编辑器（REPL 解析 -> TransferService/SessionService）
│       ├── mcpcmd/                         # MCP stdio / Streamable HTTP 宿主装配与监听入口
│       └── muxdaemon/                      # ControlPersist 后台守护进程入口
│
├── core/                                   # 模块 2: github.com/wentf9/xops-cli/core（独立可复用的无宿主六边形核心）
│   ├── go.mod                              # 严禁依赖 CLI 模块、Cobra、BubbleTea 或个人宿主路径
│   ├── domain/                             # 【公开契约 1：纯函数数学领域核】零 I/O、零 context、零 sync、零 reflect
│   │   ├── algebraic/                      # Option[T], Result[T], NonEmpty[T], FirstWins[T]
│   │   ├── secret/                         # SecretBox（作用域 Use + 自动零化，零序列化/打印）
│   │   ├── netaddr/                        # Endpoint, HostPort, CanonicalHost（零值无效）
│   │   ├── pathalg/                        # RemotePath, RemoteName, LocalRootedDest, SymlinkPolicy, ProtectedPathMatcher
│   │   ├── option/                         # 四层 OpenSSH 选项幺半群: OptionLayer, PathList, AlgoPolicy, ProxyRoute, ControlPolicy, EnvFilter
│   │   ├── security/                       # Verdict(格), RiskLevel(格), Decision(格), Capability(幻影类型), Authorized[C], ApprovalEnvelope
│   │   ├── execution/                      # LaunchDialect, Interpreter, LoginMode, CommandPlan, ExecutionOutcome(ADT)
│   │   ├── inventory/                      # Host, Identity, Node, AuthMethod(ADT), NodeOrigin(ADT), ProxyJump DAG 校验器
│   │   ├── plan/                           # HopSpec, SealedConnectionPlan, Merkle HopDigest（纯确定性编码，零 reflect）
│   │   ├── playbook/                       # Playbook AST, StepAction(ADT: Shell|Script|Copy|Template|Ensure)
│   │   └── fsm/                            # 纯 Mealy 状态机: VaultSagaFSM, ApprovalFSM, EnsureFSM, TransferFSM, PendingEnrollFSM
│   ├── ports/                              # 【公开契约 2：六边形出站端口接口】仅依赖 core/domain
│   │   ├── store.go                        # InventoryStore, JournalStore, DurabilityOutcome
│   │   ├── vault.go                        # SecretVault, KeySignerPort, HostTrustPort
│   │   ├── transport.go                    # DialerPort, MuxSocketPort, RemoteFSPort
│   │   ├── system.go                       # ProcessPort, TerminalPort, Clock, Entropy, AuditSink, InteractionPort
│   │   └── tck/                            # 全部出站端口的通用契约测试套件 (Technology Compatibility Kit)
│   ├── events/                             # 【公开契约 3：类型化双层事件流】Sealed Event ADT + OperationStream + SystemBus
│   ├── osfs/                               # 【公开契约 4：句柄安全 OS 原语】唯一允许裸调 OS 文件/锁/ACL/SocketSlot 的安全包
│   ├── engine/                             # 【公开契约 5：极简装配与用例门面】Engine, UseCases 接口, PolicyProfile, MCPRuntime, SimHarness
│   └── internal/                           # 【物理封锁的核心内部实现】外部宿主与 CLI 模块均无法 import！
│       ├── foundation/
│       │   ├── conc/                       # 结构化并发 Nursery + Single-Owner Actor 原语（全仓唯一裸 go 白名单）
│       │   └── trace/                      # 仅携带只读 TraceID/OpID（全仓唯一 context.WithValue 白名单）
│       ├── pool/                           # Single-Owner Actor Merkle 连接池 + Scoped WithLease + Generational SlotMap
│       ├── gate/                           # CapabilityGate 实现（Authorized[C] 全仓唯一签发点 + 审计 Bracket 闭环）
│       ├── usecase/                        # 6 大权威用例服务实现: inventory, credential, session, transfer, automation, observability
│       ├── mcpruntime/                     # MCP 协议层（stdio + Streamable HTTP 准入 + 强类型工具分发 + 10GiB 流式恢复）
│       ├── sshnet/                         # 拆分子包实现纯协议适配器: dial, hostkey, mux(PROTOCOL.mux v4), sftp, forward, priv, probe
│       └── sim/                            # 确定性仿真适配器（SimClock, SeededRand, FaultInjecting Transport/FS/Vault/Store）
│
└── tools/xopsvet/                          # 模块 3: github.com/wentf9/xops-cli/tools/xopsvet（自建编译器护栏）
    ├── go.mod                              # 独立依赖 golang.org/x/tools，零污染核心与 CLI 依赖树
    ├── cmd/xopsvet/main.go                 # multichecker 入口（支持 go vet -vettool=xopsvet ./...）
    └── analyzers/                          # 8 大分析器: archbound, sumexhaust, linearlease, failclosed, secrettaint, osboundary, noimplicit, digestcover
```

### 2.2 全景架构数据流与控制流

```mermaid
flowchart TD
    subgraph CLI_Mod["CLI 宿主模块 (github.com/wentf9/xops-cli)"]
        ROOT["cmd/xops 组合根<br/>(零全局单例/显式生命周期)"]
        subgraph Entries["入站驱动器 internal/entry/* (零业务/零 infra 导入)"]
            E_CLI["entry/cli"]
            E_TUI["entry/tui"]
            E_SFTP["entry/sftpshell"]
            E_MCP["entry/mcpcmd"]
            E_MUX["entry/muxdaemon"]
        end
        subgraph HostInfra["本地宿主适配器 internal/host/*"]
            H_STORE["host/store (YAML vNext + WAL)"]
            H_OPENSSH["host/openssh (~/.ssh/config)"]
            H_VAULT["host/vault (AEAD Vault/Keychain/Helper)"]
            H_SYS["host/sys (PTY/ConPTY/Relay/DNS)"]
            H_AUDIT["host/audit (Fail-Closed JSONL)"]
        end
    end

    subgraph Core_Mod["独立核心模块 (github.com/wentf9/xops-cli/core)"]
        subgraph CorePub["仅 5 个公开契约包"]
            C_ENG["core/engine (用例与 MCP 门面)"]
            C_DOM["core/domain (纯函数数学领域核)"]
            C_EVT["core/events (作用域事件流契约)"]
            C_PRT["core/ports + tck (出站端口契约)"]
            C_OSFS["core/osfs (句柄安全原语)"]
        end
        subgraph CoreInt["物理封锁 core/internal/* (外部绝对不可见)"]
            I_UC["usecase/* (6 大统一用例服务)"]
            I_GATE["gate (CapabilityGate 唯一签发 Authorized[C])"]
            I_POOL["pool (Actor Merkle 连接池 + WithLease + SlotMap)"]
            I_MCP["mcpruntime (stdio + Streamable HTTP)"]
            I_SSH["sshnet/* (SSH/SFTP/Mux/Forward/Priv/Probe)"]
            I_CONC["foundation/conc (Nursery + Actor)"]
        end
    end

    ROOT --> Entries
    ROOT --> HostInfra
    ROOT --> C_ENG
    Entries --> C_ENG
    Entries --> C_DOM
    Entries -.订阅投影.-> C_EVT
    HostInfra -.实现契约.-> C_PRT
    HostInfra --> C_OSFS
    C_ENG --> I_UC
    C_ENG --> I_MCP
    I_MCP --> I_UC
    I_UC --> I_GATE
    I_UC --> I_POOL
    I_UC --> C_EVT
    I_GATE --> C_DOM
    I_POOL --> I_SSH
    I_POOL --> I_CONC
    I_SSH --> C_OSFS
    I_SSH --> C_PRT
```

### 2.3 强制依赖矩阵（Go 模块系统 + `xopsvet/archbound` 双重锁死）

| 源码位置 | 允许导入的内部层 | 编译器/护栏强制禁止 |
| :--- | :--- | :--- |
| `core/domain/**` | 仅同层下级 `core/domain/**` 与纯 stdlib（`crypto/sha256`, `slices`, `strings`, `unicode`, `encoding/binary`, `net/netip`） | **`context`, `os`, `net`, `os/exec`, `syscall`, `sync`, `reflect`, `time.Now`, `math/rand`, `core/ports`, `core/events`, `core/osfs`, `core/internal`** |
| `core/ports/**` | `core/domain/**` | `core/internal/**`, `core/osfs`, `golang.org/x/crypto/ssh`, `github.com/pkg/sftp`, CLI 模块 |
| `core/events` | `core/domain/**` | `core/internal/**`, `core/ports`, `core/osfs`, `os`, `net` |
| `core/osfs` | `core/domain/{pathalg,security}` | `core/internal/**`, `core/ports`, `core/events`, `net`, `os/exec` |
| `core/internal/pool` | `core/domain/**`, `core/ports`, `core/events`, `core/internal/foundation/**`, `core/internal/sshnet/**` | `core/internal/usecase`, `core/internal/gate`, `core/internal/mcpruntime` |
| `core/internal/gate` | `core/domain/**`, `core/ports`, `core/events`, `core/internal/foundation/**` | `core/internal/pool`, `core/internal/sshnet`, `core/internal/mcpruntime` |
| `core/internal/usecase/**` | `core/domain/**`, `core/ports`, `core/events`, `core/internal/{foundation,pool,gate}` | `core/internal/sshnet`（用例严禁绕过连接池直连协议层！）、`core/internal/mcpruntime` |
| `internal/host/**`（CLI） | `core/{domain,ports,osfs}` | `core/engine`, `core/internal/**`, `internal/entry/**` |
| `internal/entry/**`（CLI） | `core/{domain,events,engine}` | **`internal/host/**`**, **`core/osfs`**（入口层零裸 IO！）, `core/internal/**` |
| `cmd/xops` | 仅限依赖组装与生命周期管理 | 严禁编写业务逻辑、协议解析或并发协调 |

---

## 3. 函数式代数建模与 Rust 类型/所有权系统映射

### 3.1 封闭代数数据类型（Sealed Sum Types）

凡存在多种业务态的模型，一律用 **Sealed Sum Type（含未导出标记方法 `sealedXxx()` 的接口）** 建模，彻底消灭「布尔标志 + 互斥可空字段袋」。`xopsvet/sumexhaust` 在编译期对全部 `type switch` 实施穷尽性检查。

```go
// core/domain/inventory/auth.go
type AuthMethod interface {
    sealedAuthMethod()
    Kind() AuthKind
}

type AuthPassword struct { ref SecretRef }
type AuthPrivateKey struct {
    keys        algebraic.NonEmpty[KeyPathSpec]
    passphrase  algebraic.Option[KeyPassphraseBinding] // 绑定 (SecretRef, Fingerprint)，类型上杜绝无指纹口令！
    certs       []CertPathSpec
}
type AuthAgent struct { socket algebraic.Option[AgentSpec] }
type AuthKeyboardInteractive struct { rules algebraic.NonEmpty[ChallengeRule] }
type AuthComposite struct { methods algebraic.NonEmpty[AuthMethod] } // 取代脆弱的 "auto"/hybrid 字符串
```

```go
// core/domain/execution/outcome.go
type ExecutionOutcome interface {
    sealedExecutionOutcome()
    CanRetry() bool // 仅 OutcomeNotStarted 返回 true；OutcomeUnknown 永远为 false！
}

type OutcomeNotStarted struct { phase StartPhase; cause error }
type OutcomeCompleted  struct { exit ExitStatus; truncated bool } // ExitStatus 本身是 Sum Type: ExitCode(uint32) | ExitSignal(string)
type OutcomeUnknown    struct { phase ExecPhase; cause error }    // 无法读取 ExitCode，类型层杜绝误判成功与盲目重试
```

全仓强制采用 Sealed Sum Type 的核心域类型清单：
- `inventory.AuthMethod`、`inventory.ChallengeRule`（`RuleTOTP | RuleSecretRef | RuleCommand | RuleLoginPassword`）、`inventory.NodeOrigin`（`OriginManaged | OriginOpenSSHVirtual | OriginOpenSSHDerived | OriginAdHoc`）
- `option.ProxyRoute`（`ProxyUnset | ProxyDisabled | ProxyJumpChain | ProxyCommandSpec`）
- `execution.ExecutionOutcome`、`execution.ExitStatus`
- `security.GuardrailDecision`（`DecisionDeny | DecisionNeedApproval | DecisionAllow`）
- `playbook.StepAction`（`StepShell | StepScript | StepCopy | StepTemplate | StepEnsure`）
- `fsm.TransferState`、`fsm.VaultSagaState`、`events.Event`

### 3.2 代数结构（Monoid & Bounded Lattice）

#### OpenSSH 四层选项幺半群 `(OptionLayer, ⊕, Unset)`

四层优先级 `CLI (T1) > Node (T2) > Global (T3) > OpenSSH (T4)` 的合并定义为不可变结构体 `OptionLayer` 的二元结合运算 `Merge`：

- **`FirstWins[T]`**：左优先幺半群，用于标量选项（`ConnectTimeout`、`BatchMode`、`StrictHostKeyChecking`、`ForwardAgent` 等）。
- **`PathList`**：三态（`Unset | Disabled | Set(NonEmpty)`）带右吸收元幺半群，`Disabled`（`none`）阻断一切低层叠加。
- **`AlgoPolicy`**：算法列表自同态复合幺半群 $\text{End}(\text{AlgoList})$，解析期拒绝裸修饰符，跨层合并即函数复合。
- **`ProxyRoute`**：双槽遮蔽幺半群，严格编码 `ProxyJump` 与 `ProxyCommand` 跨层互斥遮蔽与 `none` 吸收语义。
- **`ControlPolicy`**：三态组合幺半群（`ControlMaster` / `ControlPath` / `ControlPersist`），支持字面量已展开路径标记不可降级。
- **`EnvFilter`**：正负模式复合幺半群，支持 `SendEnv -PATTERN` 精确差集。

**单一权威纯函数入口**：
```go
// core/domain/option/solver.go
// 拨号、-f 预检、-O 控制面、ControlPersist 守护、exec、scp、play、mcp 全平面共用唯一纯函数
func ResolveEffectivePolicy(
    origin   inventory.NodeOrigin,
    endpoint netaddr.Endpoint,
    tier1CLI OptionLayer,
    tier2Node OptionLayer,
    tier3Global OptionLayer,
    tier4OpenSSH OptionLayer, // 仅当 origin 与 endpoint 作用域允许时才纳入非虚拟选项过滤
) (EffectivePolicy, error)
```
因 `⊕` 严格满足结合律与单位元律（由属性测试与 Fuzz 证明），任何阶段预折叠与动态覆盖结果数学恒等，彻底根除跨平面漂移。

#### 安全策略有界格（Bounded Lattice）

- **`security.Verdict`**：$(\{\text{Deny}(0), \text{Allow}(1)\}, \sqcap=\text{And}, \bot=\text{Deny})$，零值即拒绝；`Decide(fn func() (Verdict, error))` 折叠任何非 nil 错误为 `Deny`。
- **`security.RiskLevel`**：$(\{\text{Safe} < \text{Moderate} < \text{Dangerous} < \text{Blocked}\}, \sqcup=\max)$，零值映射至 `Dangerous` 或拒绝态（最严默认）。
- **`security.Decision`**：$(\{\text{Allow} < \text{NeedApproval} < \text{Deny}\}, \sqcup=\max)$，零值为 `Deny`。多条 `NodeOverrides`、多路径、祖先目录及软链解析前后路径的聚合统一为 `Fold(Allow, decisions, Join)`——满足交换律、结合律、幂等律，**数学上彻底消除 Go `map` 随机迭代序对安全判定的影响**。

### 3.3 类型状态机与不可伪造能力证明（Typestate & Object-Capabilities）

```go
// core/domain/security/capability.go
type Capability interface { sealedCapability() }

type CapInspect  struct{ sealedCapability } // 只读探测 / 路径规范化
type CapExecute  struct{ sealedCapability } // 远程命令 / PTY / GUI
type CapFileRead struct{ sealedCapability } // SFTP 读 / stat
type CapFileMut  struct{ sealedCapability } // SFTP 写 / patch / rm
type CapTransfer struct{ sealedCapability } // 批量/流式上传下载
type CapTunnel   struct{ sealedCapability } // 端口转发 (-L/-R/-D/TUN)
type CapMutate   struct{ sealedCapability } // 资产与凭据持久化变更

// Authorized[C] 拥有私有 witness，全仓仅由 core/internal/gate 通过内部凭证工厂签发！
// 外部代码无法以字面量构造、无法将 CapInspect 强转为 CapExecute、无法绕过门控调用用例。
type Authorized[C Capability] struct {
    witness  sealedWitness
    opID     OperationID
    binding  OperationBinding // 绑定 DomainID + Scope + Tool/Cmd + PlanDigest + CanonicalScope
    profile  PolicyProfileKind
    closed   *atomic.Bool
}
```

**端到端编译期流水线**：
`RawInput -> Parse(TypedValue) -> ResolveRoute(NodeOrigin, Endpoint) -> plan.Seal(SealedConnectionPlan) -> gate.WithAuthorized[Cap](...) -> UseCase(ctx, auth, sealedPlan, opStream)`。任何一步缺失均直接编译报错。

### 3.4 Rust 式所有权、双模式连接借用与机密零化

1. **短生命周期作用域借用（Scoped Borrow Closure）**
   ```go
   // core/internal/pool/pool.go
   // BorrowedSession 带有 //xops:borrowed 标记且故意不提供 Close() 方法
   func (p *Pool) WithLease(
       ctx  context.Context,
       plan plan.SealedConnectionPlan,
       fn   func(ctx context.Context, sess BorrowedSession) error,
   ) error
   ```
   `WithLease` 退出时（无论正常返回、错误、取消还是 panic）自动向 Actor 归还租约；`xopsvet/linearlease` 静态禁止 `sess` 逃逸出闭包 `fn`。

2. **跨请求长会话世代句柄（Generational SlotMap Arena）**
   针对 MCP 持久 PTY、Tunnel、MCP HTTP 分阶段大文件传输（`TransferStart -> Streaming -> Commit`）与交互式 SFTP Shell，底层传输与监督协程全部由池内 Actor 托管，对外仅发放不可伪造的世代值句柄：
   ```go
   // core/domain/plan/handle.go
   type ManagedHandle[K HandleKind] struct {
       id      uint64
       gen     uint64           // 世代号：退役/回收后递增，陈旧句柄 100% 失败关闭
       binding security.BindingHash
   }
   ```
   彻底杜绝任何 `*ssh.Client` / `*pkgsftp.Client` 裸指针外泄！

3. **机密盒与内存零化（`core/domain/secret.SecretBox`）**
   ```go
   // SecretBox 无任何导出字段、禁止 String/MarshalJSON/MarshalYAML，并标记 //xops:mustclose
   func NewSecretBox(raw []byte) *SecretBox          // 深拷贝后立刻 clear(raw)
   func (b *SecretBox) Use(fn func(plain []byte) error) error // 借用期间只读，禁止逃逸
   func (b *SecretBox) Wipe()                        // clear(b.buf) + b.wiped.Store(true)
   ```
   `xopsvet/secrettaint` 通过 SSA 污点分析禁止 `SecretBox` 与 `plain` 流入任何 `Event`、`AuditRecord`、`error`、`fmt.*`、`slog.*`、`Plan` 或 `Digest`。

4. **结构化并发与单所有权 Actor（`core/internal/foundation/conc`）**
   - `conc.Nursery`：所有后台工作协程（拨号、KeepAlive、端口转发、批量 Worker、90ms 拆断）必须由 `Nursery.Go(fn)` 派生，作用域退出前强制 `Cancel + Wait` 回收，零孤儿协程。
   - `conc.Actor[Msg]`：有界邮箱 + 单所有权状态循环，以 CSP 通道替代多层嵌套 `sync.Mutex`。

### 3.5 纯函数 Mealy 状态机核心（`core/domain/fsm`）

将 5 大高风险多步状态机全部剥离副作用，写成纯函数 `Transition(state S, input I) (next S, effects []Effect, events []Event)`：

1. **`VaultSagaFSM`**：`Init -> IntentJournaled -> SecretWritten -> ReadBackVerified -> ConfigCASCommitted -> OldRefGCed | UncertainDurability(Applied&&!Durable) | Compensated`。确保 Vault 先写并常量时间回读后才提交配置，`UncertainDurability` 状态禁止重试与删除任一凭据。
2. **`ApprovalFSM`**：`LexicalPreflight -> InspectCanonical -> ScopeEscalationCheck -> ChallengeIssued(EnvelopeHash) -> ResponseVerified -> PermitMinted | Denied`。显式编码全部升级条件（风险升格、策略收紧、非保护转保护、保护 A → 保护 B 软链重定向），Round-2 探针失败立刻作废令牌杜绝错误预言机。
3. **`TransferFSM`**：管理 MCP HTTP 10 GiB 断点流式传输生命周期（`Planned -> Streaming(Handle) -> CommitReserved -> Committed | Aborted | RecoveryPending`）与重启清理。
4. **`EnsureFSM`**：Playbook `ensure` 幂等收敛状态机（`Check -> Completed(0):OK | Completed(nonzero):Action -> Recheck | Unknown:HaltNoRetry`）。
5. **`PendingEnrollFSM`**：首连「先验证后入库」作用域租约状态机（`Staged -> DialVerified -> Probed -> Confirmed | AutoDiscarded`）。

---

## 4. 核心内部三支柱详规

### 4.1 支柱一：统一用例服务层（`core/internal/usecase/*` 经 `core/engine` 暴露）

6 大权威用例服务是全系统业务逻辑的**唯一实现**，CLI / TUI / SFTPShell / MCP / MuxDaemon 均退化为薄驱动器：

| 用例服务 | 核心方法族 | 能力要求 |
| :--- | :--- | :--- |
| **`InventoryService`** | `ResolveTarget`, `ListNodes`, `UpsertHost/Identity/Node(CAS)`, `DeleteAsset(5-ref GC)`, `ImportOpenSSH`, `Doctor(diagnose/fix)`, `WithPendingEnrollment` | `CapInspect` / `CapMutate` |
| **`CredentialService`** | `VaultStatus/Init/Unlock/Lock/Doctor`, `RotateSecret(VaultSaga)`, `DeleteUnusedAssets`, `ResolveSecretBox` | `CapInspect` / `CapMutate` |
| **`SessionService`** | `RunCommand(CommandPlan)`, `RunInteractivePTY`, `Escalate(sudo/su)`, `ProbeShell`, `OpenPersistentPTY(Handle)`, `Write/Poll/ClosePTY`, `StartForward/StopForward(Handle)`, `ControlMux(-O/Persist)` | `CapInspect` / `CapExecute` / `CapTunnel` |
| **`TransferService`** | `BatchCopy(SCP upload/download/resume)`, `SFTPWorkspaceOp(ls/cd/get/put/rm/mkdir)`, `RemoteFileOp(read/write/patch/stat)`, `StartHTTPTransfer / StreamChunk / CommitTransfer / CancelTransfer / RecoverJournals` | `CapInspect` / `CapFileRead` / `CapFileMut` / `CapTransfer` |
| **`AutomationService`** | `RunBatchExec(hosts, plan, concurrency, onError)`, `DryRunPlaybook`, `RunPlaybook(immutable snapshot, EnsureFSM)` | `CapInspect` / `CapExecute` / `CapTransfer` |
| **`ObservabilityService`** | `StreamMetrics(TUI monitor)`, `StreamLogs(remote/docker)`, `RunGUIAction(X11/Wayland + POSIX Bourne 强校验)` | `CapInspect` / `CapExecute` |

**`CapabilityGate` 审计闭环保证（零孤儿审计）**：
```go
// core/internal/gate/gate.go
func (g *Gate) WithAuthorized[C security.Capability](
    ctx   context.Context,
    req   GateRequest[C],
    run   func(ctx context.Context, auth security.Authorized[C]) error,
) error
```
流程固定不可跳过：`评估策略格 -> 若 NeedApproval 走 ApprovalFSM 挑战 -> 同步写入 Audit(Authorized)（失败则直接拒绝执行）-> 签发 Authorized[C] -> 执行 run -> defer 无条件写入终态 Audit(Executed|Error)（若后置审计失败返回不可重试的 AuditPostWriteError）`。

### 4.2 支柱二：Single-Owner Actor Merkle 连接池（`core/internal/pool`）

彻底合并旧 `Connector.pool` + `Connector.plans` + `Connector.masters` 为单一引擎：

- **Merkle 跳链寻址（零反射）**：
  $$\text{HopDigest}_0 = 0^{256}, \quad \text{HopDigest}_i = \text{SHA256}\Big(\text{"xops.hop.v2"} \;\|\; \text{HopDigest}_{i-1} \;\|\; \text{Canonical}(\text{HopSpec}_i) \;\|\; \text{TrustVer}_i \;\|\; \text{AuthVer}_i \;\|\; \text{Scope}\Big)$$
  每个结构体实现确定的 `WriteCanonical(w *CanonicalWriter)`，由 `xopsvet/digestcover` 在编译期确保无任何字段遗漏。
- **单所有权 Actor 状态机**：全部活跃跳表、在途拨号合并（取代 `singleflight` 外部锁耦合）、父子 DAG 边、世代 `Epoch`、借用计数、托管长会话 SlotMap、绑定 `MuxMaster` 生命周期均由唯一 Actor 循环顺序处理——**全池 0 嵌套锁、0 AB-BA 死锁**。
- **父代世代 CAS 与级联拆断**：子跳拨号携带 `parentEpoch`；拨号完成回传 Actor 时若父跳已退役或 `Epoch` 不匹配，立即销毁孤立传输并拒绝入池。跳板失活/退役时，Actor 原子递增 `Epoch` 并级联标记全部后代，交由 `Nursery` 工人执行有界 `90ms` 拆断（超时则中止根连接）。
- **外部 `ControlPath` 复用统一抽象**：外部 OpenSSH `ControlMaster` 套接字与进程内直连/多跳共享同一 `Transport` 端口；`MuxMaster` 套接字由 `core/osfs.SocketSlot` 在单一目录锁内以固定顺序（`加目录锁 -> SameFile -> unlink -> close listener -> 释放目录锁`）管理。

### 4.3 支柱三：作用域化双层事件流（`core/events`）

- **层 1：强一致审计通道（`AuditSink`）**：同步阻塞、Fail-Closed，仅承载安全与持久化关键事件（`OperationAuthorized`、`ApprovalRequested/Resolved`、`OperationFinalized`、`VaultSagaTransition`、`ConfigCommitted`）。
- **层 2A：单次调用作用域流（`OperationStream`）**：每次用例调用显式绑定独立 `OperationSink`，随用例返回确定性关闭 EOF，按事件种类强制背压策略：
  - `OutputChunk(Stdout|Stderr)` / `LogLine`：`BlockWithContext`（完整性优先，遵守 `ctx` 取消，慢单机仅反压自身通道）；
  - `TransferProgress` / `MetricSample`：`CoalesceLatest`（满队列覆盖旧帧，慢 TUI/进度条永不阻塞传输）；
  - `StepTransition` / `TargetResolved` / `CommandFinished`：`BlockWithContext`（供纯函数 `FoldPlaybookReport` 精确归约）。
- **层 2B：运行时系统总线（`SystemBus`）**：有界非阻塞 `DropAndCount`，广播连接池生命周期事件（`DialStarted`、`HostKeyVerified`、`HopConnected`、`HopEvicted`、`KeepAliveFailed`）与协议诊断事件（`SSHNegotiated`、`SFTPPacketTrace`、`PrivilegePromptMatched`），无订阅者时零分配零开销。

---

## 5. 零兼容全新对外契约设计

### 5.1 配置文件 YAML vNext（人类可读 + 强判别式）

彻底移除 `schema_version: 1`、明文密码字段、字符串 `auth_type` 猜测与平铺可空字段，Schema 精确映射领域 Sum Type：

```yaml
version: 2
vault:
  default_store: local-offline
  remember_prompted: ask # always | ask | never
  stores:
    local-offline:
      kind: offline_aead # offline_aead | os_keychain | external_helper | none
      path: ~/.xops/vault
policy:
  cli_default: direct_operator # direct_operator | strict
  mcp_default: strict_agent
  guardrail:
    approval_threshold: moderate # safe | moderate | dangerous
    no_elicit_fallback: deny     # deny | downgrade
    audit_log: ~/.xops/audit.jsonl
    protected_paths: ["/etc/**", "/root/**", "C:/Windows/**"]
    node_overrides:
      prod-db-01:
        max_auto_risk: safe
inventory:
  hosts:
    web-01-host:
      address: 192.0.2.10
      port: 22
  identities:
    deploy-id:
      user: deploy
      auth:
        kind: private_key # password | private_key | agent | keyboard_interactive | composite
        key_paths: ["~/.ssh/id_ed25519"]
        passphrase_ref: { store: local-offline, item: "a1b2c3..." }
        key_fingerprint: "SHA256:..."
  nodes:
    web-01:
      host: web-01-host
      identity: deploy-id
      aliases: ["w1"]
      tags: ["web", "prod"]
      proxy:
        kind: jump # unset | disabled | jump | command
        hops: ["bastion-01"]
      execution:
        launch_dialect: posix
        interpreter: sh
        login: disabled
```

### 5.2 离线凭据库 Vault vNext & WAL Journal

- **加密原语**：Argon2id（通过独立子进程内存隔离 KDF Helper）+ XChaCha20-Poly1305 AEAD + 唯一随机 Nonce + AAD 绑定 `(StoreID, ItemID, Version, KeyEpoch)`。
- **文件系统安全**：全部经 `core/osfs` dirfd / `O_NOFOLLOW` / Owner-Only DACL 原子落盘，零旧格式迁移包袱。
- **WAL/JSONL 状态日志**：Vault-First Saga Journal、MCP HTTP 10 GiB 传输 Journal 与 JSONL 审计统一采用带 CRC/版本号校验的句柄安全追加/原子替换格式。

### 5.3 判别式 Playbook YAML & 强类型 MCP Tool Schema

- **Playbook vNext**：每个 Step 必须声明显式 `kind: shell | script | copy | template | ensure`，消除多字段并存歧义；`execution` / `sudo` / `retry` 显式区分 `inherit` 与覆盖值。
- **MCP Tool Schema vNext**：
  - `nodes`（`list` / `inspect`）
  - `terminal_exec`（单次不可变计划执行）与 `terminal_session`（显式判别动作 `open | write | poll | close` + 世代 `session_handle`）
  - `file`（显式判别 `read | write | patch | stat`，强制两阶段 SFTP 规范化）
  - `transfer`（stdio 直传 `push | pull` 与 HTTP 分阶段 `prepare | status | cancel` 清晰分离）
  - `tunnel`（显式判别 `create | list | status | stop`，消灭 11 字段 `TunnelPolyInput`）
  - `gui`（显式 POSIX Bourne 探测绑定 + 受控桌面动作）
- **CLI 参数体系**：保持 `ssh`/`scp` 常用 OpenSSH 短参数肌肉记忆（`-p/-l/-i/-J/-L/-R/-D/-o/-O/-M/-S`），彻底移除各命令间隐式结构体嵌入与模糊位置参数猜测，统一增加 `--json` 事件流机器输出模式与 `--policy` 可选安全护栏开关。

---

## 6. 四位一体工程防御体系详规

### 6.1 第一道防线：物理隔离
- 独立 `core/go.mod` + `core/internal/` 物理封锁核心引擎实现；
- CLI 宿主 `internal/entry/` 物理不可见 `internal/host/` 与 `core/osfs`；
- 代码体量与复杂度硬红线：单包生产代码上限 **3,000 LOC**、单文件上限 **500 LOC**、圈复杂度 `gocyclo` 上限 **15**（全仓 0 豁免）。

### 6.2 第二道防线：封装不变式
- 核心值类型（`Endpoint`、`RemotePath`、`LocalRootedDest`、`SealedConnectionPlan`、`CommandPlan`、`OptionLayer`、`Authorized[C]`、`SecretBox`、`ManagedHandle`）**全字段私有 + 零值即拒绝/无效**；
- 彻底删除一切后门逃生口（零 `Do(*pkgsftp.Client)`、零 `if guardrail == nil`、零裸 `*ssh.Client` 外传）。

### 6.3 第三道防线：自建编译器护栏 `tools/xopsvet`

`tools/xopsvet` 是独立 Go 模块，基于 `golang.org/x/tools/go/analysis`、`go/types` 与 `golang.org/x/tools/go/ssa` 构建，作为 `go vet -vettool=$(which xopsvet) ./...` 的强制门禁运行于 `core/` 与 CLI 双模块：

| 分析器 | 核心实现算法（AST / Types / SSA） | 机器强制规则 | 唯一特权白名单包（白名单外 0 `//nolint`） |
| :--- | :--- | :--- | :--- |
| **`archbound`** | 读取 `pass.Pkg.Imports()` 构建精确包依赖图并与 §2.3 规则矩阵比对 | 阻断一切越层导入、阻断 `domain` 导入 IO/并发/反射包、阻断 `entry` 导入 `host`/`osfs` | 仅 `cmd/xops` 可作组合根同时装配全层 |
| **`sumexhaust`** | 基于 `go/types` 发现含 `sealed*()` 方法的接口及同包全部实现类型，核查所有 `*ast.TypeSwitchStmt` 分支集合 | 强制覆盖全部变体；安全决策类和类型同时强制含 fail-closed `default` | 无豁免 |
| **`linearlease`** | 基于 `go/ssa` 逃逸与控制流图（CFG）分析：① 追踪 `//xops:borrowed` 参数的指针/值流；② 追踪 `//xops:mustclose` 局部变量在所有支配出口前调用 `Close`/`Wipe`/`Release`；③ 扫描全部 `*ast.GoStmt` | ① 严禁借用句柄逃逸闭包（赋外层变量、存字段/容器、入子协程）；② 严禁遗漏资源释放；③ 严禁白名单外裸 `go` | 裸 `go` 仅允许 `core/internal/foundation/conc` |
| **`failclosed`** | 基于 `go/types` + `go/ssa` 检查 `domain`/`engine`/`internal/{gate,usecase,pool}` 中全部函数；同时核查 `//xops:opaque` 类型构造点与 `//xops:failclosed` 零值约束 | ① 严禁任意函数吞噬局部 `error` 返回裸 `bool`；② 严禁包外字面量构造不透明类型；③ 校验安全类型零值成员不含 permissive 布尔默认 | 无豁免（纯语法解析器须返回 `(T, bool)` 而非吞错） |
| **`secrettaint`** | 基于 `go/ssa` 过程内+跨调用图前向污点传播，污点源为 `*secret.SecretBox` 及 `Use` 回调形参 `[]byte` | 污点严禁流向 `events.Event`、`ports.AuditRecord`、`error`、`fmt.*`、`slog.*`、`json`/`yaml`、`plan.*`、`hash.Hash` | 仅 `core/domain/secret`、`internal/host/vault`、`core/internal/sshnet/dial`（限于认证线缆编码） |
| **`osboundary`** | 基于 `go/types` 精确解析被调函数归属包与符号 | 严禁白名单外调用 `os.Open`/`OpenFile`/`Create`/`ReadFile`/`WriteFile`/`Remove`/`RemoveAll`/`Rename`/`Flock`/Win32 `Get/SetNamedSecurityInfo`；严禁对 `RemotePath` 调 `filepath.*`；严禁白名单外调 `os.Getenv`/`exec.Command` | 文件/锁/ACL 仅限 `core/osfs`；进程/环境变量/TTY 仅限 `internal/host/sys` |
| **`noimplicit`** | AST + `go/types` 扫描 `init` 声明、包级 `var`、`context.WithValue`/`Value` 与类型断言 `*ast.TypeAssertExpr` | ① 全仓禁止 `func init()`；② 禁止可变包级 `var`（仅允 `errors.New` 哨兵与只读常量表）；③ 禁止白名单外 `context.WithValue`/`ctx.Value`；④ 禁止匿名接口类型断言 `x.(interface{...})` | `context.WithValue` 仅限 `core/internal/foundation/trace` |
| **`digestcover`** | 基于 `go/types` 枚举标记 `//xops:canonicalhash` 结构体及嵌套结构体的全部字段，比对其 `WriteCanonical` 方法 AST/Types 字段访问集合 | 新增或修改任意参与缓存键/信封摘要的字段，若未在 `WriteCanonical` 中显式编码（或以 `//xops:hash-exclude:<reason>` 标注），立即编译报错（零 `reflect`、零运行时 `panic`） | 无豁免 |

> **零豁免铁律**：`xopsvet` 自身包含元检查，**直接将源码中任何 `//nolint:` 注释（针对 `xopsvet`、`forbidigo`、`depguard`、`gocyclo`、`errcheck`）视为报错**——除非位于显式标注的安全原语包内部并经架构评审。

### 6.4 第四道防线：契约与确定性测试体系

1. **Port TCK 契约套件（`core/ports/tck`）**：为 `InventoryStore`、`JournalStore`、`SecretVault`、`HostTrustPort`、`DialerPort`、`RemoteFSPort`、`AuditSink`、`HandleFS` 编写实现无关的契约测试套件，同时在 `core/internal/sim` 仿真实现与真实 `core/internal/sshnet` / `internal/host/*` 上跑通。
2. **代数律与属性/Fuzz 验证**：自动化验证全部幺半群（结合律、单位元、吸收律）、全部有界格（交换律、结合律、幂等律、单调性、零值最严）、以及全部路径/端点/选项解析器的幂等律与往返一致性。
3. **确定性仿真测试（DST，`core/internal/sim`）**：
   - 通过 `SimClock` + `SeededRand` + `FaultInjector` 驱动真实 `UseCase + Gate + Actor Pool + EventStream` 执行数千种随机并发交错与故障场景（握手断连、跳板写卡死、90ms 拆断竞态、`Applied&&!Durable` 崩溃、SFTP 中途软链篡改、审批期间配置篡改、并发 `Retire` 与 `Acquire`、审计写入失败）。
   - 单条 64 位种子 100% 可复现；每轮仿真结束强制校验 5 大全局不变量：**零孤儿审计、零悬空凭据引用、零 goroutine 泄漏（`goleak`）、零未零化 `SecretBox`、零连接池残留租约**。
4. **差分预言机与三平台原生 CI**：OpenSSH 选项求解对接真实 `ssh -G` 差分测试；`PROTOCOL.mux` v4 与 MCP 协议对接独立线缆契约测试；Linux / Windows / macOS 原生 Runner 执行平台级验收（严禁将交叉编译视同原生通过）。

---

## 7. Phase 0 → Phase 5 施工蓝图与硬门禁验收

> **切换原则**：进入开发时在独立重构分支实施，每个 Phase 必须 100% 通过对应门禁后才可进入下一阶段；严禁在新旧包之间搭任何临时适配桥。

| 阶段 | 核心交付物 | 硬性验收门禁（全部通过方可推进） |
| :--- | :--- | :--- |
| **Phase 0：编译器护栏与多模块地基** | 初始化 `go.work`、`core/go.mod`、`tools/xopsvet/go.mod`、新 CI 配置；完整实现 `tools/xopsvet` 全部 8 大分析器及正反单测；实现 `core/internal/foundation/{conc,trace}` | `go test -race ./...` 在 `tools/xopsvet` 100% 覆盖 8 大分析器全部正反案例；`conc.Nursery` 与 `Actor` 通过 `-race -count=50` + `goleak` 验证 |
| **Phase 1：纯函数数学领域核（`core/domain/**`）** | 实现全部 ADT、`SecretBox`、`Endpoint`、`pathalg`、`option` 幺半群、`security` 格与 `Authorized[C]`、`execution` `CommandPlan`、`inventory` DAG、`plan` Merkle 编码、Playbook AST、5 大纯 `fsm` | `GOWORK=off` 独立构建 `core/`；`xopsvet` 0 违例（含 `archbound`/`sumexhaust`/`failclosed`/`digestcover`/`noimplicit`）；100% 代数律、属性测试与 Fuzz 全绿 |
| **Phase 2：端口契约、TCK、安全 OSFS 与核心运行时** | 定义 `core/ports` + `tck`、`core/events`、`core/osfs`（三平台句柄/ACL/`SocketSlot`）；实现 `core/internal/{pool,gate,sim}` | `core/osfs` 通过三平台原生 TCK；Actor Merkle 连接池 + `CapabilityGate` + `OperationStream` 在 `sim` 下通过 **10,000+ 种子 DST** + `-race -shuffle=on` + `goleak` 0 泄漏 |
| **Phase 3：统一用例服务与 MCP 运行时** | 实现 `core/internal/usecase/*`（6 大用例）、`core/internal/mcpruntime`（stdio + Streamable HTTP + 10GiB 传输恢复）与 `core/engine` 公开门面 | 全部用例服务与 MCP 协议工具在 `sim` 下通过端到端确定性仿真、两阶段路径/信封重放对抗测试与事件轨迹黄金断言 |
| **Phase 4：纯协议与本机宿主基础设施** | 实现 `core/internal/sshnet/*`（`dial`/`hostkey`/`mux`/`sftp`/`forward`/`priv`/`probe`）与 CLI 宿主 `internal/host/{store,openssh,vault,sys,audit}` | 全部适配器 100% 通过 `core/ports/tck`；`ssh -G` 差分测试全绿；离线 Vault 断电/并发测试与三平台原生 CI（含 Windows ConPTY/DACL/长路径与 macOS）全绿 |
| **Phase 5：极薄入口、组合根与彻底清零切换** | 实现 `internal/entry/{cli,tui,sftpshell,mcpcmd,muxdaemon}` 与 `cmd/xops`；彻底删除旧 `cmd/`、`pkg/`、旧 `core/`、`internal/mcphost` 等历史实现；按新契约同步重写中英文文档与 Agent Skill | 全仓 3 模块 `GOWORK=off` 独立构建测试全绿；`xopsvet` 0 违例；`golangci-lint` 0 issues（0 历史 nolint）；三平台原生 CI + `npm run docs:check` 全绿 |
