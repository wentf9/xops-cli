# XOps v2 AI 协作与工程宪法（AGENTS.md）

> **当前任务模式**：XOps v2 架构彻底重构（Clean-Room Rewrite）。  
> **唯一权威设计源**：[docs/development/v2-architecture-rfc.md](docs/development/v2-architecture-rfc.md)（ADR-001 – ADR-012）与 [docs/development/v2-implementation-plan.md](docs/development/v2-implementation-plan.md)（Phase 0–5，Gate G0–G5）。

---

## 0. 最高工作准则

- **零历史兼容、严禁打补丁**：严禁在新架构中引入任何 v1 兼容垫片、旧 Schema 迁移代码、旧 API facade 或新旧双轨桥接。仓库中尚未清场的旧实现（或 `git show <base-sha>:<path>`）仅可作客观领域规则参考，**禁止直接拷贝旧代码结构**。
- **显式大于隐式、类型即证明**：严禁依赖注释、命名习惯或调用方自律维持安全/并发不变量；一切核心约束必须编码进 **Go 模块边界、私有构造器、封闭和类型、能力证明令牌或自建编译器护栏 `tools/xopsvet`**。
- **事实核验铁律**：禁止凭名称猜测模块职责、编造符号、或宣称未执行的命令通过；关键引用须附 `路径:符号`（必要时附行号），无法确认时写「待验证」。
- **只读与编码边界**：调查、审查或文档任务默认只读，不修改源码/配置；启动任何编码任务前，先声明对应的实施计划任务 ID（`P?-T?`）、目标模块/包、预期门禁与验证命令，严格按 **Phase 0 → Phase 5** 顺序过闸推进（未过当前 Gate 不得开启下一阶段）。

---

## 1. 三模块物理隔离与单向依赖法则（ADR-001 – ADR-003）

仓库采用 **Go Multi-Module Workspace**（`go.work` 仅用于本地协同，所有验收与 CI 必须以 `GOWORK=off` 独立通过）：

1. **`tools/xopsvet/`**（`tools/xopsvet/go.mod`）：独立自建静态分析器模块，隔离 `golang.org/x/tools` 依赖。
2. **`core/`**（`core/go.mod`）：完全无宿主假设的六边形核心（供 `xops-cli` 与外部 `xops-mcp` 共同复用）。
   - **仅允许公开 5 个极简契约包**：`core/domain/...`、`core/ports`（含 `core/ports/tck`）、`core/events`、`core/osfs`、`core/engine`。
   - **100% 物理封锁于 `core/internal/`**：`foundation/{conc,trace}`、`pool`、`gate`、`usecase/*`、`mcpruntime`、`sshnet/*`、`sim`。外部宿主与 CLI 均不得可见。
3. **根 CLI 模块**（根 `go.mod`）：
   - `internal/host/{store,openssh,vault,sys,audit}`：本机出站基础设施适配器，实现 `core/ports`。
   - `internal/entry/{cli,tui,sftpshell,mcpcmd,muxdaemon}`：极薄入站驱动适配器，零业务逻辑。
   - `cmd/xops`：全仓唯一组合根，零 `init()`、零全局单例，退出时按 `Entry -> Engine/UseCases -> Pool -> Vault -> Store -> Audit -> Sys/Relay` 严格逆序关闭。

### 绝对禁止的依赖方向（由 Go 模块与 `xopsvet/archbound` 机器强制）

- `core/domain/**`：**100% 纯函数数学核**，严禁导入 `context`、`os`、`net`、`os/exec`、`syscall`、`sync`、`reflect`、`time.Now`、`math/rand`、`core/ports`、`core/events`、`core/osfs`、`core/internal`。
- `core/ports/**`：仅可依赖 `core/domain/**`；严禁依赖 `core/internal/**`、`core/osfs` 或具体实现库（如 `golang.org/x/crypto/ssh`、`github.com/pkg/sftp`）。
- `core/internal/usecase/**`：仅可经 `core/internal/{pool,gate}`、`core/events`、`core/ports` 工作；**严禁绕过连接池直连 `core/internal/sshnet`**。
- `internal/host/**`：仅可依赖 `core/{domain,ports,osfs}`；严禁依赖 `core/engine` 或 `internal/entry/**`。
- `internal/entry/**`：仅可依赖 `core/{domain,events,engine}`；**严禁导入 `internal/host/**` 与 `core/osfs`**。

---

## 2. 封装不变式、函数式代数与 Rust 式所有权纪律

- **Go 1.26+ 与体量硬红线**：遵守 `gofmt` 与 Go 缩写规范（ID、URL、SSH、CLI、SFTP、TCP）；**单包生产代码上限 3,000 LOC、单文件上限 500 LOC、圈复杂度 `gocyclo <= 15`**。
- **封闭代数数据类型（Sealed Sum Types）**：所有多态业务概念（`AuthMethod`、`ChallengeRule`、`NodeOrigin`、`ProxyRoute`、`ExecutionOutcome`、`ExitStatus`、`GuardrailDecision`、`StepAction`、`TransferState`、`Event`）必须定义为含私有 `sealed*()` 标记方法的封闭接口，并在全部 `type switch` 中穷尽处理（安全决策必具 fail-closed `default`）。禁止使用“布尔标志 + 可空互斥字段袋”或结构体嵌入共享状态（杜绝巨型 Option 继承）。
- **零值最严与不透明值类型**：所有核心域与安全类型（`Endpoint`、`RemotePath`、`LocalRootedDest`、`SealedConnectionPlan`、`CommandPlan`、`OptionLayer`、`Verdict`、`Decision`、`Authorized[C]`、`SecretBox`、`ManagedHandle`）**全字段私有**、只能经校验构造器生成，且零值恒为 `Deny` / `Invalid` / `Unset` / `Disabled`。
- **代数结构统一求解**：
  - OpenSSH 四层策略（`CLI > Node > Global > OpenSSH`）统一经 `core/domain/option` 幺半群（`OptionLayer` 结合律、单位元与吸收律）与单一纯函数 `ResolveEffectivePolicy` 求解，覆盖拨号、`-f`、`-O`、`ControlPersist`、`exec`、`scp`、`play`、`mcp` 全平面。
  - 安全判定（`Verdict` 交半格）、风险与决策（`RiskLevel`/`Decision` 并半格、`NodeOverrides` 与多路径聚合）采用交换/结合/幂等格折叠，彻底消除 `map` 顺序依赖。
- **类型即能力证明（Typestate）**：所有执行与变更类用例签名必须要求 `security.Authorized[C Capability]`（全仓仅 `core/internal/gate` 可签发），按显式 `PolicyProfile` 区分 MCP 严格模式与 CLI 直通/可选护栏模式。严禁任何逃生口（禁 `nil` guardrail 静默放行、禁 `Do(*pkgsftp.Client)` 等裸句柄外泄）。
- **双模式零裸指针连接所有权与结构化并发**：
  - 单次请求统一经作用域借用闭包 `Pool.WithLease(ctx, sealedPlan, func(ctx, BorrowedSession) error)`，`BorrowedSession` 不暴露 `Close()` 且禁止逃逸闭包。
  - 跨请求长会话（MCP 持久 PTY、Tunnel、HTTP 分阶段大文件传输、ControlMaster）由池内 Single-Owner Actor 托管，对外仅发放不可伪造的世代句柄 `ManagedHandle[K](id, gen, binding)`。
  - 池与核心状态协调采用单所有权 Actor（CSP 通道，消灭嵌套锁层级）；全部后台协程必须由 `conc.Nursery` 派生并在作用域退出前强制 `Cancel + Wait`；可取消锁采用通道原语（禁止 `Ticker + TryLock` 忙轮询）。
- **机密零化与纯状态机**：明文机密仅允许存在于 `core/domain/secret.SecretBox`（仅经 `Use(func([]byte) error)` 借用，销毁 `clear()` 零化），严禁流入配置、事件、审计、日志、错误、计划或摘要。多步高风险协议（`VaultSagaFSM`、`ApprovalFSM`、`TransferFSM`、`EnsureFSM`、`PendingEnrollFSM`）必须写成纯函数 Mealy 状态机 `Transition(S, I) -> (S', []Effect, []Event)`。
- **作用域化双层事件流**：每次用例调用绑定独立隔离的 `OperationStream`（随调用结束确定性 EOF；输出/步骤走 `BlockWithContext`，进度/指标走 `CoalesceLatest`）；审计走同步 Fail-Closed `AuditSink`（`gate.WithAuthorized` Bracket 保证零孤儿审计）；池与诊断事件走有界非阻塞 `SystemBus`（`DropAndCount`）。
- **不可妥协的领域安全底线**：
  - 远程命令执行严格区分 `OutcomeNotStarted` / `OutcomeCompleted` / `OutcomeUnknown`，`OutcomeUnknown` 严禁自动重试。
  - 持久化严格区分 `Applied && !Durable`（`DurabilityError`），不确定持久态严禁重试或删除任一新旧凭据。
  - SFTP 传输与本地文件操作严格执行句柄优先 `core/osfs`、符号链接策略 `(b)`、NFC/NFD 大小写折叠防碰撞、`Lstat` 悬空软链检查与单次展开 `UploadExact`。

---

## 3. 自建编译器护栏（`tools/xopsvet`）与白名单铁律（ADR-011）

全仓生产与测试代码均须 0 违例通过 `tools/xopsvet` 全部 8 大分析器：`archbound`、`sumexhaust`、`linearlease`、`failclosed`、`secrettaint`、`osboundary`、`noimplicit`（全仓禁 `func init()`、禁可变包级 `var`、禁匿名接口断言 `x.(interface{...})`）、`digestcover`（编译期字段完整性检查，零 `reflect`）。

### 包级能力白名单（白名单外 **100% 禁止行内 `//nolint`**）

| 特权能力 | 唯一合法白名单包 | 违规处理 |
| :--- | :--- | :--- |
| 裸 OS 文件 / 锁 / ACL / `SocketSlot` API | `core/osfs` | 封装为安全句柄原语并过 `tck` |
| 裸 `go` 语句 | `core/internal/foundation/conc` | 改用 `conc.Nursery` 或 `conc.Actor` |
| `context.WithValue` / `ctx.Value` | `core/internal/foundation/trace` | 改用显式强类型函数参数 |
| `os.Getenv` / `exec.Command` / PTY / Console Relay | `internal/host/sys` | 通过 `core/ports` 接口注入 |
| 明文机密 `[]byte` 消费 | `core/domain/secret`、`internal/host/vault`、`core/internal/sshnet/dial` | 其余全部代码仅传递 `SecretRef` 或 `*SecretBox` |

---

## 4. 验证门禁与测试体系

- **契约与确定性优先**：每个 `core/ports` 实现必须通过 `core/ports/tck`；代数类型必须配结合/交换/幂等/零值属性与 Fuzz 测试；核心运行时与用例必须通过单种子可复现的确定性仿真测试（DST，断言 0 孤儿审计、0 悬空引用、0 `goleak`、0 未零化 `SecretBox`、0 残余池租约）；OpenSSH 求解对接 `ssh -G` 差分验证。
- **平台诚实原则**：交叉编译与 lint 不等于原生平台测试通过；Windows（ConPTY、Handle DACL、`\\?\` 长路径、`AF_UNIX` 对端令牌）与 macOS（`kqueue`、Keychain、Unix 套接字）行为以原生 Runner / VM 执行结果为准。
- **标准验证入口（各阶段对应执行）**：

```sh
# 1. 构建并自测编译器护栏
(cd tools/xopsvet && GOWORK=off go test -race -count=1 ./... && GOWORK=off go build -o ../../bin/xopsvet ./cmd/xopsvet)

# 2. 独立模块 GOWORK=off 验证 core/
(cd core && GOWORK=off go build ./... && GOWORK=off go vet -vettool=../bin/xopsvet ./... && GOWORK=off golangci-lint run --max-issues-per-linter=0 --max-same-issues=0 ./... && GOWORK=off go test -race -shuffle=on -count=1 ./...)

# 3. 独立模块 GOWORK=off 验证 CLI 宿主
GOWORK=off go build ./... && GOWORK=off go vet -vettool=./bin/xopsvet ./... && GOWORK=off golangci-lint run --max-issues-per-linter=0 --max-same-issues=0 ./... && GOWORK=off go test -race -shuffle=on -count=1 ./...

# 4. 确定性仿真门禁 (DST) 与双语文档校验
(cd core && GOWORK=off XOPS_DST_SEEDS=10000 go test -race -count=1 -run '^TestDST_' ./...)
npm run docs:check
```

---

## 5. 交付规范、Git 与操作安全

- **每次变更固定汇报**：修改摘要、对应任务 ID（`P?-T?`）与勾选状态更新、实际运行的命令及真实结果、未运行项及原因、剩余风险；凡影响对外契约或架构设计的变更，必须同步更新中英文 `docs/` 与 `docs/en/` 文档。
- **Git 纪律**：提交遵循 `feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `chore:`, `ci:`；严禁未经明确授权执行 `git push`、合并主分支、强推、修改 CI 权限或绕过门禁。
- **远端安全红线**：代码重构与架构维护任务**不代表授权连接或操作任何真实用户主机/服务器**；所有 SSH/SFTP/Playbook/MCP 协议与护栏测试必须使用 `core/internal/sim`、TCK 或本地沙盒测试桩。
