# TLA+ 与 Go 抽象分层规范

本文档定义 XOps v2 中 **TLA+ 形式化规约** 与 **Go 实现及下层验证体系** 之间的职责边界、变更判定标准与建模约定，旨在：

1. **避免逐行翻译 Go 代码**：TLA+ 是高一层抽象的**协议/并发/崩溃契约**，不是 Go 源码的伪代码镜像。
2. **抑制无意义双边漂移**：让日常等价重构、调参、日志与测试变更**无需修改 `.tla`**，把建模与审查精力集中在真正决定安全性与活性的协议边界上。
3. **防止两类极端**：既防止**欠抽象/偷工减料**（漏拆影响不变量的解锁/崩溃窗口、跨进程读心术、空真不变量），也防止**过具体/过度建模**（引入行号、同锁串行 PC、数据结构内部实现、具体毫秒数）。

所有模块的单一事实源清单位于 [manifest.json](../../specs/tla/manifest.json)，静态审计与前置影响分析工具位于 [audit_spec.py](../../specs/tla/audit_spec.py)，审查流程位于 [formal-concurrency-review](../../.agents/skills/formal-concurrency-review/SKILL.md)。

---

## 1. 五层验证职责矩阵

XOps v2 采用**五层互补**验证体系；每一层只解决自己最擅长的问题，**禁止把下层能低成本验证的细节硬塞进 TLA+**。

```mermaid
flowchart TD
    Change["Go 生产代码或协议变更"] --> Classify{"变更判定：是否改变协议/并发/崩溃契约？"}
    Classify -->|"实现等价 (Refinement-Preserving)"| GoLayers["无需修改 .tla；由下层验证守护"]
    Classify -->|"契约变更 (Contract-Changing)"| L1["L1: TLA+ 协议契约层"]
    Classify -->|"底层假设变更 (assumption_sources)"| CheckAssump{"底层原语假设是否仍成立？"}
    CheckAssump -->|"成立"| GoLayers
    CheckAssump -->|"放宽/改变"| L1

    L1 -->|"安全/活性/无死锁 + hazard 反例"| L2["L2: xopsvet 静态不变量层"]
    GoLayers --> L2
    L2 -->|"类型检查规则 SG-01..23 防同类回归"| L3["L3: Go 单测 + synctest + -race"]
    L3 -->|"数据结构/超时数值/细粒度锁/跨平台 errno"| L4["L4: DST 确定性仿真测试"]
    L4 -->|"长链路随机交错/故障注入/可重放"| L5["L5: E2E 与跨平台 CI"]
```

| 层级 | 载体 | 擅长验证的问题 | 明确不负责的问题 |
| --- | --- | --- | --- |
| **L1：协议契约层** | `specs/tla/*.{tla,cfg}` | 跨协程/跨进程交错、线性化点、两阶段崩溃提交点、围栏/代际互斥、无死锁、无活锁/无饿死、历史架构级竞态反例 | 数据结构内部实现、具体时间数值、错误文案/HTTP 格式化、纯串行/同锁内分支、Go 语法/行号、冗余防御性 `sync.Once` |
| **L2：静态不变量层** | `tools/xopsvet`（如 `SG-21..23`） | 跨包/兄弟调用点必须遵守的 API 契约（如 WAL 禁用 `AppendLine` 改用 `AppendLineExisting`、MCP 工具禁直接返回 `gate.ErrGateHalted`） | 跨多步的动态并发交错、活性证明 |
| **L3：实现与时间层** | `*_test.go`（`-race`、`testing/synctest`） | 环形队列回绕/扩缩容、具体超时（`90ms`）、退避毫秒数（`77ms`）、`minEpochs` 256 桶驱逐、errno 映射、单函数边界条件、锚定每个 TLA+ hazard 的真实 Go 回归测试（`go_test_refs`） | 穷举所有异步交错 |
| **L4：仿真与组合层** | `core/internal/sim`、`TestDST_*` | 多组件集成（Engine + Gate + Pool + MCP + Transfer + Vault）在数千随机种子下的长轨迹不变量与确定性回放 | 穷举反例证明、无界活锁套索 |
| **L5：系统与平台层** | `-tags=e2e`、`--stage=cross` | 真实二进制/sshd 进程边界、Windows/Darwin/FreeBSD 编译与系统调用差异 | 协议级穷举 |

---

## 2. TLA+ 准入与禁止清单

### 2.1 必须保留在 TLA+ 的边界（绝不为了精简而合并）

- **真实解锁窗口**：`Unlock() -> I/O / channel / callback / cancel() -> Lock()` 之间**可被并发观察到**的状态窗口（当该窗口影响至少一条安全性或活性属性时）。
- **两阶段持久化与崩溃点**：例如写 WAL -> 原子 rename、rename -> sync parent、`TryLock + Truncate + Unlock` -> `Remove`、`Fetch` -> `LockShared` 复验。
- **跨进程异步传输边界**：Unix socket / pipe 缓冲、EOF/EPIPE、迟到帧。严禁跨进程"读心术"直接读取对端进程私有内存。
- **单点线性化锁存与单调围栏**：`epoch`、`generation`、`cancelCause`、`tdSealed`、`haltSource` 等。
- **历史真实缺陷反例（hazard）**：每个模块至少保留 1 份可复现修复前违例的 hazard `.cfg`，并通过 `go_test_refs` 锚定到真实 Go 回归测试（`TLA-02`、`TLA-13`）。

### 2.2 禁止进入 TLA+ 的细节（应抽象并登记到 `delegated_to_go`）

- **硬编码 Go 行号**：禁止在 `specs/tla/*.tla`、`*.cfg` 与 `README.md` 正文中写入 `file.go:123` 或 `file.go:123-456`（由 `TLA-14` 硬拦截）。请改为稳定语义锚点：`file.go (Symbol)` 或契约概念名。
- **同锁串行逐行 PC 拆分**：同一把互斥锁内、无外部可见副作用、无阻塞/崩溃点的多条 `if`/赋值，应合并为一个原子动作。
- **数据结构与算法内部细节**：`ringQueue` 指针回绕/扩缩容、排序 comparator、辅助索引映射（如 `byPlan`）、内存 map 桶上限（如 256）、JSON/日志/字符串编码。
- **具体时间数值**：`90ms`、`77ms`、TTL 秒数等在 TLA+ 中抽象为"超时/重试上限可非确定发生"；真实计时由 `testing/synctest` 与单测验证。
- **冗余防御分支**：若前置协议动作已保证互斥（例如 `closing.Swap(true)` 保证唯一进入者），不再在 TLA+ 中照搬内部的 `sync.Once` 空操作分支，避免引入无意义的 `cov:defensive-unreachable` 豁免。
- **外部包装与横向调用点**：20+ 个 MCP tool handler、HTTP 鉴权/传输包装、CLI 颜色/locale/错误信息投影——交由 `xopsvet` 或 Go 单测守护，在 TLA+ 中抽象为统一的协议调用方。
- **平铺重复标量变量**：属于同一实体的字段应优先使用 TLA+ Record（而非拆平为大量同名后缀变量）；跨动作共享的不变变量集应提取为命名元组（如 `queueVars`、`ghostVars`）以消除冗长的 `UNCHANGED <<...>>` 样板。

---

## 3. 双向变更判定矩阵（改了 Go 要不要改 `.tla`？）

每次提交修改 Go 代码时，运行 `python3 specs/tla/audit_spec.py --preflight --diff-base origin/master` 查看命中的模块与层级，再按下表判定：

| Go 改动类型 | 分类 | 是否改 `.tla`？ | 必需动作 |
| --- | --- | --- | --- |
| 重构函数名/拆文件/改注释/改日志/改错误文案 | `Refinement-Preserving` | **否** | 若移动/重命名了 `manifest.json` 路径或 `go_test_refs`，同步更新 `manifest.json`；跑 `audit_spec.py` + `verify.go --stage=all` |
| 替换同锁内数据结构（如换队列/map 实现） | `Refinement-Preserving` | **否** | 确认仍满足 `delegated_to_go` 抽象契约（如 FIFO）；补 Go 单测 |
| 调整超时/重试/容量数值常量（如 `90ms -> 120ms`） | `Refinement-Preserving` | **否** | 确认未把有限改为无限或移除超时；跑 `synctest` / 单测 |
| 修改 `*_test.go` / 新增遵循既有契约的 MCP tool / 改 `reasonmsg.go` | `Non-Protocol` | **否** | 跑对应 Go 测试与 `xopsvet` |
| 修改 `assumption_sources`（如 `core/osfs/fs_unix.go`、`internal/host/sys/errno_*.go`） | `Assumption Check` | **通常否**（仅当底层语义契约变化时改） | 核对 TLA+ 假设是否仍成立（如 `AppendLineExisting` 仍不带 `O_CREAT`）；跑 Go 测试 + `--stage=cross` |
| 修改锁序、新增/扩大解锁窗口、拆分原子步骤 | `Contract-Changing` | **是** | 更新对应 `.tla` 抽象边界 + 跑 `--formal-module=<Mod>` TLC |
| 修改提交点/落盘顺序/崩溃恢复判定/fail-closed 规则 | `Contract-Changing` | **是** | 更新 `.tla` + 若为修复缺陷则配 hazard `.cfg` 与 `go_test_refs` + 跑 TLC |
| 新增协议状态/围栏字段/跨进程消息语义，或放宽安全/活性承诺 | `Contract-Changing` | **是** | 更新 `.tla` + `manifest.json` `refinement_contract` + 跑 TLC |
| 仅清理 `.tla` 注释/行号/变量分组（不改变状态空间与不变量） | `Spec Refactor` | **是（纯 `.tla`）** | 跑对应模块 TLC（含 `--with-hazards`），确认不变量/反例/覆盖率全绿 |

> **评审约束**：评审者**不得**要求 `Refinement-Preserving` 的 Go PR 修改 `.tla`，也**不得**要求把数据结构、毫秒数或冗余防御分支塞进 `.tla`。

---

## 4. `manifest.json` v2 映射与 CI 触发规则

### 4.1 两级源码映射与外置清单

- **`contract_sources`**：直接承载该 TLA+ 协议状态机与并发/崩溃契约的核心生产文件或高内聚子包。
- **`assumption_sources`**：TLA+ 将其抽象为原子公理或故障原语的相邻底层依赖（如 `core/osfs/locking.go`、`internal/host/sys/errno_*.go`、外层 DI 接线）。
- **目录匹配规则**：自动跳过 `*_test.go` 与 `*.md`；**不按文件名盲目跳过 `doc.go`**（本仓库多处 `doc.go` 承载核心类型与契约辅助函数，如 `muxstream/doc.go` 的 `SyncFrameWriter.WriteFinal`、`mcpruntime/tools/doc.go` 的 `gateHaltedOrClientCancelErr`）。`TLA-15` 禁止在列表中显式写入 `*_test.go` / `*.md`、跨层重复或父子路径重叠。
- **`refinement_contract`**：声明 `abstract_summary`、`protocol_seams`、`out_of_scope`。
- **`delegated_to_go`**：显式登记刻意不放进 `.tla` 的实现细节、负责层级 `owner_layer`（`xopsvet | unit | synctest | dst | e2e | design`）与参考路径 `refs`（由 `TLA-03` 校验存在）。

### 4.2 诚实分层 CI 触发

TLC **不执行 Go 代码**；对未改动的 `.tla` 重复运行全量 TLC 既无法捕获 Go 侧 bug，又会拖慢日常 PR。因此 CI 采用分层触发：

- **`detect` job（每次 PR/push 必跑，`< 0.1s`）**：运行 `audit_spec.py`（全量 `TLA-01..TLA-15`，含 `go_fix_refs` / `go_test_refs` / `delegated_to_go[].refs` 存在性校验）；PR 上额外运行 `audit_spec.py --preflight --diff-base <base>`，将 `spec` / `tooling` / `contract` / `assumption` 影响清单输出到日志与 Job Summary，供作者与评审者核对是否属于 `Contract-Changing`。
- **`formal` TLC job**：仅在 `specs/tla/*.{tla,cfg}`、`specs/tla/{check.sh,audit_spec.py,manifest.json,test_audit_spec.py}`、CI 形式化入口脚本（`ci.yml` / `verify.go` / `ci_changes.py` / `test_ci_changes.py`）变更，或 `workflow_dispatch` / fallback 时运行。
  - 仅修改 `specs/tla/README.md` **不**触发 TLC（已由 `detect` 的 `TLA-08` 与 `TLA-14` 覆盖）。
  - 仅修改部分模块的 `.tla`/`.cfg` 时，通过 `formal_modules` 向 `verify.go --stage=formal --require-tlc --formal-module=...` 传入受影响模块；工具链/`manifest.json` 变更或 `workflow_dispatch` 跑全量。

### 4.3 复杂度棘轮（`TLA-10`）

- `complexity_limits.target` 为**新规约与重构目标**（`max_lines: 800, max_vars: 20, max_actions: 25`）。
- `complexity_limits.legacy_overrides` 记录存量 7 份规约的**棘轮上限**（只降不升）。
- `TLA-10` 保持 **WARN-only**（不阻断），避免诱发"通过合并真实解锁窗口或删注释来绕过门禁"的逆向优化；一旦超过目标或存量棘轮，会发出明确告警；当存量规约瘦身低于棘轮时，`--preflight` 会提示收紧 `legacy_overrides`。

---

## 5. 存量 `.tla` 渐进式瘦身路线图（Phase 2）

现有 7 份 `.tla` 均已通过 TLC 与 12 份 hazard 回归验证，**不做一次性大重写**，遵循 **"触碰即瘦身"（Boy Scout Rule）** 与 **"每次瘦身必须保持全部 hazard 反例与核心不变量不退化"** 原则：

| 优先级 | 模块 | 基线 -> 目标参考 | 核心抽象瘦身切入点 |
| --- | --- | --- | --- |
| P0（已完成） | [DualActor.tla](../../specs/tla/DualActor.tla) | 1,379 行 / 28 变量 / 45 动作 -> **777 行 / 16 变量 / 30 动作**（目标 ~700 行 / ≤18 变量） | 已引入命名 `UNCHANGED` 元组、`life`/`hist`/`ghost` Record 与派生 `ctrlAccepted`；合并 `extStopClosing`/`cbStopClosing` 为无损 4 态集合 `life.stopClosing`；参数化 `ActorDrainLoop`/`ActorCheckStop`/`ActorCheckCtx` 与对称停机/回调动作；保留全部 3 份 hazard 配置与 FIFO/WG/优先/停机不变量，TLC 状态空间逐态等价（3,891,235 生成态 / 867,191 独立态） |
| P1（单文件无损瘦身已完成） | [ConnectionPool.tla](../../specs/tla/ConnectionPool.tla) | 2,636 行 / 49 变量 / 52 动作 -> **1,579 行 / 17 变量 / 52 动作**（原目标拆为 2–3 份各 ≤800 行） | 已引入命名 `UNCHANGED` 元组与 `life`/`conn`/`dial`/`batch`/`client`/`reg`/`slot` Record，移除 `connClosedOnce` 及全部 3 处 `cov:defensive-unreachable` 豁免（`manifest.json` `exemption_limits` 清零至 0）；因 Tree × SlotMap × Teardown 在 `tdPending`/`PoolCleanupAfterActorExit`/`IsIdleLeaf` 处强耦合，本步保留单文件与全部 4 份 `.cfg` 联合交错验证（3 份正常配置 TLC 状态空间均逐态等价）；后续如需进一步压至 ≤800 行再按 3 个关注点拆分并补齐 2 份独立 hazard `.cfg` |
| P1（已完成） | [OfflineVaultAndAgent.tla](../../specs/tla/OfflineVaultAndAgent.tla) | 1,655 行 / 53 变量 / 57 动作 -> **1,010 行 / 17 变量 / 45 动作**（目标 ~900 行 / ≤25 变量） | 已将 `diskMeta*`/`mem*`/`pending*`/`agentEntry*`/`inflightStore*` 与 `diskDir`/`budget`/`agent` 收拢为 Record（53 → 17 变量）；参数化 `ProcMaintMetaWriteErr`/`ProcMaintRollback`/`ProcRewrapStage`/`ProcRewrapCommit`/`ProcAbortStalePending`/`AgentEvictRunning`/`AgentEvictDoneNoEntry`/`AgentTryNotifyEmptyNoop` 并提取 `StageRestore`；保留全部不变量、活性与 hazard 配置，TLC 状态空间逐态等价（3,767,953 生成态 / 761,305 独立态） |
| P2（已完成） | [GateAuditApproval.tla](../../specs/tla/GateAuditApproval.tla) | 1,581 行 / 34 变量 / 38 动作 -> **943 行 / 9 变量 / 32 动作**（目标 ~950 行 / ≤24 变量） | 已引入命名 `UNCHANGED` 元组（顶层 `vars` 保持平铺）与 `env`/`p1`/`lock`/`sink`/`gate`/`audit`/`worker`/`rec` Record；提取 `SinkRetain`/`SinkUnstageOk`/`RevokePermits`/`ResetP1Volatile`/`IsExpired`/`CloseAndReconcileCore`；参数化 `InjectDiskENOSPC`、`WorkerApprovalDecision`、`WorkerPostWrite`、`RemoveLockTryLock`/`RemoveLockUnlink` 并合并 `WorkerPreWriteRollbackUnstage` 入 `WorkerUnstage`；清理头部源码映射中的残留行号为稳定符号名。逐项核验后全部 `WorkerPCs` 均位于真实并发/围栏/TTL/I/O/崩溃边界，且 `sink.logLines`/`MaxLockLogLines` 锚定现有 `.cfg` 与 `budget_floors`，故无损保留全部边界与 4 份 `.cfg`（`GateAuditApproval.cfg` 2,227,740 生成态 / 433,196 独立态，`_StrictOp.cfg` 1,904,433 / 366,620，逐态等价） |
| P2（已完成） | [MCPElicitation.tla](../../specs/tla/MCPElicitation.tla) | 1,499 行 / 25 变量 / 29 动作 -> **963 行 / 6 变量 / 26 动作**（目标 ~900 行 / ≤20 变量） | 已引入 `sess`/`rpc`/`req` Record（与 `gateHalted`/`pendingElicits`/`reqPC` 合计 6 变量）及命名 `UNCHANGED` 元组；提取 `CanStepReq`/`CanInjectFault`/`ReleaseTurn`/`ReleaseAndFinish`/`RejectInbound`/`PostGateOutcomes`/`CancelSendIfInSend`/`QueuePendingSendCancels`/`FrameDoneConsistency`/`NonSSEFrameSound`；参数化 `ApprovalSSEWriteFail`（覆盖 `send`/`abort_cancel`/`keepalive`）与 `SessionClose`（`close`/`halt`），并在 `ApprovalEnterQueue` 的 `cov:transport-stdio-only` 区间内联拒绝分支以保证 TLC 覆盖率归属；清理头部残留行号。为不弱化关闭 SSE 防 raw JSON 泄漏（`HTTPFrameModeMonotone`）与 stdio 帧域 / `WithoutCancel` 校验（`StdioFrameModeSoundness` / `HaltResponseNeverSuppressed`）且不改动 `.cfg`，保留完整帧模式不变量与全部 4 份 `.cfg`（`MCPElicitation.cfg` 2,325,072 生成态 / 880,348 独立态，`_Stdio.cfg` 1,594,835 / 579,578，逐态等价） |
| P3（已完成） | [MuxListenerBridge.tla](../../specs/tla/MuxListenerBridge.tla) | 1,442 行 / 36 变量 / 29 动作 -> **890 行 / 7 变量 / 26 动作**（目标 ~950 行 / ≤22 变量） | 已引入命名 `UNCHANGED` 元组（顶层 `vars` 保持平铺）与 `obs`/`srv`/`srvS`/`cli`/`cliS` Record（与 `s2cWire`/`c2sWire` 合计 7 变量）；提取 `GCSrvStream`/`DetachSrvStream`/`CloseAllSrvStreams`/`ServerCloseAll`/`MarkCliClosed`/`ResetCliStream`/`ClientCloseAll`/`EmitS2CCloseStep`/`CliEmitC2S` 并精简既有 `EnqueueCloseOrFailAll`（保留 `THEN` 分支显式 `UNCHANGED c2sWire` 以防 TLC 折叠双调用点合取覆盖率 span）；参数化 `SrvPumpEmit`（`Data`/`CloseWrite`）、`SrvShutdown`（`sendFinal`）与 `CliWriteEmit`（`Data`/`CloseWrite`）；合并相邻同 profile 块使 `cov:` 指令行从 43 降至 27（22 处 -> 15 处，0 豁免），并清理头部残留行号 `:28-92`。保留全部 4 处真实 Go 锁边界、8 条非空真不变量与全部 4 份 `.cfg`（`MuxListenerBridge.cfg` 96,989 生成态 / 16,530 独立态，`MuxListenerBridge_HOLLiveness.cfg` 4,091,713 / 708,864，逐态等价） |
| P3（已完成） | [TransferDualGenWAL.tla](../../specs/tla/TransferDualGenWAL.tla) | 1,136 行 / 19 变量 / 37 动作 -> **697 行 / 6 变量 / 25 动作**（目标 ~750 行 / ≤16 变量；**三项均达 `complexity_limits.target` 800/20/25**） | 已引入命名 `UNCHANGED` 元组与 `stage`/`wal`/`dest`/`drv`/`budget` Record（与 `driverPC` 合计 6 变量，`dest.renameCount` 保持 `0..2`）；提取 `SyncedPrefix`/`IsUnsafeSnapshot`/`AppendWAL`/`DropHandle`/`ApplyRename`/`ClearPrune`/`AdvancePrune`；统一 `PreCommitAbort`、`PreCommitWALFail`（4 处预提交 WAL I/O 失败）与 `StaleLowerGenBlocked`，参数化 `RenameAtomic`、`WriteCommittedWAL`、`WriteAbortedAfterNotApplied`、`InjectWALCorruption` 与 `StaleLowerGenAdvance`（`not_applied_abort => driverPC /= "chunk_wal"` 避免双真析取重复后继），同步 `rollbackAppendTruncate` 归属注释为 `scoped_fs.go`。逐项核验后全部 20 个 `DriverPCs` 均位于可观测磁盘 I/O/崩溃/在线续传/旧代竞争或终态边界，故无损保留全部边界与 2 份 `.cfg`（`TransferDualGenWAL.cfg` 2,201,189 生成态 / 1,109,362 独立态，逐态等价） |
