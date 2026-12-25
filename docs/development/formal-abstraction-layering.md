# 形式化规约（Lean 4 / TLA+）与 Go 抽象分层规范

本文档定义 XOps v2 中 **Lean 4 无界语义与代数规约**、**TLA+ 并发与崩溃协议规约** 与 **Go 实现及下层验证体系** 之间的职责边界、变更判定标准与建模约定，旨在：

1. **避免逐行翻译 Go 代码**：Lean 4 聚焦**无界语义、代数律、解析边界与定宽算术**，TLA+ 聚焦**并发交错、锁序与崩溃协议契约**；二者都不是 Go 源码的逐行镜像。
2. **抑制无意义双边漂移**：让日常等价重构、调参、日志与测试变更**无需修改 `.lean` / `.tla`**，把形式化与评审精力集中在真正决定安全性、语义封闭性与活性的契约边界上。
3. **防止两类极端**：既防止**欠抽象/假绿**（漏拆影响不变量的解锁/崩溃窗口、跨进程读心术、空真不变量、用无界 `Nat` 掩盖定宽溢出、抄 Go 逻辑当参考语义），也防止**过具体/越层建模**（把锁交错塞进 Lean 4，或把行号、同锁串行 PC、字符串/数据结构内部细节、具体毫秒数塞进 TLA+）。

Lean 4 独立规约集位于 `specs/lean/*.lean`（工作流见 [lean4-formal-falsification](../../.agents/skills/lean4-formal-falsification/SKILL.md)）；TLA+ 单一事实源清单位于 [manifest.json](../../specs/tla/manifest.json)，静态审计与前置影响分析工具位于 [audit_spec.py](../../specs/tla/audit_spec.py)，审查流程位于 [formal-concurrency-review](../../.agents/skills/formal-concurrency-review/SKILL.md)。

---

## 1. 六层验证职责矩阵

XOps v2 采用**六层互补**验证体系；每一层只解决自己最擅长的问题，**禁止越层重复建模或把下层能低成本验证的细节硬塞进形式化层**。

```mermaid
flowchart TD
    Change["Go 生产代码或规约变更"] --> Classify{"变更判定：触及哪类契约？"}
    Classify -->|"实现等价 (Refinement-Preserving)"| GoLayers["无需修改 .lean / .tla；由 Go 层验证守护"]
    Classify -->|"无界语义/代数/解析/定宽算术/图不变量"| L0["L0: Lean 4 无界语义与代数层"]
    Classify -->|"协议/并发/锁序/崩溃提交契约"| L1["L1: TLA+ 协议契约层"]
    Classify -->|"底层假设变更 (assumption_sources)"| CheckAssump{"底层原语假设是否仍成立？"}
    CheckAssump -->|"成立"| GoLayers
    CheckAssump -->|"放宽/改变"| Formal["同步更新受影响的 L0 / L1 规约"]

    L0 -->|"全称证明 + 修前反例见证"| L2["L2: xopsvet 静态不变量层"]
    L1 -->|"有界安全/活性/无死锁 + hazard 反例"| L2
    Formal --> L2
    GoLayers --> L2
    L2 -->|"类型检查规则 SG-01..23 防同类回归"| L3["L3: Go 单测 + synctest + -race"]
    L3 -->|"具体实现/超时数值/回归锚定/跨平台 errno"| L4["L4: DST 确定性仿真测试"]
    L4 -->|"长链路随机交错/故障注入/可重放"| L5["L5: E2E 与跨平台 CI"]
```

| 层级 | 载体 | 擅长验证的问题 | 明确不负责的问题 |
| --- | --- | --- | --- |
| **L0：无界语义与代数层** | `specs/lean/*.lean` | 无限输入域上的全称量化（`∀`）、外部参考语义封闭性（Win32/NTFS/POSIX/RFC/Shell/VT500/JS）、Parser-Printer 往返与哨兵非自回显、格/幺半群代数律、规范编码单射性、关系图与多阶段同步/回滚不变量、定宽机器整型（`Int32`/`Int64`/`UInt64`）与 UTF-8 字节偏移安全、补齐 L1 的有界/外置盲区（任意深度森林、任意代际双日志与 WAL 字节抢救、多库 256 桶驱逐、纯文本补丁与模板求值器），并保留修前反例见证 | 跨协程/跨进程锁交错与时序活性（归 L1）、真实并发调度与计时器精度（归 L3/L4）、逐行 Go→Lean 翻译、UI/TUI/CLI/i18n/纯透传编解码、密码学原语与 OS syscall 底层实现 |
| **L1：协议契约层** | `specs/tla/*.{tla,cfg}` | 有界状态空间内的跨协程/跨进程交错、线性化点、两阶段崩溃提交点、围栏/代际互斥、无死锁、无活锁/无饿死、历史架构级竞态反例（hazard） | 无限字符串/路径/语法语义与代数单射性（归 L0）、定宽整型溢出与无界结构（归 L0）、具体时间数值、错误文案/HTTP 格式化、纯串行/同锁内分支、Go 语法/行号、冗余防御性 `sync.Once` |
| **L2：静态不变量层** | `tools/xopsvet`（如 `SG-21..23`） | 跨包/兄弟调用点必须遵守的 API 契约（如 WAL 禁用 `AppendLine` 改用 `AppendLineExisting`、MCP 工具禁直接返回 `gate.ErrGateHalted`）、密文污点与穷举守卫 | 跨多步的动态并发交错、活性证明、复杂语义/代数等价 |
| **L3：实现与时间层** | `*_test.go`（`-race`、`testing/synctest`） | 具体计时与退避数值（`90ms`、`77ms`）、细粒度锁与真实 Go 实现边界、跨平台 errno 映射、差分/模糊测试桥、锚定每条 L0 反例见证与 L1 hazard 的真实 Go 回归测试（`go_test_refs`） | 穷举所有异步交错或无限输入域 |
| **L4：仿真与组合层** | `core/internal/sim`、`TestDST_*` | 多组件集成（Engine + Gate + Pool + MCP + Transfer + Vault）在数千随机种子下的长轨迹不变量与确定性回放 | 穷举反例证明、无界活锁套索 |
| **L5：系统与平台层** | `-tags=e2e`、`--stage=cross` | 真实二进制/sshd 进程边界、Windows/Darwin/FreeBSD 编译与系统调用差异 | 协议级或代数级穷举 |

---

## 2. 形式化准入与禁止清单

### 2.1 Lean 4（L0）准入与禁止清单

**必须保留在 Lean 4 的边界：**

- **双边独立建模**：左侧忠实建模 Go 核心决策、真实多阶段顺序（如裁剪与回滚、统计与排除、净化与解码）、定宽机器位宽（`Int32`/`Int64`/`UInt64`）以及 UTF-8 字节长度与 ASCII/Unicode 折叠差异；右侧从独立参考语义或数学公理出发书写目标定理，禁止同义复述 Go 代码。
- **证伪优先与双见证闭合**：每个规约切片保留**修前缺陷的显式反例见证引理**（对应真实 Go 回归测试）与**修后无 `sorry` 的目标定理**，并在文件内以 `#print axioms` 审计确保仅依赖 Lean 标准公理（`propext`、`Classical.choice`、`Quot.sound`），零 `sorryAx`、零自定义 `axiom`。
- **单主题纯标准库轻量化**：每份规约保持为无 Mathlib/外部包依赖的独立纯 Lean 4 标准库文件（建议控制在 `<= 400` 行，聚焦 1 个内聚语义核或跨层接缝），可直接用单命令 `lean specs/lean/<Spec>.lean` 验证。

**禁止进入 Lean 4 的细节：**

- **逐行 Go→Lean 翻译**：不为追求“源码级镜像”引入与不变量无关的日志、i18n 文案、metrics、错误处理胶水或通用翻译器。
- **重复建模 L1 TLA+ 并发交错**：跨协程锁序、channel 阻塞唤醒、跨进程管道 EOF/EPIPE 交错与时序活性留在 TLA+/TLC；Lean 4 只接手 TLC 做不到的无界结构与纯算法/语义核。
- **假绿捷径**：禁止为消掉 `sorry` 而私加 Go 入口并未强制的前置条件；禁止用无界 `Nat` 掩盖定宽整数溢出，或用纯 ASCII 简化掩盖 Unicode 大小写折叠差异。
- **非核心域与底层原语**：UI/TUI/CLI 排版、i18n 目录、字段透传编解码、密码学原语本身及 OS syscall 底层实现。
- **公开仓库披露卫生**：未完成修复与回归闭合前，禁止将具体绕过载荷或未修缺陷细节提前写入公开规约或文档。

### 2.2 TLA+（L1）准入与禁止清单

**必须保留在 TLA+ 的边界（绝不为了精简而合并）：**

- **真实解锁窗口**：`Unlock() -> I/O / channel / callback / cancel() -> Lock()` 之间**可被并发观察到**的状态窗口（当该窗口影响至少一条安全性或活性属性时）。
- **两阶段持久化与崩溃点**：例如写 WAL -> 原子 rename、rename -> sync parent、`TryLock + Truncate + Unlock` -> `Remove`、`Fetch` -> `LockShared` 复验。
- **跨进程异步传输边界**：Unix socket / pipe 缓冲、EOF/EPIPE、迟到帧。严禁跨进程“读心术”直接读取对端进程私有内存。
- **单点线性化锁存与单调围栏**：`epoch`、`generation`、`cancelCause`、`tdSealed`、`haltSource` 等。
- **历史真实缺陷反例（hazard）**：每个模块至少保留 1 份可复现修复前违例的 hazard `.cfg`，并通过 `go_test_refs` 锚定到真实 Go 回归测试（`TLA-02`、`TLA-13`）。

**禁止进入 TLA+ 的细节（应抽象并登记到 `delegated_to_go`，其中无界/定宽语义核由 L0 Lean 4 承接）：**

- **硬编码 Go 行号**：禁止在 `specs/tla/*.tla`、`*.cfg` 与 `README.md` 正文中写入 `file.go:123` 或 `file.go:123-456`（由 `TLA-14` 硬拦截）。请改为稳定语义锚点：`file.go (Symbol)` 或契约概念名。
- **同锁串行逐行 PC 拆分**：同一把互斥锁内、无外部可见副作用、无阻塞/崩溃点的多条 `if`/赋值，应合并为一个原子动作。
- **数据结构与算法内部细节**：`ringQueue` 指针回绕/扩缩容（归 L0 `RuntimeKernel.lean` + L3 单测）、排序 comparator、辅助索引映射（如 `byPlan`）、`minEpochs` 256 桶驱逐细节（归 L0 `VaultAgent.lean` + L3 单测）、JSON/日志/字符串编码。
- **具体时间数值**：`90ms`、`77ms`、TTL 秒数等在 TLA+ 中抽象为“超时/重试上限可非确定发生”；真实计时由 `testing/synctest` 与单测验证。
- **冗余防御分支**：若前置协议动作已保证互斥（例如 `closing.Swap(true)` 保证唯一进入者），不再在 TLA+ 中照搬内部的 `sync.Once` 空操作分支，避免引入无意义的 `cov:defensive-unreachable` 豁免。
- **外部包装与横向调用点**：20+ 个 MCP tool handler、HTTP 鉴权/传输包装、CLI 颜色/locale/错误信息投影——交由 `xopsvet` 或 Go 单测守护，在 TLA+ 中抽象为统一的协议调用方。
- **平铺重复标量变量**：属于同一实体的字段应优先使用 TLA+ Record（而非拆平为大量同名后缀变量）；跨动作共享的不变变量集应提取为命名元组（如 `queueVars`、`ghostVars`）以消除冗长的 `UNCHANGED <<...>>` 样板。

---

## 3. 双向变更判定矩阵（改了 Go 要不要改 `.lean` / `.tla`？）

修改 Go 代码时，涉及 TLA+ 映射路径先运行 `python3 specs/tla/audit_spec.py --preflight --diff-base origin/master` 查看命中的模块与层级，再按下表判定：

| Go 改动类型 | 分类 | 是否改 `.lean`？ | 是否改 `.tla`？ | 必需动作 |
| --- | --- | --- | --- | --- |
| 重构函数名/拆文件/改注释/改日志/改错误文案 | `Refinement-Preserving` | **否** | **否** | 若移动/重命名了 `manifest.json` 路径或 `go_test_refs`，同步更新 `manifest.json`；跑 `audit_spec.py` + `verify.go --stage=all` |
| 替换同锁内数据结构或内部实现（仍满足既有抽象契约） | `Refinement-Preserving` | **否**（除非改变了 L0 已建模的算法/定宽边界） | **否** | 确认仍满足既有契约与 `delegated_to_go` 约定；补 Go 单测 |
| 调整超时/重试/容量数值常量（如 `90ms -> 120ms`） | `Refinement-Preserving` | **否**（除非改变了溢出/饱和公式） | **否** | 确认未把有限改为无限或移除超时；跑 `synctest` / 单测 |
| 修改 `*_test.go` / 新增遵循既有契约的 MCP tool / 改 `reasonmsg.go` | `Non-Protocol` | **否** | **否** | 跑对应 Go 测试与 `xopsvet` |
| 修改 `assumption_sources`（如 `core/osfs/fs_unix.go`、`internal/host/sys/errno_*.go`） | `Assumption Check` | **通常否**（仅当语义假设变化时改） | **通常否**（仅当底层原语契约变化时改） | 核对 L0/L1 假设是否仍成立；跑 Go 测试 + `--stage=cross` |
| 修改路径/Win32/UTF-8/ASCII 折叠、Shell 引号/脱敏、HostKey/NetAddr、Option/Resolver/图同步代数、定宽算术、WAL 字节抢救、补丁或模板语义 | `Semantic / Algebraic Contract-Changing` | **是** | **否**（除非同时改变并发/崩溃契约） | 更新对应 `specs/lean/<Spec>.lean` + `lean specs/lean/<Spec>.lean`（0 `sorry`、`#print axioms` 仅标准公理）+ Go 红绿回归测试 |
| 修改锁序、新增/扩大解锁窗口、拆分原子步骤、修改提交点/落盘顺序/崩溃恢复或 fail-closed 协议规则 | `Protocol / Concurrency Contract-Changing` | **否**（除非同时改变 L0 已建模的无界/字节语义） | **是** | 更新对应 `.tla`（修复缺陷须配 hazard `.cfg` 与 `go_test_refs`）+ 跑 `--formal-module=<Mod>` TLC |
| 纯规约清理（重构 `.lean` 证明或 `.tla` 注释/变量分组，不改契约与状态空间） | `Spec Refactor` | **按修改文件** | **按修改文件** | 改 `.lean` 跑 `lean <Spec>.lean`；改 `.tla` 跑对应模块 TLC（含 `--with-hazards`）确认全绿 |

> **评审约束**：评审者**不得**要求 `Refinement-Preserving` 的 Go PR 修改 `.lean` 或 `.tla`，也**不得**要求把逐行 Go 逻辑、毫秒数或冗余防御分支塞进形式化规约。

---

## 4. 规约清单、映射治理与验证执行

### 4.1 Lean 4 规约清单（`specs/lean/`，L0）

`specs/lean/` 现有 **13 份独立纯标准库 Lean 4 规约**，每份均内置修前反例见证、修后无 `sorry` 定理及 `#print axioms` 审计，全量运行无需 Mathlib 或外部包下载：

| 规约文件 | 对应核心 Go 域 | 核心验证契约 |
| --- | --- | --- |
| [NetAddr.lean](../../specs/lean/NetAddr.lean) | `core/domain/netaddr` 及全库主机名/Origin/Scheme 边界 | 严格 ASCII 折叠防非 ASCII 环回绕过、拒绝带 zone 的 IPv4-mapped IPv6 |
| [HostKey.lean](../../specs/lean/HostKey.lean) | `core/internal/sshnet/hostkey` | 固定公钥防伪造证书降级为 `Unknown`、`@revoked` 支配律、22 端口多候选否定匹配与通配符等价 |
| [PathAlgWin32.lean](../../specs/lean/PathAlgWin32.lean) | `core/domain/pathalg`、`sftp/wire_path`、`osfsutil`、`keysigner` | Win32/NT 前缀剥离、UNC 环回管理共享映射、受保护规则规范化往返与 ASCII 包含隔离 |
| [OptionAlgebra.lean](../../specs/lean/OptionAlgebra.lean) | `core/domain/option`、`internal/host/openssh` | `*` 优先通配符等价、有序 `EnvFilter` 结合幺半群、`ProxyRoute` 合法态封闭、`EffectivePolicy` 零值 fail-closed |
| [Resolver.lean](../../specs/lean/Resolver.lean) | `core/internal/usecase/resolver` | 合成 `NodeID` 单射性、排除引用透明性与双入口一致、恶意语法拒绝与 `DNSBudget` 边界 |
| [InventoryGraph.lean](../../specs/lean/InventoryGraph.lean) | `core/domain/inventory`、`invmutate` | 裁剪不动点单调性、同步裁剪/回滚收敛与图引用完整性、MCP 重命名降权拦截、有界派生 ID 终止性 |
| [PrivFraming.lean](../../specs/lean/PrivFraming.lean) | `core/internal/sshnet/priv` | UTF-8 字节偏移保真提示匹配、哨兵非自回显、待扫缓冲有界性、ANSI 优先诊断净化不动点 |
| [ExecSecurity.lean](../../specs/lean/ExecSecurity.lean) | `core/domain/execution`、`core/domain/security` | `cmd.exe` 引号奇偶转义、POSIX `cd` 字面保义、在线脱敏幂等/无泄漏、终端转义与作用域升级单调性 |
| [TransferPatch.lean](../../specs/lean/TransferPatch.lean) | `sftp/ops_{write,read}`、`xfrtree`、`xfrcore/fuzzy_patch` | Legacy SFTP v3 重命名防自删、Windows 子树折叠、`Int64` 读取预算防溢出、模糊补丁 EOL/公共最小缩进、持久化符号链接隔离与 `Chtimes` 底向上排序 |
| [BoundedRead.lean](../../specs/lean/BoundedRead.lean) | 全库 `io.LimitReader` 有界读取辅助 | 定宽有符号 `Int64` `maxBytes + 1` 溢出消除、默认值规范化、tar 帧余量饱和与总字节累加边界 |
| [TransferWAL.lean](../../specs/lean/TransferWAL.lean) | `internal/host/store/wal_frame.go`、`core/domain/fsm/{transfer,vault_saga}.go` | 字节级 WAL 提交标记抢救完整性、任意代际双日志对称与禁止回滚、日志容量余量与 `VaultSaga` FSM 安全性 |
| [VaultAgent.lean](../../specs/lean/VaultAgent.lean) | `internal/host/vault/{agent,offline}` | 多库 256 桶 `entries`/`minEpochs` `UInt64` 围栏与驱逐状态机（防永久卡死解锁与复活）、`itemAAD`/`itemsDirName` 单射性 |
| [RuntimeKernel.lean](../../specs/lean/RuntimeKernel.lean) | `core/internal/pool`、`actor/ring_queue`、`autotmpl` | 任意深度多跳连接池森林与叶优先串行淘汰、有符号 `Int32` 环形队列扩容与 FIFO 精化、燃料有界模板求值与 JS 转义 |

### 4.2 TLA+ `manifest.json` v2 映射与复杂度棘轮（`specs/tla/`，L1）

- **两级源码映射**：
  - `contract_sources`：直接承载该 TLA+ 协议状态机与并发/崩溃契约的核心生产文件或高内聚子包。
  - `assumption_sources`：TLA+ 将其抽象为原子公理或故障原语的相邻底层依赖（如 `core/osfs/locking.go`、`internal/host/sys/errno_*.go`、外层 DI 接线）。
  - 目录匹配自动跳过 `*_test.go` 与 `*.md`，**不按文件名盲目跳过 `doc.go`**（多处 `doc.go` 承载核心类型与契约辅助函数）。`TLA-15` 禁止显式写入 `*_test.go` / `*.md`、跨层重复或父子路径重叠。
- **契约与外置清单**：`refinement_contract` 声明 `abstract_summary`、`protocol_seams`、`out_of_scope`；`delegated_to_go` 显式登记刻意不放进 `.tla` 的实现细节、负责层级 `owner_layer`（`xopsvet | unit | synctest | dst | e2e | design`）与参考路径 `refs`（由 `TLA-03` 校验存在）。
- **复杂度棘轮（`TLA-10`）与零豁免基线**：
  - `complexity_limits.target` 为新规约与重构目标（`max_lines: 800, max_vars: 20, max_actions: 25`）；`legacy_overrides` 记录存量 7 份规约的棘轮基线；`exemption_limits` 全部保持 `0`。
  - `TLA-10` 保持 **WARN-only**（不阻断），避免诱发“合并真实解锁窗口或删注释来绕过门禁”的逆向优化。各模块实时行数/变量/动作数以 `python3 specs/tla/audit_spec.py --metrics` 为单一事实源，不在本文档硬编码快照数字。

### 4.3 CI 静态审计与本地形式化执行

TLC 穷举模型检验在托管 Runner 上耗时过长，且 Lean 4 工具链当前仅在本地安装，因此 CI 保留轻量静态门禁，完整形式化校验在本地执行：

- **GitHub Actions `detect` job（每次 PR/push 必跑，`< 0.3s`，无需 Java/Lean）**：运行 `test_audit_spec.py`、`audit_spec.py`（全量 `TLA-01..TLA-15`，含 `go_fix_refs` / `go_test_refs` / `delegated_to_go[].refs` 存在性校验）与 `bash -n specs/tla/check.sh`；PR 上额外运行 `audit_spec.py --preflight --diff-base <base>`，将 `spec` / `tooling` / `contract` / `assumption` 影响清单输出到日志与 Job Summary。
- **本地 Lean 4 校验（L0）**：修改单份 `.lean` 后运行 `lean specs/lean/<Spec>.lean`；需要全量回归时遍历校验全部 13 份规约（纯标准库，约数十秒）：
  ```sh
  for f in specs/lean/*.lean; do lean "$f" || exit 1; done
  ```
- **本地 TLC 模型检验（L1）**：修改 `.tla`/`.cfg` 后运行 `go run ./scripts/ci/verify.go --stage=formal --require-tlc --formal-module=<Mod>`；修改 `manifest.json` / `check.sh` / `audit_spec.py` 后运行全量 `go run ./scripts/ci/verify.go --stage=formal --require-tlc`（仅修改 `specs/tla/README.md` 无需重跑 TLC）。
