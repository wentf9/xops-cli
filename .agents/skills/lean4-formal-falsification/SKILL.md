---
name: lean4-formal-falsification
description: >-
  Bug-hunting formal verification workflow using Lean 4 as the L0 unbounded
  semantic and algebraic falsification layer complementary to XOps v2's L1–L5
  (TLA+, xopsvet, unit/synctest, DST, and E2E) stack. Use when identifying high-ROI
  targets for Lean 4 formal proofs, designing minimal faithful models and
  falsification theorems to uncover deep bugs missed by ordinary audits/tests,
  extracting concrete Go counterexamples, or closing proved fixes without
  line-by-line Go-to-Lean translation. 中文触发：Lean 4 形式化找 bug、形式化证伪、
  Lean 4 选点与建模、代数律/语义等价证明、补齐 TLA+ 有界盲区。
---

# Lean 4 Formal Falsification Workflow (`xops-cli`)

用 Lean 4 做**证伪驱动（falsification-first）的深层找 bug**，而不是逐行把 Go 翻译成 Lean 4，也不是为了“证明代码没 bug”而软化命题。

> **核心信条**：证明**卡住的子目标（stuck subgoal）或被证伪的反例**才是首要产出。
> 每一个无法在不加私货前提下闭合的证明目标，要么对应一个普通审计和单测抓不到的真实 Go 缺陷，要么暴露了一条未文档化、未强制执行的安全/领域假设。

## 在 XOps 验证体系中的职责边界

遵循 [formal-abstraction-layering.md](../../../docs/development/formal-abstraction-layering.md) 与 [manifest.json](../../../specs/tla/manifest.json)，Lean 4 位于六层验证体系的 **`L0` 无界语义与代数层**，与 `L1..L5` 严格互补：

- **TLA+ / TLC（L1）**：负责有限界下的跨协程/跨进程交错、锁序、两阶段崩溃提交点与时序活性；**不**用 Lean 4 重做已有 TLA+ 的并发交错模型。
- **`xopsvet`（L2）**：负责局部语法/SSA 规则与兄弟调用点守卫；无法校验序列化单射性、格单调性或跨层语义等价。
- **Lean 4（L0）**：专攻上述层次的结构性盲区——无限字符串/路径/语法域上的全称量化（`∀`）、代数/格/图不变量、跨系统参考语义对齐（OS/FS/RFC/Shell/终端解析器），以及 `manifest.json` 明确记录的 TLC 有限界与 `delegated_to_go` 盲区。
- **与兄弟 skill 的协作**：
  - 本 skill 负责**选点 → 精简双边建模 → 证伪提取反例 → Go 复现锚定 → 补证防漂移**。
  - 当进入多条缺陷的 Go 修复与收口阶段，交由 [convergent-review-fix](../convergent-review-fix/SKILL.md) 控制单模块切片与逐项 5 查；若修复触及 `manifest.json` 映射的 `contract_sources` / `assumption_sources`，叠加 [formal-concurrency-review](../formal-concurrency-review/SKILL.md)。

```text
Phase 1 选点准入 ─▶ Phase 2 双边精简建模 ─▶ Phase 3 对抗试证/提反例
                                                     │
Phase 6 诚实验证 ◀─ Phase 5 修复/补证/防漂移 ◀─ Phase 4 Go 复核与失败锚定
```

## 硬性预算（Anti-Translation & Anti-Goodhart Invariants）

- **单切片单主题**：每次证伪只聚焦 **1 个内聚纯核或 1 条跨层接缝**；单份独立 Lean 4 规约控制在 **150–400 行**（绝不写通用 Go→Lean 翻译器）。
- **禁止为凑绿软化命题**：证明卡住时，**禁止**随手给定理加上“Go 实际并未校验的前置条件”或放宽结论来消掉 `sorry`；必须先核查 `¬H` 是否是真实可达输入。
- **禁止“抄 Go 当规约”**：定理右侧的参考语义/数学性质必须**独立于 Go 实现**写出；用 Go 逻辑的同义复述证自己等于零信息量假绿。
- **绝不信未落地 Go 复核的纯纸面反例**：任何从 Lean 4 提取的反例，在报告为真实缺陷前，必须回溯 Go 全调用链确认无上游拦截，并用失败单测锚定。
- **公开仓库披露卫生**：在漏洞完成修复与验证闭合前，**禁止**将具体绕过载荷、未修缺陷触发细节或指向未修弱点的清单写入已追踪的公开文档或 skill；仅随修复提交以回归测试与已闭合反例见证形式留档。

---

## Phase 1 — 选点准入与盲区定位

在写任何 Lean 4 代码前，先用下方准入矩阵筛掉低收益点位（按 [hunt-report-template.md](./references/hunt-report-template.md) 登记）：

### 必须命中 ≥ 1 类高产盲区（Admission Gate）
1. **无限输入域与外部参考语义对齐**：路径规范化与访问边界、跨平台文件系统/符号链接约束、多方言命令渲染与引号转义、流式帧与控制序列扫描、敏感信息脱敏、网络主机/信任策略匹配。
2. **代数律、格、集合与关系图不变量**：幺半群/半格（`Join`/`Meet`/`Compose` 的结合律、幂等性、单调性、单元素与批处理等价性）、规范哈希/ID/AAD 单射性、集合选择与排除的引用透明性、DAG/关系图同步与变更的引用完整性、有限终止性。
3. **`manifest.json` 显式披露的 TLC 有限界与外置内核**：任意深度/分支度的树与森林结构、任意代际与字节级帧持久化语义、多实体有界容量驱逐策略、定宽机器整型算术（`Int32`/`Int64`/`UInt64`）与纯解释器资源终止性。

### 明确排除区（Exclusion Zone — 拒绝立项）
- 重做现有 TLA+ 规约已经覆盖的细粒度锁/channel 并发交错与时序活性；
- UI/TUI/CLI 排版、i18n 文案目录、纯字段透传的格式编解码胶水；
- 密码学原语本身（Argon2id/HKDF/AEAD）与 OS syscall 底层细节（只建接口契约公理，不证底层实现）。

### 读真代码、查假 Mock
读取目标模块的**完整生产代码及现有单测**，重点标记单测“悄悄假设掉了什么”（例如：仅测 ASCII 与常见 happy path、用过度简化的 mock 替代真实外部程序输出、仅测单实体或小规模输入、未测整数极值/空串/非法 UTF-8/退化边界）。

---

## Phase 2 — 双边精简建模（Faithful Model + Independent Spec）

打开 [references/theorem-patterns-and-traps.md](./references/theorem-patterns-and-traps.md)，按以下两条原则建出最小 Lean 4 模型（修复前先在临时目录或本地草稿验证，闭合后再决定是否纳入版本控制）：

1. **左侧（Go 行为模型）—— 忠实保留会出 bug 的边界，裁掉无关工程噪声**：
   - 忠实保留真实的多阶段执行顺序、预处理与过滤的先后次序、以及循环起止边界与切片偏移计算。
   - 算术/容量边界**必须**用定宽整型（`Int32`/`Int64`/`UInt64`）或显式带溢出的位宽模型，**严禁**偷偷换成无界 `Nat` 掩盖溢出。
   - 字符串/文本核**必须**区分 UTF-8 字节序列与 Unicode 码点、区分严格 ASCII 大小写折叠与通用 Unicode 大小写折叠。
   - 裁掉日志、i18n 错误文案、metrics、并发锁外壳等与目标语义无关的代码。
2. **右侧（目标性质 / 参考语义）—— 从领域真理出发独立书写**：
   - 依据标准或业务契约写出独立参考语义（如目标 OS 路径解析、目标 Shell 词法引号状态机、声明式 NFA 通配符匹配、图引用完整性谓词、集合差与格单调公理），再对照模板库列出 2–5 条最锋利的定理。

---

## Phase 3 — 对抗试证与反例提取

1. **先证“未修改的当前 Go 模型”**：
   - 在花时间写长归纳证明前，先用轻量证伪手段探路：在 Lean 4 中用 `decide` / `omega` / `simp` / `#eval` 跑边界构造（空值、定宽极值、多字节 UTF-8 折叠字符、边界嵌套、碰撞/等价元素、多阶段顺序交互），或直接展开定理骨架观察**卡住的精确子目标**。
2. **把每个卡住的子目标分流到 3 个桶**：
   - **`Confirmed Bug (P0/P1)`**：子目标否定条件可在 Go 真实入口构造出可达输入，违背安全/不丢数据/不 panic/不死锁契约。
   - **`Contract / Symmetry Gap (P1/P2)`**：输入虽未直接击穿安全底线，但导致兄弟 API 分裂、不幂等、洗白非法态或错误静默误判。
   - **`Real Upstream Precondition`**：确实由上游强不变式保证（必须指出具体的 Go 校验符号或 `xopsvet` 规则，显式写入定理前提并在注释标注锚点，不得凭空假定）。
3. **沉淀反例见证**：对每条被证伪的定理，提取**最小具体反例**并在 Lean 4 中写成可检查的证伪引理（如 `theorem counterexample_<name> : ... := by decide` / `native_decide` 或 `#eval` 输出）。

---

## Phase 4 — Go 源码复核与红灯锚定

**禁止停留在 Lean 4 层宣称找到 bug**，必须完成三步现实锚定：

1. **全链路核验**：顺着真实 Go 代码从 `entry -> validation -> kernel -> consumer` 走完反例路径，确认没有上游守卫提前拦截该反例（若上游已拦，更新 Phase 3 的前提分类，检查其他兄弟入口是否漏拦）。
2. **写最小 Go 红灯单测**：在对应包的 `*_test.go` 写下仅针对该反例的回归测试，并在**未修改的 Go 生产代码**上运行 `go test`，亲眼确认它真实失败（类似 TLA+ `hazard_configs` + `go_test_refs`）。
3. **横向兄弟点清扫**：对发现的缺陷模式跑 `git grep` 扫全库兄弟包（例如同类的大小写折叠调用、字节下标复用、帧边界扫描、定宽算术边界等模式），一次收齐所有同类缺陷，避免多轮返工。

---

## Phase 5 — 修复、补证与防漂移闭合

1. **收敛式修复 Go 代码**：若本轮产出了多条缺陷，按 [convergent-review-fix](../convergent-review-fix/SKILL.md) 按单模块小切片修复并执行逐项 5 查；若改动命中 [manifest.json](../../../specs/tla/manifest.json) 映射路径，按 [formal-concurrency-review](../formal-concurrency-review/SKILL.md) 判定是否属于 `Contract-Changing` 并同步检查 TLA+。
2. **更新 Lean 4 模型并跑通无 `sorry` 证明**：
   - 把修复后的算法更新到 Lean 4 模型，完成原目标定理证明；
   - **保留修前反例作为已修复缺陷的回归见证**（类似 TLA+ hazard），证明“旧版本确实违反该定理、新版本满足该定理”；
   - 用 `#print axioms <theorem_name>` 确认仅依赖标准公理（`propext`、`Classical.choice`、`Quot.sound`），无 `sorryAx` 或私加公理。
3. **零翻译成本的防漂移桥**：
   - 对可执行的纯函数核，优先用 **Go 模糊测试 / 属性测试 / 差分语料**（由 Lean 4 可执行参考实现 `#eval` / `lake exe` 生成或双边同输入比对）锁死“未来重构 Go 导致与 Lean 4 模型漂移”的风险。
   - 若缺陷属于可静态拦截的 API 误用类，评估沉淀到 `tools/xopsvet/analyzers/seamguard`（须遵循真实符号校验约束）。

---

## Phase 6 — 诚实验证与交付报告

按实际触及的文件运行对应命令（**未执行的命令严禁声称通过**）：

- **Lean 4 证明验证**（当存在 `.lean` 文件时）：
  ```sh
  lean <spec.lean>        # 单文件快速校验
  # 若已建立 Lake 工程：
  # lake build
  ```
- **Go 回归与全量验证**（当修改了 Go 代码或测试时）：
  ```sh
  go test -race <impacted_pkg> -run <TestPattern>
  go run ./scripts/ci/verify.go --stage=all
  # 触及跨平台路径（core/osfs, internal/host, core/internal/sshnet 等）时追加：
  # go run ./scripts/ci/verify.go --stage=cross
  ```
- **若触及 TLA+ 映射源码**：
  ```sh
  python3 specs/tla/audit_spec.py --preflight --diff-base origin/master
  ```
- **若修改了文档或 skill**：
  ```sh
  npm run docs:check
  ```

最终按 [references/hunt-report-template.md](./references/hunt-report-template.md) 输出结构化战果单：包含选点准入依据、定理清单、反例与 Go 源码锚点、证明闭合状态与实测命令结果（未修复项仅在私密报告或本地工作区记录，勿提前提交至公开仓库）。
