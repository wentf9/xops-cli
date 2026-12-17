---
name: convergent-review-fix
description: >-
  Bounded, convergent workflow for running code/formal review, triaging findings
  with hard stopping criteria, fixing defects in small single-module slices,
  running a 5-point per-fix self-audit (preventing half-fixes and rework), and
  closing with delta-only re-review. Use when asked to review a branch or PR,
  address review feedback, fix multiple issues from an audit, or stop
  multi-round review loops (especially on Go concurrency, persistence, or TLA+
  changes). 中文触发：收敛式 review、处理 review 意见、防反复 review、分批修复、
  增量复审、大分支收口。
---

# Convergent Review & Fix Workflow

把 review → 修复 → 复审收敛在 **1–2 轮**内，消除三类导致无限循环的根因：
1. 跨多模块巨型提交导致的“半截修复 / 二次返工”；
2. 每轮无界重扫全库历史债与注释/免责声明咬文嚼字；
3. 防护门禁/正则脚本在修复过程中不断扩张并引入假绿。

> **与 [formal-concurrency-review](../formal-concurrency-review/SKILL.md) 的分工**：
> 本 skill 负责**流程控制**（范围锁定、分级止损、切片粒度、提交前 5 查、收敛判定）；
> 当某个切片涉及 `specs/tla/**` 或 [manifest.json](../../../specs/tla/manifest.json) 映射的 Go 源码时，
> 调用 `formal-concurrency-review` 执行该切片内的 TLA+ 与 Go 并发语义清单，勿在本文重复清单。
> 分层边界见 [formal-abstraction-layering.md](../../../docs/development/formal-abstraction-layering.md)。

```text
Phase 1 锁范围 ─▶ Phase 2 分级止损 ─▶ Phase 3 单模块小批修复
                                              │
Phase 6 增量复审/收敛 ◀─ Phase 5 最小诚实验证 ◀─ Phase 4 逐项 5 查
```

## 硬性预算（Anti-Loop Invariants）

- **单切片单模块**：每个修复 commit / PR 只处理 **1 个模块**（禁止把多个核心子系统 + 工具链塞进同一个 mega-commit）。
- **单切片文件上限**：单次修复建议 `<= 15` 个 Go 生产文件；超出时先拆分为顺序切片，逐片完成验证与提交。
- **最多 2 轮复审**：单个切片默认最多经历 `Round 1` + `Round 2`（共 2 轮）；若第 2 轮结束后仍有 `P0/P1`，必须停止自动循环，改为拆分或向用户升级决策。
- **冻结门禁扩张**：业务/并发修复切片中**不得**顺手扩张 `audit_spec.py` 正则解析器或新增“防假设性恶意绕过”的静态规则；仅当现有门禁对**真实仓库代码**产生假绿（如目标符号不存在）时，作为独立最小项修复。

---

## Phase 1 — 锁定范围与轮次模式

开始前先明确本次属于哪一种模式，**严禁混用**：

| 模式 | 对比基线 `<base>` | 允许审查的范围 | 允许做出的改动 |
| --- | --- | --- | --- |
| `Round 1`（首次切片审） | `origin/master` 或切片起点 | 当前切片的 `git diff <base>` 及直接邻接调用链 | 修复本切片引入或直接暴露的 `P0/P1` |
| `Round 2+`（增量复审） | 上一轮修复提交 `prev_sha` | **仅限** `prev_sha..HEAD` 及该增量直接触及的上下游边界 | 修复上一轮引入的回归、半截修复、漏扫兄弟点 |
| `Debt Audit`（历史债专项） | 显式指定目标包 | 指定目录/模块 | **只输出清单或单开 PR**，不得阻断正在收口的分支 |

先执行规模检查（在仓库根目录，不要设置 `GOWORK=off`）：

```sh
git diff --stat <base>
```

若 `git diff --stat <base>` 跨越多个模块且目标只是“收口当前分支”，先切回 `Round 2+`（锁定到 `HEAD~1..HEAD`），或按模块拆成独立切片依次处理。

---

## Phase 2 — 分级分流（硬停止准则）

每条 review 发现**必须**落入以下 4 个桶之一，按 [triage-and-fix-sheet.md](./references/triage-and-fix-sheet.md) 的模板登记：

| 桶 | 判定标准 | 是否阻断当前合入？ | 处理方式 |
| --- | --- | --- | --- |
| **`Blocker (P0/P1)`** | 真实 Go 正确性/并发/死锁/数据损坏/fail-open 缺陷；使既有 TLA+ 安全/活性/hazard 结论为假的模型失真；门禁对**真实代码**的假绿（如错写目标符号） | **是** | 纳入本切片修复 |
| **`Deferred — 历史债`** | `<base>` 之前早已存在、且未被本切片 Diff 改动或新暴露的缺陷（如外围未建模目录中的旧 bug） | **否**（除非本切片直接触发 P0） | 登记为后续独立 issue/PR |
| **`Deferred — 披露/措辞 (P2)`** | `out_of_scope`、`budget_notes`、注释精确度微调、README 措辞收紧（代码与证明行为未变） | **否** | 记录留档，**禁止因此打回开启新一轮 review** |
| **`Deferred — 门禁加固 (P2)`** | 针对假设性恶意绕过的解析/规则增强（如间接方法值、多行 `.cfg` 边缘写法、额外正则防线） | **否** | 默认拒绝在修复中顺手加入；确需增强时单开独立任务 |

> **关键规则**：若 `Blocker` 数量为 0，即使 3 个 `Deferred` 桶非空，也必须直接给出 `APPROVE & MERGE`。

---

## Phase 3 — 分批执行修复（单切片）

1. **按模块排队列**：将所有 `Blocker` 按模块分组（如 `vault`、`transfer/store`、`gate/audit`、`mcpruntime`、`pool`、`muxstream`、`actor`、`tooling`）。每次只激活 **1 个模块切片**。
2. **修一项、清一项**：不要把 10 个 bug 全部先草改一遍再“最后统一扫兄弟点”。每修完 **1 条 `Blocker`**，立刻在同一上下文里完成它的兄弟点扫描与单测，再进入下一条。
3. **跨层接缝顺手登记**：若某条修复源于 `manifest.json` 漏映射的底层依赖（如 `transport`、`osfs`、`cmd/xops` DI、`tools`），仅补充直接相关的文件路径到 `assumption_sources`（勿整目录倾倒）。
4. **门禁/静态规则真实符号约束**：新增或修改 `tools/xopsvet` 规则或 `specs/tla/audit_spec.py` 检查时，**禁止仅用 `analysistest.WriteFiles` 里的手写假接口/假类型证明规则有效**——必须用 `git grep` 或真实包加载测试确认每个 `PkgPath`、`Receiver`、`Method` 在仓库真实代码中存在。

---

## Phase 4 — 提交前逐项 5 查（消除半截修复）

在结束当前切片并运行验证前，对**每一条已修复的 `Blocker`** 逐条核对以下 5 项（填写 [triage-and-fix-sheet.md](./references/triage-and-fix-sheet.md) 中的 5 查表）：

1. **返回值与签名** — 改了函数签名或新增返回值？运行下方命令确认 diff 中没有新增静默丢弃：
   ```sh
   git diff -U0 <base> -- '*.go' ':!*_test.go' | grep -E '^\+[^+].*\b_\s*=' || true
   ```
2. **错误全链路** — 改了错误判断、sentinel 或 `Wrap`？从 **产生点 → 中转/重试层 → 最终消费/映射层** 追到底，确认重试耗尽或上层解包后不会被 `errors.Is` 重新误判或吞掉。
3. **兄弟点清零** — 抽了统一 helper 或修了某类模式？对原等价语句/同类函数跑 `git grep`，确认同文件、同包、所有入口及 `cmd/xops/` DI 接线**零残留**（例如同一类清零、同一类 `NoClobber`、同一类 `Recover*` 入口）。
4. **锁边界与清理上下文** — 在锁附近移动了语句？写明它与持锁者的 `happens-before`（勿在不知情下把状态递增移出锁外）。新增失败清理 / `evict` / `rollback` / `Close` 路径？
   - 默认假设进入清理时 `ctx` 可能已取消，改用 `context.WithoutCancel(ctx)` + 有界超时；
   - `Close` / 回调 / hook 路径若可能 panic，确认用 `defer` 关闭通道、释放锁并通知所有等待者；
   - 等待通道时确认是否应 `select` 响应 `ctx.Done()`。
5. **TLA+ 对偶与测试真实性** — 改了 `.tla` 守卫、状态或属性？
   - 同步检查**对偶项**：放宽事件触发 PC 时核对 `Eligible` 守卫；收窄活性前提（如 `closed → closeCalled`）时核对补齐其余退出路径活性；新增动作时不要塞进既有组合 `WF_vars`；
   - 确认新增/修改的测试能**真正在修前代码上失败**，且覆盖失败保持 fail-closed 与重复/并发关闭路径。

---

## Phase 5 — 最小诚实验证

按切片实际影响运行对应命令（**未执行的命令严禁声称通过**）：

- **仅改 Markdown / docs / skill**：
  ```sh
  npm run docs:check
  ```
- **改了单模块 `.tla` / `.cfg`**：
  ```sh
  python3 specs/tla/audit_spec.py --preflight --diff-base <base>
  go run ./scripts/ci/verify.go --stage=formal --require-tlc --formal-module=<Mod>
  ```
- **改了 `manifest.json` / `audit_spec.py` / `check.sh`**：
  ```sh
  go run ./scripts/ci/verify.go --stage=formal --require-tlc
  ```
- **改了 Go 代码 / `xopsvet`**：
  ```sh
  go run ./scripts/ci/verify.go --stage=all
  ```
- **触及跨平台路径**（`core/osfs/`、`internal/host/`、`cmd/xops/`、`core/internal/sshnet/` 等）：
  ```sh
  go run ./scripts/ci/verify.go --stage=cross
  ```
- **返工热点自检**（仅在 `Round 2+` 时执行）：对比上一轮修复提交的 Go 生产文件重叠度；若重叠率 `> 40%`，必须在总结中说明返因并确认本次已清光兄弟点：
  ```sh
  comm -12 \
    <(git show --name-only --format="" <prev_sha> | grep -E '\.go$' | grep -v '_test\.go$' | sort) \
    <(git diff --name-only <prev_sha> | grep -E '\.go$' | grep -v '_test\.go$' | sort)
  ```

验证通过后，按**单切片 1 commit** 的粒度提交，不要把下一个模块的改动混入本次 commit。

---

## Phase 6 — 增量复审与收敛判定

- 复审者**只能**以 `Round 2+` 模式审查 `prev_sha..HEAD` 及其直接邻接边界，不得回溯整条历史分支重开全库审计。
- 按以下规则输出最终裁决（使用 [triage-and-fix-sheet.md](./references/triage-and-fix-sheet.md)）：
  - **`APPROVE & MERGE`**：增量中 `0` 条 `P0/P1` `Blocker` 且必需验证全部通过。`Deferred` 清单随附供后续跟进，**不阻断合入**。
  - **`NEXT DELTA ROUND (2/2)`**：增量中仍有 `>= 1` 条 `P0/P1` `Blocker`，且当前为 `Round 1`。仅修复这几条，再做最后一次增量复审。
  - **`STOP & ESCALATE`**：已完成 `Round 2` 仍有未解 `P0/P1` `Blocker`（或单切片返工重叠持续 `> 40%`）。**立刻停止自动循环**，向用户汇报剩余争议项，拆出独立分支或做设计取舍。
