# Lean 4 Formal Falsification Templates

配合 [SKILL.md](../SKILL.md) 使用；按当前任务实际执行的阶段裁剪区块，**未执行的命令必须明确写 `NOT RUN`**。

> **披露提示**：在缺陷尚未完成修复与验证闭合前，含具体反例与可利用路径的登记单仅保存在本地工作区或私密追踪中，勿提前提交至公开仓库。

---

## 1. 选点准入卡（Phase 1）

```markdown
### Slice & Admission
- **Topic Slice**: `<short-name>` (e.g. `path-boundary`, `frame-scanner`, `graph-sync`)
- **Go Scope**: `<list of 1-6 core production files / symbols>`
- **Blind-Spot Class**: `<Infinite Input / Ref Semantics | Algebraic & Graph Law | TLA+ Unbounded-N / Machine-Width>`
- **Why Existing 5 Layers Miss It**: `<why TLA+, xopsvet, unit tests, and DST cannot catch this>`
- **Existing Test Blind Spots Observed**: `<what current *_test.go mocked away or assumed>`
- **Target Lean Spec Budget**: `<= 400 LOC` (`specs/lean/<Topic>.lean` or scratch path)
```

---

## 2. 证伪战果登记单（Phase 3 & Phase 4）

每条被试证的定理占一行；一旦某条定理卡住或证伪，必须填写反例与 Go 全链路核验结果。

```markdown
### Falsification Ledger
| # | 定理名与核心性质 | 试证结果 (`FALSIFIED` / `STUCK-ASSUMPTION` / `PROVED`) | 最小反例 / 卡住子目标 | Go 真实锚点 (`file (Symbol)`) | 分类 (`Confirmed Bug P0/P1` / `Contract Gap` / `Upstream Precondition`) | Go 红灯单测 (`*_test.go::Test*`) | 兄弟点 `git grep` 清扫 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `<thm_name>` | `FALSIFIED` | `<minimal input / sequence>` | `<path> (<Symbol>)` | `Confirmed Bug (P0)` | `<test_ref>` (`FAIL` on pre-fix) | `<grep query -> N hits>` |
```

---

## 3. 闭合与防漂移交付报告（Phase 5 & Phase 6）

```markdown
## Outcome: <BUGS_FOUND_ONLY | FIXED_AND_PROVED | ESCALATE_DESIGN_DECISION>

### Lean 4 Artifacts & Axiom Check
- **Spec File**: `<path/to/Topic.lean>` (`<LOC>` lines)
- **Pre-Fix Counterexamples Preserved**: `<list of counterexample lemmas>`
- **Post-Fix Proved Theorems**: `<list of proved theorems>`
- **`#print axioms` Audit**: `<PASS (standard axioms only, 0 sorryAx) | N/A>`

### Verification (Honest Execution Log)
- `lean <file.lean>` / `lake build`: `<PASS | FAIL | NOT RUN | N/A>`
- Targeted Go red->green test (`go test -race ...`): `<PASS (verified fail pre-fix, pass post-fix) | NOT RUN>`
- `go run ./scripts/ci/verify.go --stage=all`: `<PASS | FAIL | NOT RUN | N/A>`
- `go run ./scripts/ci/verify.go --stage=cross`: `<PASS | FAIL | NOT RUN | N/A>`
- `python3 specs/tla/audit_spec.py --preflight --diff-base origin/master`: `<PASS | FAIL | NOT RUN | N/A>`
- `npm run docs:check`: `<PASS | FAIL | NOT RUN | N/A>`

### Anti-Drift & Promotion
- **Differential / Fuzz Bridge Added**: `<path/to/fuzz_or_diff_test.go | Deferred>`
- **xopsvet Promotion Candidate**: `<Yes (rule idea) | No>`
- **Follow-Up / Next Slice**: `<next module or handoff to convergent-review-fix>`
```
