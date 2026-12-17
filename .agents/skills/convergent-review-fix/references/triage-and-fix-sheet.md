# Triage, Per-Fix 5-Check & Convergence Templates

配合 [SKILL.md](../SKILL.md) 使用；仅保留与当前切片相关的区块，未执行的命令明确写 `NOT RUN`。

---

## 1. Review Triage 表（Phase 2）

```markdown
### Slice & Mode
- **Slice**: `<module-name>` (e.g. `vault`, `transfer/store`, `gate/audit`)
- **Mode / Round**: `<Round 1 | Round 2+ | Debt Audit>` (Round `<1|2>` / 2)
- **Diff Base**: `<origin/master | prev_sha>`
- **Go Prod Files Touched**: `<N>` (budget <= 15)

### Findings Triage
| # | 位置 (`file` / `Symbol`) | 桶 (`Blocker` / `Deferred-历史债` / `Deferred-披露` / `Deferred-门禁`) | 来源 (`本切片引入` / `上一轮遗留` / `既有历史`) | 简述与触发条件 | 处置 / 后续去向 |
| --- | --- | --- | --- | --- | --- |
| 1 | `...` | `Blocker (P1)` | `上一轮遗留` | `...` | 本切片修复 |
| 2 | `...` | `Deferred-披露 (P2)` | `既有历史` | `...` | 留档，不阻断 |
```

---

## 2. 逐项 5 查表（Phase 4）

每条 `Blocker` 占一行；不适用项写 `N/A`，禁止整表笼统写“已检查”。

```markdown
### Per-Fix 5-Check
| # | 修复项 | 1. 返回值无 `_ =` 丢弃 | 2. 错误全链路追到底 | 3. `git grep` 兄弟点清零 | 4. 锁边界 / `WithoutCancel` / `defer` | 5. TLA+ 对偶 / 真实符号测试 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `...` | PASS / N/A | PASS (`A -> B -> C`) | PASS (`grep: ...` = 0 残留) | PASS / N/A | PASS / N/A |
```

---

## 3. 收敛裁决（Phase 6）

```markdown
## Verdict: <APPROVE & MERGE | NEXT DELTA ROUND (2/2) | STOP & ESCALATE>

### Verification
- `audit_spec.py --preflight --diff-base <base>`: `<PASS | FAIL | NOT RUN | N/A>`
- `verify.go --stage=formal --require-tlc [--formal-module=<Mod>]`: `<PASS | FAIL | NOT RUN | N/A>`
- `verify.go --stage=all`: `<PASS | FAIL | NOT RUN | N/A>`
- `verify.go --stage=cross`: `<PASS | FAIL | NOT RUN | N/A>`
- `npm run docs:check`: `<PASS | FAIL | NOT RUN | N/A>`
- **Rework overlap (`Round 2+`)**: `<M>/<N>` Go prod files (`<pct>%`)

### Summary
- **Fixed Blockers**: `<count>` (list `#1, #2, ...`)
- **Remaining Blockers**: `<0 | list with exact closure criterion>`
- **Deferred (Non-Blocking)**: `<count>` (`历史债: X, 披露: Y, 门禁: Z`)
- **Next Action**: `<Merge slice / Run Round 2 on <sha>..HEAD / Escalate decision to user>`
```
