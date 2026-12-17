# Review Verdict & Evidence Template

Use this concise template for the final output of `formal-concurrency-review`.
Omit sections that truly do not apply (e.g., TLA+ fidelity on a Go-only change
with zero mapped modules), and **never** report a command as passed unless you
actually ran it.

```markdown
## Verdict: <APPROVE | REQUEST_CHANGES | BLOCK>

### 1. Entry-Ticket Machine Gate
- `audit_spec.py --preflight --diff-base <ref>`: <PASS | FAIL | NOT RUN> (impacted modules: `<...>`)
- `[exemption-ledger]`: <count> active (<list any newly added/changed exemptions, or "unchanged">)
- `verify.go --stage=formal --require-tlc`: <PASS | FAIL | NOT RUN> (<N> nominal, <M> hazard, 0 warnings)
- `verify.go --stage=all`: <PASS | FAIL | NOT RUN>
- `verify.go --stage=cross`: <PASS | FAIL | NOT APPLICABLE | NOT RUN>

### 2. Findings (Ordered by Severity)
<!-- For each finding: -->
- **[P0|P1|P2] <Short title>** — `path/to/file:line` (`SymbolName`)
  - **Category**: <TLA+ Fidelity | Telepathy/Pruning | Vacuity/Liveness | Goodhart | Go Bug | Horizontal Miss | Fix-Induced Regression | Lock Order | Platform/Layer>
  - **Why it fails / how it triggers**: <Concrete interleaving, missing call site, or counterexample>
  - **Closure criterion**: <Exact Go/TLA+ change + regression test / hazard `.cfg` + command to re-run>

*(If none: "No P0/P1 findings.")*

### 3. Semantic Audit Notes (What Machines Did Not Check)
- **Change classification**: `<Non-Protocol | Refinement-Preserving | Assumption Check | Contract-Changing | Spec Refactor>`
- **Abstraction hygiene (anti-drift)**: `<Confirmed no line-by-line over-specification, no .go:line refs, delegated_to_go intact, TLA-10 target/ratchet status>`
- **Go <-> TLA+ lock-boundary parity**: <Confirmed split / gaps found>
- **Pruning, budgets & Goodhart check**: <Any new guards, `TLA-10` warnings, or budget changes>
- **Horizontal sweep & DI wiring**: <Patterns grepped + outer `cmd/xops/` check>
- **Hazard anchor fidelity**: <Confirm hazard toggles mirror real pre-fix Go code and `go_test_refs` exercise them>
- **Residual / disclosed boundaries**: <Accepted out-of-scope assumptions, e.g. cross-host lockless storage, Windows dir-fsync>

### 4. Follow-Up Anti-Loop Promotion (Optional)
- <Any repeat bug class recommended for `tools/xopsvet/analyzers/seamguard` or `manifest.json` `contract_sources` / `assumption_sources`>
```
