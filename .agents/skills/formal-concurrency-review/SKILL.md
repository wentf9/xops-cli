---
name: formal-concurrency-review
description: >-
  Adversarial review and pre-review self-audit workflow for XOps v2 TLA+ formal
  specifications and Go concurrency, persistence, or crash-recovery bug fixes.
  Use when reviewing a PR/diff, auditing specs/tla/** or mapped Go sources in
  specs/tla/manifest.json, or preparing concurrency/protocol changes for review
  to prevent multi-round review loops and Goodhart fake-green passes.
---

# Formal & Concurrency Review (`xops-cli`)

Prevent multi-round review loops on TLA+ specs (`specs/tla/**`) and concurrent /
crash-recovery Go code. This skill serves **both** modes:

- **Reviewer mode**: audit a diff/PR and emit a single, complete, actionable verdict.
- **Author pre-review mode**: run the exact same checks *before* asking for review.

> **Core Principle**: Passing automated gates is the **entry ticket** to review,
> not proof of correctness. Machines verify syntactic consistency, coverage,
> manifest sync, and known seam rules; **your job is to audit what machines
> cannot verify**: Go-to-TLA+ fidelity, hidden pruning/telepathy, exemption
> legitimacy, horizontal sibling misses, and fix-induced regressions.

## Step 1 — Run the Entry-Ticket Machine Gate

Never spend review bandwidth on mechanical drift that existing scripts already catch.
Run from repo root (without setting `GOWORK=off` externally):

```sh
python3 -m unittest discover -s specs/tla -p "test_*.py" -v
python3 specs/tla/audit_spec.py --preflight --diff-base origin/master
```

- If `audit_spec.py` fails (`TLA-01`..`TLA-15`), return `BLOCK` immediately with the exact failing rule(s).
- Inspect the reported tier (`spec`, `tooling`, `contract`, `assumption`) for each entry in `impacted_modules`. TLC does not execute Go code:
  - If any module is impacted at tier `spec` (`.tla`/`.cfg` edited), verify TLC passed for the impacted modules (or all modules if `tooling` such as `check.sh` / `manifest.json` / `audit_spec.py` changed).
  - If modules are impacted only at tier `contract` or `assumption` (Go-only edit), do **not** demand a redundant TLC re-run unless you determine in Step 2 that the edit is `Contract-Changing` or breaks an assumption (requiring a `.tla` update).

```sh
go run ./scripts/ci/verify.go --stage=formal --require-tlc
# Fast single-module iteration:
# go run ./scripts/ci/verify.go --stage=formal --require-tlc --formal-module=<Mod>
```

- If any Go file changed, require full cross-module verification before merge (never accept single-package tests alone on shared primitives or parallel branches):

```sh
go run ./scripts/ci/verify.go --stage=all
```

Confirm zero TLC `Warning:` lines, zero unexercised `cov:hazard-only` spans, zero silent `.cfg` budget shrinkage, and inspect every line printed in `[exemption-ledger]`.

## Step 2 — Classify the Diff & Inspect Real Code (Not Just Subjects)

1. Run `git diff --stat origin/master...HEAD` (or target diff range) and inspect the full diff of every touched `.tla`, `.cfg`, `manifest.json`, and production `.go` file.
2. **Classify the change along the abstraction boundary** (see [formal-abstraction-layering.md](../../../docs/development/formal-abstraction-layering.md)):
   - `Non-Protocol` (tests, unmapped helpers, formatting, callers honoring `xopsvet` rules)
   - `Refinement-Preserving` (refactors, internal data structures, numeric timeout/capacity tuning, logging/comments preserving existing contracts)
   - `Assumption Check` (`assumption_sources` changed; verify underlying primitive axioms still hold)
   - `Contract-Changing` (lock order, unlock/IPC window, disk commit order, fencing semantics, fail-closed rule, or safety/liveness commitment changed)
   - **Rule**: Do **not** demand `.tla` edits on `Refinement-Preserving` Go PRs, and do **not** demand pushing data structures, millisecond constants, or redundant `sync.Once` arms into `.tla`.
3. Check whether the diff crosses **layer boundaries**:
   - Modeled core (`contract_sources` in `specs/tla/manifest.json`)
   - Adjacent lower layer / assumptions (`assumption_sources`, e.g., `osfs/locking.go`, `osfs/fs_*.go`, `sys/errno_*.go`, `SyncFrameWriter`, OS errno/socket buffer, Windows vs Unix handle permissions)
   - Outer DI wiring (`cmd/xops/wire_*.go`, `cmd/xops/adapters_wire.go`)
   - Cross-package callers & test hooks (e.g., `mcpruntime` tests calling `Gate.Halt()` inside `SimAuditSink` boundary hooks)
4. Check for **Goodhart gaming** in the diff:
   - Did the author touch `TLA-10` warnings by merging two lock-separated actions into one atomic step or stripping comments? **Reject.**
   - Did the author keep `.cfg` constants unchanged while adding stricter guards, smaller fault caps, or extra symmetry pruning inside `.tla`? **Investigate and require proof of losslessness.**
   - Did a new `hazard_configs` entry invent a toy toggle disconnected from the actual pre-fix Go code? **Reject.**
   - Did the author bypass `xopsvet` (`SG-21`..`SG-23`) via helper/indirection instead of fixing the underlying invariant? **Reject.**

## Step 3 — Perform the Adversarial Semantic Audit

Read and apply both reference checklists against the actual diff in **one thorough pass** (aim to surface *all* classes of defects at once rather than drip-feeding one per round):

1. **TLA+ fidelity & anti-vacuity audit** (whenever `.tla`, `.cfg`, or mapped Go files changed):
   - Follow [references/tla-fidelity-checklist.md](./references/tla-fidelity-checklist.md).
   - Verify every Go `Unlock() -> I/O or callback -> Lock()`, IPC boundary, and 2-step disk/rename commit is split across distinct TLA+ steps.
   - Verify every new/modified hazard `.cfg` faithfully models the **real** pre-fix Go bug, fails with the expected property, and is anchored via `go_test_refs` to a real Go regression test that genuinely fails when the Go fix is reverted.
   - Audit every entry in `[exemption-ledger]` (`audit:allow-sf`, `audit:allow-typeok-01`, `audit:allow-no-deadlock`, `cov:defensive-unreachable`) and any delta to `exemption_limits` in `manifest.json`.
2. **Go regression, horizontal sweep & boundary audit** (whenever `.go` files changed):
   - Follow [references/go-regression-checklist.md](./references/go-regression-checklist.md).
   - Run targeted `git grep` sweeps for the fixed pattern across **all** sibling files/packages and `cmd/xops/` DI wiring (do not stop at the single file the diff touched).
   - Audit the fix itself for **fix-induced regressions** (shared helpers conflating read vs evict/fail-closed semantics, post-`Close()` late callbacks, callback errors mistaken for lock errors, asymmetric two-sided fixes like `PruneSupersededGeneration` vs `pruneList`, Windows append-handle limits, calling `cancel()` or callbacks while holding a mutex).
   - Check lock-order changes against **cross-package** callers and boundary test hooks.

## Step 4 — Check Anti-Loop Promotion & Cross-Platform Scope

- **Repeat bug class?** If the same horizontal-miss or dangerous-API class occurred (or could recur across sibling packages), require encoding a type-checked rule in `tools/xopsvet/analyzers/seamguard` (with `analysistest` coverage) rather than relying on memory or comments.
- **Cross-platform paths touched?** (`core/osfs/`, `internal/host/`, `core/internal/pool/`, `core/internal/gate/`, `core/internal/sshnet/`, `core/internal/usecase/`, `cmd/xops/`): require `go run ./scripts/ci/verify.go --stage=cross` (and verify Windows-specific assumptions like `FILE_APPEND_DATA` truncation, parent-dir fsync no-ops, `afunix.sys` `WSAECONNRESET`).
- **Missing mapping?** If a fix added or modified a core protocol file or lower-layer/DI file that a TLA+ spec depends on, verify it is listed in `specs/tla/manifest.json` under `contract_sources` (core state machine) or `assumption_sources` (underlying primitive axiom) — never dump an entire unrelated directory (e.g., all of `internal/host/sys` or `mcpruntime/tools`).

## Step 5 — Emit the Structured Verdict

Format your final output using [references/review-report-template.md](./references/review-report-template.md):

- **`BLOCK`**: Entry-ticket machine gate failed, missing required evidence, or Goodhart gaming detected (do not approve until re-run).
- **`REQUEST_CHANGES`**: Concrete semantic fidelity gap, vacuity/telepathy/pruning defect, Go bug, horizontal miss, or fix-induced regression. Group findings by severity (`P0`/`P1`/`P2`), cite exact `file:line` and symbol names, and state the exact closure criterion (spec change + Go fix + test/hazard + command).
- **`APPROVE`**: All entry-ticket gates ran and passed (never claim unexecuted commands passed), zero unresolved `P0`/`P1` findings, every exemption justified, and known modeling boundaries honestly disclosed in comments/`README.md`.
