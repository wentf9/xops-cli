# XOps v2

## Verification

Run from repo root without setting `GOWORK=off` externally:

```sh
go run ./scripts/ci/verify.go --stage=all     # xopsvet + core + root (--stage=xopsvet|core|root, --pkg)
go run ./scripts/ci/verify.go --stage=e2e     # compiled-binary & sshd process-level E2E tests (-tags=e2e)
go run ./scripts/ci/verify.go --stage=cross   # windows/darwin/freebsd cross-build, vet, lint
go run ./scripts/ci/verify.go --stage=dst     # deterministic simulation tests
go run ./scripts/ci/verify.go --stage=formal  # TLA+ static audit + manifest gate + TLC nominal & hazard checks (--require-tlc)
for f in specs/lean/*.lean; do lean "$f" || exit 1; done  # L0 Lean 4 unbounded semantic & algebraic proofs (pure stdlib)
python3 specs/tla/audit_spec.py --preflight --diff-base origin/master  # diff-aware TLA+ impact & budget-shrink check
npm run docs:check                            # bilingual docs & link checks
python3 -m unittest discover -s scripts -p test_ci_changes.py -v
```

## Anti-Review-Loop Gate (Formal & Concurrency Changes)

- Follow the six-layer abstraction boundary in [formal-abstraction-layering.md](docs/development/formal-abstraction-layering.md): **L0 Lean 4 (`specs/lean/*.lean`) proves unbounded semantic, algebraic, parser/boundary, graph, and fixed-width arithmetic contracts; L1 TLA+ (`specs/tla/**`) models bounded protocol, concurrency, and crash-recovery contracts—never translate Go line-by-line into either.** Keep exact timeouts/backoffs (`90ms`, `77ms`), formatting, same-lock sequential branches, and redundant `sync.Once` arms in Go (`xopsvet`, unit tests, `testing/synctest`, DST) and record TLA+ delegations under `delegated_to_go` in [manifest.json](specs/tla/manifest.json). Never write hardcoded `.go:<line>` references in `specs/tla/**` (`TLA-14`); cite `file.go (Symbol)` or contract concepts instead.
- Distinguish **refinement-preserving** Go edits (refactors, tuning, logging, comments, tests, or new callers honoring existing contracts—do **not** edit `.lean`/`.tla`) from **contract-changing** edits (semantic/algebraic/parser/boundary/fixed-width changes—update `specs/lean/*.lean` and verify with `lean` + `#print axioms` with 0 `sorry`; lock order, unlock/IPC windows, disk commit points, fencing semantics, fail-closed rules, or weakened assumptions—update `.tla`).
- Whenever editing `specs/tla/**` or Go paths mapped in `contract_sources` / `assumption_sources` of [manifest.json](specs/tla/manifest.json), run `audit_spec.py --preflight --diff-base origin/master` to inspect the impacted tier (`spec`/`tooling`/`contract`/`assumption`). Whenever any `.tla`/`.cfg` or formal tooling changes, run `verify.go --stage=formal --require-tlc --formal-module=<Mod>` (or full `--stage=formal --require-tlc` for tooling/manifest edits) with 0 TLC warnings, 0 unexercised `cov:hazard-only`, 0 silent `.cfg` budget shrink, and 0 unregistered exemptions in `exemption_limits`.
- Every formally verified fix/protocol must pair a registered hazard `.cfg` reproducing the pre-fix violation when its fault constant is flipped to `TRUE`, anchored via `go_test_refs` to at least one real Go regression test (`*_test.go::Test*`).
- Never collapse invariant-relevant Go lock-release, IPC, or two-step disk commit boundaries into one atomic TLA+ step (do not game `TLA-10` complexity warnings by merging real boundaries or stripping comments); avoid cross-process telepathy, unexempted `SF_*`, and `0..1` `TypeOK` counter bounds shadowing `<= 1` / `< 2` safety invariants.
- After fixing any cross-cutting Go invariant, sweep sibling call sites and outer DI wiring (`cmd/xops/`), encode repeat bug classes in `tools/xopsvet`, and run full `verify.go --stage=all` before merging parallel changes.
- Treat green automated gates as the **entry ticket** to review, not proof of correctness: human/peer review must focus on (1) Go-to-spec semantic fidelity & abstraction hygiene (neither under-splitting real seams nor over-specifying Go internals), (2) hidden pruning/symmetry/fault assumptions inside `.tla` or unverified preconditions inside `.lean`, and (3) every entry in the printed `[exemption-ledger]`. Follow the full workflows in [formal-concurrency-review](.agents/skills/formal-concurrency-review/SKILL.md) and [lean4-formal-falsification](.agents/skills/lean4-formal-falsification/SKILL.md).

## Non-Negotiable Safety Rules

- Never run unauthorized `git push`, force-push, merge main, or bypass CI/lint gates.
- Never connect dev runs or tests to real user servers/hosts (use `core/internal/sim` or loopback stubs).
- Never claim unexecuted commands passed; keep code comments accurate when editing logic.
