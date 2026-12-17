# TLA+ Fidelity & Anti-Vacuity Checklist

Use this checklist for every change touching `specs/tla/**` or Go sources mapped
in `specs/tla/manifest.json`. Check the **actual Go code** side-by-side with the
`.tla` diff; never trust comments or 100% coverage alone.

## 1. Lock-Boundary & Non-Atomic Step Parity

> **Balance rule**: Only split boundaries that are **observable across concurrency/crash domains and affect at least one safety or liveness property** (see [formal-abstraction-layering.md](../../../../docs/development/formal-abstraction-layering.md)). Keep same-lock sequential `if`/assignment blocks atomic; do not demand line-by-line Go translation.

For every Go function touched by the diff, verify none of the following invariant-relevant boundaries were collapsed into a single atomic TLA+ transition:

- `mu.Unlock() -> I/O / channel send / callback / cancel() -> mu.Lock()`
  *(e.g., `recordDeniedAudit` check vs `sink.Record`, `Session.mu` -> `reqCancel`,
  `Session.mu` -> `FrameSink.mu`, `attachResource` -> `scheduleResourceClose`,
  `slots.mu` -> `sendUnpinIfBound`, `s2cMu -> b.mu -> s2cMu`).*
- Two-step filesystem or lock cleanup (`TryLock + Truncate + Unlock` -> `Remove`,
  `Rename` -> `syncParent`, `Fetch` -> `LockShared` re-verify -> install handle).
- Asynchronous kernel/transport buffering between processes
  *(e.g., Unix socket `opStore` frame written, caller times out & drops lock,
  daemon reads delayed frame later; `LstMsgListenerClosed` vs in-flight server pump).*
- Snapshot-batch loops (`popAll()` once, then execute each item while allowing
  mid-batch `Stop()`, cancel, reentrant calls, and panic).

## 2. Zero Telepathy & Oracle Guards

Reject any action whose guard reads state that the real Go goroutine or process
cannot observe without a synchronization mechanism:

- Server reading client RAM (`acceptCh`, `closeQueue`, `~listenerClosed`) instead
  of local state + wire EOF/EPIPE.
- Client or reconciler peeking at another goroutine's private map (`waiterState`,
  `actorPinned`) or unobservable ground truth (plaintext `DEK`, `destCommitted`,
  "no peer has `CommitStarted`").
- `StaleLowerGen*` or peer-race actions disabled while the primary driver is in
  active/pruning phases, or guarded by "no conflict exists" instead of modeling
  the real lock/fencing barrier (`WALCanAppendCommitStarted`, `minEpochs`, `metaLock`).
- Local close/exit wiping the peer's in-flight receive buffer or resetting
  monotonic wire/atomic observers (`srvS2CState`, `c2sWireState`, `rootAbortClaimed`).

## 3. Invariant Vacuity, Circularity & Temporal Modality

- **Tautological domains**: Are supposedly independent values forced equal
  *(e.g., `wrapFP == DEK` making `FP = FP => DEK = DEK`)?*
- **Conditional weakening**: Does a safety invariant only hold under a condition
  that excludes the failure mode *(e.g., checking Agent cache only when
  `AgentEntryMatchesDiskMeta`, ignoring stale resurrected RAM after `Vault.Lock`)?*
- **Circular ghost variables**: Do runtime actions read a ghost/spec variable
  *(e.g., `reqCtrlEpoch`, `envVerifyAge`, `recSawLiveLock`)* or lockstep mirror
  counter in guards, then check the invariant against that same variable?
- **Over-broad carve-outs**: Do invariants drop `panicked`, `closed`, or
  `aborted` states *(e.g., skipping `acqSenders = 0` on panic and omitting
  `NoAcceptAfterDone`)?*
- **History erasure**: Do terminal transitions wipe outcome/response/cancel fields
  that invariants inspect?
- **Monotonicity modality**: For "once `P` holds, it never reverts" (e.g.,
  `PoolDrained`, latch irreversibility), verify it uses `[][P => P']_vars`
  (action safety), **not** `closed ~> []P` (which allows `P` to break `0 -> 1 -> 0`!).
- **Bi-directional ownership**: For mutex/turn/map invariants (`InTurnPCs <=> holder`,
  `sharedHolders/exclHolders <=> procPC`), verify **both** directions.
- **`TypeOK` shadowing**: Even beyond `TLA-06`'s naming heuristic, confirm no
  counter checked for `<= 1` / `< 2` is bounded to `0..1` in `TypeOK`.

## 4. Topology, Budget, Fault Model & Hidden Pruning

- **Topology depth matches algorithm**: Does the spec have >= 3 hops if Go
  walks ancestor chains (`isCurrentParent`, `findDeadChainAncestor`, BFS detach)?
- **Backpressure & overflow actually reachable**: Is `|Senders| > BufCap`,
  `|ApprovalReqs| > MaxQueued`, `MaxDials > MaxConns`, `MaxS2CChunks > MaxBufChunks`?
  Check for **one-shot caps** *(e.g., `nextFP = nextDEK` allowing at most 1 Rewrap)*
  or **global budget coupling** *(e.g., `MaxTotalDataChunks = 2` starving one side)*.
- **No unjustified fault immunity**: Can corruption/bit-rot hit synced/mid-file
  records (not only unsynced tail)? Can rollback readback fail with EIO? Can
  pre-commit WAL/disk/IPC writes fail? Can `FileSink` hit `buildErr` / `CanonicalJSON`
  failure or `Close()` while workers are still executing?
- **Silent `.tla` pruning (anti-Goodhart check)**: Even if `.cfg` constants did
  not shrink, inspect any new guard like `OnlyFinal*`, `FaultCount < K`,
  `~AnyUnlockWindow`, or `CHOOSE` symmetry breaking — verify it does not drop
  reachable concurrency interleavings, and check distinct state count didn't collapse.

## 5. Fairness & Liveness Masking

- **No unexempted `SF_*`**: Prefer explicit bounded retry counters under pure `WF_vars`.
- **No helper-mechanism masking**: Could a liveness property pass even if the
  primary wakeup/drain code were deleted? *(e.g., `WF_vars(ExpireApprovalTTL)`
  masking broken `AbortPendingElicits(io.EOF)`, or finite `MaxCtrls = 2` masking
  an unbounded `drainControls()` shutdown loop — use unbounded `FloodToken` or
  disable helper fairness once aborted).*
- **Per-action, per-worker fairness**: Avoid bundling unrelated actions into one
  monolithic `WF_vars(ProgressStep)` that can mask starvation of one worker/kind.
- **Adversarial HOL stalling**: For HOL-freedom claims, exclude **all** stalled
  consumers/peers from fairness (`Accept`, stalled stream's peer write AND app read).

## 6. Hazard Proof & Exemption Ledger

- **No theater hazards**: Confirm flipping `fault_constant = TRUE` corresponds
  directly to removing the real Go fix (not adding an artificial `bad' = TRUE`),
  reproduces the expected property violation, and its `go_test_refs` function
  genuinely exercises the same race/bug on real Go code.
- **Exemption ledger review**: For every entry printed by `audit_spec.py` under
  `[exemption-ledger]`, verify the reason is truthful, the branch is truly
  invariant-protected (not dead code or a missing hazard), and any increase in
  `exemption_limits` is justified.

## 7. Over-Specification & Bilateral Drift Check

Audit symmetrically in the **opposite** direction (prevent turning TLA+ into a
fragile line-by-line Go mirror):

- **No hardcoded Go line numbers (`TLA-14`)**: Reject `file.go:123` anchors in
  `.tla`/`.cfg`; require stable `file.go (Symbol)` or contract concepts.
- **No irrelevant same-lock PC states**: Flag newly added `*_pc` states that sit
  inside the same mutex with no externally observable I/O, blocking, or crash
  point and affect no checked property.
- **No Go implementation leaks**: Flag data-structure internals (`ringQueue`
  wrap-around, sort comparators, index maps, fixed bucket limits like 256),
  concrete timeout/backoff durations (`90ms`, `77ms`), logging/formatting, or
  redundant defensive `sync.Once` arms already guaranteed unreachable by the
  protocol guard (such as `closing.Swap(true)`). Verify they are registered in
  `manifest.json` `delegated_to_go` and tested in the appropriate Go layer
  (`xopsvet`, unit tests, `testing/synctest`, DST).
- **Prefer records & named `UNCHANGED` tuples**: For new or refactored specs,
  flag flattened repeated scalar families (`fooGen`, `fooDEK`, `fooKeyID`, ...)
  when a TLA+ record expresses the same entity cleanly, and avoid bloating specs
  past `complexity_limits.target` / `legacy_overrides` (`TLA-10`).
