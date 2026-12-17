# Go Regression, Horizontal Sweep & Boundary Checklist

Use this checklist for every Go production/test diff touching concurrency,
locking, lifecycle, recovery, security gates, or persistence.

## 1. Horizontal Sweep (Prevent 3-Round Partial Patches)

Whenever a fix enforces a cross-cutting invariant at one call site, run `git grep`
to verify **every** sibling call site and entry point handles it identically:

- **MCP / Gate error semantics**: `gate.IsHalted()` vs pure client cancel across
  *all* tools (`tool_exec`, `tool_gui`, `tool_pty`, `tool_nodes`, `tool_tunnel`,
  `tool_tunnel_ttl`, `nodeops/*`, `wirecodec/*`), plus `Server.Close` > `GateHalted`
  precedence across HTTP (`auth`, `transfer`, `sse`, `DELETE`) and stdio handlers.
- **Context cancellation & framing**: `ctx.Err()` checked under lock in *both*
  `SendFrame` and `SendKeepalive`; terminal `WithoutCancel` applied consistently
  to mandatory `haltedOwn` `-32001` writes; `WriteFinal` + persistent error latch.
- **Lifecycle tracking & retention**: Every error exit between `Stage`/`Add` and
  `Finalize`/`Remove` releases or retains the entry *(e.g., `FileSink` `active ->
  retained` on `buildErr`, `CanonicalJSON`, `Record` append failure, `Unstage` failure)*.
- **Fencing & superseding**: Every WAL persist failure path calls `MarkSuperseded()`
  and drops handles *(e.g., `applyChunkWithWriter`, `advanceTransferFSM`, `registerStreamSession`)*.
- **Outer DI wiring**: Sweep `cmd/xops/wire_*.go`, `cmd/xops/adapters_wire.go`,
  and `cmd/xops/hooks_*.go` so every mode (`CLI`, `MCP`, `non_interactive`,
  `key_file`, default vs configured store) wires required hooks/evictors cleanly.

## 2. Fix-Induced Regressions (Audit the Fix Itself!)

Ask: *"What new bug could this fix itself introduce?"*

- **Shared helper conflation**: Did a helper reuse `Read` degradation semantics
  for `Evict` / `Lock` / `Revoke` / `Delete` (turning a security-critical action
  fail-open)? *(Keep read-unavailable and evict-absent predicates strictly separate.)*
- **Callback vs lock-acquisition error confusion**: After `WithLockedFile` /
  `WithSidecarLock` / `WithManagedHandle`, distinguish errors returned by the
  **lock acquisition** from errors returned by the **user callback** (e.g., track
  an `entered` sentinel) so missing files or permission errors inside the callback
  never fall back to unlocked execution or recreate lockfiles.
- **Post-`Close()` / post-drain resurrection**: If a fix adds `incTeardownPending()`,
  `WaitGroup.Add()`, or map insertion from a caller not awaited by `Close()`, is
  there a seal (`tdSealed`, `b.closed`, `acqClosed`, `s.closed`) preventing late
  callers from resurrecting work or leaking handles after `Close()` drained?
- **Empty / brand-new target rollback**: If rollback checks disk state before
  deleting staged artifacts (fail-safe on EIO), verify `ports.ErrNotFound` on a
  brand-new `Clone` / `Init` target *does* clean up orphan staged directories/files.
- **Asymmetric two-sided protocol changes**: If one component starts rejecting a
  state *(e.g., `PruneSupersededGeneration` rejecting `[CommitStarted, Aborted]`
  with `ErrRevisionConflict`)*, verify the caller/planner (`xfrcore` `pruneList`)
  and retry loop agree — otherwise you introduce a recovery livelock.
- **Boolean/condition copy-paste drift**: Check derived flags match their source
  *(e.g., `done := peerReadEOF || !hasHalfClose` vs `sendClose := done && !clientClosed`)*.
- **Panic & `select` randomness**: Check `defer` cleanup on callback panic waits
  for in-flight senders (`acqSenders.Wait()`) and drains buffered channels *before*
  closing `done`; after `select { case v := <-ch: ... case <-closedCh: ... }`,
  re-check `closed.Load()` when `ch` and `closedCh` can both be ready.
- **Operator vs client cancel**: Confirm UI/operator cancel (`ErrApprovalCanceled`,
  `ctxCause == nil`) and HTTP TCP disconnect (`context.Canceled` without
  `ErrClientCancelled`) are never confused with explicit client `notifications/cancelled`.
- **Outcome severity & clock monotonicity**: Confirm outcomes never downgrade
  (`unknown > failed > not_started > succeeded`; `!Succeeded()` before
  `isContextCancelErr`), TTL uses monotonic + wall clock and is re-checked across
  blocking waits, and replay tables fail closed instead of evicting unexpired nonces.

## 3. Lock Hygiene & Cross-Package Coupling

- **No cancel / callback / hook / I/O under mutex** unless explicitly documented
  as part of an acyclic lock order (collect `cancel` / `cancelSend` funcs into a
  slice under lock and invoke **after** `Unlock()`, latching cause first-caller-wins
  under the lock to prevent split-brain).
- **Verify acyclic lock order** across the whole diff (and document any new lock
  edge, e.g. `deniedWriteMu -> mu`, `slots.mu -> {tdMu, actor.ctrlMu}`,
  `vault.meta.json.lock -> v.mu / agent IPC`).
- **Cross-package re-entrancy**: If adding a new lock around a sink/port call
  *(e.g., `deniedWriteMu.RLock()` around `sink.Record`)*, inspect **all** boundary
  hooks, callbacks, and tests in downstream packages (`mcpruntime`, `engine`, `cmd`)
  for synchronous re-entrant calls back into the locked type (`gate.Halt()`).

## 4. Adjacent-Layer & Platform Assumptions

- **File creation / append**: Does `Seq > 1` WAL append avoid `O_CREAT` / `FILE_OPEN_IF`
  (`AppendLineExisting`)? Does `Seq == 1` use `CreateExclusive` and clean 0-byte orphans?
- **Windows vs POSIX**: Does append-rollback `Truncate` work when the handle only
  has `FILE_APPEND_DATA` (without `FILE_WRITE_DATA`)? Are `EROFS` /
  `ERROR_WRITE_PROTECT` / `ECONNRESET` / `WSAECONNRESET` / `io.ErrUnexpectedEOF`
  all mapped consistently? Are parent-dir fsync no-ops on Windows disclosed?
- **Remote SFTP / transport**: Are optional extensions (`fsync@openssh.com`)
  tolerating `FX_OP_UNSUPPORTED` without swallowing real I/O errors? Are
  post-`Remove` / post-apply errors kept opaque (`DurabilityOutcomeUnknown`)
  unless `src` still exists and anchors prove non-application?
- **Test-only reverse-boundary coverage**: Confirm tests cover not just the happy
  fix, but (a) persistent failure stays fail-closed, (b) late post-`Close()` callback
  does not resurrect state, and (c) the new lock/hook does not self-deadlock.
