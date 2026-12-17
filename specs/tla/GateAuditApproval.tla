-------------------------- MODULE GateAuditApproval --------------------------
(*
 * Formal TLA+ specification of XOps v2's Gate Write-Ahead Audit Lifecycle,
 * FileSink Active/Retained Split & Compaction Drain, Multi-Step Crash
 * Reconciliation (with real ErrLockBusy contention and RemoveLockedFileSafely's
 * internal unlock-then-unlink gap), Post-Halt Denied Write Fence, Outcome
 * Lattice Monotonicity, and Two-Round TOCTOU + Single-Use Approval TTL Protocol.
 *
 * Process & Scope Architecture (faithful to Go):
 *   - Process p1 runs concurrent workers (Workers = {w1, w2}) sharing ONE
 *     in-memory Gate instance (gate: haltSource, consumedNonces, permitActive,
 *     permitRevoked, plus deniedWriteMu fence) and ONE FileSink (sink: active,
 *     retained, logLines, draining) holding an exclusive kernel flock on p1.lock
 *     (lock: exists, heldBy, staged), with a dirty-close hook that halts Gate
 *     before releasing p1.lock.
 *   - Process p2 / startup FileReconciler (rec) is a separate unhalted OS process
 *     running multi-step ReconcileCrashedAudits: live-peer TryWithLockedFile
 *     (receiving real ErrLockBusy when p1 holds flock), dead-lock claim ->
 *     slow-path append -> truncate & unlock -> 2-step RemoveLockedFileSafely
 *     (TryLock+Truncate+Unlock followed by unlocked Remove).
 *   - Post-Halt Denied Audit Serialization (deniedWriteMu):
 *     * Denied rejections enter "denied_check" before acquiring deniedWriteMu.RLock()
 *       and re-checking g.haltedErr(), then write AuditPhaseDenied in "write_denied".
 *     * Gate.Halt() / triggerHalt / dirty FileSink.Close() acquire deniedWriteMu.Lock()
 *       (NoDeniedWriteInFlight) before setting p1Halted = TRUE, making
 *       NoPostHaltDeniedAudit genuinely non-tautological.
 *   - FileSink Active/Retained Split & Compaction Drain:
 *     * MaxLockLogLines = 2 exercises BOTH concurrent dual-worker execution
 *       (sibling permit revocation and 2-op mid-reconcile crash idempotency) AND
 *       compaction drain blocking (when a second worker stages while sink.active /= {},
 *       it can hit MaxLockLogLines and block in "stage_draining" until sink.active
 *       empties via Unstage or moving to sink.retained on ENOSPC / buildErr).
 *   - Live TTL Verification (zero frozen ghost variables):
 *     * worker[w].issuedAt stays live through challenge_issued, round2_reprobe,
 *       stage_audit, stage_draining, and prewrite_auth; stageAndAuthorize re-checks
 *       IsActiveAt(worker[w].issuedAt, env.clock) both before StageOperation and
 *       right before Record(AuditPhaseAuthorized), unstaging on post-stage expiry.
 *   - Outcome Monotonic Lattice (unknown > failed > succeeded, no artificial cap):
 *     * Workers can invoke ReportOutcome arbitrarily many times while executing
 *       and return succeeded/failed/canceled/unknown; neither subsequent
 *       ReportOutcome(succeeded) nor returning context.Canceled can downgrade
 *       a recorded failed or unknown outcome.
 *   - Compound Faults & Per-Worker Weak Fairness:
 *     * Separate finite fault budgets (MaxDiskFaults for live p1 I/O or buildErr,
 *       MaxRecDiskFaults for close/unlink/reconcile I/O, plus MaxRecCrashes for
 *       mid-reconcile SIGKILL) test compound live+reconcile faults tractably under
 *       per-worker weak fairness \A w \in Workers : WF_vars(WorkerProgress(w)).
 *
 * Source mapping:
 *   - core/internal/gate/gate.go                (NewGate dirty-close hook, MatchesBlockedCommands,
 *                                                Halt, triggerHalt, ReconcileCrashedAudits)
 *   - core/internal/gate/audit_lifecycle.go     (evaluateAndAudit, runBaselineSubAudit,
 *                                                stageAndAuthorize, registerIssuedPermit,
 *                                                finalizeAudit, buildFinalizedAuditEntry,
 *                                                handlePostWriteFailure, recordDeniedAudit,
 *                                                outcomeRecorder)
 *   - core/internal/gate/policy_text_outcome.go (outcomeSeverityRank, selectEffectiveOutcome,
 *                                                classifyCompletedOutcome)
 *   - core/internal/gate/approval.go            (approvalWindow, handleChallengePending,
 *                                                mintAndIssueChallenge)
 *   - core/internal/gate/approval_clock.go      (runInteractiveApproval, promptApprovalWithTTL)
 *   - core/internal/gate/approval_verify.go     (runRound2Reprobe, verifyTokenWithFSM,
 *                                                recordSingleUseEnvelope)
 *   - core/internal/gate/authorized.go          (ReportOutcome, executeAuthorizedScope)
 *   - core/domain/fsm/approval.go               (ApprovalFSM 2-round TOCTOU & verify)
 *   - core/osfs/internal/osfsutil/io.go         (RemoveLockedFileSafely)
 *   - internal/host/audit/reconciler.go         (claimOneLock, reconcileSlowPath,
 *                                                appendAbortedEntries)
 *   - internal/host/audit/sink.go               (StageOperation, tryStageOperation,
 *                                                UnstageOperation, RetainOperation,
 *                                                RegisterBeforeDirtyClose, Record,
 *                                                Close)
 *   (Note: DrainAndClose is wired in cmd/xops/adapters_wire.go, still unmodeled in TLA+.)
 *   - internal/host/audit/lock_holder.go        (holdProcessLockInRoot, serveLockCommands,
 *                                                compactLockWithRetained)
 *)
EXTENDS Integers, FiniteSets

CONSTANTS
    Workers,                \* Concurrent workers inside OS process p1 sharing one Gate (e.g., {w1, w2})
    Nonces,                 \* Finite approval nonce domain (e.g., {n1, n2}) enabling real replay testing
    Profile,                \* "strict_agent" (auto-halts on post-write error)
                            \* or "strict_operator" (never auto-halts on post-write error)
    MaxTime,                \* Finite monotonic clock bound (e.g., 2; TTL = 1 tick)
    MaxRecCrashes,          \* Finite SIGKILL crash budget for startup reconciler retries (e.g., 1)
    MaxDiskFaults,          \* Finite live-p1 disk ENOSPC / finalize-buildErr fault budget (e.g., 1)
    MaxRecDiskFaults,       \* Finite close/unlink/reconcile disk ENOSPC budget (compound faults with live!)
    MaxLockLogLines,         \* FileSink lock-log compaction threshold (e.g., 2)
    ModelPostHaltDeniedBug,  \* FALSE in hardened configs; TRUE in hazard cfg reproducing pre-fix baseline bug
    ModelSkipDeniedWriteFence \* FALSE in hardened configs; TRUE in race hazard cfg disabling deniedWriteMu

ASSUME Cardinality(Workers) >= 2
ASSUME Cardinality(Nonces) >= 2
ASSUME Profile \in {"strict_agent", "strict_operator"}
ASSUME MaxTime \in Nat /\ MaxTime >= 2
ASSUME MaxRecCrashes \in Nat /\ MaxRecCrashes >= 1
ASSUME MaxDiskFaults \in Nat /\ MaxDiskFaults >= 1
ASSUME MaxRecDiskFaults \in Nat /\ MaxRecDiskFaults >= 1
ASSUME MaxLockLogLines \in Nat /\ MaxLockLogLines >= 2
ASSUME ModelPostHaltDeniedBug \in BOOLEAN
ASSUME ModelSkipDeniedWriteFence \in BOOLEAN

Targets          == {"safe", "protectedA", "protectedB"}
ProtectedTargets == {"protectedA", "protectedB"}
OptTargets       == Targets \cup {"NONE"}
OptNonces        == Nonces \cup {"NONE"}

\* Every WorkerPC sits on an observable concurrency, lock-fence, TTL, I/O, or crash boundary.
WorkerPCs == {
    "init", "eval_policy", "challenge_pending", "challenge_issued", "round2_reprobe",
    "denied_check", "write_denied", "stage_audit", "stage_draining", "prewrite_auth",
    "prewrite_unstage", "prewrite_unstage_expired", "register_permit", "executing",
    "postwrite_fin", "pending_halt", "unstage",
    "done_ok", "done_denied", "done_halted", "done_audit_err", "crashed"
}
TerminalPCs   == {"done_ok", "done_denied", "done_halted", "done_audit_err", "crashed"}
Outcomes      == {"none", "succeeded", "failed", "canceled", "unknown", "aborted_by_crash"}
LockHolders   == {"p1", "reconciler", "none"}
HaltSources   == {"none", "postwrite_error", "explicit_halt", "sink_dirty_close"}
RemovePCs     == {"none", "try_lock", "unlink"}
RecPCs        == {"idle", "scanning", "claimed_lock", "rm_try_lock", "rm_unlink"}
FaultKinds    == {"live", "rec"}
RemoveOwners  == {"p1", "rec"}

\* Record domains (audit counters stay 0..2 so TypeOK never shadows NoDuplicateAudit's <= 1)
EnvRecs    == [clock : 0..MaxTime, fsTarget : Targets, enospc : BOOLEAN,
               liveFaults : 0..MaxDiskFaults, recFaults : 0..MaxRecDiskFaults]
P1Recs     == [alive : BOOLEAN, sinkClosed : BOOLEAN, removePC : RemovePCs]
LockRecs   == [exists : BOOLEAN, heldBy : LockHolders, staged : [Workers -> BOOLEAN]]
SinkRecs   == [active : SUBSET Workers, retained : SUBSET Workers,
               logLines : 0..MaxLockLogLines, draining : BOOLEAN]
GateRecs   == [haltSource : HaltSources, consumedNonces : SUBSET Nonces,
               permitActive : [Workers -> BOOLEAN], permitRevoked : [Workers -> BOOLEAN]]
AuditRecs  == [auth : 0..2, fin : 0..2, finOutcome : Outcomes, denied : 0..2]
WorkerRecs == [r1 : OptTargets, r2 : OptTargets, nonce : OptNonces, usedNonce : OptNonces,
               issuedAt : (-1)..MaxTime, outcome : Outcomes, sideEffectRan : BOOLEAN]
RecRecs    == [pc : RecPCs, pendingOps : SUBSET Workers, crashesLeft : 0..MaxRecCrashes]

FalseWorkers == [w \in Workers |-> FALSE]
EmptySink    == [active |-> {}, retained |-> {}, logLines |-> 0, draining |-> FALSE]
EmptyAudit   == [auth |-> 0, fin |-> 0, finOutcome |-> "none", denied |-> 0]
EmptyWorker  == [r1 |-> "NONE", r2 |-> "NONE", nonce |-> "NONE", usedNonce |-> "NONE",
                 issuedAt |-> -1, outcome |-> "none", sideEffectRan |-> FALSE]

VARIABLES
    env,    \* EnvRecs: monotonic clock, mutable remote symlink target, disk ENOSPC & fault budgets
    p1,     \* P1Recs: OS process p1 lifecycle, FileSink.closed, and clean-close removePC
    lock,   \* LockRecs: on-disk p1.lock presence, kernel flock holder, and durable staged map
    sink,   \* SinkRecs: in-memory FileSink active/retained sets, appendedLines, and draining flag
    gate,   \* GateRecs: in-memory Gate haltSource latch, consumedNonces, and active/revoked permits
    audit,  \* [Workers -> AuditRecs]: shared append-only host NDJSON audit log
    wPC,    \* [Workers -> WorkerPCs]: per-worker program counter inside process p1
    worker, \* [Workers -> WorkerRecs]: per-worker approval FSM binding, live TTL, outcome & side-effect flag
    rec     \* RecRecs: separate unhalted peer/startup FileReconciler OS process state

\* Flat tuple inside `vars == << ... >>` so check.sh skips short-circuited `_vars` stutter tokens.
vars == <<env, p1, lock, sink, gate, audit, wPC, worker, rec>>

p1Vars     == <<p1, sink, gate>>
hostVars   == <<lock, audit>>
workerVars == <<wPC, worker>>

\* ---------------------------------------------------------------------------
\* Helper Operators
\* ---------------------------------------------------------------------------

p1Halted == gate.haltSource /= "none"

\* Envelope is active at time t iff 0 <= issuedAt <= t < issuedAt + 1 (TTL = 1 tick)
IsActiveAt(issuedAt, t) == (issuedAt >= 0) /\ (issuedAt <= t) /\ (t < issuedAt + 1)

\* Monotonic outcome severity lattice matching core/internal/gate/policy_text_outcome.go
OutcomeRank(o) ==
    CASE o = "unknown"   -> 3
      [] o = "failed"    -> 2
      [] o = "succeeded" -> 1
      [] OTHER           -> 0

\* Serialization fence matching Gate.deniedWriteMu (audit_lifecycle.go, gate.go):
\* triggerHalt acquires deniedWriteMu.Lock() so no worker is inside write_denied when halted flips TRUE.
NoDeniedWriteInFlight ==
    ModelSkipDeniedWriteFence \/ (\A x \in Workers : wPC[x] /= "write_denied")

\* Lossless dead-variable canonicalization (preserves exact protocol semantics):
\* - Once a worker leaves approval/reprobe, protectedA and protectedB are completely symmetric.
\* - Once no worker can read fsTarget or clock again, normalize them to canonical values ("safe" / MaxTime).
CanonProtected(t) == IF t = "protectedB" THEN "protectedA" ELSE t

NextFS(nextWPC) ==
    IF ~p1Halted /\ (\E x \in Workers :
           nextWPC[x] \in {"init", "eval_policy", "challenge_pending", "challenge_issued", "round2_reprobe"})
    THEN env.fsTarget
    ELSE "safe"

NextClock(nextWPC) ==
    IF \E x \in Workers :
           nextWPC[x] \in {"init", "eval_policy", "challenge_pending", "challenge_issued",
                           "round2_reprobe", "stage_audit", "stage_draining", "prewrite_auth"}
    THEN env.clock
    ELSE MaxTime

\* Shared TTL expiry check on protected targets (used before StageOperation and before Record(Authorized)).
IsExpired(w) ==
    worker[w].r1 \in ProtectedTargets /\ ~IsActiveAt(worker[w].issuedAt, env.clock)

\* Atomic FileSink contract helpers (internal/host/audit/sink.go, lock_holder.go):
\* - SinkRetain moves w from active -> retained on ENOSPC or buildErr, waking drain waiters when active empties.
\* - SinkUnstageOk removes w from active and compacts/clears drain once active empties and threshold/retained apply.
SinkRetain(w) ==
    LET newActive == sink.active \ {w} IN
    [sink EXCEPT !.active = newActive,
                 !.retained = @ \cup {w},
                 !.draining = IF newActive = {} THEN FALSE ELSE @]

SinkUnstageOk(w) ==
    LET newActive == sink.active \ {w}
        nextLines == IF sink.logLines < MaxLockLogLines THEN sink.logLines + 1 ELSE MaxLockLogLines
        compact   == newActive = {} /\ (sink.retained = {} \/ sink.draining \/ nextLines >= MaxLockLogLines)
    IN
    [sink EXCEPT !.active = newActive,
                 !.logLines = IF compact THEN 0 ELSE nextLines,
                 !.draining = IF compact THEN FALSE ELSE @]

PostWriteFailPC ==
    IF Profile = "strict_agent" THEN
        "pending_halt"   \* cov:profile-strict_agent-only
    ELSE
        "done_audit_err" \* cov:profile-strict_operator-only

\* Latch first haltSource and revoke every currently active permit (gate.go).
RevokePermits(g, source) ==
    [g EXCEPT !.haltSource = IF @ = "none" THEN source ELSE @,
              !.permitRevoked = [x \in Workers |-> IF g.permitActive[x] THEN TRUE ELSE @[x]]]

ResetEnvOnSinkClose ==
    [env EXCEPT !.clock = MaxTime, !.fsTarget = "safe", !.liveFaults = 0]

\* Note: collapses finOutcome to "succeeded" on crash/close when fin=1 (OutcomeUnknownAbsorbing applies while p1.alive).
ResetP1Volatile(termPC) ==
    /\ env' = ResetEnvOnSinkClose
    /\ sink' = EmptySink
    /\ gate' = [gate EXCEPT !.consumedNonces = {}, !.permitActive = FalseWorkers, !.permitRevoked = FalseWorkers]
    /\ audit' = [w \in Workers |->
           [audit[w] EXCEPT !.finOutcome = IF audit[w].fin = 1 THEN "succeeded" ELSE "none"]]
    /\ wPC' = [w \in Workers |-> termPC]
    /\ worker' = [w \in Workers |-> EmptyWorker]

Init ==
    /\ env    = [clock |-> 0, fsTarget |-> "safe", enospc |-> FALSE,
                 liveFaults |-> MaxDiskFaults, recFaults |-> MaxRecDiskFaults]
    /\ p1     = [alive |-> TRUE, sinkClosed |-> FALSE, removePC |-> "none"]
    /\ lock   = [exists |-> TRUE, heldBy |-> "p1", staged |-> FalseWorkers]
    /\ sink   = EmptySink
    /\ gate   = [haltSource |-> "none", consumedNonces |-> {},
                 permitActive |-> FalseWorkers, permitRevoked |-> FalseWorkers]
    /\ audit  = [w \in Workers |-> EmptyAudit]
    /\ wPC    = [w \in Workers |-> "init"]
    /\ worker = [w \in Workers |-> EmptyWorker]
    /\ rec    = [pc |-> "idle", pendingOps |-> {}, crashesLeft |-> MaxRecCrashes]

\* ---------------------------------------------------------------------------
\* Environment Actions: Clock Tick, Symlink Flip (TOCTOU Adversary), Disk Faults,
\* and Explicit Operator Gate.Halt()
\* ---------------------------------------------------------------------------

\* Clock ticks whenever any live worker holds a currently-active approval envelope
\* (including across stage_audit, stage_draining, and prewrite_auth so post-reprobe TTL expiry is tested!).
NeedsClock ==
    /\ p1.alive
    /\ \E w \in Workers :
           /\ IsActiveAt(worker[w].issuedAt, env.clock)
           /\ \/ (~p1Halted /\ wPC[w] \in {"challenge_issued", "round2_reprobe"})
              \/ (~p1.sinkClosed /\ wPC[w] \in {"stage_audit", "stage_draining", "prewrite_auth"})

NeedsFS ==
    p1.alive /\ ~p1Halted /\
    (\E w \in Workers : wPC[w] \in {"init", "challenge_pending", "challenge_issued", "round2_reprobe"})

CanObserveLiveDiskFault ==
    p1.alive /\ ~p1.sinkClosed /\
    (\E w \in Workers :
        wPC[w] \in {"write_denied", "stage_audit", "prewrite_auth",
                    "prewrite_unstage", "prewrite_unstage_expired",
                    "postwrite_fin", "unstage"})

CanObserveRecDiskFault ==
    \/ p1.removePC \in {"try_lock", "unlink"}
    \/ rec.pc \in {"claimed_lock", "rm_try_lock", "rm_unlink"}

AllWorkDone ==
    /\ \A w \in Workers : wPC[w] \in TerminalPCs
    /\ ~p1.alive
    /\ p1.removePC = "none"
    /\ ~lock.exists
    /\ rec.pc = "idle"

TickClock ==
    /\ env.clock < MaxTime
    /\ NeedsClock
    /\ env' = [env EXCEPT !.clock = @ + 1]
    /\ UNCHANGED <<p1Vars, hostVars, workerVars, rec>>

AdversaryFlipSymlink(newTarget) ==
    /\ NeedsFS
    /\ newTarget \in Targets
    /\ newTarget /= env.fsTarget
    /\ env' = [env EXCEPT !.fsTarget = newTarget]
    /\ UNCHANGED <<p1Vars, hostVars, workerVars, rec>>

\* Disk ENOSPC injection split across independent live (MaxDiskFaults) and
\* close/unlink/reconcile (MaxRecDiskFaults) budgets for compound fault testing.
InjectDiskENOSPC(kind) ==
    /\ ~env.enospc
    /\ IF kind = "live" THEN
           /\ env.liveFaults > 0 /\ CanObserveLiveDiskFault
           /\ env' = [env EXCEPT !.enospc = TRUE, !.liveFaults = @ - 1]
       ELSE
           /\ env.recFaults > 0 /\ CanObserveRecDiskFault
           /\ env' = [env EXCEPT !.enospc = TRUE, !.recFaults = @ - 1]
    /\ UNCHANGED <<p1Vars, hostVars, workerVars, rec>>

ClearDiskENOSPC ==
    /\ env.enospc
    /\ env' = [env EXCEPT !.enospc = FALSE]
    /\ UNCHANGED <<p1Vars, hostVars, workerVars, rec>>

\* Explicit Gate.Halt(reason, cause) (gate.go): available in ALL profiles!
\* Acquires deniedWriteMu.Lock() (NoDeniedWriteInFlight) before latching halted & revoking permits.
OperatorHalt ==
    /\ p1.alive
    /\ ~p1Halted
    /\ \E w \in Workers : wPC[w] \notin TerminalPCs
    /\ NoDeniedWriteInFlight
    /\ env' = [env EXCEPT !.fsTarget = "safe"]
    /\ gate' = RevokePermits(gate, "explicit_halt")
    /\ UNCHANGED <<p1, sink, hostVars, workerVars, rec>>

\* ---------------------------------------------------------------------------
\* Phase 1: Entry, Policy / Blocked-Command Check & Approval Challenge FSM
\* ---------------------------------------------------------------------------

InitWorkers == {w \in Workers : wPC[w] = "init"}

\* Worker enters WithAuthorized / runBaselineSubAudit (audit_lifecycle.go).
\* Canonicalizes initial entry order of identical Workers (lossless 2x symmetry reduction).
WorkerStartRound1(w) ==
    /\ wPC[w] = "init"
    /\ p1.alive
    /\ w = CHOOSE x \in InitWorkers : TRUE
    /\ IF p1Halted THEN
           /\ wPC' = [wPC EXCEPT ![w] = "done_halted"]
           /\ UNCHANGED worker
       ELSE
           /\ worker' = [worker EXCEPT ![w].r1 = env.fsTarget]
           /\ wPC' = [wPC EXCEPT ![w] = "eval_policy"]
    /\ env' = [env EXCEPT !.clock = NextClock(wPC')]
    /\ UNCHANGED <<p1Vars, hostVars, rec>>

\* Policy evaluation & runBaselineSubAudit blocked-command check (audit_lifecycle.go, gate.go).
\* A concurrent Halt may fire between WorkerStartRound1 and WorkerEvalPolicy!
\* - Hardened (ModelPostHaltDeniedBug=FALSE): checks haltedErr() and policy.MatchesBlockedCommands directly -> done_halted.
\* - Pre-fix hazard (ModelPostHaltDeniedBug=TRUE): Gate.MatchesBlockedCommands returned TRUE when halted even on
\*   safe commands, routing directly into recordDeniedAudit ("write_denied") without halt fence!
WorkerEvalPolicy(w) ==
    /\ wPC[w] = "eval_policy"
    /\ p1.alive
    /\ IF p1Halted THEN
           IF ModelPostHaltDeniedBug THEN                                     \* cov:hazard-only-start
               /\ wPC' = [wPC EXCEPT ![w] = "write_denied"]
               /\ UNCHANGED worker
           ELSE                                                               \* cov:hazard-only-end
               /\ wPC' = [wPC EXCEPT ![w] = "done_halted"]
               /\ worker' = [worker EXCEPT ![w].r1 = "NONE"]
       ELSE
           /\ wPC' = [wPC EXCEPT ![w] =
                 IF worker[w].r1 \in ProtectedTargets THEN "challenge_pending" ELSE "stage_audit"]
           /\ UNCHANGED worker
    /\ env' = [env EXCEPT !.fsTarget = NextFS(wPC'), !.clock = NextClock(wPC')]
    /\ UNCHANGED <<p1Vars, hostVars, rec>>

\* Mint ApprovalEnvelope bound to (opID, r1, PolicyDigest, Nonce, IssuedAt+TTL) (approval.go).
\* Faithfully does NOT check p1Halted before minting; concurrent halt is caught in runInteractiveApproval.
WorkerMintChallenge(w, n) ==
    /\ wPC[w] = "challenge_pending"
    /\ p1.alive
    /\ n \in IF (gate.consumedNonces = {} /\ \A x \in Workers : worker[x].nonce = "NONE")
             THEN {CHOOSE x \in Nonces : TRUE}
             ELSE Nonces
    /\ worker' = [worker EXCEPT ![w].nonce = n, ![w].issuedAt = env.clock]
    /\ wPC' = [wPC EXCEPT ![w] = "challenge_issued"]
    /\ UNCHANGED <<env, p1Vars, hostVars, rec>>

\* Operator approves (approve=TRUE) or denies/times out (approve=FALSE) challenge
\* (approval_clock.go, approval_verify.go): consumes nonce (never evicting unexpired),
\* prioritizes Halt > Replay > TTL expiry; rejections enter "denied_check".
WorkerApprovalDecision(w, approve) ==
    /\ wPC[w] = "challenge_issued"
    /\ p1.alive
    /\ LET n == worker[w].nonce IN
       IF p1Halted THEN
           /\ gate' = [gate EXCEPT !.consumedNonces = IF n \in Nonces THEN @ \cup {n} ELSE @]
           /\ wPC' = [wPC EXCEPT ![w] = "done_halted"]
           /\ worker' = [worker EXCEPT ![w].nonce = "NONE", ![w].r1 = "NONE", ![w].issuedAt = -1]
       ELSE
           /\ n \in Nonces
           /\ gate' = [gate EXCEPT !.consumedNonces = @ \cup {n}]
           /\ IF approve /\ n \notin gate.consumedNonces /\ IsActiveAt(worker[w].issuedAt, env.clock) THEN
                  /\ wPC' = [wPC EXCEPT ![w] = "round2_reprobe"]
                  /\ worker' = [worker EXCEPT ![w].nonce = "NONE", ![w].usedNonce = n]
              ELSE
                  /\ wPC' = [wPC EXCEPT ![w] = "denied_check"]
                  /\ worker' = [worker EXCEPT ![w].nonce = "NONE", ![w].r1 = CanonProtected(@), ![w].issuedAt = -1]
    /\ env' = [env EXCEPT !.fsTarget = NextFS(wPC'), !.clock = NextClock(wPC')]
    /\ UNCHANGED <<p1, sink, hostVars, rec>>

\* Round-2 TOCTOU Reprobe + FSM VerifyToken + post-approval haltedErr check
\* (approval_verify.go, audit_lifecycle.go).
\* Keeps worker[w].issuedAt LIVE into stage_audit & prewrite_auth (zero ghost envVerifyAge!).
WorkerRound2Reprobe(w) ==
    /\ wPC[w] = "round2_reprobe"
    /\ p1.alive
    /\ IF p1Halted THEN
           /\ wPC' = [wPC EXCEPT ![w] = "done_halted"]
           /\ worker' = [worker EXCEPT ![w].r1 = "NONE", ![w].r2 = "NONE", ![w].issuedAt = -1]
       ELSE IF env.fsTarget /= worker[w].r1 \/ ~IsActiveAt(worker[w].issuedAt, env.clock) THEN
           /\ wPC' = [wPC EXCEPT ![w] = "denied_check"]
           /\ worker' = [worker EXCEPT ![w].r1 = CanonProtected(@), ![w].r2 = "NONE", ![w].issuedAt = -1]
       ELSE
           /\ wPC' = [wPC EXCEPT ![w] = "stage_audit"]
           /\ worker' = [worker EXCEPT ![w].r1 = CanonProtected(@), ![w].r2 = CanonProtected(env.fsTarget)]
    /\ env' = [env EXCEPT !.fsTarget = NextFS(wPC'), !.clock = NextClock(wPC')]
    /\ UNCHANGED <<p1Vars, hostVars, rec>>

\* recordDeniedAudit Step 1 (audit_lifecycle.go):
\* Acquires deniedWriteMu.RLock() and re-checks g.haltedErr().
WorkerAcquireDeniedFence(w) ==
    /\ wPC[w] = "denied_check"
    /\ p1.alive
    /\ IF p1Halted THEN
           /\ wPC' = [wPC EXCEPT ![w] = "done_halted"]
           /\ worker' = [worker EXCEPT ![w].r1 = "NONE"]
       ELSE
           /\ wPC' = [wPC EXCEPT ![w] = "write_denied"]
           /\ UNCHANGED worker
    /\ UNCHANGED <<env, p1Vars, hostVars, rec>>

\* recordDeniedAudit Step 2 (audit_lifecycle.go):
\* Calls g.sink.Record(AuditPhaseDenied) while holding deniedWriteMu.RLock(), then releases fence.
WorkerWriteDenied(w) ==
    /\ wPC[w] = "write_denied"
    /\ p1.alive
    /\ wPC' = [wPC EXCEPT ![w] = "done_denied"]
    /\ audit' = IF ~p1.sinkClosed /\ ~env.enospc
                THEN [audit EXCEPT ![w].denied = @ + 1]
                ELSE audit
    /\ UNCHANGED <<env, p1Vars, lock, worker, rec>>

\* ---------------------------------------------------------------------------
\* Phase 2: Write-Ahead Audit Lifecycle + FileSink Active/Retained Compaction Drain
\* ---------------------------------------------------------------------------

\* Step 1a: stageAndAuthorize Check 1 + FileSink.StageOperation (audit_lifecycle.go, sink.go)
WorkerStage(w) ==
    /\ wPC[w] = "stage_audit"
    /\ p1.alive
    /\ IF ~p1.sinkClosed /\ IsExpired(w) THEN
           /\ wPC' = [wPC EXCEPT ![w] = "denied_check"]
           /\ worker' = [worker EXCEPT ![w].issuedAt = -1]
           /\ UNCHANGED <<lock, sink>>
       ELSE IF p1.sinkClosed \/ env.enospc THEN
           /\ wPC' = [wPC EXCEPT ![w] = "done_audit_err"]
           /\ worker' = [worker EXCEPT ![w].issuedAt = -1]
           /\ UNCHANGED <<lock, sink>>
       ELSE
           \* Compact retained (if logLines >= MaxLockLogLines) then append +opID.
           \* When a sibling is already active (sink.active /= {}), non-deterministically model BOTH
           \* normal concurrent staging AND hitting MaxLockLogLines (prior ops filled lock log -> drain wait).
           \/ ( /\ sink.active /= {}
                /\ sink' = [sink EXCEPT !.logLines = MaxLockLogLines, !.draining = TRUE]
                /\ wPC' = [wPC EXCEPT ![w] = "stage_draining"]
                /\ UNCHANGED <<lock, worker>> )
           \/ ( /\ ~sink.draining
                /\ (sink.logLines < MaxLockLogLines \/ sink.active = {})
                /\ lock' = [lock EXCEPT !.staged[w] = TRUE]
                /\ sink' = [sink EXCEPT !.active = @ \cup {w},
                                        !.logLines = IF @ >= MaxLockLogLines THEN 1 ELSE @ + 1]
                /\ wPC' = [wPC EXCEPT ![w] = "prewrite_auth"]
                /\ UNCHANGED worker )
    /\ env' = [env EXCEPT !.clock = NextClock(wPC')]
    /\ UNCHANGED <<p1, gate, audit, rec>>

\* Step 1b: Wakeup from FileSink.StageOperation drain channel (sink.go)
\* Unblocks ONLY when sink.draining clears (sink.active reached {}) or FileSink closes!
WorkerStageWakeup(w) ==
    /\ wPC[w] = "stage_draining"
    /\ p1.alive
    /\ (p1.sinkClosed \/ ~sink.draining)
    /\ IF p1.sinkClosed THEN
           /\ wPC' = [wPC EXCEPT ![w] = "done_audit_err"]
           /\ worker' = [worker EXCEPT ![w].issuedAt = -1]
       ELSE
           /\ wPC' = [wPC EXCEPT ![w] = "stage_audit"]
           /\ UNCHANGED worker
    /\ UNCHANGED <<env, p1Vars, hostVars, rec>>

\* Step 2: stageAndAuthorize Check 2 + Record(AuditPhaseAuthorized) (audit_lifecycle.go)
\* Re-checks live approval TTL at sampled authAt right BEFORE invoking Record(AuditPhaseAuthorized).
\* Note: audit.jsonl.lock contention / fsync inside Record and execution after Record are not
\* re-checked for TTL expiry in Go (disclosed in manifest.json out_of_scope).
WorkerPreWriteAuthorized(w) ==
    /\ wPC[w] = "prewrite_auth"
    /\ p1.alive
    /\ worker' = [worker EXCEPT ![w].issuedAt = -1]
    /\ IF ~p1.sinkClosed /\ IsExpired(w) THEN
           /\ wPC' = [wPC EXCEPT ![w] = "prewrite_unstage_expired"]
           /\ UNCHANGED audit
       ELSE IF p1.sinkClosed \/ env.enospc THEN
           /\ wPC' = [wPC EXCEPT ![w] = "prewrite_unstage"]
           /\ UNCHANGED audit
       ELSE
           /\ audit' = [audit EXCEPT ![w].auth = @ + 1]
           /\ wPC' = [wPC EXCEPT ![w] = "register_permit"]
    /\ env' = [env EXCEPT !.clock = NextClock(wPC')]
    /\ UNCHANGED <<p1Vars, lock, rec>>

\* Step 3: registerIssuedPermit under g.mu (audit_lifecycle.go)
WorkerRegisterPermit(w) ==
    /\ wPC[w] = "register_permit"
    /\ p1.alive
    /\ IF p1Halted THEN
           /\ gate' = [gate EXCEPT !.permitRevoked[w] = TRUE]
           /\ worker' = [worker EXCEPT ![w].outcome = "canceled"]
           /\ wPC' = [wPC EXCEPT ![w] = "postwrite_fin"]
       ELSE
           /\ gate' = [gate EXCEPT !.permitActive[w] = TRUE, !.permitRevoked[w] = FALSE]
           /\ wPC' = [wPC EXCEPT ![w] = "executing"]
           /\ UNCHANGED worker
    /\ UNCHANGED <<env, p1, sink, hostVars, rec>>

\* Step 4a: Operation calls auth.ReportOutcome(reported) mid-execution — NO artificial single-call cap!
\* Even when permitRevoked[w] = TRUE (concurrent Halt), ReportOutcome(unknown) still records unknown!
WorkerReportOutcome(w, reported) ==
    /\ wPC[w] = "executing"
    /\ p1.alive
    /\ reported \in {"succeeded", "failed", "unknown"}
    /\ (~gate.permitRevoked[w] \/ reported = "unknown")
    /\ worker' = [worker EXCEPT
           ![w].outcome = IF OutcomeRank(reported) > OutcomeRank(@) THEN reported ELSE @,
           ![w].sideEffectRan = TRUE]
    /\ UNCHANGED <<env, p1Vars, hostVars, wPC, rec>>

\* Step 4b: Operation finishes execution (authorized.go, policy_text_outcome.go)
\* classifyCompletedOutcome checks !v.Succeeded() BEFORE isContextCancelErr(runErr), so "failed" stays "failed"!
WorkerFinishExec(w, rawResult) ==
    /\ wPC[w] = "executing"
    /\ p1.alive
    /\ rawResult \in {"succeeded", "failed", "canceled", "unknown"}
    /\ LET cur == worker[w].outcome
           eff == IF cur = "unknown" \/ rawResult = "unknown" THEN "unknown"
                  ELSE IF cur = "failed" \/ rawResult = "failed" THEN "failed"
                  ELSE IF rawResult = "canceled" THEN "canceled"
                  ELSE "succeeded"
       IN
       /\ worker' = [worker EXCEPT ![w].outcome = eff, ![w].sideEffectRan = TRUE]
       /\ gate' = [gate EXCEPT !.permitActive[w] = FALSE, !.permitRevoked[w] = TRUE]
       /\ wPC' = [wPC EXCEPT ![w] = "postwrite_fin"]
    /\ UNCHANGED <<env, p1, sink, hostVars, rec>>

\* Step 5a: finalizeAudit -> FileSink.Record(AuditPhaseFinalized) (buildErr=FALSE) or
\* buildFinalizedAuditEntry failure consuming a live fault slot and calling RetainOperation (buildErr=TRUE).
\* On ENOSPC/buildErr: retains w in sink.retained (unblocking drain!) while keeping lock.staged[w] = TRUE.
WorkerPostWrite(w, buildErr) ==
    /\ wPC[w] = "postwrite_fin"
    /\ p1.alive
    /\ IF buildErr THEN
           /\ ~p1.sinkClosed /\ ~env.enospc /\ env.liveFaults > 0
           /\ env' = [env EXCEPT !.liveFaults = @ - 1]
           /\ sink' = SinkRetain(w)
           /\ wPC' = [wPC EXCEPT ![w] = PostWriteFailPC]
           /\ UNCHANGED audit
       ELSE
           /\ UNCHANGED env
           /\ IF p1.sinkClosed THEN
                  /\ wPC' = [wPC EXCEPT ![w] = "done_audit_err"]
                  /\ UNCHANGED <<sink, audit>>
              ELSE IF env.enospc THEN
                  /\ sink' = SinkRetain(w)
                  /\ wPC' = [wPC EXCEPT ![w] = PostWriteFailPC]
                  /\ UNCHANGED audit
              ELSE
                  /\ audit' = [audit EXCEPT ![w].fin = @ + 1, ![w].finOutcome = worker[w].outcome]
                  /\ wPC' = [wPC EXCEPT ![w] = "unstage"]
                  /\ UNCHANGED sink
    /\ UNCHANGED <<p1, gate, lock, worker, rec>>

\* Step 5b: StrictAgent handlePostWriteFailure -> triggerHalt (audit_lifecycle.go, gate.go)
\* Acquires deniedWriteMu.Lock() (NoDeniedWriteInFlight) before setting haltSource & revoking active permits!
\* cov:profile-strict_agent-only-start
WorkerCompleteHalt(w) ==
    /\ wPC[w] = "pending_halt"
    /\ p1.alive
    /\ NoDeniedWriteInFlight
    /\ env' = [env EXCEPT !.fsTarget = "safe"]
    /\ gate' = RevokePermits(gate, "postwrite_error")
    /\ wPC' = [wPC EXCEPT ![w] = "done_audit_err"]
    /\ UNCHANGED <<p1, sink, hostVars, worker, rec>>
\* cov:profile-strict_agent-only-end

\* Step 6 (and Step 2b pre-write rollback): FileSink.UnstageOperation (audit_lifecycle.go, sink.go).
\* On ENOSPC, retains op in sink.retained and releases drain if sink.active becomes empty.
WorkerUnstage(w) ==
    /\ wPC[w] \in {"prewrite_unstage", "prewrite_unstage_expired", "unstage"}
    /\ p1.alive
    /\ LET isExp == wPC[w] = "prewrite_unstage_expired"
           errPC == IF isExp THEN "denied_check" ELSE "done_audit_err"
           okPC  == IF isExp THEN "denied_check"
                    ELSE IF wPC[w] = "unstage" THEN "done_ok"
                    ELSE "done_audit_err"
       IN
       IF p1.sinkClosed THEN
           /\ wPC' = [wPC EXCEPT ![w] = errPC]
           /\ UNCHANGED <<lock, sink>>
       ELSE IF env.enospc THEN
           /\ wPC' = [wPC EXCEPT ![w] = errPC]
           /\ sink' = SinkRetain(w)
           /\ UNCHANGED lock
       ELSE
           /\ wPC' = [wPC EXCEPT ![w] = okPC]
           /\ lock' = [lock EXCEPT !.staged[w] = FALSE]
           /\ sink' = SinkUnstageOk(w)
    /\ UNCHANGED <<env, p1, gate, audit, worker, rec>>

\* ---------------------------------------------------------------------------
\* Process p1 Lifecycle: SIGKILL Crash, Dirty FileSink.Close() With Active Ops,
\* Graceful Close & 2-Step RemoveLockedFileSafely (Unlock-Before-Unlink)
\* ---------------------------------------------------------------------------

\* OS SIGKILL kills process p1 while an active/staged/post-write/audit-err worker holds p1.lock,
\* releasing kernel flock while leaving p1.lock & host audit log intact on disk.
ProcessP1Crash ==
    /\ p1.alive
    /\ ~p1.sinkClosed
    /\ \E w \in Workers : wPC[w] \in {
           "prewrite_auth", "prewrite_unstage", "prewrite_unstage_expired",
           "register_permit", "executing", "postwrite_fin", "pending_halt",
           "unstage", "done_audit_err"
       }
    /\ p1' = [alive |-> FALSE, sinkClosed |-> TRUE, removePC |-> "none"]
    /\ lock' = [lock EXCEPT !.heldBy = "none"]
    /\ ResetP1Volatile("crashed")
    /\ UNCHANGED rec

\* Premature / dirty FileSink.Close() while any worker is active in sink.active (sink.go, gate.go):
\* Marks closed under rwMu, then runs beforeDirtyCloseHooks -> Gate.triggerHalt (acquiring
\* deniedWriteMu / NoDeniedWriteInFlight) BEFORE releasing p1.lock flock for FileReconciler.
\* Note: in Go these 3 steps occur sequentially (rwMu unlock -> hooks -> closeCh/Wait); a second
\* concurrent Close() waits on doneCh. Modeled atomically here; see manifest.json out_of_scope.
ProcessP1DirtyClose ==
    /\ p1.alive
    /\ ~p1.sinkClosed
    /\ sink.active /= {}
    /\ NoDeniedWriteInFlight
    /\ env' = ResetEnvOnSinkClose
    /\ p1' = [p1 EXCEPT !.sinkClosed = TRUE, !.removePC = "none"]
    /\ lock' = [lock EXCEPT !.heldBy = "none"]
    /\ sink' = EmptySink
    /\ gate' = [RevokePermits(gate, "sink_dirty_close") EXCEPT !.consumedNonces = {}]
    /\ worker' = [w \in Workers |->
           [worker[w] EXCEPT !.r1 = "NONE", !.r2 = "NONE", !.nonce = "NONE",
                             !.usedNonce = "NONE", !.issuedAt = -1]]
    /\ UNCHANGED <<audit, wPC, rec>>

\* Graceful Process Exit / FileSink.Close() after all workers reach TerminalPCs (sink.go, lock_holder.go).
ProcessP1Close ==
    /\ p1.alive
    /\ \A w \in Workers : wPC[w] \in TerminalPCs
    /\ p1' = [alive |-> FALSE, sinkClosed |-> TRUE,
              removePC |-> IF ~p1.sinkClosed /\ sink.active = {} /\ sink.retained = {}
                           THEN "try_lock" ELSE "none"]
    /\ lock' = IF ~p1.sinkClosed THEN [lock EXCEPT !.heldBy = "none"] ELSE lock
    /\ ResetP1Volatile("done_ok")
    /\ UNCHANGED rec

\* RemoveLockedFileSafely Step 1 (osfsutil/io.go) for clean p1 Close ("p1") or reconciler ("rec"):
\* TryWithLockedFile -> Truncate(0)+Sync -> UNLOCK (leaving internal unlock-then-unlink gap!).
RemoveLockTryLock(owner) ==
    LET busy == ~lock.exists \/ lock.heldBy /= "none" \/ env.enospc IN
    /\ IF owner = "p1" THEN
           /\ p1.removePC = "try_lock" /\ ~p1.alive
           /\ p1' = [p1 EXCEPT !.removePC = IF busy THEN "none" ELSE "unlink"]
           /\ UNCHANGED rec
       ELSE
           /\ rec.pc = "rm_try_lock"
           /\ rec' = [rec EXCEPT !.pc = IF busy THEN "idle" ELSE "rm_unlink"]
           /\ UNCHANGED p1
    /\ UNCHANGED <<env, lock, sink, gate, audit, workerVars>>

\* RemoveLockedFileSafely Step 2 (osfsutil/io.go): unlocked root.Remove(p1.lock) — genuinely models
\* POSIX unlink even if the peer claimed an empty fd in the unlock-then-unlink gap!
RemoveLockUnlink(owner) ==
    /\ IF owner = "p1" THEN
           /\ p1.removePC = "unlink" /\ ~p1.alive
           /\ p1' = [p1 EXCEPT !.removePC = "none"]
           /\ UNCHANGED rec
       ELSE
           /\ rec.pc = "rm_unlink"
           /\ rec' = [rec EXCEPT !.pc = "idle"]
           /\ UNCHANGED p1
    /\ lock' = IF ~lock.exists \/ env.enospc THEN lock ELSE [lock EXCEPT !.exists = FALSE]
    /\ UNCHANGED <<env, sink, gate, audit, workerVars>>

\* ---------------------------------------------------------------------------
\* Multi-Step Peer/Startup Crash Reconciliation (internal/host/audit/reconciler.go)
\* ---------------------------------------------------------------------------

\* Reconcile Step 0: separate unhalted peer/startup process scans run/ directory and sees p1.lock.
\* Zero cross-process telepathy: does not inspect p1's private wPC or kernel flock holder before scanning.
ReconcileStartScan ==
    /\ rec.pc = "idle"
    /\ lock.exists
    /\ rec' = [rec EXCEPT !.pc = "scanning"]
    /\ UNCHANGED <<env, p1Vars, hostVars, workerVars>>

\* Reconcile Step 1: TryWithLockedFile(p1.lock) -> ErrLockBusy/ErrNotExist or claim exclusive flock.
ReconcileTryLock ==
    /\ rec.pc = "scanning"
    /\ IF ~lock.exists \/ lock.heldBy /= "none" THEN
           /\ rec' = [rec EXCEPT !.pc = "idle"]
           /\ UNCHANGED lock
       ELSE
           /\ lock' = [lock EXCEPT !.heldBy = "reconciler"]
           /\ rec' = [rec EXCEPT !.pc = "claimed_lock",
                                 !.pendingOps = {w \in Workers : lock.staged[w]}]
    /\ UNCHANGED <<env, p1Vars, audit, workerVars>>

\* Reconcile Step 2: append Finalized(aborted_by_crash) iff auth=1 /\ fin=0; on ENOSPC abort without truncating.
ReconcileProcessOp(w) ==
    /\ rec.pc = "claimed_lock"
    /\ lock.heldBy = "reconciler"
    /\ w \in rec.pendingOps
    /\ IF audit[w].auth = 1 /\ audit[w].fin = 0 THEN
           IF env.enospc THEN
               /\ rec' = [rec EXCEPT !.pc = "idle", !.pendingOps = {}]
               /\ lock' = [lock EXCEPT !.heldBy = "none"]
               /\ UNCHANGED audit
           ELSE
               /\ audit' = [audit EXCEPT ![w].fin = @ + 1, ![w].finOutcome = "aborted_by_crash"]
               /\ rec' = [rec EXCEPT !.pendingOps = @ \ {w}]
               /\ UNCHANGED lock
       ELSE
           /\ rec' = [rec EXCEPT !.pendingOps = @ \ {w}]
           /\ UNCHANGED hostVars
    /\ UNCHANGED <<env, p1Vars, workerVars>>

\* Reconcile Step 3: truncateAndRewind(lf) & release flock BEFORE RemoveLockedFileSafely.
ReconcileTruncateAndUnlock ==
    /\ rec.pc = "claimed_lock"
    /\ lock.heldBy = "reconciler"
    /\ rec.pendingOps = {}
    /\ IF env.enospc THEN
           /\ lock' = [lock EXCEPT !.heldBy = "none"]
           /\ rec' = [rec EXCEPT !.pc = "idle"]
       ELSE
           /\ lock' = [lock EXCEPT !.heldBy = "none", !.staged = FalseWorkers]
           /\ rec' = [rec EXCEPT !.pc = "rm_try_lock"]
    /\ UNCHANGED <<env, p1Vars, audit, workerVars>>

\* Reconcile Fault Injection: startup reconciler itself gets SIGKILLed mid-reconcile -> retry idempotency!
ReconcileCrashMidway ==
    /\ rec.pc \in {"claimed_lock", "rm_try_lock", "rm_unlink"}
    /\ rec.crashesLeft > 0
    /\ rec' = [pc |-> "idle", pendingOps |-> {}, crashesLeft |-> rec.crashesLeft - 1]
    /\ lock' = IF lock.heldBy = "reconciler" THEN [lock EXCEPT !.heldBy = "none"] ELSE lock
    /\ UNCHANGED <<env, p1Vars, audit, workerVars>>

Quiescent ==
    /\ AllWorkDone
    /\ UNCHANGED vars

\* Per-worker forward progress steps (WorkerReportOutcome & buildErr=TRUE excluded so fairness forces completion).
WorkerProgress(w) ==
    \/ WorkerStartRound1(w)
    \/ WorkerEvalPolicy(w)
    \/ (wPC[w] = "challenge_pending" /\ \E n \in Nonces : WorkerMintChallenge(w, n))
    \/ (wPC[w] = "challenge_issued" /\ \E ok \in BOOLEAN : WorkerApprovalDecision(w, ok))
    \/ WorkerRound2Reprobe(w)
    \/ WorkerAcquireDeniedFence(w)
    \/ WorkerWriteDenied(w)
    \/ WorkerStage(w)
    \/ WorkerStageWakeup(w)
    \/ WorkerPreWriteAuthorized(w)
    \/ WorkerRegisterPermit(w)
    \/ (wPC[w] = "executing" /\ \E r \in {"succeeded", "failed", "canceled", "unknown"} : WorkerFinishExec(w, r))
    \/ WorkerPostWrite(w, FALSE)
    \/ WorkerCompleteHalt(w) \* cov:profile-strict_agent-only
    \/ WorkerUnstage(w)

\* Close, unlock-before-unlink, and reconciler steps shared by Next and Fairness.
CloseAndReconcileCore ==
    \/ ProcessP1Close
    \/ ReconcileTryLock
    \/ (rec.pc = "claimed_lock" /\ \E w \in Workers : ReconcileProcessOp(w))
    \/ ReconcileTruncateAndUnlock
    \/ \E o \in RemoveOwners : RemoveLockTryLock(o) \/ RemoveLockUnlink(o)

CloseAndReconcileProgress ==
    CloseAndReconcileCore \/ (lock.heldBy = "none" /\ ReconcileStartScan)

Next ==
    \/ TickClock
    \/ \E t \in Targets : AdversaryFlipSymlink(t)
    \/ \E k \in FaultKinds : InjectDiskENOSPC(k)
    \/ ClearDiskENOSPC
    \/ OperatorHalt
    \/ \E w \in Workers :
           \/ WorkerProgress(w)
           \/ (wPC[w] = "executing" /\ \E rep \in {"succeeded", "failed", "unknown"} : WorkerReportOutcome(w, rep))
           \/ WorkerPostWrite(w, TRUE)
    \/ ProcessP1Crash
    \/ ProcessP1DirtyClose
    \/ CloseAndReconcileCore
    \/ ReconcileStartScan
    \/ ReconcileCrashMidway
    \/ Quiescent

Fairness ==
    /\ WF_vars(ClearDiskENOSPC)
    /\ WF_vars(ProcessP1Close)
    /\ WF_vars(\E o \in RemoveOwners : RemoveLockTryLock(o) \/ RemoveLockUnlink(o))
    /\ \A w \in Workers : WF_vars(WorkerProgress(w))
    /\ WF_vars(CloseAndReconcileProgress)

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

TypeOK ==
    /\ env \in EnvRecs
    /\ p1 \in P1Recs
    /\ lock \in LockRecs
    /\ sink \in SinkRecs
    /\ gate \in GateRecs
    /\ audit \in [Workers -> AuditRecs]
    /\ wPC \in [Workers -> WorkerPCs]
    /\ worker \in [Workers -> WorkerRecs]
    /\ rec \in RecRecs

\* 1. Never execute a remote side effect without prior persisted AuditPhaseAuthorized!
NoSideEffectWithoutAuthorized ==
    \A w \in Workers : worker[w].sideEffectRan => audit[w].auth = 1

\* 2. No headless Finalized: every AuditPhaseFinalized has a preceding Authorized.
NoHeadlessFinalized ==
    \A w \in Workers : audit[w].fin <= audit[w].auth

\* 3. Zero duplicate audit records across live execution, dirty close, AND multi-step/retried crash reconcile!
NoDuplicateAudit ==
    \A w \in Workers : audit[w].auth <= 1 /\ audit[w].fin <= 1 /\ audit[w].denied <= 1

\* 4. Disjoint Denied vs Authorized/Finalized
DisjointAuthorizedDenied ==
    \A w \in Workers : (audit[w].denied > 0) => (audit[w].auth = 0 /\ audit[w].fin = 0)

\* 5. Non-circular Live Peer Isolation (real ErrLockBusy, dirty FileSink.Close() hook, 2-step unlock-then-unlink).
LivePeerIsolation ==
    /\ (p1.alive /\ ~p1.sinkClosed) =>
           (lock.heldBy = "p1" /\ lock.exists /\ rec.pc \in {"idle", "scanning"})
    /\ (\E w \in Workers : gate.permitActive[w] /\ ~gate.permitRevoked[w]) =>
           (lock.heldBy = "p1" /\ lock.exists /\ rec.pc \in {"idle", "scanning"})
    /\ (lock.heldBy = "reconciler") => (~p1.alive \/ p1.sinkClosed)
    /\ (p1.alive /\ ~p1.sinkClosed) => (\A w \in Workers : audit[w].finOutcome /= "aborted_by_crash")

\* 6. FileSink active/retained split & drain consistency.
FileSinkStateConsistent ==
    (p1.alive /\ ~p1.sinkClosed) =>
        /\ sink.active \cap sink.retained = {}
        /\ \A w \in Workers : (w \in sink.active \/ w \in sink.retained) <=> lock.staged[w]
        /\ sink.draining => (sink.active /= {})

\* 7. OutcomeUnknown absorbing monotonicity.
OutcomeUnknownAbsorbing ==
    \A w \in Workers :
        /\ (p1.alive /\ ~p1.sinkClosed /\ worker[w].outcome = "unknown" /\ audit[w].fin = 1) =>
               audit[w].finOutcome = "unknown"
        /\ (p1.alive /\ p1.sinkClosed /\ worker[w].outcome = "unknown" /\ audit[w].fin = 1) =>
               audit[w].finOutcome \in {"unknown", "aborted_by_crash"}

\* 8. Circuit breaker profile contract & fail-closed active-permit revocation.
CircuitBreakerProfileContract ==
    /\ (Profile = "strict_operator") => (gate.haltSource /= "postwrite_error")
    /\ p1Halted => (\A w \in Workers : gate.permitActive[w] => gate.permitRevoked[w])
    /\ p1Halted => (\A w \in Workers : (wPC[w] = "executing") => gate.permitRevoked[w])

\* 9. Protected target operations NEVER reach Authorized without Round-2 match & unique single-use nonce!
ProtectedRequiresConsumedApproval ==
    /\ \A w \in Workers :
           (worker[w].r1 \in ProtectedTargets /\ audit[w].auth = 1) =>
               /\ worker[w].r2 = worker[w].r1
               /\ worker[w].usedNonce \in gate.consumedNonces
    /\ \A u, v \in Workers :
           (u /= v /\ worker[u].usedNonce /= "NONE") => (worker[u].usedNonce /= worker[v].usedNonce)

\* 10. Once p1's lock is cleared or unlinked after process exit / sink close, zero audit orphan remains!
ReconciledDeadHasZeroOrphan ==
    /\ (~p1.alive /\ \A w \in Workers : ~lock.staged[w]) =>
           (\A w \in Workers : audit[w].auth = audit[w].fin)
    /\ (~p1.alive /\ ~lock.exists) =>
           (\A w \in Workers : ~lock.staged[w] /\ audit[w].auth = audit[w].fin)

\* 11. Safe target operations are never misclassified as Denied (violated under ModelPostHaltDeniedBug=TRUE!).
SafeTargetNeverDenied ==
    \A w \in Workers : (worker[w].r1 = "safe") => (audit[w].denied = 0)

\* ---------------------------------------------------------------------------
\* Temporal / Action & Liveness Properties
\* ---------------------------------------------------------------------------

OutcomeUnknownMonotonic ==
    [][\A w \in Workers :
        (p1.alive /\ p1'.alive /\ worker[w].outcome = "unknown") =>
            (worker'[w].outcome = "unknown")]_vars

FailedOutcomeNeverDowngraded ==
    [][\A w \in Workers :
        (p1.alive /\ p1'.alive /\ worker[w].outcome = "failed") =>
            (worker'[w].outcome \in {"failed", "unknown"})]_vars

\* Approval TTL is verified at sampled authAt right before entering Record(AuditPhaseAuthorized).
\* (Does not claim post-lock-wait or post-fsync expiry cannot happen during Record or run.)
NoAuthorizationAfterTTLExpiry ==
    [][\A w \in Workers :
        (worker[w].r1 \in ProtectedTargets /\ audit'[w].auth > audit[w].auth) =>
            IsActiveAt(worker[w].issuedAt, env.clock)]_vars

ApprovalTTLCheckedOnVerify ==
    [][\A w \in Workers :
        /\ (wPC[w] = "challenge_issued" /\ wPC'[w] = "round2_reprobe") =>
               IsActiveAt(worker[w].issuedAt, env.clock)
        /\ (wPC[w] = "round2_reprobe" /\ wPC'[w] = "stage_audit") =>
               IsActiveAt(worker[w].issuedAt, env.clock)
        /\ (wPC[w] = "stage_audit" /\ wPC'[w] = "prewrite_auth" /\ worker[w].r1 \in ProtectedTargets) =>
               IsActiveAt(worker[w].issuedAt, env.clock)]_vars

NoPostHaltDeniedAudit ==
    [][p1Halted => (\A w \in Workers : audit'[w].denied = audit[w].denied)]_vars

HaltIsMonotonic ==
    [][p1Halted => (p1Halted' /\ gate'.haltSource = gate.haltSource)]_vars

SystemEventuallyCompletesCleanly ==
    <>AllWorkDone

=============================================================================
