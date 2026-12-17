----------------------------- MODULE DualActor -----------------------------
(*
 * Formal TLA+ specification of XOps v2's DualActor[Req, Ctrl] priority mailbox
 * and zero-drop stop barrier.
 *
 * Source mapping:
 *   - core/internal/foundation/actor/dual_actor.go
 *   - Abstraction note on core/internal/foundation/actor/ring_queue.go:
 *     DualActor uses ringQueue[Ctrl] strictly via push / popAll / reset under
 *     ctrlMu, so ctrlQueue is abstracted here as a FIFO sequence. ringQueue's
 *     circular wrap-around, grow/shrink, and zero-alloc pointer-clearing reset
 *     are verified directly by unit tests in dual_actor_test.go.
 *
 * Key properties modeled & checked:
 *   1. Faithful Go batch-drain semantics (ctrlBatch) & non-circular two-stage
 *      control-over-acquire priority (Stage 1 + Stage 2 + Shutdown):
 *      - Stage 1 & Stage 2 drainControls(ctx) (dual_actor.go): checks
 *        isShutdownPending(ctx) ONCE per outer iteration before popControlBatch(),
 *        then executes onControl(ctrl) for EVERY item in the popped ctrlBatch
 *        WITHOUT rechecking isShutdownPending(ctx) mid-batch (so mid-batch
 *        Stop()/Cancel/reentrant SendControl/panic interleavings are explored).
 *      - Shutdown drainControlBatch() (dual_actor.go): pops a single
 *        snapshot into ctrlBatch and drains only that batch before each
 *        onDrainRequest(), followed by closeAndDrainControls() atomically
 *        setting ctrlClosed = TRUE and popping the final batch under ctrlMu.
 *      - Non-circularity: runtime actions iterate ctrlBatch ONLY and NEVER read
 *        the pure-ghost specification variable ghost.reqCtrlEpoch; it is
 *        checked solely by ControlOverAcquirePriority.
 *   2. Non-vacuous backpressure & multi-item shutdown drain:
 *      ASSUME Cardinality(AcquireSenders) > AcquireBufCap (nominal cfg uses
 *      AcquireSenders = {s1, s2, s3}, AcquireBufCap = 2), so full acquireCh
 *      blocking AND multi-iteration drainAcquireCh() are both genuinely
 *      exercised. Deleting SendAcquireAbort(s, "stop") immediately fails TLC.
 *   3. Non-vacuous shutdown termination under continuous SendControl flood:
 *      Once stopCh \/ ctxCanceled holds, reusable FloodToken controls may be
 *      injected continuously via SendControlFlood (firing both externally and
 *      reentrantly while Len(ctrlBatch) > 0, i.e., inside onControl) as long
 *      as ~ctrlClosed. ModelUnboundedDrain = TRUE bundles reverting both the
 *      isShutdownPending(ctx) yield and bounded drainControlBatch() (matching
 *      pre-fix Go; TLC halts on the first infinite fair lasso failing ShutdownTerminates).
 *   4. Split onControl execution & callback reentrancy:
 *      Head(ctrlBatch) represents the currently executing onControl(ctrl)
 *      callback, so a single onControl invocation can perform reentrant
 *      SendControl / Stop (2-step) and/or panic, while arbitrary external
 *      events (including shutdown-phase SendControlFlood) interleave
 *      mid-callback and mid-batch.
 *   5. Split push-then-signal wakeup in SendControl (push under ctrlMu, then
 *      non-blocking send to cap-1 controlReady) — proves queue drain and
 *      per-message NoLostControlWakeup.
 *   6. Zero-drop stop barrier, sync.WaitGroup Add-vs-Wait safety, and
 *      panic-path WaitGroup barrier before Done():
 *      Run()'s cleanup defer runs beginStop(), acqSenders.Wait(),
 *      discardPendingAcquires(), and ctrlClosed/ctrlQueue.reset() BEFORE
 *      close(actorDone) (dual_actor.go), so NoAcceptAfterDone and
 *      acqSenders = 0 at Done() hold unconditionally (both normal shutdown AND
 *      callback panic). Setting ModelPanicSkipWaitSenders = TRUE reproduces the
 *      pre-fix Go bug where SendAcquirePush returns nil AFTER life.done = TRUE.
 *   7. Non-vacuous Stop() precedence over concurrent ctx.Done():
 *      isShutdown(ctx) splits Check 1 (check_stop / after_recv_check_stop),
 *      Check 2 (check_ctx / after_recv_check_ctx), and Check 3
 *      (ctx_done_check_stop, dual_actor.go). Setting
 *      ModelSkipCheck3 = TRUE immediately violates StopPrecedence.
 *   8. Strict FIFO ordering and per-request count <= 1 across normal + drain
 *      handlers (ControlFIFOOrder, AcquireFIFOOrder, AcquireProcessedAtMostOnce),
 *      plus faithful unlocked SendAcquireRejectEarly (dual_actor.go).
 *
 * Preconditions & Scope Disclosures:
 *   - Normal-mode control quiescence: while ~life.stopCh /\ ~life.ctxCanceled,
 *     drainControls(ctx) intentionally prioritizes controls over acquires, so
 *     AcceptedAcquireEventuallyHandled assumes normal-mode SendControl bursts
 *     are finite (bounded by MaxCtrls). Once stopCh \/ ctxCanceled fires,
 *     continuous external/reentrant SendControlFlood traffic is modeled without
 *     a count cap and ShutdownTerminates still holds.
 *   - Panic scope: ZeroDropBarrier (callback completion), StopPrecedence,
 *     AcceptedAcquireEventuallyHandled, and per-message NoLostControlWakeup are
 *     scoped to non-panicking runs (~life.panicked), matching Go's Run() cleanup
 *     defer which stops senders, discards buffered queues, and closes actorDone
 *     without running user callbacks after a panic. WaitGroupWaitSafety,
 *     WaitGroupNoAddDuringWait, ShutdownFlagOrdering, NoAcceptAfterDone, queue
 *     cleanup at actorDone, and ShutdownTerminates hold even under panics.
 *   - Lossless sender symmetry: AcquireSenders are anonymous and identical both
 *     while in "init" and while in "in_wg" (before pushing into acquireCh), so
 *     SenderCanStart and SenderCanActInWG canonicalize transitions out of those
 *     two symmetric sets without losing any reachable behavior or liveness trace.
 *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    AcquireSenders,            \* Finite set of acquire caller IDs (each issues at most 1 SendAcquire)
    AcquireBufCap,             \* Positive bounded buffer size of acquireCh (>= 2 in nominal cfg)
    MaxCtrls,                  \* Finite bound on numbered SendControl calls (>= 2)
    ModelSkipCheck3,           \* Historical hazard: omit Check 3 stopCh recheck on ctx.Done()
    ModelPanicSkipWaitSenders, \* Historical hazard: Run() panic defer omits acqSenders.Wait()
    ModelUnboundedDrain        \* Historical hazard: omit isShutdownPending yield & single-batch bound

ASSUME AcquireBufCap \in Nat /\ AcquireBufCap >= 1
ASSUME Cardinality(AcquireSenders) > AcquireBufCap
ASSUME MaxCtrls \in Nat /\ MaxCtrls >= 2
ASSUME ModelSkipCheck3 \in BOOLEAN
ASSUME ModelPanicSkipWaitSenders \in BOOLEAN
ASSUME ModelUnboundedDrain \in BOOLEAN

\* Reusable shutdown-phase control flood token (0); numbered controls use 1..MaxCtrls.
FloodToken   == 0
CtrlVals     == 0..MaxCtrls
StopCallers  == {"ext", "cb"}
AbortKinds   == {"stop", "ctx"}
CtrlModes    == {"ext", "reentrant"}
CloseStopPCs == {"stop_close_stopch", "panic_close_stopch"}
WaitPCs      == {"stop_wait_senders", "panic_wait_senders"}
DrainExitPCs == {"stop_drain_ctrl1", "stop_drain_acq_ctrl"}
CloseCtrlPCs == {"stop_close_ctrl", "panic_close_ctrl"}

VARIABLES
    \* Acquire mailbox & WaitGroup (dual_actor.go: acqMu / acquireCh)
    acquireCh,       \* Seq(AcquireSenders), Len <= AcquireBufCap
    acqClosed,       \* BOOLEAN, guarded by acqMu
    acqSenders,      \* 0..Cardinality(AcquireSenders), sync.WaitGroup counter

    \* Control mailbox & wakeup (dual_actor.go: ctrlMu / controlReady)
    ctrlQueue,       \* Seq(CtrlVals), FIFO protected by ctrlMu (1..MaxCtrls + <=1 FloodToken)
    ctrlBatch,       \* Seq(CtrlVals), local slice popped by popControlBatch / closeAndDrainControls;
                     \* Head(ctrlBatch) is the currently executing onControl(ctrl) callback
    controlReady,    \* BOOLEAN, cap-1 coalesced wakeup channel
    ctrlPendingWake, \* 0..MaxCtrls, numbered SendControl pushes pending controlReady signal
    ctrlClosed,      \* BOOLEAN, guarded by ctrlMu

    \* Shutdown & lifecycle signals (stopCh, stopOnce, ctx.Done, actorDone, panic defer).
    \* stopClosing \subseteq {"ext", "cb"} tracks concurrent external & callback-reentrant
    \* beginStop() calls between acqClosed=TRUE and close(stopCh) (lossless 4-state set).
    life,            \* [stopCh, ctxCanceled, done, panicked: BOOLEAN, stopClosing: SUBSET StopCallers]

    \* Actor control-flow state (Run / step / drainControls / drainControlBatch / drainAndStop)
    actorPC,         \* Program counter of the single actor goroutine
    pendingReq,      \* AcquireSenders \cup {"NONE"}, request pulled from acquireCh
    exitErr,         \* "NONE" | "ok" | "ctx_canceled"

    \* Caller states & monotonic numbered-control counter (ctrlAccepted == 1..ctrlsSent)
    senderState,     \* [AcquireSenders -> SenderStates]
    ctrlsSent,       \* 0..MaxCtrls, accepted numbered control IDs are 1..ctrlsSent

    \* Append-only history & pure-ghost trackers (ghost is NEVER read by guards or runtime updates)
    hist,            \* [ctrlProc, acqAcc, acqHandled, acqNormal, acqDrain]
    ghost            \* [reqCtrlEpoch, stopBeforeCtx, stopAtCtxSelect]

\* Flat tuple inside `vars == << ... >>` so check.sh skips short-circuited `_vars` stutter tokens.
vars == <<
    acquireCh, acqClosed, acqSenders,
    ctrlQueue, ctrlBatch, controlReady, ctrlPendingWake, ctrlClosed,
    life, actorPC, pendingReq, exitErr, senderState, ctrlsSent, hist, ghost
>>

\* Named UNCHANGED variable groups
acqVars    == <<acquireCh, acqClosed, acqSenders>>
ctrlBuf    == <<ctrlQueue, ctrlBatch>>
ctrlWake   == <<controlReady, ctrlPendingWake>>
ctrlVars   == <<ctrlQueue, ctrlBatch, controlReady, ctrlPendingWake, ctrlClosed>>
actorVars  == <<actorPC, pendingReq, exitErr>>
callerVars == <<senderState, ctrlsSent>>
specVars   == <<hist, ghost>>

ActorPCs == {
    "drain_top", "check_stop", "check_ctx", "select", "ctx_done_check_stop",
    "after_recv_drain_ctrl", "after_recv_check_stop", "after_recv_check_ctx",
    "after_recv_on_request",
    "stop_set_acq_closed", "stop_close_stopch", "stop_wait_senders",
    "stop_drain_ctrl1", "stop_drain_pending", "stop_drain_acq",
    "stop_drain_acq_ctrl", "stop_drain_acq_exec",
    "stop_close_ctrl", "stop_drain_final_ctrl",
    "panic_close_stopch", "panic_wait_senders", "panic_close_ctrl",
    "stop_finish", "done"
}

SenderStates == {"init", "in_wg", "accepted", "rejected_stop", "rejected_ctx"}

\* PC subsets for loop drain, all 5 onControl sites, request callbacks, and WaitGroup barriers
LoopDrainCtrlPCs == {"drain_top", "after_recv_drain_ctrl"}
DrainCtrlPCs     == LoopDrainCtrlPCs \cup {"stop_drain_ctrl1", "stop_drain_acq_ctrl", "stop_drain_final_ctrl"}
ReqCallbackPCs   == {"after_recv_on_request", "stop_drain_pending", "stop_drain_acq_exec"}

StopWaitAndPostWaitPCs == {
    "stop_wait_senders", "stop_drain_ctrl1", "stop_drain_pending", "stop_drain_acq",
    "stop_drain_acq_ctrl", "stop_drain_acq_exec", "stop_close_ctrl", "stop_drain_final_ctrl",
    "panic_close_stopch", "panic_wait_senders", "panic_close_ctrl", "stop_finish", "done"
}
StopPostWaitPCs == StopWaitAndPostWaitPCs \ {"stop_wait_senders", "panic_close_stopch", "panic_wait_senders"}

\* Lossless canonicalization for identical "init" and "in_wg" AcquireSenders
InitSenders         == {s \in AcquireSenders : senderState[s] = "init"}
SenderCanStart(s)   == s = CHOOSE x \in InitSenders : TRUE
InWGSenders         == {s \in AcquireSenders : senderState[s] = "in_wg"}
SenderCanActInWG(s) == s = CHOOSE x \in InWGSenders : TRUE

\* Derived sets & shared predicates
ctrlAccepted      == 1..ctrlsSent
ctrlProcessed     == {hist.ctrlProc[i] : i \in 1..Len(hist.ctrlProc)}
IsShutdownPending == life.stopCh \/ life.ctxCanceled
ActorActive       == "cb" \notin life.stopClosing
InCallback        == Len(ctrlBatch) > 0 \/ actorPC \in ReqCallbackPCs

InitGhost == [reqCtrlEpoch |-> 0, stopBeforeCtx |-> FALSE, stopAtCtxSelect |-> FALSE]

PopCtrlBatch == ctrlBatch' = ctrlQueue /\ ctrlQueue' = <<>>
SetEpoch(e)  == ghost' = [ghost EXCEPT !.reqCtrlEpoch = e]
IsSeqOf(s, S, maxLen) == Len(s) <= maxLen /\ \A i \in 1..Len(s) : s[i] \in S

NextEpochOnCtrl(cid) ==
    IF actorPC \in LoopDrainCtrlPCs /\ ~IsShutdownPending THEN cid ELSE ghost.reqCtrlEpoch

Init ==
    /\ acquireCh = <<>>
    /\ acqClosed = FALSE
    /\ acqSenders = 0
    /\ ctrlQueue = <<>>
    /\ ctrlBatch = <<>>
    /\ controlReady = FALSE
    /\ ctrlPendingWake = 0
    /\ ctrlClosed = FALSE
    /\ life = [stopCh |-> FALSE, stopClosing |-> {}, ctxCanceled |-> FALSE,
               done |-> FALSE, panicked |-> FALSE]
    /\ actorPC = "drain_top"
    /\ pendingReq = "NONE"
    /\ exitErr = "NONE"
    /\ senderState = [s \in AcquireSenders |-> "init"]
    /\ ctrlsSent = 0
    /\ hist = [ctrlProc |-> <<>>, acqAcc |-> <<>>, acqHandled |-> <<>>,
               acqNormal |-> {}, acqDrain |-> {}]
    /\ ghost = InitGhost

\* ---------------------------------------------------------------------------
\* External Caller & Shared 2-Step Stop Actions (SendAcquire, SendControl, Stop, CancelCtx)
\* ---------------------------------------------------------------------------

\* SendAcquire fast-path rejection (dual_actor.go).
\* isStopping() and ctx.Err() are unlocked, so stopCh or actorDone may close
\* between them; hence the rejected_ctx branch does NOT assume ~stopCh /\ ~done.
SendAcquireRejectEarly(s) ==
    /\ senderState[s] = "init"
    /\ SenderCanStart(s)
    /\ \/ /\ (life.stopCh \/ life.done \/ acqClosed)
          /\ senderState' = [senderState EXCEPT ![s] = "rejected_stop"]
       \/ senderState' = [senderState EXCEPT ![s] = "rejected_ctx"]
    /\ UNCHANGED <<acqVars, ctrlVars, life, actorVars, ctrlsSent, specVars>>

\* SendAcquire enters WaitGroup under acqMu (dual_actor.go).
\* Guarded solely by ~acqClosed (matching acqMu critical section, not unlocked isStopping).
SendAcquireEnterWG(s) ==
    /\ senderState[s] = "init"
    /\ SenderCanStart(s)
    /\ ~acqClosed
    /\ acqSenders' = acqSenders + 1
    /\ senderState' = [senderState EXCEPT ![s] = "in_wg"]
    /\ UNCHANGED <<acquireCh, acqClosed, ctrlVars, life, actorVars, ctrlsSent, specVars>>

\* SendAcquire select branch: acquireCh <- req (dual_actor.go).
\* Intentionally NOT guarded by ~stopCh or ~done: models Go select choosing
\* acquireCh <- req whenever space is available (even if stopCh/actorDone raced).
SendAcquirePush(s) ==
    /\ senderState[s] = "in_wg"
    /\ SenderCanActInWG(s)
    /\ Len(acquireCh) < AcquireBufCap
    /\ acquireCh' = Append(acquireCh, s)
    /\ hist' = [hist EXCEPT !.acqAcc = Append(@, s)]
    /\ acqSenders' = acqSenders - 1
    /\ senderState' = [senderState EXCEPT ![s] = "accepted"]
    /\ UNCHANGED <<acqClosed, ctrlVars, life, actorVars, ctrlsSent, ghost>>

\* SendAcquire post-acqMu exit without pushing: kind="stop" models isStopping() /
\* <-actorDone / <-stopCh (fair); kind="ctx" models <-callerCtx.Done() (unfair).
SendAcquireAbort(s, kind) ==
    /\ senderState[s] = "in_wg"
    /\ SenderCanActInWG(s)
    /\ (kind = "stop") => (life.done \/ life.stopCh)
    /\ acqSenders' = acqSenders - 1
    /\ senderState' = [senderState EXCEPT ![s] = IF kind = "stop" THEN "rejected_stop" ELSE "rejected_ctx"]
    /\ UNCHANGED <<acquireCh, acqClosed, ctrlVars, life, actorVars, ctrlsSent, specVars>>

\* SendControl: push numbered control into ctrlQueue under ctrlMu (dual_actor.go).
\* Guarded solely by ~ctrlClosed (matching ctrlMu critical section, not unlocked actorDone check).
\* mode="ext" defers wakeup to SendControlSignal (split push-then-signal); mode="reentrant"
\* runs inside an active callback (onControl/onRequest/onDrainRequest, ctrlMu not held) and
\* completes the cap-1 controlReady signal before returning, leaving the callback active.
SendControlPush(mode) ==
    /\ (mode = "reentrant") => (ActorActive /\ InCallback)
    /\ ctrlsSent < MaxCtrls
    /\ ~ctrlClosed
    /\ LET cid == ctrlsSent + 1 IN
       /\ ctrlsSent' = cid
       /\ ctrlQueue' = Append(ctrlQueue, cid)
       /\ SetEpoch(NextEpochOnCtrl(cid))
    /\ IF mode = "reentrant"
       THEN controlReady' = TRUE /\ UNCHANGED ctrlPendingWake
       ELSE ctrlPendingWake' = ctrlPendingWake + 1 /\ UNCHANGED controlReady
    /\ UNCHANGED <<acqVars, ctrlBatch, ctrlClosed, life, actorVars, senderState, hist>>

\* SendControl Phase 2: non-blocking send to cap-1 controlReady (dual_actor.go)
SendControlSignal ==
    /\ ctrlPendingWake > 0
    /\ ctrlPendingWake' = ctrlPendingWake - 1
    /\ controlReady' = TRUE
    /\ UNCHANGED <<acqVars, ctrlBuf, ctrlClosed, life, actorVars, callerVars, specVars>>

\* Continuous SendControl flood during shutdown (stopCh \/ ctxCanceled).
\* Reusable FloodToken lets callers push unboundedly while ~ctrlClosed (externally or
\* reentrantly while Len(ctrlBatch) > 0), proving isShutdownPending(ctx) yield and
\* bounded drainControlBatch() prevent shutdown starvation.
SendControlFlood ==
    /\ IsShutdownPending
    /\ ~ctrlClosed
    /\ Len(ctrlQueue) = 0
    /\ ctrlQueue' = Append(ctrlQueue, FloodToken)
    /\ controlReady' = TRUE
    /\ UNCHANGED <<acqVars, ctrlBatch, ctrlPendingWake, ctrlClosed, life, actorVars, callerVars, specVars>>

\* Stop() Phase 1: beginStop() sets acqClosed under acqMu (dual_actor.go).
\* caller="ext" is an external goroutine; caller="cb" is reentrant inside onControl/onRequest
\* (pausing actor progress until CloseStopCh("cb") completes, while any remaining Tail(ctrlBatch)
\* items still execute mid-batch after return).
BeginStop(caller) ==
    /\ ~life.stopCh
    /\ caller \notin life.stopClosing
    /\ (caller = "cb") => (Len(ctrlBatch) > 0 \/ actorPC = "after_recv_on_request")
    /\ acqClosed' = TRUE
    /\ life' = [life EXCEPT !.stopClosing = @ \cup {caller}]
    /\ UNCHANGED <<acquireCh, acqSenders, ctrlVars, actorVars, callerVars, specVars>>

\* Stop() Phase 2: beginStop() executes stopOnce.Do(close(stopCh)) (dual_actor.go)
CloseStopCh(caller) ==
    /\ caller \in life.stopClosing
    /\ life' = [life EXCEPT !.stopClosing = @ \ {caller}, !.stopCh = TRUE]
    /\ ghost' = [ghost EXCEPT !.stopBeforeCtx = @ \/ (~life.stopCh /\ ~life.ctxCanceled)]
    /\ UNCHANGED <<acqVars, ctrlVars, actorVars, callerVars, hist>>

\* External Run(ctx) cancellation (while Run has not yet returned)
CancelRunCtx ==
    /\ ~life.ctxCanceled
    /\ ~life.done
    /\ life' = [life EXCEPT !.ctxCanceled = TRUE]
    /\ UNCHANGED <<acqVars, ctrlVars, actorVars, callerVars, specVars>>

\* ---------------------------------------------------------------------------
\* Actor Goroutine Transitions (Run / step / drainControls / isShutdown)
\* ---------------------------------------------------------------------------

\* Stage 1 & post-receive Stage 2: drainControls(ctx) outer loop (dual_actor.go).
\* Checks isShutdownPending(ctx) ONCE per outer iteration, then pops the entire ctrlQueue
\* snapshot into ctrlBatch; all items execute via ActorOnControlFinish without rechecking mid-batch.
\* Note: collapses the isShutdownPending -> ctrlMu.Lock() window (benign: at most one finite extra batch).
ActorDrainLoop(pc, nextPC) ==
    /\ ActorActive
    /\ actorPC = pc
    /\ Len(ctrlBatch) = 0
    /\ IF (~ModelUnboundedDrain /\ IsShutdownPending) \/ Len(ctrlQueue) = 0 THEN
           /\ actorPC' = nextPC
           /\ UNCHANGED ctrlBuf
       ELSE
           /\ PopCtrlBatch
           /\ UNCHANGED actorPC
    /\ UNCHANGED <<acqVars, ctrlWake, ctrlClosed, life, pendingReq, exitErr, callerVars, specVars>>

\* isShutdown(ctx) Check 1 (dual_actor.go): both checkShutdown and post-receive sites
ActorCheckStop(pc, nextPC) ==
    /\ ActorActive
    /\ actorPC = pc
    /\ IF life.stopCh THEN
           /\ exitErr' = "ok"
           /\ SetEpoch(0)
           /\ actorPC' = "stop_set_acq_closed"
       ELSE
           /\ actorPC' = nextPC
           /\ UNCHANGED <<exitErr, ghost>>
    /\ UNCHANGED <<acqVars, ctrlVars, life, pendingReq, callerVars, hist>>

\* isShutdown(ctx) Check 2 (dual_actor.go): both checkShutdown and post-receive sites
ActorCheckCtx(pc, nextPC) ==
    /\ ActorActive
    /\ actorPC = pc
    /\ actorPC' = IF life.ctxCanceled THEN "ctx_done_check_stop" ELSE nextPC
    /\ UNCHANGED <<acqVars, ctrlVars, life, pendingReq, exitErr, callerVars, specVars>>

\* Stage 2 select: case <-controlReady (dual_actor.go)
ActorSelectControlReady ==
    /\ ActorActive
    /\ actorPC = "select"
    /\ controlReady
    /\ controlReady' = FALSE
    /\ SetEpoch(ctrlsSent)
    /\ actorPC' = "drain_top"
    /\ UNCHANGED <<acqVars, ctrlBuf, ctrlPendingWake, ctrlClosed, life, pendingReq, exitErr, callerVars, hist>>

\* Stage 2 select: case req := <-acquireCh (dual_actor.go)
ActorSelectAcquire ==
    /\ ActorActive
    /\ actorPC = "select"
    /\ Len(acquireCh) > 0
    /\ pendingReq' = Head(acquireCh)
    /\ acquireCh' = Tail(acquireCh)
    /\ SetEpoch(ctrlsSent)
    /\ actorPC' = "after_recv_drain_ctrl"
    /\ UNCHANGED <<acqClosed, acqSenders, ctrlVars, life, exitErr, callerVars, hist>>

\* Stage 2 select: case <-stopCh (dual_actor.go)
ActorSelectStop ==
    /\ ActorActive
    /\ actorPC = "select"
    /\ life.stopCh
    /\ exitErr' = "ok"
    /\ SetEpoch(0)
    /\ actorPC' = "stop_set_acq_closed"
    /\ UNCHANGED <<acqVars, ctrlVars, life, pendingReq, callerVars, hist>>

\* Stage 2 select: case <-ctx.Done() (dual_actor.go)
ActorSelectCtxDone ==
    /\ ActorActive
    /\ actorPC = "select"
    /\ life.ctxCanceled
    /\ ghost' = [ghost EXCEPT !.stopAtCtxSelect = @ \/ life.stopCh, !.reqCtrlEpoch = 0]
    /\ actorPC' = "ctx_done_check_stop"
    /\ UNCHANGED <<acqVars, ctrlVars, life, pendingReq, exitErr, callerVars, hist>>

\* Check 3: Stop() precedence re-check inside case <-ctx.Done() and isShutdown(ctx) (dual_actor.go)
ActorCtxDoneResolveErr ==
    /\ ActorActive
    /\ actorPC = "ctx_done_check_stop"
    /\ IF ModelSkipCheck3 THEN                                                \* cov:hazard-only-start
           exitErr' = "ctx_canceled"
       ELSE                                                                   \* cov:hazard-only-end
           exitErr' = IF life.stopCh THEN "ok" ELSE "ctx_canceled"
    /\ SetEpoch(0)
    /\ actorPC' = "stop_set_acq_closed"
    /\ UNCHANGED <<acqVars, ctrlVars, life, pendingReq, callerVars, hist>>

\* ---------------------------------------------------------------------------
\* Callback Completion & Panic Cleanup
\* ---------------------------------------------------------------------------

\* Complete onRequest (normal Stage 2) or onDrainRequest (pending / drainAcquireCh) (dual_actor.go).
ActorHandleReq(pc) ==
    /\ ActorActive
    /\ actorPC = pc
    /\ pendingReq /= "NONE"
    /\ IF pc = "after_recv_on_request" THEN
           /\ hist' = [hist EXCEPT !.acqNormal = @ \cup {pendingReq}, !.acqHandled = Append(@, pendingReq)]
           /\ SetEpoch(ctrlsSent)
           /\ actorPC' = "drain_top"
       ELSE
           /\ hist' = [hist EXCEPT !.acqDrain = @ \cup {pendingReq}, !.acqHandled = Append(@, pendingReq)]
           /\ SetEpoch(0)
           /\ actorPC' = "stop_drain_acq"
    /\ pendingReq' = "NONE"
    /\ UNCHANGED <<acqVars, ctrlVars, life, exitErr, callerVars>>

\* Complete the currently executing onControl(Head(ctrlBatch)) callback across all 5 drain sites.
\* While Len(ctrlBatch) > 0, external events and reentrant SendControl / Flood / Stop / panic
\* may freely interleave before this completion step fires.
ActorOnControlFinish ==
    /\ ActorActive
    /\ Len(ctrlBatch) > 0
    /\ LET ctrl == Head(ctrlBatch) IN
       /\ ctrlBatch' = Tail(ctrlBatch)
       /\ hist' = [hist EXCEPT !.ctrlProc = IF ctrl = FloodToken THEN @ ELSE Append(@, ctrl)]
    /\ UNCHANGED <<acqVars, ctrlQueue, ctrlWake, ctrlClosed, life, actorVars, callerVars, ghost>>

\* User callback panics (onControl / onRequest / onDrainRequest), unwinding into
\* Run()'s cleanup defer: beginStop() Phase 1 sets acqClosed = TRUE (dual_actor.go).
ActorCallbackPanic ==
    /\ ActorActive
    /\ ~life.panicked
    /\ InCallback
    /\ life' = [life EXCEPT !.panicked = TRUE]
    /\ acqClosed' = TRUE
    /\ ctrlBatch' = <<>>
    /\ pendingReq' = "NONE"
    /\ exitErr' = "NONE"
    /\ ghost' = InitGhost
    /\ actorPC' = "panic_close_stopch"
    /\ UNCHANGED <<acquireCh, acqSenders, ctrlQueue, ctrlWake, ctrlClosed, callerVars, hist>>

\* ---------------------------------------------------------------------------
\* Zero-Drop Shutdown Barrier & Panic Defer (drainAndStop / Run cleanup defer)
\* ---------------------------------------------------------------------------

\* beginStop() Phase 1 inside drainAndStop: acqClosed = TRUE under acqMu (dual_actor.go)
ActorStopSetAcqClosed ==
    /\ ActorActive
    /\ actorPC = "stop_set_acq_closed"
    /\ acqClosed' = TRUE
    /\ actorPC' = "stop_close_stopch"
    /\ UNCHANGED <<acquireCh, acqSenders, ctrlVars, life, pendingReq, exitErr, callerVars, specVars>>

\* beginStop() Phase 2 inside drainAndStop or Run() panic defer: stopOnce.Do(close(stopCh)).
\* Pre-fix hazard ModelPanicSkipWaitSenders skips acqSenders.Wait() on the panic path.
ActorCloseStopCh(pc) ==
    /\ ActorActive
    /\ actorPC = pc
    /\ life' = [life EXCEPT !.stopCh = TRUE]
    /\ IF pc = "panic_close_stopch" THEN
           IF ModelPanicSkipWaitSenders THEN                                  \* cov:hazard-only-start
               actorPC' = "panic_close_ctrl"
           ELSE                                                               \* cov:hazard-only-end
               actorPC' = "panic_wait_senders"
       ELSE
           actorPC' = "stop_wait_senders"
    /\ UNCHANGED <<acqVars, ctrlVars, pendingReq, exitErr, callerVars, specVars>>

\* acqSenders.Wait() barrier (dual_actor.go):
\*   - Normal shutdown: pops initial drainControlBatch() snapshot into ctrlBatch.
\*   - Panic defer: runs discardPendingAcquires() (acquireCh' = <<>>).
ActorWaitSenders(pc) ==
    /\ ActorActive
    /\ actorPC = pc
    /\ acqSenders = 0
    /\ IF pc = "stop_wait_senders" THEN
           /\ PopCtrlBatch
           /\ SetEpoch(ctrlsSent)
           /\ actorPC' = "stop_drain_ctrl1"
           /\ UNCHANGED acquireCh
       ELSE
           /\ acquireCh' = <<>>
           /\ actorPC' = "panic_close_ctrl"
           /\ UNCHANGED <<ctrlBuf, ghost>>
    /\ UNCHANGED <<acqClosed, acqSenders, ctrlWake, ctrlClosed, life, pendingReq, exitErr, callerVars, hist>>

\* Exit bounded single-batch drainControlBatch() once ctrlBatch is empty (dual_actor.go).
\* Runtime control flow checks ONLY Len(ctrlBatch) = 0, NEVER ghost.reqCtrlEpoch.
ActorStopDrainBatchExit(pc) ==
    /\ ActorActive
    /\ actorPC = pc
    /\ Len(ctrlBatch) = 0
    /\ IF ModelUnboundedDrain /\ Len(ctrlQueue) > 0 THEN                      \* cov:hazard-only-start
           /\ ctrlBatch' = ctrlQueue                                          \* inline (not PopCtrlBatch): TLC attributes coverage to def site
           /\ ctrlQueue' = <<>>
           /\ UNCHANGED <<actorPC, ghost>>
       ELSE                                                                   \* cov:hazard-only-end
           /\ UNCHANGED ctrlBuf
           /\ IF pc = "stop_drain_ctrl1" /\ pendingReq = "NONE" THEN
                  /\ actorPC' = "stop_drain_acq"
                  /\ SetEpoch(0)
              ELSE
                  /\ actorPC' = IF pc = "stop_drain_ctrl1" THEN "stop_drain_pending" ELSE "stop_drain_acq_exec"
                  /\ UNCHANGED ghost
    /\ UNCHANGED <<acqVars, ctrlWake, ctrlClosed, life, pendingReq, exitErr, callerVars, hist>>

\* drainAcquireCh(): non-blocking select from acquireCh + popAll snapshot (dual_actor.go)
ActorStopRecvAcq ==
    /\ ActorActive
    /\ actorPC = "stop_drain_acq"
    /\ IF Len(acquireCh) > 0 THEN
           /\ pendingReq' = Head(acquireCh)
           /\ acquireCh' = Tail(acquireCh)
           /\ PopCtrlBatch
           /\ SetEpoch(ctrlsSent)
           /\ actorPC' = "stop_drain_acq_ctrl"
       ELSE
           /\ actorPC' = "stop_close_ctrl"
           /\ UNCHANGED <<acquireCh, ctrlBuf, pendingReq, ghost>>
    /\ UNCHANGED <<acqClosed, acqSenders, ctrlWake, ctrlClosed, life, exitErr, callerVars, hist>>

\* Lock ctrlMu, set ctrlClosed = TRUE: normal shutdown pops final batch (closeAndDrainControls);
\* panic defer resets ctrlQueue and jumps directly to stop_finish (dual_actor.go).
ActorCloseCtrl(pc) ==
    /\ ActorActive
    /\ actorPC = pc
    /\ ctrlClosed' = TRUE
    /\ ctrlQueue' = <<>>
    /\ ctrlBatch' = IF pc = "stop_close_ctrl" THEN ctrlQueue ELSE ctrlBatch
    /\ actorPC' = IF pc = "stop_close_ctrl" THEN "stop_drain_final_ctrl" ELSE "stop_finish"
    /\ UNCHANGED <<acqVars, ctrlWake, life, pendingReq, exitErr, callerVars, specVars>>

\* closeAndDrainControls(): exit after frozen final batch finishes draining
ActorDrainFinalCtrlExit ==
    /\ ActorActive
    /\ actorPC = "stop_drain_final_ctrl"
    /\ Len(ctrlBatch) = 0
    /\ actorPC' = "stop_finish"
    /\ UNCHANGED <<acqVars, ctrlVars, life, pendingReq, exitErr, callerVars, specVars>>

\* Run() defer close(a.actorDone) (dual_actor.go)
ActorFinish ==
    /\ ActorActive
    /\ actorPC = "stop_finish"
    /\ life' = [life EXCEPT !.done = TRUE]
    /\ actorPC' = "done"
    /\ UNCHANGED <<acqVars, ctrlVars, pendingReq, exitErr, callerVars, specVars>>

\* Terminal stuttering step once actorDone and all callers finished (prevents trivial deadlock)
Terminated ==
    /\ life.done
    /\ ctrlPendingWake = 0
    /\ life.stopClosing = {}
    /\ \A s \in AcquireSenders : senderState[s] \in {"accepted", "rejected_stop", "rejected_ctx"}
    /\ UNCHANGED vars

Next ==
    \/ \E s \in AcquireSenders :
           \/ SendAcquireRejectEarly(s)
           \/ SendAcquireEnterWG(s)
           \/ SendAcquirePush(s)
           \/ \E k \in AbortKinds : SendAcquireAbort(s, k)
    \/ \E m \in CtrlModes : SendControlPush(m)
    \/ SendControlSignal
    \/ SendControlFlood
    \/ \E c \in StopCallers : BeginStop(c) \/ CloseStopCh(c)
    \/ CancelRunCtx
    \/ ActorDrainLoop("drain_top", "check_stop")
    \/ ActorCheckStop("check_stop", "check_ctx")
    \/ ActorCheckCtx("check_ctx", "select")
    \/ ActorSelectControlReady
    \/ ActorSelectAcquire
    \/ ActorSelectStop
    \/ ActorSelectCtxDone
    \/ ActorCtxDoneResolveErr
    \/ ActorDrainLoop("after_recv_drain_ctrl", "after_recv_check_stop")
    \/ ActorCheckStop("after_recv_check_stop", "after_recv_check_ctx")
    \/ ActorCheckCtx("after_recv_check_ctx", "after_recv_on_request")
    \/ \E pc \in ReqCallbackPCs : ActorHandleReq(pc)
    \/ ActorOnControlFinish
    \/ ActorCallbackPanic
    \/ ActorStopSetAcqClosed
    \/ \E pc \in CloseStopPCs : ActorCloseStopCh(pc)
    \/ \E pc \in WaitPCs : ActorWaitSenders(pc)
    \/ \E pc \in DrainExitPCs : ActorStopDrainBatchExit(pc)
    \/ ActorStopRecvAcq
    \/ \E pc \in CloseCtrlPCs : ActorCloseCtrl(pc)
    \/ ActorDrainFinalCtrlExit
    \/ ActorFinish
    \/ Terminated

\* Fairness: actor goroutine makes progress; in-flight SendAcquire (push / stop-abort),
\* SendControl signal, in-progress Stop() (external or reentrant), and panic defer complete.
\* Optional environment/callback actions (SendControlPush, SendControlFlood, BeginStop,
\* CancelRunCtx, SendAcquireAbort(_, "ctx"), ActorCallbackPanic) have NO fairness
\* so non-panic liveness and flood resistance are never masked.
Fairness ==
    /\ WF_vars(SendControlSignal)
    /\ \A c \in StopCallers : WF_vars(CloseStopCh(c))
    /\ \A s \in AcquireSenders :
           /\ WF_vars(SendAcquirePush(s))
           /\ WF_vars(SendAcquireAbort(s, "stop"))
    /\ WF_vars(ActorDrainLoop("drain_top", "check_stop"))
    /\ WF_vars(ActorCheckStop("check_stop", "check_ctx"))
    /\ WF_vars(ActorCheckCtx("check_ctx", "select"))
    /\ WF_vars(ActorSelectControlReady)
    /\ WF_vars(ActorSelectAcquire)
    /\ WF_vars(ActorSelectStop)
    /\ WF_vars(ActorSelectCtxDone)
    /\ WF_vars(ActorCtxDoneResolveErr)
    /\ WF_vars(ActorDrainLoop("after_recv_drain_ctrl", "after_recv_check_stop"))
    /\ WF_vars(ActorCheckStop("after_recv_check_stop", "after_recv_check_ctx"))
    /\ WF_vars(ActorCheckCtx("after_recv_check_ctx", "after_recv_on_request"))
    /\ \A pc \in ReqCallbackPCs : WF_vars(ActorHandleReq(pc))
    /\ WF_vars(ActorOnControlFinish)
    /\ WF_vars(ActorStopSetAcqClosed)
    /\ \A pc \in CloseStopPCs : WF_vars(ActorCloseStopCh(pc))
    /\ \A pc \in WaitPCs : WF_vars(ActorWaitSenders(pc))
    /\ \A pc \in DrainExitPCs : WF_vars(ActorStopDrainBatchExit(pc))
    /\ WF_vars(ActorStopRecvAcq)
    /\ \A pc \in CloseCtrlPCs : WF_vars(ActorCloseCtrl(pc))
    /\ WF_vars(ActorDrainFinalCtrlExit)
    /\ WF_vars(ActorFinish)

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

TypeOK ==
    /\ IsSeqOf(acquireCh, AcquireSenders, AcquireBufCap)
    /\ IsSeqOf(ctrlQueue, CtrlVals, MaxCtrls + 1)
    /\ IsSeqOf(ctrlBatch, CtrlVals, MaxCtrls + 1)
    /\ (Len(ctrlBatch) > 0) => (actorPC \in DrainCtrlPCs)
    /\ controlReady \in BOOLEAN
    /\ ctrlPendingWake \in 0..MaxCtrls
    /\ acqClosed \in BOOLEAN
    /\ acqSenders \in 0..Cardinality(AcquireSenders)
    /\ ctrlClosed \in BOOLEAN
    /\ life \in [stopCh : BOOLEAN, stopClosing : SUBSET StopCallers,
                 ctxCanceled : BOOLEAN, done : BOOLEAN, panicked : BOOLEAN]
    /\ actorPC \in ActorPCs
    /\ pendingReq \in (AcquireSenders \cup {"NONE"})
    /\ exitErr \in {"NONE", "ok", "ctx_canceled"}
    /\ senderState \in [AcquireSenders -> SenderStates]
    /\ ctrlsSent \in 0..MaxCtrls
    /\ DOMAIN hist = {"ctrlProc", "acqAcc", "acqHandled", "acqNormal", "acqDrain"}
    /\ IsSeqOf(hist.ctrlProc, 1..MaxCtrls, MaxCtrls)
    /\ IsSeqOf(hist.acqAcc, AcquireSenders, Cardinality(AcquireSenders))
    /\ IsSeqOf(hist.acqHandled, AcquireSenders, Cardinality(AcquireSenders))
    /\ hist.acqNormal \subseteq AcquireSenders
    /\ hist.acqDrain \subseteq AcquireSenders
    /\ ghost \in [reqCtrlEpoch : 0..MaxCtrls, stopBeforeCtx : BOOLEAN, stopAtCtxSelect : BOOLEAN]

\* Go sync.WaitGroup safety (holds for BOTH normal shutdown AND panic cleanup defer)
WaitGroupWaitSafety ==
    /\ acqSenders = Cardinality({s \in AcquireSenders : senderState[s] = "in_wg"})
    /\ (actorPC \in StopWaitAndPostWaitPCs) => acqClosed
    /\ (actorPC \in StopPostWaitPCs) => (acqSenders = 0)

\* Every acquire request is processed at most once across ALL onRequest and onDrainRequest calls
AcquireProcessedAtMostOnce ==
    /\ hist.acqNormal \cap hist.acqDrain = {}
    /\ \A i, j \in 1..Len(hist.acqHandled) : (i /= j) => (hist.acqHandled[i] /= hist.acqHandled[j])
    /\ Len(hist.acqHandled) = Cardinality(hist.acqNormal) + Cardinality(hist.acqDrain)

\* Strict FIFO ordering for numbered controls and acquire requests (normal + drain)
ControlFIFOOrder ==
    \A i \in 1..Len(hist.ctrlProc) : hist.ctrlProc[i] = i

AcquireFIFOOrder ==
    /\ Len(hist.acqHandled) <= Len(hist.acqAcc)
    /\ \A i \in 1..Len(hist.acqHandled) : hist.acqHandled[i] = hist.acqAcc[i]

\* Shutdown flag ordering (holds for BOTH normal shutdown AND panic cleanup defer)
ShutdownFlagOrdering ==
    /\ life.stopCh => acqClosed
    /\ ctrlClosed => (life.stopCh /\ acqClosed)
    /\ life.done => (ctrlClosed /\ life.stopCh /\ acqClosed)

\* Zero-drop stop barrier (callback completion scoped to ~panicked; on panic, Run() defer
\* still waits on acqSenders and empties acquireCh/ctrlQueue/ctrlBatch before actorDone).
ZeroDropBarrier ==
    /\ life.done =>
           /\ Len(acquireCh) = 0
           /\ pendingReq = "NONE"
           /\ Len(ctrlQueue) = 0
           /\ Len(ctrlBatch) = 0
           /\ acqSenders = 0
    /\ (life.done /\ ~life.panicked) =>
           /\ (hist.acqNormal \cup hist.acqDrain) = {s \in AcquireSenders : senderState[s] = "accepted"}
           /\ ctrlProcessed = ctrlAccepted

\* Non-circular Control-over-Acquire priority across Stage 1, Stage 2, and Shutdown
ControlOverAcquirePriority ==
    /\ (actorPC \in {"check_stop", "check_ctx", "after_recv_check_stop", "after_recv_check_ctx"}
        /\ ~IsShutdownPending) =>
           (\A cid \in 1..ghost.reqCtrlEpoch : cid \in ctrlProcessed)
    /\ (actorPC \in ({"select"} \cup ReqCallbackPCs)) =>
           (\A cid \in 1..ghost.reqCtrlEpoch : cid \in ctrlProcessed)

\* Real Stop() precedence invariant across split Check 1 -> Check 2 -> Check 3 steps
StopPrecedence ==
    ~life.panicked =>
        /\ (ghost.stopBeforeCtx => exitErr /= "ctx_canceled")
        /\ (ghost.stopAtCtxSelect => exitErr /= "ctx_canceled")
        /\ (exitErr = "ctx_canceled" =>
               (life.ctxCanceled /\ ~ghost.stopBeforeCtx /\ ~ghost.stopAtCtxSelect))
        /\ (life.done => exitErr \in {"ok", "ctx_canceled"})
        /\ (life.done /\ ~life.ctxCanceled => exitErr = "ok")

\* ---------------------------------------------------------------------------
\* Temporal / Action / Liveness Properties
\* ---------------------------------------------------------------------------

\* Go sync.WaitGroup Add-vs-Wait safety: once wait or any post-wait PC is entered, acqSenders never grows
WaitGroupNoAddDuringWait ==
    [][(actorPC \in StopWaitAndPostWaitPCs) => (acqSenders' <= acqSenders)]_vars

\* Post-Done fail-closed acceptance safety (holds on BOTH normal shutdown AND panic)
NoAcceptAfterDone ==
    [][life.done => (hist'.acqAcc = hist.acqAcc /\ ctrlAccepted' = ctrlAccepted)]_vars

\* No lost wakeup despite cap-1 coalesced controlReady and split push/signal
NoLostControlWakeup ==
    /\ (Len(ctrlQueue) > 0) ~> (Len(ctrlQueue) = 0)
    /\ \A cid \in 1..MaxCtrls :
           (cid \in ctrlAccepted) ~> ((cid \in ctrlProcessed) \/ life.panicked)

\* Once Stop(), ctx.Cancel, or callback panic begins, shutdown ALWAYS terminates even under flood
ShutdownTerminates ==
    (acqClosed \/ IsShutdownPending \/ life.panicked) ~> (life.done /\ acqSenders = 0)

\* Any accepted acquire request is eventually handled (normal or drain) unless a callback panics
AcceptedAcquireEventuallyHandled ==
    \A s \in AcquireSenders :
        (senderState[s] = "accepted") ~>
            (s \in (hist.acqNormal \cup hist.acqDrain) \/ life.panicked)

=============================================================================
