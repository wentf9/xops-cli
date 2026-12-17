---------------------------- MODULE MCPElicitation ----------------------------
(*
 * Formal TLA+ specification of XOps v2's Single-Session MCP Reverse-RPC
 * `elicitation/create` Bidirectional Approval Protocol, Per-Session Turn
 * Serialization, Bounded Queue, Non-Atomic Register/Send/Abort Races, Lazy
 * HTTP POST SSE Upgrade & Write-Error Handling, HTTP Client Disconnect,
 * Stdio Half-Close Drain (without TTL fairness masking!), Split Session.mu
 * Unlock-Window Races (CancelInflight vs Session.Close & AbortPendingElicits
 * vs FrameSink.SendFrame), and Non-Vacuous GateHalted vs Client-Cancel
 * Suppression Semantics.
 *
 * Scope, Bounds & Fidelity Notes (explicitly disclosed):
 *   - Models ONE active MCP session (sess) with concurrent ApprovalReqs ({r1, r2, r3},
 *     MaxQueued = 2) and ReadOnlyReqs ({r4}), allowing queue-full overflow
 *     (2/2 -> ErrPendingLimitExceeded), elicitTurn contention, AND 2 -> 1 -> 2
 *     slot reuse while an earlier approved request is executing its side effect
 *     (with canonical initial arrival symmetry `r = CHOOSE x \in InitApprovalReqs : TRUE`,
 *     fresh-waiter mirror symmetry in `ApprovalAcquireTurn`, and `CanEnterApprovalQueue`
 *     bounding the 3rd request's entry to queue-full, preflight halt/close/EOF, clean
 *     2->1->2 slot reuse, or post-drain sequential completion).
 *   - Pairwise fault budget (`FaultCount < 2`, at most 1 client-cancelled request
 *     per trace, at most 1 pre-await TTL expiry, at most 1 HTTP client disconnect,
 *     and `OnlyFinalApprovalRemains` letting the final solo approval drain cleanly
 *     without repeating the full fault matrix) covers 0-, 1-, and distinct-kind 2-way fault
 *     combinations across GateHalt, SessionClose("close"), StdioHalfCloseEOF, ClientCancel
 *     (<= 1, excludes 2x ClientCancel), HTTPClientDisconnect (<= 1, excludes 2x disconnect),
 *     pre-await TTL expiry, and HTTP SSE write failures (send / keepalive / abort_cancel,
 *     gated on ~AnyUnlockWindow). Mandatory liveness exits
 *     (`SessionClose("halt")`, `DeliverInflightCancel`, `DeliverSessionCloseCancels`,
 *     `DeliverSendCancel`, and `await_elicit` TTL expiry while `~sess.elicitAborted`)
 *     remain unbounded by `FaultCount`.
 *   - Multi-session HTTP Store isolation and idle eviction are verified separately
 *     by Go tests (`TestMCPRuntime_HTTPLazyPostSSE_ElicitationIsolationAndCancel`,
 *     `TestStoreAndNDJSONFrameSink_IdleEvictionBusyAndCloseAll`, and
 *     `TestHTTP_LookupSessionAndBeginInflight_GateHaltedAndServerClosePrecedence`).
 *   - Non-atomic protocol splits & lock boundaries matching Go:
 *       1. Turn execution: `in_turn_recheck` -> `in_turn_register` -> `in_turn_send`
 *          -> `await_elicit` -> (`abort_send_cancel`) -> `gate_post_prompt` ->
 *          `exec_side_effect` -> `transport_finish`. Note: `FinishOrExitPrompt` routes
 *          `approve_pending` and client-cancelled exits through `gate_post_prompt` (modeling
 *          `Gate.runInteractiveApproval` and `Gate.evaluateAndAudit` unconditional
 *          `g.haltedErr()` checks), while already-halted or non-cancelled rejected/aborted
 *          exits inline `ApplyTransportFinish` directly (collapsing the `recordDeniedAudit`
 *          window; see `manifest.json` `out_of_scope`).
 *       2. REAL `Session.mu` -> `reqCancel` unlock window (`session.go`):
 *          `ClientCancelStart` and `SessionClose` latch `req[r].entryCancelCause`
 *          first-caller-wins under `Session.mu` and release the lock BEFORE
 *          `DeliverInflightCancel` / `DeliverSessionCloseCancels` invoke
 *          `entry.cancel(cause)` to latch `req[r].ctxCause`.
 *       3. REAL `Session.mu` -> `FrameSink.mu` unlock window (`session.go`,
 *          `approver.go`, `store.go`, `transport_http_sse.go`):
 *          `StdioHalfCloseEOF` and `SessionClose` clear `pendingElicits` and set
 *          `rpc[r].pendingSendCancel = TRUE` under `Session.mu`, releasing the lock
 *          BEFORE `DeliverSendCancel(r)` sets `rpc[r].sendCtxCancelled`, exposing the
 *          narrow window where at most one late `elicitation/create` frame may write
 *          and proving strict fail-closed containment.
 *       4. REAL `pendingElicits` / `rpc[r].claimed` / `rpc[r].resp` separation
 *          (`session.go`, `approver.go`): `ClientDeliverResponse` competes on
 *          `r \in pendingElicits` under `Session.mu`, while `ApprovalAbortUnregister`
 *          checks `~rpc[r].claimed` and `ApprovalAbortSendCancel` sends
 *          `notifications/cancelled` OUTSIDE `Session.mu`.
 *       5. Non-vacuous `HalfCloseDrainsCleanly`: `ExpireApprovalTTL` fairness
 *          (`WF_vars(ExpireApprovalTTLWhenOpen(r))`) is DISABLED whenever
 *          `sess.elicitAborted = TRUE`, proving `AbortPendingElicits(io.EOF)` drains
 *          queued/active elicits without TTL fairness masking.
 *       6. Non-vacuous `ClientCancelSuppressedWhenNotHaltedOwn` (zero ghost vars),
 *          `HTTPFrameModeMonotone` & `StdioFrameModeSoundness` (all SSE write errors
 *          route through `gate_post_prompt` -> `ApplyTransportFinish`), `HTTPClientDisconnect`,
 *          and `Server.Close` > `gateHalted` ordering for newly arriving requests.
 *
 * Source mapping:
 *   - core/internal/mcpruntime/internal/session/session.go   (inflight, pendingElicits,
 *                                                             CancelInflight/Close single latch,
 *                                                             DeliverResponse, AbortPendingElicits)
 *   - core/internal/mcpruntime/internal/session/approver.go  (ElicitationApprover, elicitTurn,
 *                                                             queuedElicits, sendElicitFrame,
 *                                                             waitForElicitOutcome, abortAndNotifyClient,
 *                                                             shouldSendCancelNotification)
 *   - core/internal/mcpruntime/internal/session/store.go     (NDJSONFrameSink.SendFrame)
 *   - core/internal/mcpruntime/transport_stdio.go            (NDJSON mux, stdin EOF half-close,
 *                                                             runStdioWorker, sendStdioHaltedResponse)
 *   - core/internal/mcpruntime/transport_http.go             (handleMCPHTTPInbound*, executeHTTPInflightRequest,
 *                                                             finishHTTPInflightError, writeHTTPBeginInflightErr)
 *   - core/internal/mcpruntime/transport_http_auth.go        (ensureHTTPServiceReady, lookupHTTPSession,
 *                                                             writeHTTPLookupSessionErr)
 *   - core/internal/mcpruntime/transport_http_sse.go         (httpPostFrameSink lazy SSE upgrade,
 *                                                             SendFrame/SendKeepalive write errors, Finish)
 *   - core/internal/mcpruntime/dispatch.go                   (dispatchSessionRequest, handleToolsCall, isGateHaltedErr, isGateHaltedResponse, isHaltedCancelCause)
 *   - core/internal/mcpruntime/tools/{doc,tool_*}.go         (CallToolWithMeta, closedOrHaltedErrLocked,
 *                                                             gateHaltedOrClientCancelErr)
 *   - core/internal/mcpruntime/server.go                     (Close, OnGateHalted -> CloseAll)
 *   - core/internal/gate/{approval_clock,audit_lifecycle}.go (runInteractiveApproval, evaluateAndAudit haltedErr)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    ApprovalReqs,               \* Tool requests requiring elicitation approval (e.g., {r1, r2, r3})
    ReadOnlyReqs,               \* Non-approval read-only tool requests (e.g., {r4})
    MaxQueued,                  \* Bounded queuedElicits capacity (e.g., 2; < |ApprovalReqs|)
    Transport,                  \* "http_sse" or "stdio"
    ModelCancelHaltSplitBrain,  \* TRUE reproduces pre-fix CancelInflight vs Session.Close(Halt) split-brain
    ModelSkipEOFAbort           \* TRUE reproduces broken AbortPendingElicits(io.EOF) for HalfCloseDrainsCleanly

ASSUME ApprovalReqs \cap ReadOnlyReqs = {}
ASSUME Cardinality(ApprovalReqs) >= 3
ASSUME Cardinality(ReadOnlyReqs) >= 1
ASSUME MaxQueued \in Nat /\ MaxQueued >= 2 /\ MaxQueued < Cardinality(ApprovalReqs)
ASSUME Transport \in {"http_sse", "stdio"}
ASSUME ModelCancelHaltSplitBrain \in BOOLEAN
ASSUME ModelSkipEOFAbort \in BOOLEAN

Requests == ApprovalReqs \cup ReadOnlyReqs

DonePCs == {
    "done_ok", "done_rejected", "done_queue_full",
    "done_client_cancel", "done_aborted", "done_halted"
}
InTurnPCs == {
    "in_turn_recheck", "in_turn_register", "in_turn_send",
    "await_elicit", "abort_send_cancel"
}
InQueuePCs == {"queued"} \cup InTurnPCs
ReqPCs     == {"init", "running_ro", "gate_post_prompt", "exec_side_effect", "transport_finish"}
              \cup InQueuePCs \cup DonePCs

Outcomes          == {"none", "approve_pending", "ok", "rejected", "queue_full", "client_cancel", "aborted", "halted"}
CloseCauses       == {"none", "close", "halt"}
EntryCancelCauses == {"none", "client_cancel", "close", "halt"}
ReqCtxCauses      == {"none", "client_cancel", "disconnect", "close", "halt"}
RespKinds         == {"none", "approve", "reject"}
SinkModes         == {"buffered", "streaming_sse", "closed"}
FinalFrames       == {"none", "json_ok", "sse_ok", "suppressed",
                      "halt_32001_json", "halt_32001_sse",
                      "dropped_closed_sse", "dropped_closed_stdio"}
SSEFailStages     == {"send", "abort_cancel", "keepalive"}
MaxFaults         == 2

\* Record domains (rpc.delivered stays 0..2 and sess.queued stays 0..(MaxQueued + 1) so TypeOK never shadows invariants)
SessRecs == [closed : BOOLEAN, closeCause : CloseCauses, elicitAborted : BOOLEAN,
             pendingCloseCancel : BOOLEAN, turnHolder : ApprovalReqs \cup {"NONE"},
             queued : 0..(MaxQueued + 1)]
RPCRecs  == [claimed : BOOLEAN, resp : RespKinds, delivered : 0..2, cancelSent : BOOLEAN,
             pendingSendCancel : BOOLEAN, sendCtxCancelled : BOOLEAN,
             frameSent : BOOLEAN, ttlExpired : BOOLEAN]
ReqRecs  == [outcome : Outcomes, clientCancelled : BOOLEAN,
             entryCancelCause : EntryCancelCauses, ctxCause : ReqCtxCauses,
             startedSSE : BOOLEAN, sinkMode : SinkModes,
             finalFrame : FinalFrames, sideEffectRan : BOOLEAN]

EmptyRPC == [claimed |-> FALSE, resp |-> "none", delivered |-> 0, cancelSent |-> FALSE,
             pendingSendCancel |-> FALSE, sendCtxCancelled |-> FALSE,
             frameSent |-> FALSE, ttlExpired |-> FALSE]
EmptyReq == [outcome |-> "none", clientCancelled |-> FALSE,
             entryCancelCause |-> "none", ctxCause |-> "none",
             startedSSE |-> FALSE, sinkMode |-> "buffered",
             finalFrame |-> "none", sideEffectRan |-> FALSE]

VARIABLES
    sess,           \* SessRecs: Session.Close latch, elicitAborted (EOF), pendingCloseCancel, elicitTurn, queued
    gateHalted,     \* BOOLEAN: Gate circuit breaker halted (before/after OnGateHalted)
    pendingElicits, \* SUBSET ApprovalReqs: exact membership in s.pendingElicits
    rpc,            \* [ApprovalReqs -> RPCRecs]: pendingElicit claim/resp/cancelSend/wire/TTL fields
    reqPC,          \* [Requests -> ReqPCs]: per-request program counter
    req             \* [Requests -> ReqRecs]: per-request outcome, split cancel latches, sink mode & final frame

\* Flat tuple inside `vars == << ... >>` so check.sh skips short-circuited `_vars` stutter tokens.
vars == <<sess, gateHalted, pendingElicits, rpc, reqPC, req>>

sessRpcVars == <<sess, gateHalted, pendingElicits, rpc>>

\* ---------------------------------------------------------------------------
\* Helper Operators
\* ---------------------------------------------------------------------------

InflightReqs == {r \in Requests : reqPC[r] \notin ({"init"} \cup DonePCs)}
AllDone      == \A r \in Requests : reqPC[r] \in DonePCs

\* Unlock-window predicates: racing actions on affected request(s) stay enabled while
\* unrelated arrivals/timers wait for the synchronous post-unlock cancel(cause) / cancelSend call.
InClientCancelUnlock(r)      == req[r].clientCancelled /\ req[r].ctxCause = "none"
NoOtherClientCancelUnlock(r) == \A x \in Requests : InClientCancelUnlock(x) => x = r
NoPendingSendCancel          == \A x \in ApprovalReqs : ~rpc[x].pendingSendCancel
AnyUnlockWindow              == sess.pendingCloseCancel
                                \/ (\E x \in Requests : InClientCancelUnlock(x))
                                \/ ~NoPendingSendCancel
CanStepReq(r)                == ~sess.pendingCloseCancel /\ NoOtherClientCancelUnlock(r) /\ NoPendingSendCancel

\* True once all 3 ApprovalReqs left "init" and only 1 ApprovalReq remains unfinished.
OnlyFinalApprovalRemains ==
    /\ \A r \in ApprovalReqs : reqPC[r] /= "init"
    /\ \E r \in ApprovalReqs :
           /\ reqPC[r] \notin DonePCs
           /\ \A x \in Requests \ {r} : reqPC[x] \in DonePCs

\* Pairwise fault budget across injected environment/client faults (max 2 simultaneous).
FaultCount ==
    (IF gateHalted THEN 1 ELSE 0)
    + (IF sess.closeCause = "close" THEN 1 ELSE 0)
    + (IF sess.elicitAborted THEN 1 ELSE 0)
    + Cardinality({x \in Requests : req[x].clientCancelled})
    + (IF \E x \in ApprovalReqs : rpc[x].ttlExpired THEN 1 ELSE 0)
    + (IF \E x \in Requests : req[x].ctxCause = "disconnect" THEN 1 ELSE 0)
    + (IF \E x \in ApprovalReqs :
              req[x].finalFrame = "dropped_closed_sse"
              \/ (req[x].sinkMode = "closed" /\ reqPC[x] \notin DonePCs)
       THEN 1 ELSE 0)

CanInjectFault == ~OnlyFinalApprovalRemains /\ ~AnyUnlockWindow /\ FaultCount < MaxFaults
ReleaseTurn    == [sess EXCEPT !.turnHolder = "NONE", !.queued = @ - 1]
SendAborted(r) == rpc[r].sendCtxCancelled \/ req[r].ctxCause /= "none" \/ rpc[r].ttlExpired

\* Matches approver.go (`clearPendingElicitSendCancel`): cancelSend is only active during `in_turn_send`.
QueuePendingSendCancels ==
    [r \in ApprovalReqs |->
        IF r \in pendingElicits /\ reqPC[r] = "in_turn_send"
        THEN [rpc[r] EXCEPT !.pendingSendCancel = TRUE]
        ELSE rpc[r]]

CancelSendIfInSend(r) ==
    IF r \in ApprovalReqs /\ reqPC[r] = "in_turn_send"
    THEN [rpc EXCEPT ![r].sendCtxCancelled = TRUE]
    ELSE rpc

\* Helper: ElicitationApprover.classifyAbort (approver.go); Gate checks g.haltedErr() in GatePostPrompt.
ClassifyPromptAbort(r) ==
    IF sess.closeCause = "halt" \/ req[r].ctxCause = "halt" THEN "halted"
    ELSE IF rpc[r].ttlExpired THEN "rejected"
    ELSE IF req[r].ctxCause = "client_cancel" THEN "client_cancel"
    ELSE "aborted"

\* Route PromptApproval exit to gate_post_prompt whenever post-prompt Gate verification is
\* semantically distinguishable, and directly to transport_finish otherwise.
PromptExitPC(r, outcome) ==
    IF gateHalted \/ outcome = "halted" THEN "transport_finish"
    ELSE IF outcome = "approve_pending" \/ req[r].clientCancelled THEN "gate_post_prompt"
    ELSE "transport_finish"

PromptExitOutcome(outcome) ==
    IF gateHalted \/ outcome = "halted" THEN "halted" ELSE outcome

\* Helper: ElicitationApprover.shouldSendCancelNotification (approver.go).
ShouldSendCancelNote(r, outcome) ==
    /\ req[r].sinkMode /= "closed"
    /\ \/ outcome = "halted"
       \/ /\ ~sess.closed
          /\ ~sess.elicitAborted
          /\ (rpc[r].ttlExpired \/ req[r].ctxCause = "client_cancel")

\* Transport-level final frame emission & suppression rules (runStdioWorker / executeHTTPInflightRequest).
ApplyTransportFinish(r, outcome) ==
    LET haltedOwn == (outcome = "halted")
                     \/ (req[r].ctxCause = "halt")
                     \/ (req[r].entryCancelCause = "halt")
                     \/ (gateHalted /\ ~req[r].clientCancelled)
        suppressed       == req[r].clientCancelled /\ ~haltedOwn
        alreadyClosedSSE == (Transport = "http_sse" /\ req[r].sinkMode = "closed")
        isSSE            == (Transport = "http_sse" /\ req[r].sinkMode = "streaming_sse")
        isStdioClosed    == (Transport = "stdio" /\ sess.closeCause = "close")
        frame == IF alreadyClosedSSE THEN "dropped_closed_sse"
                 ELSE IF haltedOwn THEN (IF isSSE THEN "halt_32001_sse" ELSE "halt_32001_json")
                 ELSE IF suppressed THEN "suppressed"
                 ELSE IF isSSE THEN "sse_ok"
                 ELSE IF isStdioClosed THEN "dropped_closed_stdio"
                 ELSE "json_ok"
        pc == IF haltedOwn THEN "done_halted"
              ELSE IF suppressed THEN "done_client_cancel"
              ELSE IF outcome = "ok" THEN "done_ok"
              ELSE IF outcome = "rejected" THEN "done_rejected"
              ELSE "done_aborted"
        out == IF outcome = "halted" \/ haltedOwn THEN "halted"
               ELSE IF suppressed THEN "client_cancel"
               ELSE outcome
    IN
    /\ reqPC' = [reqPC EXCEPT ![r] = pc]
    /\ req' = [req EXCEPT ![r].sinkMode = "closed", ![r].finalFrame = frame, ![r].outcome = out]

\* Note: already-halted or non-cancelled rejected/aborted exits inline ApplyTransportFinish
\* directly instead of stepping through intermediate gate_post_prompt / transport_finish PCs.
FinishOrExitPrompt(r, outcome) ==
    IF PromptExitPC(r, outcome) = "gate_post_prompt" THEN
        /\ reqPC' = [reqPC EXCEPT ![r] = "gate_post_prompt"]
        /\ req' = [req EXCEPT ![r].outcome = PromptExitOutcome(outcome)]
    ELSE
        ApplyTransportFinish(r, PromptExitOutcome(outcome))

ReleaseAndFinish(r, outcome) ==
    /\ sess' = ReleaseTurn
    /\ FinishOrExitPrompt(r, outcome)

RejectInbound(r, out, pc, frame) ==
    /\ reqPC' = [reqPC EXCEPT ![r] = pc]
    /\ req' = [req EXCEPT ![r].outcome = out, ![r].sinkMode = "closed", ![r].finalFrame = frame]

InboundCloseFrame == IF Transport = "stdio" THEN "dropped_closed_stdio" ELSE "json_ok"

\* Shared post-Gate outcome classification for ROFinish and ApprovalExecuteSideEffect
\* (CallToolWithMeta / handleToolsCall / closedOrHaltedErrLocked / gateHaltedOrClientCancelErr).
PostGateOutcomes(r, allowOkOnClose) ==
    IF req[r].ctxCause = "halt" \/ req[r].entryCancelCause = "halt" THEN {"halted"}
    ELSE IF gateHalted /\ req[r].ctxCause /= "client_cancel" THEN {"halted"}
    ELSE IF req[r].ctxCause = "client_cancel" THEN {"ok", "client_cancel"}
    ELSE IF req[r].ctxCause \in {"disconnect", "close"} \/ sess.closed THEN
        IF allowOkOnClose THEN {"ok", "aborted"} ELSE {"aborted"}
    ELSE {"ok"}

Init ==
    /\ sess           = [closed |-> FALSE, closeCause |-> "none", elicitAborted |-> FALSE,
                         pendingCloseCancel |-> FALSE, turnHolder |-> "NONE", queued |-> 0]
    /\ gateHalted     = FALSE
    /\ pendingElicits = {}
    /\ rpc            = [r \in ApprovalReqs |-> EmptyRPC]
    /\ reqPC          = [r \in Requests |-> "init"]
    /\ req            = [r \in Requests |-> EmptyReq]

\* ---------------------------------------------------------------------------
\* Read-Only Fast-Path Requests (Never acquire elicitTurn; survive stdin EOF!)
\* ---------------------------------------------------------------------------

ROStart(r) ==
    /\ r \in ReadOnlyReqs
    /\ reqPC[r] = "init"
    /\ ~AnyUnlockWindow
    /\ IF sess.closeCause = "close" THEN
           \* Server.Close precedes gateHalted on newly arriving requests.
           RejectInbound(r, "aborted", "done_aborted", InboundCloseFrame)
       ELSE IF gateHalted \/ sess.closeCause = "halt" THEN
           RejectInbound(r, "halted", "done_halted", "halt_32001_json")
       ELSE
           \* Stdio elicitAborted (stdin EOF) does NOT abort an already-spawned RO worker!
           /\ reqPC' = [reqPC EXCEPT ![r] = "running_ro"]
           /\ UNCHANGED req
    /\ UNCHANGED sessRpcVars

ROFinish(r) ==
    /\ r \in ReadOnlyReqs
    /\ reqPC[r] = "running_ro"
    /\ NoOtherClientCancelUnlock(r)
    /\ NoPendingSendCancel
    /\ reqPC' = [reqPC EXCEPT ![r] = "transport_finish"]
    /\ \E res \in PostGateOutcomes(r, FALSE) : req' = [req EXCEPT ![r].outcome = res]
    /\ UNCHANGED sessRpcVars

\* ---------------------------------------------------------------------------
\* Approval-Requiring Requests:
\*   EnterQueue -> Queue -> Turn -> Recheck -> Register -> Send -> Await ->
\*   (ConsumeResponse | AbortUnregister -> AbortSendCancel | SSEWriteFail) ->
\*   GatePostPrompt -> Execute -> TransportFinish
\* ---------------------------------------------------------------------------

InitApprovalReqs == {r \in ApprovalReqs : reqPC[r] = "init"}

\* Bounds the 3rd request's entry to queue-full, preflight halt/close/EOF, clean
\* 2->1->2 slot reuse, or post-drain sequential completion.
CanEnterApprovalQueue(r) ==
    \/ Cardinality(InitApprovalReqs) > 1
    \/ sess.queued >= MaxQueued
    \/ gateHalted \/ sess.closed \/ sess.elicitAborted
    \/ /\ sess.queued = 1
       /\ FaultCount = 0
       /\ \E x \in ApprovalReqs : reqPC[x] = "exec_side_effect"
       /\ \E y \in ApprovalReqs : reqPC[y] = "queued"
       /\ \A z \in ReadOnlyReqs : reqPC[z] \in DonePCs
    \/ \A x \in Requests \ {r} : reqPC[x] \in DonePCs

\* Step 1: Inbound arrival & bounded CAS queue acquisition (canonical arrival symmetry).
ApprovalEnterQueue(r) ==
    /\ r \in ApprovalReqs
    /\ reqPC[r] = "init"
    /\ ~AnyUnlockWindow
    /\ r = CHOOSE x \in InitApprovalReqs : TRUE
    /\ CanEnterApprovalQueue(r)
    /\ IF sess.closeCause = "close" THEN
           /\ RejectInbound(r, "aborted", "done_aborted", InboundCloseFrame)
           /\ UNCHANGED sess
       ELSE IF gateHalted \/ sess.closeCause = "halt" THEN
           /\ RejectInbound(r, "halted", "done_halted", "halt_32001_json")
           /\ UNCHANGED sess
       ELSE IF sess.elicitAborted THEN
           \* Stdio EOF preflightPrompt fast-fail -> ErrApprovalChannelUnavailable.
           \* Inlined instead of calling RejectInbound so TLC attributes coverage inside the stdio-only span.
           \* cov:transport-stdio-only-start
           /\ reqPC' = [reqPC EXCEPT ![r] = "done_aborted"]
           /\ req' = [req EXCEPT ![r].outcome = "aborted", ![r].sinkMode = "closed", ![r].finalFrame = "json_ok"]
           /\ UNCHANGED sess
           \* cov:transport-stdio-only-end
       ELSE IF sess.queued >= MaxQueued THEN
           /\ RejectInbound(r, "queue_full", "done_queue_full", "json_ok")
           /\ UNCHANGED sess
       ELSE
           /\ sess' = [sess EXCEPT !.queued = @ + 1]
           /\ reqPC' = [reqPC EXCEPT ![r] = "queued"]
           /\ UNCHANGED req
    /\ UNCHANGED <<gateHalted, pendingElicits, rpc>>

\* Step 2a: Acquire per-session elicitTurn CtxMutex (breaks exact mirror symmetry among fresh waiters).
FreshQueuedReqs == {
    x \in ApprovalReqs :
        reqPC[x] = "queued" /\ ~req[x].clientCancelled /\ req[x].entryCancelCause = "none"
        /\ req[x].ctxCause = "none" /\ ~rpc[x].ttlExpired
}

ApprovalAcquireTurn(r) ==
    /\ r \in ApprovalReqs
    /\ reqPC[r] = "queued"
    /\ ~AnyUnlockWindow
    /\ sess.turnHolder = "NONE"
    /\ req[r].ctxCause = "none" /\ ~rpc[r].ttlExpired
    /\ (r \in FreshQueuedReqs => r = CHOOSE x \in FreshQueuedReqs : TRUE)
    /\ sess' = [sess EXCEPT !.turnHolder = r]
    /\ reqPC' = [reqPC EXCEPT ![r] = "in_turn_recheck"]
    /\ UNCHANGED <<gateHalted, pendingElicits, rpc, req>>

\* Step 2b: Abort while waiting in elicitTurn.WithLock(ctx, ...) — ONLY when ctx is cancelled!
ApprovalAbortWhileQueued(r) ==
    /\ r \in ApprovalReqs
    /\ reqPC[r] = "queued"
    /\ CanStepReq(r)
    /\ (req[r].ctxCause /= "none" \/ rpc[r].ttlExpired)
    /\ sess' = [sess EXCEPT !.queued = @ - 1]
    /\ FinishOrExitPrompt(r, ClassifyPromptAbort(r))
    /\ UNCHANGED <<gateHalted, pendingElicits, rpc>>

\* Step 3a: recheckStateInsideTurn (approver.go) -> returns into gate_post_prompt on abort!
ApprovalRecheckInsideTurn(r) ==
    /\ r \in ApprovalReqs
    /\ reqPC[r] = "in_turn_recheck"
    /\ CanStepReq(r)
    /\ sess.turnHolder = r
    /\ IF sess.closed \/ sess.elicitAborted \/ req[r].ctxCause /= "none" \/ rpc[r].ttlExpired THEN
           ReleaseAndFinish(r, ClassifyPromptAbort(r))
       ELSE
           /\ reqPC' = [reqPC EXCEPT ![r] = "in_turn_register"]
           /\ UNCHANGED <<sess, req>>
    /\ UNCHANGED <<gateHalted, pendingElicits, rpc>>

\* Step 3b: registerPendingElicit(rpcID, cancelSend) under sess.mu (approver.go).
\* Derives sendCtx from parent ctx so sendCtxCancelled initializes TRUE if parent already cancelled/expired.
ApprovalRegisterPending(r) ==
    /\ r \in ApprovalReqs
    /\ reqPC[r] = "in_turn_register"
    /\ CanStepReq(r)
    /\ sess.turnHolder = r
    /\ IF sess.closed \/ sess.elicitAborted THEN
           /\ ReleaseAndFinish(r, ClassifyPromptAbort(r))
           /\ UNCHANGED <<pendingElicits, rpc>>
       ELSE
           /\ pendingElicits' = pendingElicits \cup {r}
           /\ rpc' = [rpc EXCEPT ![r].sendCtxCancelled = (req[r].ctxCause /= "none" \/ rpc[r].ttlExpired)]
           /\ reqPC' = [reqPC EXCEPT ![r] = "in_turn_send"]
           /\ UNCHANGED <<sess, req>>
    /\ UNCHANGED gateHalted

\* Step 3c: sendElicitFrame -> sink.SendFrame(sendCtx, rawFrame).
\* Guards ONLY on SendAborted(r) — NOT peeking at elicitAborted / sess.closed / pendingSendCancel,
\* faithfully exposing the REAL Session.mu -> FrameSink.mu unlock window!
ApprovalSendFrame(r) ==
    /\ r \in ApprovalReqs
    /\ reqPC[r] = "in_turn_send"
    /\ NoOtherClientCancelUnlock(r)
    /\ sess.turnHolder = r
    /\ IF SendAborted(r) THEN
           /\ pendingElicits' = pendingElicits \ {r}
           /\ ReleaseAndFinish(r, ClassifyPromptAbort(r))
           /\ UNCHANGED rpc
       ELSE
           /\ req[r].sinkMode /= "closed"
           /\ rpc' = [rpc EXCEPT ![r].frameSent = TRUE]
           /\ reqPC' = [reqPC EXCEPT ![r] = "await_elicit"]
           /\ req' = IF Transport = "http_sse"
                     THEN [req EXCEPT ![r].startedSSE = TRUE, ![r].sinkMode = "streaming_sse"]
                     ELSE req
           /\ UNCHANGED <<pendingElicits, sess>>
    /\ UNCHANGED gateHalted

\* Client delivers response for rpcID r (once sent on wire) under Session.mu.
\* Does NOT check rpc[r].delivered or rpc[r].claimed — synchronizes solely on r \in pendingElicits!
ClientDeliverResponse(r, kind) ==
    /\ r \in ApprovalReqs
    /\ kind \in {"approve", "reject"}
    /\ ~AnyUnlockWindow
    /\ rpc[r].frameSent
    /\ ~sess.closed
    /\ ~(Transport = "stdio" /\ sess.elicitAborted)
    /\ (OnlyFinalApprovalRemains => kind = "approve") \* Finite pruning: skip rejection on final request
    /\ r \in pendingElicits
    /\ pendingElicits' = pendingElicits \ {r}
    /\ rpc' = [rpc EXCEPT ![r].claimed = TRUE, ![r].resp = kind, ![r].delivered = @ + 1]
    /\ UNCHANGED <<sess, gateHalted, reqPC, req>>

\* Step 4a: waitForElicitOutcome receives resp := <-pe.respCh (approver.go).
\* Re-checks sess.CloseCause() on any close (halt or non-halt DELETE/Server.Close) before accepting.
ApprovalConsumeResponse(r) ==
    /\ r \in ApprovalReqs
    /\ reqPC[r] = "await_elicit"
    /\ NoOtherClientCancelUnlock(r) /\ NoPendingSendCancel
    /\ rpc[r].resp /= "none"
    /\ LET out == IF sess.closed THEN ClassifyPromptAbort(r)
                  ELSE IF rpc[r].resp = "approve" THEN "approve_pending"
                  ELSE "rejected"
       IN ReleaseAndFinish(r, out)
    /\ UNCHANGED <<gateHalted, pendingElicits, rpc>>

\* Step 4b-1: waitForElicitOutcome aborts and runs unregisterPendingElicit under sess.mu.
ApprovalAbortUnregister(r) ==
    /\ r \in ApprovalReqs
    /\ reqPC[r] = "await_elicit"
    /\ CanStepReq(r)
    /\ (sess.closed \/ (~ModelSkipEOFAbort /\ sess.elicitAborted) \/ req[r].ctxCause /= "none" \/ rpc[r].ttlExpired)
    /\ pendingElicits' = pendingElicits \ {r}
    /\ IF rpc[r].claimed THEN
           ReleaseAndFinish(r, ClassifyPromptAbort(r))
       ELSE
           /\ reqPC' = [reqPC EXCEPT ![r] = "abort_send_cancel"]
           /\ UNCHANGED <<sess, req>>
    /\ UNCHANGED <<gateHalted, rpc>>

\* Step 4b-2: abortAndNotifyClient sends notifications/cancelled OUTSIDE sess.mu.
\* Intentionally does NOT re-check rpc[r].delivered = 0 so NoCancelAfterClaimedResponse is non-vacuous!
ApprovalAbortSendCancel(r) ==
    /\ r \in ApprovalReqs
    /\ reqPC[r] = "abort_send_cancel"
    /\ CanStepReq(r)
    /\ sess.turnHolder = r
    /\ LET outcome == ClassifyPromptAbort(r) IN
       /\ rpc' = IF ShouldSendCancelNote(r, outcome)
                 THEN [rpc EXCEPT ![r].cancelSent = TRUE]
                 ELSE rpc
       /\ ReleaseAndFinish(r, outcome)
    /\ UNCHANGED <<gateHalted, pendingElicits>>

\* HTTP SSE I/O write-error handler across send / abort_cancel / keepalive stages:
\* sets req[r].sinkMode -> "closed" and routes through gate_post_prompt / transport_finish
\* (never bypassing ApplyTransportFinish with a hardcoded finalFrame!).
\* cov:transport-http_sse-only-start
CloseSinkAndExit(r, out, markSSE) ==
    /\ sess' = ReleaseTurn
    /\ reqPC' = [reqPC EXCEPT ![r] = PromptExitPC(r, out)]
    /\ req' = [req EXCEPT ![r].startedSSE = IF markSSE THEN TRUE ELSE @,
                          ![r].sinkMode = "closed", ![r].outcome = PromptExitOutcome(out)]

ApprovalSSEWriteFail(r, stage) ==
    /\ Transport = "http_sse"
    /\ CanInjectFault
    /\ r \in ApprovalReqs
    /\ sess.turnHolder = r
    /\ IF stage = "send" THEN
           /\ reqPC[r] = "in_turn_send"
           /\ ~SendAborted(r)
           /\ pendingElicits' = pendingElicits \ {r}
           /\ CloseSinkAndExit(r, ClassifyPromptAbort(r), TRUE)
       ELSE IF stage = "abort_cancel" THEN
           /\ reqPC[r] = "abort_send_cancel"
           /\ LET out == ClassifyPromptAbort(r) IN
              ShouldSendCancelNote(r, out) /\ CloseSinkAndExit(r, out, FALSE)
           /\ UNCHANGED pendingElicits
       ELSE
           /\ reqPC[r] = "await_elicit"
           /\ req[r].sinkMode = "streaming_sse"
           /\ pendingElicits' = pendingElicits \ {r}
           /\ LET aborted == sess.closed \/ req[r].ctxCause /= "none" \/ rpc[r].ttlExpired IN
              IF aborted /\ ~rpc[r].claimed THEN
                  /\ reqPC' = [reqPC EXCEPT ![r] = "abort_send_cancel"]
                  /\ req' = [req EXCEPT ![r].sinkMode = "closed"]
                  /\ UNCHANGED sess
              ELSE
                  CloseSinkAndExit(r, IF aborted THEN ClassifyPromptAbort(r) ELSE "aborted", FALSE)
    /\ UNCHANGED <<gateHalted, rpc>>
\* cov:transport-http_sse-only-end

\* Step 5: Gate post-prompt verification & audit (runInteractiveApproval / evaluateAndAudit).
\* Unconditionally checks g.haltedErr() before classifying response or authorizing side effects!
GatePostPrompt(r) ==
    /\ r \in ApprovalReqs
    /\ reqPC[r] = "gate_post_prompt"
    /\ NoOtherClientCancelUnlock(r)
    /\ NoPendingSendCancel
    /\ LET halted == gateHalted \/ req[r].ctxCause = "halt"
           \* Zero cross-layer telepathy: Gate never reads sess.closed directly; it observes only
           \* gateHalted, TTL expiry, and req.ctxCause (propagated once invokeLatchedCancel fires).
           canExec == ~halted /\ req[r].outcome = "approve_pending"
                      /\ ~rpc[r].ttlExpired /\ req[r].ctxCause = "none"
           nextOut == IF halted THEN "halted"
                      ELSE IF req[r].outcome /= "approve_pending" THEN req[r].outcome
                      ELSE IF rpc[r].ttlExpired THEN "rejected"
                      ELSE IF req[r].ctxCause = "client_cancel" THEN "client_cancel"
                      ELSE IF req[r].ctxCause /= "none" THEN "aborted"
                      ELSE "none"
       IN
       /\ reqPC' = [reqPC EXCEPT ![r] = IF canExec THEN "exec_side_effect" ELSE "transport_finish"]
       /\ req' = [req EXCEPT ![r].outcome = nextOut]
    /\ UNCHANGED sessRpcVars

\* Step 6: Authorized side effect execution + CallToolWithMeta / handleToolsCall.
ApprovalExecuteSideEffect(r) ==
    /\ r \in ApprovalReqs
    /\ reqPC[r] = "exec_side_effect"
    /\ NoOtherClientCancelUnlock(r)
    /\ NoPendingSendCancel
    /\ reqPC' = [reqPC EXCEPT ![r] = "transport_finish"]
    /\ \E res \in PostGateOutcomes(r, TRUE) :
           req' = [req EXCEPT ![r].sideEffectRan = TRUE, ![r].outcome = res]
    /\ UNCHANGED sessRpcVars

\* Step 7: Transport-level final response emission & suppression logic!
TransportFinish(r) ==
    /\ r \in Requests
    /\ reqPC[r] = "transport_finish"
    /\ NoOtherClientCancelUnlock(r)
    /\ NoPendingSendCancel
    /\ ApplyTransportFinish(r, req[r].outcome)
    /\ UNCHANGED sessRpcVars

\* ---------------------------------------------------------------------------
\* Asynchronous Environment / Session / Gate Events (with Split Lock Windows!)
\* ---------------------------------------------------------------------------

\* Client Cancel Step 1 (under Session.mu, session.go): latches entryCancelCause first-caller-wins
\* and sets clientCancelled = TRUE, releasing Session.mu BEFORE invoking reqCancel!
ClientCancelStart(r) ==
    /\ r \in Requests
    /\ ~OnlyFinalApprovalRemains
    /\ FaultCount < MaxFaults
    /\ ~sess.closed
    /\ ~(Transport = "stdio" /\ sess.elicitAborted)
    /\ ~req[r].clientCancelled
    /\ Cardinality({x \in Requests : req[x].clientCancelled}) < 1
    /\ \/ reqPC[r] \in {"running_ro", "gate_post_prompt", "exec_side_effect"}
                       \cup (InQueuePCs \ {"abort_send_cancel"})
       \/ (reqPC[r] = "transport_finish" /\ req[r].outcome \in {"ok", "halted"})
    /\ req' = [req EXCEPT ![r].clientCancelled = TRUE,
                          ![r].entryCancelCause = IF @ = "none" THEN "client_cancel" ELSE @]
    /\ UNCHANGED <<sessRpcVars, reqPC>>

\* Post-unlock Step 2 for CancelInflight (outside Session.mu, session.go).
DeliverInflightCancel(r) ==
    /\ r \in Requests
    /\ req[r].clientCancelled
    /\ req[r].entryCancelCause /= "none"
    /\ req[r].ctxCause = "none"
    /\ req' = [req EXCEPT ![r].ctxCause = req[r].entryCancelCause]
    /\ rpc' = CancelSendIfInSend(r)
    /\ UNCHANGED <<sess, gateHalted, pendingElicits, reqPC>>

\* Post-unlock Step 2 for Session.Close (outside Session.mu, session.go):
\* runs the post-unlock cancel loop for all inflight entries.
DeliverSessionCloseCancels ==
    /\ sess.pendingCloseCancel
    /\ sess' = [sess EXCEPT !.pendingCloseCancel = FALSE]
    /\ req' = [r \in Requests |->
           IF r \in InflightReqs /\ req[r].entryCancelCause /= "none" /\ req[r].ctxCause = "none"
           THEN [req[r] EXCEPT !.ctxCause =
                    IF ModelCancelHaltSplitBrain
                    THEN sess.closeCause \* cov:hazard-only
                    ELSE req[r].entryCancelCause]
           ELSE req[r]]
    /\ rpc' = [r \in ApprovalReqs |->
           IF req[r].entryCancelCause /= "none" /\ reqPC[r] = "in_turn_send"
           THEN [rpc[r] EXCEPT !.sendCtxCancelled = TRUE]
           ELSE rpc[r]]
    /\ UNCHANGED <<gateHalted, pendingElicits, reqPC>>

\* Post-unlock Step 2 for AbortPendingElicits & Session.Close (outside Session.mu, session.go).
DeliverSendCancel(r) ==
    /\ r \in ApprovalReqs
    /\ rpc[r].pendingSendCancel
    /\ rpc' = [rpc EXCEPT ![r].pendingSendCancel = FALSE, ![r].sendCtxCancelled = TRUE]
    /\ UNCHANGED <<sess, gateHalted, pendingElicits, reqPC, req>>

\* HTTP Client TCP Disconnect without notifications/cancelled (transport_http.go).
\* cov:transport-http_sse-only-start
HTTPClientDisconnect(r) ==
    /\ Transport = "http_sse"
    /\ CanInjectFault
    /\ r \in InflightReqs
    /\ ~sess.closed
    /\ req[r].ctxCause = "none"
    /\ \A x \in Requests : req[x].ctxCause /= "disconnect"
    /\ req' = [req EXCEPT ![r].ctxCause = "disconnect"]
    /\ rpc' = CancelSendIfInSend(r)
    /\ UNCHANGED <<sess, gateHalted, pendingElicits, reqPC>>
\* cov:transport-http_sse-only-end

\* Approval TTL timer expires for request r (gate/approval_clock.go:promptApprovalWithTTL).
ExpireApprovalTTL(r) ==
    /\ r \in ApprovalReqs
    /\ ~sess.closed
    /\ ~AnyUnlockWindow
    /\ ~rpc[r].ttlExpired
    /\ \/ reqPC[r] = "await_elicit"
       \/ /\ ~OnlyFinalApprovalRemains
          /\ FaultCount < MaxFaults
          /\ reqPC[r] \in {"queued", "in_turn_recheck", "in_turn_register", "in_turn_send", "gate_post_prompt"}
          /\ \A x \in ApprovalReqs : ~rpc[x].ttlExpired
    /\ rpc' = [rpc EXCEPT ![r].ttlExpired = TRUE,
                          ![r].sendCtxCancelled = IF reqPC[r] = "in_turn_send" THEN TRUE ELSE @]
    /\ UNCHANGED <<sess, gateHalted, pendingElicits, reqPC, req>>

\* Stdio stdin half-close io.EOF (under Session.mu, session.go):
\* Calls Session.AbortPendingElicits(io.EOF) WITHOUT closing session!
\* cov:transport-stdio-only-start
StdioHalfCloseEOF ==
    /\ Transport = "stdio"
    /\ CanInjectFault
    /\ ~AllDone
    /\ ~sess.elicitAborted
    /\ ~sess.closed
    /\ sess' = [sess EXCEPT !.elicitAborted = TRUE]
    /\ pendingElicits' = {}
    /\ rpc' = QueuePendingSendCancels
    /\ UNCHANGED <<gateHalted, reqPC, req>>
\* cov:transport-stdio-only-end

\* Exact POR helper: Session.Close's post-unlock cancel loop only exposes a racing worker step
\* when some request with ctxCause = "none" is in a phase that can execute before DeliverSessionCloseCancels.
HasCloseUnlockRacer ==
    \E r \in Requests :
        req[r].ctxCause = "none"
        /\ (reqPC[r] \in {"running_ro", "in_turn_send", "await_elicit", "gate_post_prompt", "exec_side_effect", "transport_finish"}
            \/ (r \in InflightReqs /\ InClientCancelUnlock(r)))

ApplySessionCloseUnderLock(cause) ==
    LET nextEntry == [r \in Requests |->
            IF r \in InflightReqs /\ req[r].entryCancelCause = "none" THEN cause ELSE req[r].entryCancelCause]
        hasRacer  == HasCloseUnlockRacer
    IN
    /\ pendingElicits' = {}
    /\ rpc' = QueuePendingSendCancels
    /\ sess' = [sess EXCEPT !.closed = TRUE, !.closeCause = cause, !.pendingCloseCancel = hasRacer]
    /\ req' = [r \in Requests |->
           [req[r] EXCEPT
               !.entryCancelCause = nextEntry[r],
               !.ctxCause = IF ~hasRacer /\ nextEntry[r] /= "none" /\ @ = "none"
                            THEN nextEntry[r] ELSE @]]

\* Gate Halt Step 1: Gate circuit breaker trips (`g.halted = true`, gate.go).
TriggerGateHalt ==
    /\ ~AllDone
    /\ ~OnlyFinalApprovalRemains
    /\ FaultCount < MaxFaults
    /\ ~gateHalted
    /\ gateHalted' = TRUE
    /\ UNCHANGED <<sess, pendingElicits, rpc, reqPC, req>>

\* Session.Close under Session.mu: "close" = Server.Close (DELETE /mcp, idle eviction, and
\* ServeStdio ctx cancel do not set s.IsClosed(); see manifest.json out_of_scope);
\* "halt" = Server.OnGateHalted -> sessionStore.CloseAll(ErrGateHalted) (Step 2 of Gate Halt).
SessionClose(cause) ==
    /\ ~sess.closed
    /\ IF cause = "close" THEN ~AllDone /\ ~OnlyFinalApprovalRemains /\ FaultCount < MaxFaults
       ELSE gateHalted
    /\ ApplySessionCloseUnderLock(cause)
    /\ UNCHANGED <<gateHalted, reqPC>>

\* Transport-specific fault events (keeps 0 dead actions across both transport configs).
TransportEvent ==
    IF Transport = "stdio"
    THEN StdioHalfCloseEOF
    ELSE \/ \E r \in ApprovalReqs, st \in SSEFailStages : ApprovalSSEWriteFail(r, st)
         \/ \E r \in Requests : HTTPClientDisconnect(r)

Quiescent ==
    /\ AllDone
    /\ UNCHANGED vars

Next ==
    \/ \E r \in ReadOnlyReqs : ROStart(r) \/ ROFinish(r)
    \/ \E r \in ApprovalReqs :
           \/ ApprovalEnterQueue(r)
           \/ ApprovalAcquireTurn(r)
           \/ ApprovalAbortWhileQueued(r)
           \/ ApprovalRecheckInsideTurn(r)
           \/ ApprovalRegisterPending(r)
           \/ ApprovalSendFrame(r)
           \/ ApprovalConsumeResponse(r)
           \/ ApprovalAbortUnregister(r)
           \/ ApprovalAbortSendCancel(r)
           \/ GatePostPrompt(r)
           \/ ApprovalExecuteSideEffect(r)
           \/ ExpireApprovalTTL(r)
           \/ DeliverSendCancel(r)
    \/ \E r \in Requests :
           \/ TransportFinish(r)
           \/ ClientCancelStart(r)
           \/ DeliverInflightCancel(r)
    \/ \E r \in ApprovalReqs, k \in {"approve", "reject"} : ClientDeliverResponse(r, k)
    \/ TransportEvent
    \/ \E c \in {"close", "halt"} : SessionClose(c)
    \/ TriggerGateHalt
    \/ DeliverSessionCloseCancels
    \/ Quiescent

\* TTL fairness ONLY while ~sess.elicitAborted: prevents WF_vars(ExpireApprovalTTL) from
\* masking broken AbortPendingElicits(io.EOF) in HalfCloseDrainsCleanly!
ExpireApprovalTTLWhenOpen(r) ==
    /\ ~sess.elicitAborted
    /\ ExpireApprovalTTL(r)

Fairness ==
    /\ WF_vars(SessionClose("halt"))
    /\ WF_vars(DeliverSessionCloseCancels)
    /\ \A r \in ReadOnlyReqs : WF_vars(ROFinish(r))
    /\ \A r \in Requests :
           /\ WF_vars(TransportFinish(r))
           /\ WF_vars(DeliverInflightCancel(r))
    /\ \A r \in ApprovalReqs :
           /\ WF_vars(DeliverSendCancel(r))
           /\ WF_vars(ApprovalAcquireTurn(r))
           /\ WF_vars(ApprovalAbortWhileQueued(r))
           /\ WF_vars(ApprovalRecheckInsideTurn(r))
           /\ WF_vars(ApprovalRegisterPending(r))
           /\ WF_vars(ApprovalSendFrame(r))
           /\ WF_vars(ApprovalConsumeResponse(r))
           /\ WF_vars(ApprovalAbortUnregister(r))
           /\ WF_vars(ApprovalAbortSendCancel(r))
           /\ WF_vars(GatePostPrompt(r))
           /\ WF_vars(ApprovalExecuteSideEffect(r))
           /\ WF_vars(ExpireApprovalTTLWhenOpen(r))

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---------------------------------------------------------------------------
\* Safety Invariants (NON-VACUOUS — ZERO tautological ghost flags!)
\* ---------------------------------------------------------------------------

TypeOK ==
    /\ sess \in SessRecs
    /\ gateHalted \in BOOLEAN
    /\ pendingElicits \subseteq ApprovalReqs
    /\ rpc \in [ApprovalReqs -> RPCRecs]
    /\ reqPC \in [Requests -> ReqPCs]
    /\ req \in [Requests -> ReqRecs]

FrameDoneConsistency(r) ==
    /\ (req[r].finalFrame /= "none") <=> (reqPC[r] \in DonePCs)
    /\ (reqPC[r] \in DonePCs) => (req[r].sinkMode = "closed")

NonSSEFrameSound(r) ==
    /\ ~req[r].startedSSE
    /\ req[r].sinkMode \in {"buffered", "closed"}
    /\ req[r].finalFrame \notin {"sse_ok", "halt_32001_sse", "dropped_closed_sse"}

\* 1. At most 1 active elicitation/create prompt per session AND turnHolder is never leaked.
AtMostOneActiveElicit ==
    /\ Cardinality(pendingElicits) <= 1
    /\ \A r \in pendingElicits : reqPC[r] \in {"in_turn_send", "await_elicit"}
    /\ (sess.queued = 0) => (pendingElicits = {})
    /\ \A r \in ApprovalReqs : (reqPC[r] \in InTurnPCs) => (sess.turnHolder = r)
    /\ (sess.turnHolder /= "NONE") => (reqPC[sess.turnHolder] \in InTurnPCs)

\* 2. Bounded queue counter ALWAYS matches actual queued + active approval requests!
QueuedCountBoundedAndAccurate ==
    /\ sess.queued <= MaxQueued
    /\ sess.queued = Cardinality({r \in ApprovalReqs : reqPC[r] \in InQueuePCs})

\* 3. Single-claim response delivery across pendingElicits / rpc.claimed / rpc.resp.
SingleClaimResponse ==
    \A r \in ApprovalReqs :
        /\ rpc[r].delivered <= 1
        /\ rpc[r].claimed => (r \notin pendingElicits /\ rpc[r].resp /= "none" /\ rpc[r].delivered = 1)
        /\ (r \in pendingElicits) => (~rpc[r].claimed /\ rpc[r].resp = "none" /\ rpc[r].delivered = 0)
        /\ (rpc[r].delivered = 1) <=> rpc[r].claimed

\* 4. notifications/cancelled is NEVER emitted for an rpcID whose client response was claimed!
NoCancelAfterClaimedResponse ==
    \A r \in ApprovalReqs : ~(rpc[r].delivered > 0 /\ rpc[r].cancelSent)

\* 5. Side-effect soundness across await -> gate_post_prompt -> exec_side_effect.
ApprovalSideEffectSoundness ==
    \A r \in ApprovalReqs :
        /\ req[r].sideEffectRan =>
               /\ rpc[r].frameSent /\ rpc[r].claimed /\ rpc[r].delivered = 1
               /\ rpc[r].resp = "approve" /\ ~rpc[r].ttlExpired
        /\ (reqPC[r] \in {"done_rejected", "done_queue_full"} \/
            req[r].outcome \in {"rejected", "queue_full"}) => ~req[r].sideEffectRan

\* 6. GateHalted dominance across the split Session.mu unlock window.
HaltResponseNeverSuppressed ==
    \A r \in Requests :
        LET isHaltFrame ==
                /\ req[r].finalFrame \in {"halt_32001_json", "halt_32001_sse", "dropped_closed_sse"}
                /\ (Transport = "stdio") => (req[r].finalFrame = "halt_32001_json")
            hasHalt == req[r].outcome = "halted" \/ req[r].ctxCause = "halt" \/ req[r].entryCancelCause = "halt"
        IN
        /\ ~(req[r].clientCancelled /\ (req[r].entryCancelCause = "halt" \/ req[r].ctxCause = "halt"))
        /\ (reqPC[r] = "done_halted") => isHaltFrame
        /\ (reqPC[r] \in DonePCs /\ hasHalt) => (reqPC[r] = "done_halted" /\ isHaltFrame)
        /\ (reqPC[r] \in DonePCs /\ ~req[r].clientCancelled) => (req[r].finalFrame /= "suppressed")

\* 7a. HTTP POST lazy SSE sink monotonicity & closed-SSE raw JSON safety (MCPElicitation.cfg).
HTTPFrameModeMonotone ==
    (Transport = "http_sse") =>
        /\ \A r \in ApprovalReqs :
               /\ rpc[r].frameSent => req[r].startedSSE
               /\ req[r].startedSSE =>
                      /\ req[r].sinkMode \in {"streaming_sse", "closed"}
                      /\ req[r].finalFrame \notin {"json_ok", "halt_32001_json"}
        /\ \A r \in ReadOnlyReqs : NonSSEFrameSound(r)
        /\ \A r \in Requests :
               /\ req[r].finalFrame /= "dropped_closed_stdio"
               /\ (req[r].finalFrame = "dropped_closed_sse") => (r \in ApprovalReqs /\ req[r].startedSSE)
               /\ (req[r].sinkMode = "closed" /\ reqPC[r] \notin DonePCs) => (r \in ApprovalReqs /\ req[r].startedSSE)
               /\ FrameDoneConsistency(r)

\* 7b. Stdio transport frame-domain & sink soundness (MCPElicitation_Stdio.cfg).
StdioFrameModeSoundness ==
    (Transport = "stdio") =>
        \A r \in Requests :
            /\ NonSSEFrameSound(r)
            /\ (req[r].finalFrame = "dropped_closed_stdio") => (sess.closeCause = "close")
            /\ FrameDoneConsistency(r)

\* 8. Honest cancelSend wiring & fail-closed late-frame containment across Session.mu -> FrameSink.mu.
NoStaleElicitSent ==
    \A r \in ApprovalReqs :
        /\ (reqPC[r] = "in_turn_send" /\ ~rpc[r].sendCtxCancelled /\ ~rpc[r].pendingSendCancel) =>
               (r \in pendingElicits /\ ~sess.elicitAborted /\ ~sess.closed)
        /\ (rpc[r].frameSent /\ (sess.elicitAborted \/ sess.closed) /\ ~rpc[r].claimed) =>
               (r \notin pendingElicits /\ rpc[r].delivered = 0 /\ ~req[r].sideEffectRan)

\* 9. Session.Close first-caller closeCause latch soundness (session.go).
SessionCloseCauseSoundness ==
    /\ (sess.closeCause = "none") <=> ~sess.closed
    /\ (sess.closeCause = "halt") => (sess.closed /\ gateHalted)
    /\ (sess.closeCause /= "none") =>
           /\ pendingElicits = {}
           /\ \A r \in ApprovalReqs :
                  (reqPC[r] = "in_turn_send") => (rpc[r].sendCtxCancelled \/ rpc[r].pendingSendCancel)

\* ---------------------------------------------------------------------------
\* Temporal / Liveness Properties
\* ---------------------------------------------------------------------------

CloseCauseLatchMonotonic ==
    [][(sess.closeCause /= "none") => (sess'.closeCause = sess.closeCause)]_vars

ReqCtxCauseLatchMonotonic ==
    [][\A r \in Requests :
           /\ (req[r].entryCancelCause /= "none") => (req'[r].entryCancelCause = req[r].entryCancelCause)
           /\ (req[r].ctxCause /= "none") => (req'[r].ctxCause = req[r].ctxCause)
      ]_vars

SinkModeRank(m) ==
    IF m = "buffered" THEN 0
    ELSE IF m = "streaming_sse" THEN 1
    ELSE 2

HTTPFrameModeTransitionMonotone ==
    [][\A r \in Requests : SinkModeRank(req'[r].sinkMode) >= SinkModeRank(req[r].sinkMode)]_vars

\* Post-Gate pure client-cancel suppression preservation (inductive action property, zero ghost vars).
\* Scope: covers post-Gate execution that does NOT directly return gate.ErrGateHalted or
\* ports.ErrAuditPostWrite from Gate.evaluateAndAudit / sub-audit / finalizeAudit or
\* core/internal/usecase/* (e.g. autoplan.ClassifyPrecedenceError, where Go intentionally
\* preserves -32001), and requires ctxCause = "client_cancel" (after invokeLatchedCancel fires).
InPostGatePureCancel(r) ==
    /\ req[r].ctxCause = "client_cancel"
    /\ ( \/ reqPC[r] \in {"running_ro", "exec_side_effect"}
         \/ (reqPC[r] = "transport_finish" /\ req[r].outcome /= "halted") )

ClientCancelSuppressedWhenNotHaltedOwn ==
    [][\A r \in Requests :
           InPostGatePureCancel(r) =>
               \/ InPostGatePureCancel(r)'
               \/ /\ reqPC'[r] = "done_client_cancel"
                  /\ req'[r].finalFrame \in {"suppressed", "dropped_closed_sse"}
                  /\ (Transport = "stdio") => (req'[r].finalFrame = "suppressed")
      ]_vars

QueuedApproversDrain ==
    (sess.queued > 0) ~> (sess.queued = 0 /\ sess.turnHolder = "NONE")

\* Under stdio stdin half-close (io.EOF), all queued/active elicits drain purely via
\* AbortPendingElicits(io.EOF) (with ExpireApprovalTTL fairness DISABLED once elicitAborted!).
HalfCloseDrainsCleanly ==
    /\ (sess.elicitAborted ~> (sess.queued = 0 /\ sess.turnHolder = "NONE"))
    /\ \A r \in ReadOnlyReqs :
           (sess.elicitAborted /\ reqPC[r] = "running_ro" /\ ~sess.closed /\ ~gateHalted /\ ~req[r].clientCancelled)
           ~> ((reqPC[r] = "done_ok" /\ req[r].finalFrame = "json_ok")
               \/ sess.closed \/ gateHalted \/ req[r].clientCancelled)

=============================================================================
