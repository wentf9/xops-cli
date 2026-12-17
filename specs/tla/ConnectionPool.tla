--------------------------- MODULE ConnectionPool ---------------------------
(*
 * Formal TLA+ specification of XOps v2's Single-Owner Multi-Hop SSH Connection
 * Pool, Singleflight Coalescing with Full Ancestor-Chain Parent-Epoch CAS,
 * Capacity LRU Idle-Leaf Eviction, Decoupled SlotMap & Actor Bidirectional
 * Pinning, 2-Phase Handle Registration & Slot Reuse Generation Fencing,
 * Sequential Leaves-First Teardown Batches with 90ms Root-Escalation &
 * closing.Swap(true) Concurrency, Bounded 90ms Orphan/Resource Close,
 * Async ctrlReleaseLease & Per-Waiter ctrlCancelWaiter, Async Transport Death,
 * Dead-Hop/Dead-Ancestor Auto-Retire, byPlan Leaf Lookup, and Sealed-Teardown
 * Multi-Phase Fail-Closed Shutdown.
 *
 * Source mapping:
 *   - core/internal/pool/acquire.go        (WithLease, acquireMultiHopPlan, submitAcquire,
 *                                           cancelOrDrainWaiter, releaseHopLease)
 *   - core/internal/pool/actor_loop.go     (runActor, cleanupAfterActorExit, handleFastPlanAcquire,
 *                                           findDeadChainAncestor, handleHopAcquire, isCurrentParent,
 *                                           joinOrStartDial, ensureCapacityForNewDial, startNewDial)
 *   - core/internal/pool/actor_control.go  (onDialDone, validateDialPublish, publishDialedInstance,
 *                                           onReleaseLease, onCancelWaiter, onPinHandle,
 *                                           onUnpinHandle, onAbortRoot, onGateHalted,
 *                                           retireSubtree, collectAndDetachSubtree, recordPlanIndex)
 *   - core/internal/pool/slotmap.go        (slotMap, RegisterHandle, RegisterLeaseHandle via
 *                                           2-phase allocateHandle -> pinHandleOnActor ->
 *                                           attachResource, rollbackSlot(id,gen), ReleaseHandle,
 *                                           RevokeHandlesByPlan, revokeSlotsForHop, revokeAllSlots,
 *                                           sendUnpinIfBound under slots.mu)
 *   - core/internal/pool/pinned.go         (RegisterLeaseHandleWith 2-phase allocate-pin-start-attach,
 *                                           attachResourceOrReserveClose + synchronous close post-seal)
 *   - core/internal/pool/teardown.go       (runDial orphan close before/after cleanupAfterActorExit,
 *                                           sealTeardownPending/tryIncTeardownPending,
 *                                           commitActiveConnsAndTeardown batch tdPending,
 *                                           executeTeardownBatch leaves-first, teardownSingleInstance
 *                                           closing.Swap(true), escalateStuckTeardown,
 *                                           fallbackAbortRootDirect, closeCloserBounded 90ms grace)
 *   - core/internal/pool/pool.go           (GateHalted, Close with sealTeardownPending)
 *
 * Abstraction note:
 *   - inst.closeOnce defensive re-entry no-op is omitted here because conn[cid].closing
 *     (inst.closing.Swap(true)) already guarantees single-winner entry; conn[cid].closeCount
 *     still increments unconditionally and is bounded to 0..2 in TypeOK so NoOrphanOrDoubleClose
 *     non-vacuously catches any double close. The redundant sync.Once guard itself is delegated
 *     to Go unit tests (see manifest.json delegated_to_go).
 *
 * Profiles & topology coverage:
 *   - Profile = "branch" (ConnectionPool.cfg, ConnectionPool_CrossCid.cfg,
 *     ConnectionPool_RegisterRace.cfg):
 *       Depth-2 branching tree ("root" -> "childA", "root" -> "childB") with MaxConns = 2
 *       (< 3 hops). ConnectionPool.cfg (Clients={c1,c2}, Handles={h1,h2}, MaxDials=2,
 *       MaxHandleAllocs=2, MaxTotalAllocs=2) verifies 2-client coalescing & per-waiter
 *       ctrlCancelWaiter accounting, simultaneous parent+child lease windows, 2-handle
 *       concurrent pre_pin/pinned races (on an empty pool, nextCid = 0, since MaxTotalAllocs = 2),
 *       ErrPoolCapacityExceeded, and concurrent batch/abort
 *       closing.Swap(true) races. ConnectionPool_CrossCid.cfg (Clients={c1}, Handles={h1},
 *       MaxDials=3, MaxHandleAllocs=2, MaxTotalAllocs=3) verifies 3-dial capacity LRU
 *       idle-leaf eviction, generation-fenced slot reuse (gen=1 stale unpin vs gen=2 pin),
 *       and multi-child abortClaimed deduplication.
 *   - Profile = "chain" (ConnectionPool_3Hop.cfg):
 *       Depth-3 chain ("root" -> "mid" -> "leaf") with MaxConns = 3 (Clients={c1},
 *       Handles={h1}, MaxDials=3, MaxHandleAllocs=1, MaxTotalAllocs=3), non-vacuously
 *       verifying dead-grandparent isCurrentParent traversal (handleHopAcquire &
 *       validateDialPublish), findDeadChainAncestor top-most dead ancestor detection,
 *       multi-hop BFS collectAndDetachSubtree, leaves-first <<leaf, mid, root>> teardown
 *       ordering, and 3-hop rootAncestor escalation (leaf -> root skipping mid).
 *
 * Model bounds & budget disclosure (all bounds explicitly disclosed):
 *   - Finite allocation budgets:
 *       nextCid <= MaxDials, TotalHandleAllocs <= MaxHandleAllocs,
 *       nextCid + TotalHandleAllocs <= MaxTotalAllocs, slot[h].gen <= MaxSlotGen (MaxHandleAllocs).
 *   - Finite per-dial waiter/cancel queue bound:
 *       AcquireCoalesceDial requires dial[dCid].waiters < MaxDialWaiters (2) so a single
 *       client cannot loop cancel+re-coalesce infinitely while the actor is paused;
 *       ClientCancelWaiter itself is NEVER blocked.
 *   - Secondary state-space bounds:
 *       * HandleAllocateNonStrict unbound allocation (active[planHop] = NoConn) is enabled
 *         on "root" (child hops require active[planHop] /= NoConn).
 *       * ActorExitByCtx requires active actor work or an occupied slot (empty-pool close
 *         is still covered by PoolCloseCall / GateHaltSetFlag without ghost guards).
 *       * CanAllocateHandle blocks reusing slot h while reg[h].phase \in {"pre_pin", "pinned"}
 *         (Go reuses idx immediately with a fresh HandleID + gen check).
 *       * Across all 3 nominal configs, |DialingSet| <= 1 and AbortBatchSeq |rest| <= 1, and
 *         PoolActorStop/PoolCleanupAfterActorExit eagerly latch tdSealed when closeCalled.
 *   - Finite-budget liveness note:
 *       StuckChildEscalationProgress and PerDialProgress are equivalent to per-cid
 *       (detached/orphan_closing ~> closed and dialing ~> ~dialing) because each monotonic
 *       cid enters dialing/detached/orphan_closing at most once and MaxDials is finite;
 *       CloseDrainsPoolResources proves unconditional post-Close drain (paired with action
 *       property PoolDrainedStable); HandleWorkProgress verifies all pre_pin, unpin, and
 *       managed-resource close work drains (capped by MaxHandleAllocs in the finite model).
 *   - Exact lossless symmetry reductions:
 *       * ChildHopAllowed ("branch" only): childA/childB interchangeable while unused.
 *       * ClientAcquireAllowed + SetClients: lossless strong-bisimulation quotient across
 *         Clients (only Clients-symmetric temporal properties are checked).
 *       * HandleAllocAllowed: initial handle slot symmetry before first handle allocation.
 *   - Switch note:
 *       * ModelPrePinRegister = FALSE matches hardened 2-phase Go implementation.
 *       * ModelPrePinRegister = TRUE (ConnectionPool_RegisterRace.cfg) reproduces the
 *         historical pre-fix pre-pin resource-attach ownership race.
 *)
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS
    Clients,              \* Concurrent caller goroutines (e.g., {c1, c2} or {c1})
    Handles,              \* Managed handle slots (e.g., {h1, h2} or {h1})
    MaxConns,             \* Pool MaxConns capacity bound
    MaxDials,             \* Max total connection instances allocated (>= 2)
    MaxHandleAllocs,      \* Max total handle allocations across all slots (>= 1)
    MaxTotalAllocs,       \* Combined allocation budget: nextCid + TotalHandleAllocs <= MaxTotalAllocs
    Profile,              \* "branch" ("root" -> {"childA", "childB"}) or "chain" ("root" -> "mid" -> "leaf")
    ModelPrePinRegister   \* FALSE: current Go 2-phase allocate-pin-attach; TRUE: pre-pin hazard

ASSUME MaxConns \in Nat /\ MaxConns >= 2
ASSUME MaxDials \in Nat /\ MaxDials >= 2
ASSUME MaxHandleAllocs \in Nat /\ MaxHandleAllocs >= 1
ASSUME MaxTotalAllocs \in Nat /\ MaxTotalAllocs >= MaxDials
ASSUME Profile \in {"branch", "chain"}
ASSUME ModelPrePinRegister \in BOOLEAN

Hops ==
    IF Profile = "chain"
    THEN {"root", "mid", "leaf"}           \* cov:profile-chain-only
    ELSE {"root", "childA", "childB"}      \* cov:profile-branch-only

ChildHops      == Hops \ {"root"}
ConnIDs        == 1..MaxDials
NoConn         == 0
MaxSlotGen     == MaxHandleAllocs
MaxDialWaiters == 2
MaxCancelMsgs  == MaxDialWaiters

ParentHop(h) ==
    IF Profile = "chain" THEN
        IF h = "leaf" THEN "mid"           \* cov:profile-chain-only
        ELSE IF h = "mid" THEN "root"      \* cov:profile-chain-only
        ELSE "NONE"                        \* cov:profile-chain-only
    ELSE
        IF h \in ChildHops THEN "root"     \* cov:profile-branch-only
        ELSE "NONE"                        \* cov:profile-branch-only

HopDepth(h) ==
    IF h = "root" THEN 0
    ELSE IF h = "leaf" THEN 2              \* cov:profile-chain-only
    ELSE 1

\* Next hop along the plan path from curHop ("NONE" before hop 0) toward leaf goal.
NextHopToward(curHop, goal) ==
    IF curHop = "NONE" THEN "root"
    ELSE IF Profile = "chain" THEN
        IF curHop = "root" /\ goal \in {"mid", "leaf"} THEN "mid"   \* cov:profile-chain-only
        ELSE IF curHop = "mid" /\ goal = "leaf" THEN "leaf"         \* cov:profile-chain-only
        ELSE "NONE"                                                 \* cov:profile-chain-only
    ELSE
        IF curHop = "root" /\ goal \in ChildHops THEN goal          \* cov:profile-branch-only
        ELSE "NONE"                                                 \* cov:profile-branch-only

MinCid(S)   == CHOOSE x \in S : \A y \in S : x <= y
InSeq(x, s) == \E i \in 1..Len(s) : s[i] = x
FirstClient == CHOOSE c \in Clients : TRUE
FirstHandle == CHOOSE h \in Handles : TRUE

BatchKeys      == {"td", "abort"} \X ConnIDs
StopModes      == {"open", "halted", "closing", "halt_closing"}
ConnStates     == {"unused", "dialing", "dial_canceled", "dial_failed",
                   "orphan_closing", "active", "detached", "closed"}
BatchStates    == {"idle", "ready", "escalating"}
ResCloseStates == {"idle", "grace_wait", "bg_closing"}
ClientPCs      == {"idle", "wait_hop", "hold_parent", "hold_lease", "abort_parent"}
WaiterStates   == {"none", "waiting", "granted", "canceled"}
RegPhases      == {"idle", "pre_pin", "pinned", "done_ok", "done_err", "done_err_cb_closed"}
RegModes       == {"none", "strict", "nonstrict"}
OptHops        == Hops \cup {"NONE"}
OptCids        == 0..MaxDials
GenRange       == 1..MaxSlotGen

\* Record domains & empty constructors
LifeRecs   == [stopMode : StopModes, closeCalled : BOOLEAN, slotsRevoked : BOOLEAN,
               actorStopped : BOOLEAN, actorDrained : BOOLEAN, tdSealed : BOOLEAN]
DialRecs   == [hasPlan : BOOLEAN, waiters : 0..MaxDialWaiters, cancels : 0..MaxCancelMsgs]
ConnFields == {"hop", "parent", "state", "alive", "leases", "parentPinned",
               "stuck", "closing", "closeWorker", "closeCount", "orphanGrace", "abortClaimed"}
ClientRecs == [pc : ClientPCs, goal : OptHops, held : OptCids, releasing : OptCids,
               waitDial : OptCids, waiter : WaiterStates, reply : OptCids]
RegRecs    == [phase : RegPhases, mode : RegModes, targetCid : OptCids, planHop : OptHops]
SlotRecs   == [occ : BOOLEAN, gen : 0..MaxSlotGen, planHop : OptHops,
               boundCid : OptCids, hasRes : BOOLEAN]

EmptyDial   == [hasPlan |-> FALSE, waiters |-> 0, cancels |-> 0]
EmptyConn   == [hop |-> "NONE", parent |-> NoConn, state |-> "unused", alive |-> FALSE,
                leases |-> 0, parentPinned |-> FALSE, stuck |-> FALSE, closing |-> FALSE,
                closeWorker |-> 0, closeCount |-> 0, orphanGrace |-> FALSE, abortClaimed |-> FALSE]
EmptyBatch  == [rem |-> <<>>, state |-> "idle"]
IdleClient(relCid) ==
    [pc |-> "idle", goal |-> "NONE", held |-> NoConn, releasing |-> relCid,
     waitDial |-> NoConn, waiter |-> "none", reply |-> NoConn]
EmptyReg    == [phase |-> "idle", mode |-> "none", targetCid |-> NoConn, planHop |-> "NONE"]
EmptySlot   == [occ |-> FALSE, gen |-> 0, planHop |-> "NONE", boundCid |-> NoConn, hasRes |-> FALSE]

VARIABLES
    \* Pool global multi-phase fail-closed lifecycle & monotonic epoch allocator (pool.go; actor_loop.go)
    life,            \* LifeRecs: stopMode, slotsRevoked, actorStopped, actorDrained, tdSealed
    nextCid,         \* 0..MaxDials, monotonic connection/epoch allocator

    \* Actor-owned hop maps & singleflight waiter tracking (pool.go; types.go)
    active,          \* [Hops -> OptCids], 0 means absent
    byPlan,          \* [Hops -> BOOLEAN], p.byPlan[plan(h)] populated only on leaf acquire/publish
    dialing,         \* [Hops -> OptCids], 0 means no inflight dial
    dial,            \* [ConnIDs -> DialRecs]: hasPlan, actor-owned waiters, queued ctrlCancelWaiter

    \* Per-connection (hopInstance / dialInflight) state (closeOnce omitted; guarded by closing.Swap)
    conn,            \* [ConnIDs -> ConnRec]

    \* Teardown batches & pending counter (teardown.go)
    batch,           \* [BatchKeys -> [rem : Seq(ConnIDs), state : BatchStates]]
    tdPending,       \* Nat: active teardown batches + orphan grace waits + resource grace waits

    \* Caller & waiter state (acquire.go, types.go)
    client,          \* [Clients -> ClientRecs]

    \* Decoupled SlotMap, Generation Fencing, Actor PinnedHandles, and 2-Phase Registration
    reg,             \* [Handles -> RegRecs]: phase, mode, targetCid, planHop
    slot,            \* [Handles -> SlotRecs]: occ, gen, planHop, boundCid, hasRes
    actorPinned,     \* [ConnIDs -> [Handles -> 0..MaxSlotGen]], actor-owned hopInstance.pinnedHandles
    unpinPending,    \* [ConnIDs -> [Handles -> SUBSET GenRange]], queued ctrlUnpinHandle(cid, h, g)
    rollbackPending, \* [Handles -> SUBSET GenRange], deferred rollbackSlot(h, g)
    resCloseState,   \* [Handles -> [GenRange -> ResCloseStates]], active per-(h,g) resource close state
    resPoolClosed    \* [Handles -> 0..2], pool close count for slot's current generation resource

\* Flat tuple inside `vars == << ... >>` so check.sh skips short-circuited `_vars` stutter tokens.
vars == <<
    life, nextCid,
    active, byPlan, dialing, dial,
    conn, batch, tdPending, client,
    reg, slot, actorPinned, unpinPending, rollbackPending, resCloseState, resPoolClosed
>>

\* Named UNCHANGED variable groups
poolVars   == <<life, nextCid>>
hopVars    == <<active, byPlan, dialing>>
dialVars   == <<dialing, dial>>
mapVars    == <<active, byPlan, dialing, dial>>
tdVars     == <<batch, tdPending>>
pinVars    == <<actorPinned, unpinPending>>
resVars    == <<resCloseState, resPoolClosed>>
handleVars == <<reg, slot, actorPinned, unpinPending, rollbackPending, resCloseState, resPoolClosed>>

\* ---------------------------------------------------------------------------
\* Helper Operators
\* ---------------------------------------------------------------------------

halted      == life.stopMode \in {"halted", "halt_closing"}
closed      == life.stopMode \in {"closing", "halt_closing"}
closeCalled == life.closeCalled
stopping    == life.stopMode /= "open"

ActiveSet                 == {cid \in ConnIDs : conn[cid].state = "active"}
DialingSet                == {cid \in ConnIDs : conn[cid].state = "dialing"}
ActorPinnedHandlesOf(cid) == {h \in Handles : actorPinned[cid][h] /= 0}
ActiveChildrenOf(cid)     == {c \in ActiveSet : conn[c].parent = cid}

\* Ancestor-chain helpers (depth <= 2 across both "branch" and "chain" profiles)
ParentOf(cid)      == IF cid = NoConn THEN NoConn ELSE conn[cid].parent
GrandParentOf(cid) == ParentOf(ParentOf(cid))

ChainOf(cid) ==
    IF cid = NoConn THEN {}
    ELSE ({cid} \cup {ParentOf(cid), GrandParentOf(cid)}) \ {NoConn}

\* True root ancestor (types.go rootAncestor())
RootAncestor(cid) ==
    IF cid = NoConn THEN NoConn
    ELSE IF ParentOf(cid) = NoConn THEN cid
    ELSE IF GrandParentOf(cid) = NoConn THEN ParentOf(cid)
    ELSE GrandParentOf(cid)                \* cov:profile-chain-only

\* Multi-hop active subtree rooted at rootCid (actor_control.go BFS)
ActiveSubtreeOf(rootCid) == {x \in ActiveSet : rootCid \in ChainOf(x)}

\* Exact Go actor_loop.go isChainNodeAlive / isCurrentParent / findDeadChainAncestor
IsNodeActiveAndAlive(cid) ==
    /\ cid /= NoConn
    /\ conn[cid].hop \in Hops
    /\ active[conn[cid].hop] = cid
    /\ conn[cid].state = "active"
    /\ conn[cid].alive

IsCurrentParent(pCid) == pCid /= NoConn /\ \A anc \in ChainOf(pCid) : IsNodeActiveAndAlive(anc)

DeadAncestorsOf(leafCid) == {anc \in ChainOf(leafCid) : ~IsNodeActiveAndAlive(anc)}

FindDeadChainAncestor(leafCid) ==
    LET dead == DeadAncestorsOf(leafCid) IN
    IF dead = {} THEN NoConn
    ELSE CHOOSE top \in dead : \A other \in dead : HopDepth(conn[top].hop) <= HopDepth(conn[other].hop)

HasActorWork ==
    (\E h \in Hops : active[h] /= NoConn \/ dialing[h] /= NoConn)
    \/ (\E cid \in ConnIDs, h \in Handles : actorPinned[cid][h] /= 0)

IsIdleLeaf(cid) ==
    /\ conn[cid].state = "active"
    /\ conn[cid].leases = 0
    /\ ActorPinnedHandlesOf(cid) = {}
    /\ ActiveChildrenOf(cid) = {}

IdleLeaves == {cid \in ActiveSet : IsIdleLeaf(cid)}

RECURSIVE SumSlotGen(_)
SumSlotGen(S) ==
    IF S = {} THEN 0
    ELSE LET h == CHOOSE x \in S : TRUE IN slot[h].gen + SumSlotGen(S \ {h})

TotalHandleAllocs == SumSlotGen(Handles)

LiveWaitersOf(cid) ==
    {c \in Clients : client[c].pc = "wait_hop" /\ client[c].waitDial = cid /\ client[c].waiter = "waiting"}

\* Exact lossless symmetry guards:
\* 1. childA/childB ("branch" only): symmetric whenever neither child hop is referenced yet.
ChildHopSymmetric ==
    /\ Profile = "branch"
    /\ active["childA"] = NoConn /\ active["childB"] = NoConn          \* cov:profile-branch-only
    /\ dialing["childA"] = NoConn /\ dialing["childB"] = NoConn        \* cov:profile-branch-only
    /\ \A cid \in ConnIDs : conn[cid].hop \notin ChildHops             \* cov:profile-branch-only
    /\ \A c \in Clients : client[c].goal \notin ChildHops              \* cov:profile-branch-only
    /\ \A h \in Handles : slot[h].planHop \notin ChildHops /\ reg[h].planHop \notin ChildHops \* cov:profile-branch-only

ChildHopAllowed(h) == (Profile = "branch" /\ h = "childB") => ~ChildHopSymmetric

\* 2. Clients: lossless strong-bisimulation quotient over Clients.
ClientIdleAndFree(c)    == client[c].pc = "idle" /\ client[c].releasing = NoConn
ClientAcquireAllowed(c) == (\A x \in Clients : ClientIdleAndFree(x)) => (c = FirstClient)

PCRank(pc) ==
    CASE pc = "idle" -> 0 [] pc = "wait_hop" -> 1 [] pc = "hold_parent" -> 2
      [] pc = "hold_lease" -> 3 [] OTHER -> 4

HopRank(h) ==
    IF h = "NONE" THEN 0 ELSE IF h = "root" THEN 1
    ELSE IF h \in {"childA", "mid"} THEN 2 ELSE 3

WSRank(w) ==
    CASE w = "none" -> 0 [] w = "waiting" -> 1 [] w = "granted" -> 2 [] OTHER -> 3

ClientKey(cr) ==
    LET r == IF MaxDials + 1 >= 5 THEN MaxDials + 1 ELSE 5 IN
    ((((((PCRank(cr.pc) * r + HopRank(cr.goal)) * r + cr.held) * r + cr.releasing)
        * r + cr.waitDial) * r + WSRank(cr.waiter)) * r + cr.reply)

SetClients(cmap) ==
    LET k1 == ClientKey(cmap[FirstClient])
        bigger == {x \in Clients : x /= FirstClient /\ k1 < ClientKey(cmap[x])}
    IN
    IF bigger /= {} THEN
        LET c2 == CHOOSE x \in bigger : TRUE IN
        client' = [cmap EXCEPT ![FirstClient] = cmap[c2], ![c2] = cmap[FirstClient]] \* cov:cfg-ConnectionPool-only
    ELSE
        client' = cmap

CompactClient(c, relCid) == SetClients([client EXCEPT ![c] = IdleClient(relCid)])

CancelWaiters(wSet) ==
    SetClients([c \in Clients |-> IF c \in wSet THEN [client[c] EXCEPT !.waiter = "canceled"] ELSE client[c]])

\* 3. Handles: symmetric prior to the first handle allocation.
HandleAllocAllowed(h) == (\A x \in Handles : slot[x].gen = 0) => (h = FirstHandle)

CanAllocateHandle(h) ==
    /\ ~stopping
    /\ ~slot[h].occ
    /\ reg[h].phase \in {"idle", "done_ok", "done_err", "done_err_cb_closed"}
    /\ slot[h].gen < MaxSlotGen
    /\ TotalHandleAllocs < MaxHandleAllocs
    /\ nextCid + TotalHandleAllocs < MaxTotalAllocs
    /\ HandleAllocAllowed(h)

\* Deterministic leaves-first comparator & sort (actor_control.go)
LessLeavesFirst(a, b) ==
    \/ HopDepth(conn[a].hop) > HopDepth(conn[b].hop)
    \/ (HopDepth(conn[a].hop) = HopDepth(conn[b].hop) /\ a < b)

RECURSIVE SortLeavesFirst(_)
SortLeavesFirst(S) ==
    IF S = {} THEN <<>>
    ELSE LET best == CHOOSE x \in S : \A y \in S : x = y \/ LessLeavesFirst(x, y)
         IN <<best>> \o SortLeavesFirst(S \ {best})

\* Build abort batch sequence with rCid FIRST (actor_control.go)
AbortBatchSeq(rCid, detachedSub) ==
    LET rootHead == IF ~conn[rCid].closing THEN <<rCid>> ELSE <<>>
        rest == {x \in detachedSub : x /= rCid /\ ~conn[x].closing}
    IN rootHead \o SortLeavesFirst(rest)

StartBatchMap(bMap, key, seq) == [bMap EXCEPT ![key] = [rem |-> seq, state |-> "ready"]]
PopBatchMap(bMap, b) ==
    LET tl == Tail(bMap[b].rem) IN
    [bMap EXCEPT ![b] = [rem |-> tl, state |-> IF tl = <<>> THEN "idle" ELSE "ready"]]

\* Lossless canonical cleanup of dead-history lineage fields (hop, parent) on closed/failed
\* connections that are no longer in any batch and have no non-terminal descendants.
CanPruneLineage(x, cMap, bMap) ==
    /\ cMap[x].state \in {"closed", "dial_failed"}
    /\ ~cMap[x].parentPinned
    /\ \A b \in BatchKeys : ~InSeq(x, bMap[b].rem)
    /\ \A c \in Clients : client[c].reply /= x
    /\ \A h \in Hops : active[h] /= x
    /\ \A y \in ConnIDs :
          (y /= x /\ x \in ChainOf(y)) => cMap[y].state \in {"unused", "closed", "dial_failed"}

PruneConns(cMap, bMap) ==
    [x \in ConnIDs |->
        IF CanPruneLineage(x, cMap, bMap)
        THEN [cMap[x] EXCEPT !.hop = "NONE", !.parent = NoConn]
        ELSE cMap[x]]

ClearSlot(s) == [s EXCEPT !.occ = FALSE, !.planHop = "NONE", !.boundCid = NoConn, !.hasRes = FALSE]

ClearSlots(evicted) == [h \in Handles |-> IF h \in evicted THEN ClearSlot(slot[h]) ELSE slot[h]]

QueueResClose(withRes) ==
    /\ resPoolClosed' = [h \in Handles |-> IF h \in withRes THEN resPoolClosed[h] + 1 ELSE resPoolClosed[h]]
    /\ resCloseState' = [h \in Handles |-> [g \in GenRange |->
          IF h \in withRes /\ slot[h].gen = g THEN "grace_wait" ELSE resCloseState[h][g]]]

DropSlotAndUnpin(h) ==
    LET nextSlot == ClearSlots({h})
        bCid == IF slot[h].occ THEN slot[h].boundCid ELSE NoConn
    IN
    /\ slot' = nextSlot
    /\ life' = [life EXCEPT !.slotsRevoked = @ \/ (stopping /\ \A x \in Handles : ~nextSlot[x].occ)]
    /\ unpinPending' = IF bCid /= NoConn /\ ~life.actorStopped
                       THEN [unpinPending EXCEPT ![bCid][h] = @ \cup {slot[h].gen}]
                       ELSE unpinPending

ClearDials(dSet) ==
    /\ dialing' = [x \in Hops |-> IF dialing[x] \in dSet THEN NoConn ELSE dialing[x]]
    /\ dial' = [x \in ConnIDs |-> IF x \in dSet THEN EmptyDial ELSE dial[x]]

\* Exact live lease references that MUST equal conn[cid].leases
ExpectedLeasesOf(cid) ==
    Cardinality({c \in Clients : client[c].held = cid})
    + Cardinality({c \in Clients : client[c].releasing = cid})
    + Cardinality({c \in Clients : client[c].waiter = "granted" /\ client[c].reply = cid})
    + Cardinality({d \in ConnIDs : conn[d].parentPinned /\ conn[d].parent = cid})

\* Exact tdPending computed solely from real domain states (no circular lockstep counter)
ExpectedTdPending ==
    Cardinality({b \in BatchKeys : batch[b].rem /= <<>>})
    + Cardinality({cid \in ConnIDs : conn[cid].orphanGrace})
    + Cardinality({p \in Handles \X GenRange : resCloseState[p[1]][p[2]] = "grace_wait"})

\* Shared subtree-detachment + leaves-first batch scheduling (actor_control.go)
RetireSubtreeEffect(rootCid) ==
    LET sub == ActiveSubtreeOf(rootCid)
        childDials == {d \in DialingSet : conn[d].parent \in sub}
        evicted == {h \in Handles : slot[h].occ /\ \E cid \in sub : actorPinned[cid][h] = slot[h].gen}
        withRes == {h \in evicted : slot[h].hasRes}
        canceledW == {c \in Clients :
                        client[c].pc = "wait_hop" /\ client[c].waitDial \in childDials /\ client[c].waiter = "waiting"}
        nextSlot == ClearSlots(evicted)
    IN
    /\ active' = [x \in Hops |-> IF active[x] \in sub THEN NoConn ELSE active[x]]
    /\ byPlan' = [x \in Hops |-> IF active[x] \in sub THEN FALSE ELSE byPlan[x]]
    /\ ClearDials(childDials)
    /\ conn' = [x \in ConnIDs |->
          [conn[x] EXCEPT
              !.state = IF x \in sub THEN "detached" ELSE IF x \in childDials THEN "dial_canceled" ELSE @,
              !.alive = IF x \in sub THEN FALSE ELSE @,
              !.parentPinned = IF x \in childDials THEN FALSE ELSE @,
              !.leases = @ - Cardinality({d \in childDials : conn[d].parentPinned /\ conn[d].parent = x})]]
    /\ CancelWaiters(canceledW)
    /\ actorPinned' = [x \in ConnIDs |-> IF x \in sub THEN [h \in Handles |-> 0] ELSE actorPinned[x]]
    /\ unpinPending' = [x \in ConnIDs |-> IF x \in sub THEN [h \in Handles |-> {}] ELSE unpinPending[x]]
    /\ slot' = nextSlot
    /\ life' = [life EXCEPT !.slotsRevoked = @ \/ (stopping /\ \A x \in Handles : ~nextSlot[x].occ)]
    /\ QueueResClose(withRes)
    /\ batch' = StartBatchMap(batch, <<"td", MinCid(sub)>>, SortLeavesFirst(sub))
    /\ tdPending' = tdPending + 1 + Cardinality(withRes)

\* Shared stop-flag transition helper for GateHaltSetFlag and PoolCloseSetFlag
SetPoolStopMode(nextMode) ==
    life' = [life EXCEPT
                !.stopMode = nextMode,
                !.slotsRevoked = @ \/ \A h \in Handles : ~slot[h].occ,
                !.actorDrained = @ \/ ~HasActorWork]

\* ---------------------------------------------------------------------------
\* Initial State
\* ---------------------------------------------------------------------------

Init ==
    /\ life = [stopMode |-> "open", closeCalled |-> FALSE, slotsRevoked |-> FALSE,
               actorStopped |-> FALSE, actorDrained |-> FALSE, tdSealed |-> FALSE]
    /\ nextCid = 0
    /\ active = [h \in Hops |-> NoConn]
    /\ byPlan = [h \in Hops |-> FALSE]
    /\ dialing = [h \in Hops |-> NoConn]
    /\ dial = [cid \in ConnIDs |-> EmptyDial]
    /\ conn = [cid \in ConnIDs |-> EmptyConn]
    /\ batch = [b \in BatchKeys |-> EmptyBatch]
    /\ tdPending = 0
    /\ client = [c \in Clients |-> IdleClient(NoConn)]
    /\ reg = [h \in Handles |-> EmptyReg]
    /\ slot = [h \in Handles |-> EmptySlot]
    /\ actorPinned = [cid \in ConnIDs |-> [h \in Handles |-> 0]]
    /\ unpinPending = [cid \in ConnIDs |-> [h \in Handles |-> {}]]
    /\ rollbackPending = [h \in Handles |-> {}]
    /\ resCloseState = [h \in Handles |-> [g \in GenRange |-> "idle"]]
    /\ resPoolClosed = [h \in Handles |-> 0]

\* ---------------------------------------------------------------------------
\* Client Acquire Flow: Fast-Path Cache Hit, Dead-Chain Auto-Retire, Multi-Hop
\* Walk, Full-Ancestor Parent-Epoch CAS, Singleflight Dial, LRU Eviction,
\* and Async ctrlReleaseLease
\* ---------------------------------------------------------------------------

\* Fast-path cache hit on a fully healthy chain (handleFastPlanAcquire, actor_loop.go)
AcquireCacheHit(c, goal) ==
    /\ ~stopping /\ ~life.actorStopped
    /\ ClientIdleAndFree(c) /\ ClientAcquireAllowed(c)
    /\ goal \in Hops
    /\ LET cid == active[goal] IN
       /\ cid /= NoConn
       /\ FindDeadChainAncestor(cid) = NoConn
       /\ byPlan' = [byPlan EXCEPT ![goal] = TRUE]
       /\ conn' = [conn EXCEPT ![cid].leases = @ + 1]
       /\ SetClients([client EXCEPT ![c].pc = "hold_lease", ![c].goal = "NONE", ![c].held = cid])
    /\ UNCHANGED <<poolVars, active, dialVars, tdVars, handleVars>>

\* Fast-path dead-chain auto-retire (handleFastPlanAcquire -> findDeadChainAncestor -> retireSubtree)
AcquireFastPathDeadRetire(c, goal) ==
    /\ ~stopping /\ ~life.actorStopped
    /\ ClientIdleAndFree(c) /\ ClientAcquireAllowed(c)
    /\ goal \in Hops
    /\ active[goal] /= NoConn
    /\ LET deadCid == FindDeadChainAncestor(active[goal]) IN
       /\ deadCid /= NoConn
       /\ RetireSubtreeEffect(deadCid)
    /\ UNCHANGED <<nextCid, reg, rollbackPending>>

\* Multi-hop walk step 1: idle client acquires cached healthy "root" as temporary parent
AcquireRootParentCached(c, goal) ==
    /\ ~stopping /\ ~life.actorStopped
    /\ ClientIdleAndFree(c) /\ ClientAcquireAllowed(c)
    /\ goal \in ChildHops /\ ChildHopAllowed(goal)
    /\ active["root"] /= NoConn /\ active[goal] = NoConn
    /\ LET rCid == active["root"] IN
       /\ IsCurrentParent(rCid)
       /\ conn' = [conn EXCEPT ![rCid].leases = @ + 1]
       /\ SetClients([client EXCEPT ![c].pc = "hold_parent", ![c].goal = goal, ![c].held = rCid])
    /\ UNCHANGED <<poolVars, mapVars, tdVars, handleVars>>

\* Multi-hop walk step k>0 cache hit while holding temporary parent lease:
\* Grants nextHop lease AND sends async ctrlReleaseLease(pCid) (simultaneous parent+child window).
AcquireChildCachedFromParent(c) ==
    /\ ~stopping /\ ~life.actorStopped
    /\ client[c].pc = "hold_parent" /\ client[c].releasing = NoConn
    /\ LET goal == client[c].goal
           pCid == client[c].held
           nextHop == NextHopToward(conn[pCid].hop, goal)
           cid == active[nextHop]
           isLeaf == (nextHop = goal)
       IN
       /\ nextHop \in ChildHops
       /\ IsCurrentParent(pCid)
       /\ cid /= NoConn /\ conn[cid].alive /\ conn[cid].parent = pCid
       /\ byPlan' = IF isLeaf THEN [byPlan EXCEPT ![goal] = TRUE] ELSE byPlan
       /\ conn' = [conn EXCEPT ![cid].leases = @ + 1]
       /\ SetClients([client EXCEPT
                         ![c].pc = IF isLeaf THEN "hold_lease" ELSE "hold_parent",
                         ![c].goal = IF isLeaf THEN "NONE" ELSE goal,
                         ![c].held = cid,
                         ![c].releasing = pCid])
    /\ UNCHANGED <<poolVars, active, dialVars, tdVars, handleVars>>

\* Multi-hop handleHopAcquire dead-cached-hop auto-retire (actor_loop.go)
AcquireHopDeadRetire(c) ==
    /\ ~stopping /\ ~life.actorStopped
    /\ client[c].pc = "hold_parent" /\ client[c].releasing = NoConn
    /\ LET pCid == client[c].held
           nextHop == NextHopToward(conn[pCid].hop, client[c].goal)
           cid == active[nextHop]
       IN
       /\ nextHop \in ChildHops
       /\ IsCurrentParent(pCid)
       /\ cid /= NoConn /\ (~conn[cid].alive \/ conn[cid].parent /= pCid)
       /\ RetireSubtreeEffect(cid)
    /\ UNCHANGED <<nextCid, reg, rollbackPending>>

\* Parent-epoch CAS rejection in handleHopAcquire: rejects dead immediate parent OR dead grandparent
AcquireParentEpochChanged(c) ==
    /\ ~stopping /\ ~life.actorStopped
    /\ client[c].pc = "hold_parent" /\ client[c].releasing = NoConn
    /\ ~IsCurrentParent(client[c].held)
    /\ CompactClient(c, client[c].held)
    /\ UNCHANGED <<poolVars, mapVars, conn, tdVars, handleVars>>

\* Coalesce onto ANY matching in-flight dial (joinOrStartDial, actor_loop.go)
AcquireCoalesceDial(c, goal) ==
    /\ ~stopping /\ ~life.actorStopped
    /\ goal \in Hops /\ ChildHopAllowed(goal)
    /\ (   (ClientIdleAndFree(c) /\ ClientAcquireAllowed(c))
        \/ (client[c].pc = "hold_parent" /\ client[c].releasing = NoConn /\ client[c].goal = goal))
    /\ LET isIdle == client[c].pc = "idle"
           curHop == IF isIdle THEN "NONE" ELSE conn[client[c].held].hop
           h == NextHopToward(curHop, goal)
           pCid == IF isIdle THEN NoConn ELSE client[c].held
       IN
       /\ (isIdle \/ curHop /= "NONE")
       /\ h \in Hops
       /\ (pCid /= NoConn => IsCurrentParent(pCid))
       /\ active[h] = NoConn /\ dialing[h] /= NoConn
       /\ LET dCid == dialing[h] IN
          /\ conn[dCid].parent = pCid
          /\ dial[dCid].waiters < MaxDialWaiters
          /\ dial' = [dial EXCEPT ![dCid].hasPlan = (@ \/ (h = goal)), ![dCid].waiters = @ + 1]
          /\ SetClients([client EXCEPT
                            ![c].pc = "wait_hop", ![c].goal = goal,
                            ![c].waitDial = dCid, ![c].waiter = "waiting", ![c].reply = NoConn])
    /\ UNCHANGED <<poolVars, hopVars, conn, tdVars, handleVars>>

\* Start a fresh dial when spare capacity exists (|Active| + |Dialing| < MaxConns)
AcquireStartFreshDial(c, goal) ==
    /\ ~stopping /\ ~life.actorStopped
    /\ goal \in Hops /\ ChildHopAllowed(goal)
    /\ (   (ClientIdleAndFree(c) /\ ClientAcquireAllowed(c))
        \/ (client[c].pc = "hold_parent" /\ client[c].releasing = NoConn /\ client[c].goal = goal))
    /\ LET isIdle == client[c].pc = "idle"
           curHop == IF isIdle THEN "NONE" ELSE conn[client[c].held].hop
           h == NextHopToward(curHop, goal)
           pCid == IF isIdle THEN NoConn ELSE client[c].held
       IN
       /\ (isIdle \/ curHop /= "NONE")
       /\ h \in Hops
       /\ (pCid /= NoConn => IsCurrentParent(pCid))
       /\ active[h] = NoConn /\ dialing[h] = NoConn
       /\ nextCid < MaxDials /\ nextCid + TotalHandleAllocs < MaxTotalAllocs
       /\ Cardinality(ActiveSet) + Cardinality(DialingSet) < MaxConns
       /\ LET newCid == nextCid + 1 IN
          /\ nextCid' = newCid
          /\ dialing' = [dialing EXCEPT ![h] = newCid]
          /\ dial' = [dial EXCEPT ![newCid] = [@ EXCEPT !.hasPlan = (h = goal), !.waiters = 1]]
          /\ conn' = [x \in ConnIDs |->
                IF x = newCid THEN [conn[x] EXCEPT !.hop = h, !.parent = pCid,
                                                   !.state = "dialing", !.parentPinned = (pCid /= NoConn)]
                ELSE IF x = pCid /\ pCid /= NoConn THEN [conn[x] EXCEPT !.leases = @ + 1]
                ELSE conn[x]]
          /\ SetClients([client EXCEPT
                            ![c].pc = "wait_hop", ![c].goal = goal,
                            ![c].waitDial = newCid, ![c].waiter = "waiting", ![c].reply = NoConn])
    /\ UNCHANGED <<life, active, byPlan, tdVars, handleVars>>

\* Start a fresh dial at MaxConns capacity by evicting an LRU idle leaf first
\* cov:cfg-ConnectionPool_CrossCid-only-start
AcquireDialWithLRUEviction(c, goal, victim) ==
    /\ ~stopping /\ ~life.actorStopped
    /\ client[c].pc = "hold_parent" /\ client[c].releasing = NoConn
    /\ goal \in ChildHops /\ client[c].goal = goal
    /\ LET pCid == client[c].held
           h == NextHopToward(conn[pCid].hop, goal)
           vHop == conn[victim].hop
           newCid == nextCid + 1
       IN
       /\ h \in ChildHops /\ IsCurrentParent(pCid)
       /\ active[h] = NoConn /\ dialing[h] = NoConn
       /\ nextCid < MaxDials /\ nextCid + TotalHandleAllocs < MaxTotalAllocs
       /\ Cardinality(ActiveSet) + Cardinality(DialingSet) = MaxConns
       /\ victim \in IdleLeaves
       /\ nextCid' = newCid
       /\ active' = [active EXCEPT ![vHop] = NoConn]
       /\ byPlan' = [byPlan EXCEPT ![vHop] = FALSE]
       /\ dialing' = [dialing EXCEPT ![h] = newCid]
       /\ dial' = [dial EXCEPT ![newCid] = [@ EXCEPT !.hasPlan = (h = goal), !.waiters = 1]]
       /\ conn' = [conn EXCEPT
                     ![victim] = [@ EXCEPT !.state = "detached", !.alive = FALSE],
                     ![newCid] = [@ EXCEPT !.hop = h, !.parent = pCid, !.state = "dialing", !.parentPinned = TRUE],
                     ![pCid].leases = @ + 1]
       /\ batch' = StartBatchMap(batch, <<"td", victim>>, <<victim>>)
       /\ tdPending' = tdPending + 1
       /\ SetClients([client EXCEPT
                        ![c].pc = "wait_hop", ![c].goal = goal,
                        ![c].waitDial = newCid, ![c].waiter = "waiting", ![c].reply = NoConn])
    /\ UNCHANGED <<life, handleVars>>
\* cov:cfg-ConnectionPool_CrossCid-only-end

\* Capacity exceeded rejection when at MaxConns and NO idle leaf is evictable
\* cov:profile-branch-only-start
AcquireCapacityExceeded(c, goal) ==
    /\ ~stopping /\ ~life.actorStopped
    /\ client[c].pc = "hold_parent" /\ client[c].releasing = NoConn
    /\ goal \in ChildHops /\ client[c].goal = goal
    /\ LET pCid == client[c].held
           h == NextHopToward(conn[pCid].hop, goal)
       IN
       /\ h \in ChildHops /\ IsCurrentParent(pCid)
       /\ active[h] = NoConn /\ dialing[h] = NoConn
       /\ Cardinality(ActiveSet) + Cardinality(DialingSet) = MaxConns
       /\ IdleLeaves = {}
       /\ SetClients([client EXCEPT ![c] = IdleClient(pCid)])
    /\ UNCHANGED <<poolVars, mapVars, conn, tdVars, handleVars>>
\* cov:profile-branch-only-end

\* ---------------------------------------------------------------------------
\* Async Transport Death, runDial & Actor onDialDone (Publish, Fail, Orphan Close)
\* ---------------------------------------------------------------------------

\* Async underlying SSH transport death (!conn.IsAlive())
ConnTransportDie(cid) ==
    /\ ~stopping /\ ~life.actorStopped
    /\ cid \in ConnIDs
    /\ conn[cid].state = "active" /\ conn[cid].alive
    /\ conn' = [conn EXCEPT ![cid].alive = FALSE]
    /\ UNCHANGED <<poolVars, mapVars, tdVars, client, handleVars>>

\* runDial succeeds and actor onDialDone passes full-chain validateDialPublish
DialWorkerPublish(cid) ==
    /\ cid \in ConnIDs
    /\ ~stopping /\ ~life.actorStopped
    /\ conn[cid].state = "dialing"
    /\ LET h == conn[cid].hop
           pCid == conn[cid].parent
           waiters == LiveWaitersOf(cid)
           nGrant == Cardinality(waiters)
       IN
       /\ dialing[h] = cid /\ active[h] = NoConn
       /\ (pCid /= NoConn => IsCurrentParent(pCid))
       /\ ClearDials({cid})
       /\ active' = [active EXCEPT ![h] = cid]
       /\ byPlan' = [byPlan EXCEPT ![h] = dial[cid].hasPlan]
       /\ conn' = [x \in ConnIDs |->
             IF x = cid THEN [conn[x] EXCEPT !.state = "active", !.alive = TRUE,
                                             !.parentPinned = FALSE, !.leases = @ + nGrant]
             ELSE IF x = pCid /\ conn[cid].parentPinned THEN [conn[x] EXCEPT !.leases = @ - 1]
             ELSE conn[x]]
       /\ SetClients([c \in Clients |->
             IF c \in waiters THEN [client[c] EXCEPT !.waiter = "granted", !.reply = cid] ELSE client[c]])
    /\ UNCHANGED <<poolVars, tdVars, handleVars>>

\* runDial fails with dialErr != nil and conn == nil (no orphan conn to close)
DialWorkerFailNoConn(cid) ==
    /\ cid \in ConnIDs
    /\ \/ /\ (conn[cid].state = "dial_canceled" \/ (conn[cid].state = "dialing" /\ life.actorStopped))
          /\ dial' = [dial EXCEPT ![cid].hasPlan = FALSE]
          /\ conn' = PruneConns([conn EXCEPT ![cid].state = "dial_failed"], batch)
          /\ UNCHANGED <<dialing, client>>
       \/ /\ conn[cid].state = "dialing" /\ ~life.actorStopped
          /\ LET h == conn[cid].hop
                 pCid == conn[cid].parent
                 waiters == LiveWaitersOf(cid)
                 nextConn == [x \in ConnIDs |->
                    IF x = cid THEN [conn[x] EXCEPT !.state = "dial_failed", !.parentPinned = FALSE]
                    ELSE IF x = pCid /\ pCid /= NoConn /\ conn[cid].parentPinned
                    THEN [conn[x] EXCEPT !.leases = @ - 1]
                    ELSE conn[x]]
             IN
             /\ dialing[h] = cid
             /\ ClearDials({cid})
             /\ conn' = PruneConns(nextConn, batch)
             /\ SetClients([c \in Clients |->
                   IF c \in waiters THEN [client[c] EXCEPT !.waiter = "canceled", !.reply = NoConn] ELSE client[c]])
    /\ UNCHANGED <<poolVars, active, byPlan, tdVars, handleVars>>

\* runDial returned a live conn != nil that cannot be published -> scheduleOrphanConnClose:
\* covers dial_canceled, actorStopped before cleanupAfterActorExit, and onDialDone rejection.
DialWorkerOrphanConn(cid) ==
    /\ cid \in ConnIDs
    /\ tdPending' = tdPending + 1
    /\ \/ /\ (conn[cid].state = "dial_canceled" \/ (conn[cid].state = "dialing" /\ life.actorStopped))
          /\ dial' = [dial EXCEPT ![cid].hasPlan = FALSE]
          /\ conn' = [conn EXCEPT ![cid].state = "orphan_closing", ![cid].closing = TRUE,
                                  ![cid].orphanGrace = TRUE, ![cid].closeWorker = @ + 1]
          /\ UNCHANGED <<dialing, client>>
       \/ /\ conn[cid].state = "dialing" /\ ~life.actorStopped
          /\ LET h == conn[cid].hop
                 pCid == conn[cid].parent
                 waiters == LiveWaitersOf(cid)
             IN
             /\ dialing[h] = cid
             /\ (stopping \/ (pCid /= NoConn /\ ~IsCurrentParent(pCid)))
             /\ ClearDials({cid})
             /\ conn' = [x \in ConnIDs |->
                   IF x = cid THEN [conn[x] EXCEPT !.state = "orphan_closing", !.closing = TRUE,
                                                   !.orphanGrace = TRUE, !.closeWorker = @ + 1,
                                                   !.parentPinned = FALSE]
                   ELSE IF x = pCid /\ pCid /= NoConn /\ conn[cid].parentPinned
                   THEN [conn[x] EXCEPT !.leases = @ - 1]
                   ELSE conn[x]]
             /\ SetClients([c \in Clients |->
                   IF c \in waiters THEN [client[c] EXCEPT !.waiter = "canceled", !.reply = NoConn] ELSE client[c]])
    /\ UNCHANGED <<poolVars, active, byPlan, batch, handleVars>>

\* Orphan closeCloserBounded completes within 90ms grace (teardown.go)
OrphanConnCloseNormal(cid) ==
    /\ cid \in ConnIDs
    /\ conn[cid].state = "orphan_closing" /\ conn[cid].orphanGrace /\ conn[cid].closeWorker > 0
    /\ LET nextConn == [conn EXCEPT ![cid].orphanGrace = FALSE, ![cid].closeWorker = @ - 1,
                                    ![cid].closeCount = @ + 1, ![cid].state = "closed"] IN
       conn' = PruneConns(nextConn, batch)
    /\ tdPending' = tdPending - 1
    /\ UNCHANGED <<poolVars, mapVars, batch, client, handleVars>>

\* Orphan closeCloserBounded hits 90ms grace timeout: drops tdPending while worker continues
OrphanConnGraceTimeout(cid) ==
    /\ cid \in ConnIDs
    /\ conn[cid].state = "orphan_closing" /\ conn[cid].orphanGrace
    /\ conn' = [conn EXCEPT ![cid].orphanGrace = FALSE]
    /\ tdPending' = tdPending - 1
    /\ UNCHANGED <<poolVars, mapVars, batch, client, handleVars>>

\* ---------------------------------------------------------------------------
\* Client Waiter Consumption, Cancel/Drain Race, Async ctrlCancelWaiter &
\* Async ctrlReleaseLease (acquire.go; actor_control.go)
\* ---------------------------------------------------------------------------

\* Client consumes granted waiter reply from replyCh (acquire.go)
ClientConsumeGrant(c) ==
    /\ client[c].pc = "wait_hop" /\ client[c].releasing = NoConn /\ client[c].waiter = "granted"
    /\ LET grantedCid == client[c].reply
           prevParent == client[c].held
           needMore == (conn[grantedCid].hop /= client[c].goal)
       IN
       /\ conn' = IF prevParent /= NoConn /\ life.actorStopped
                  THEN [conn EXCEPT ![prevParent].leases = @ - 1]
                  ELSE conn
       /\ SetClients([client EXCEPT ![c] = [
              pc        |-> IF needMore THEN "hold_parent" ELSE "hold_lease",
              goal      |-> IF needMore THEN client[c].goal ELSE "NONE",
              held      |-> grantedCid,
              releasing |-> IF prevParent /= NoConn /\ ~life.actorStopped THEN prevParent ELSE NoConn,
              waitDial  |-> NoConn,
              waiter    |-> "none",
              reply     |-> NoConn]])
    /\ UNCHANGED <<poolVars, mapVars, tdVars, handleVars>>

\* Client cancels while waiting or consumes error reply (cancelOrDrainWaiter, acquire.go)
ClientCancelWaiter(c) ==
    /\ client[c].pc = "wait_hop" /\ client[c].releasing = NoConn
    /\ LET prevParent == client[c].held
           lateCid == IF client[c].waiter = "granted" THEN client[c].reply ELSE NoConn
       IN
       /\ dial' = IF client[c].waiter = "waiting" /\ ~life.actorStopped
                  THEN [dial EXCEPT ![client[c].waitDial].cancels = @ + 1]
                  ELSE dial
       /\ IF life.actorStopped THEN
              /\ conn' = [x \in ConnIDs |-> [conn[x] EXCEPT !.leases =
                    @ - (IF x = lateCid /\ lateCid /= NoConn THEN 1 ELSE 0)
                      - (IF x = prevParent /\ prevParent /= NoConn THEN 1 ELSE 0)]]
              /\ CompactClient(c, NoConn)
          ELSE IF lateCid /= NoConn /\ prevParent /= NoConn THEN
              /\ UNCHANGED conn
              /\ SetClients([client EXCEPT ![c] = [
                     pc |-> "abort_parent", goal |-> "NONE", held |-> prevParent,
                     releasing |-> lateCid, waitDial |-> NoConn, waiter |-> "none", reply |-> NoConn]])
          ELSE
              /\ UNCHANGED conn
              /\ CompactClient(c, IF lateCid /= NoConn THEN lateCid ELSE prevParent)
    /\ UNCHANGED <<poolVars, hopVars, tdVars, handleVars>>

\* Actor processes ONE queued ctrlCancelWaiter message using ONLY actor-owned dial.waiters
ActorOnCancelWaiter(cid) ==
    /\ ~life.actorStopped /\ cid \in ConnIDs
    /\ dial[cid].cancels > 0 /\ conn[cid].state = "dialing" /\ dialing[conn[cid].hop] = cid
    /\ LET nextCnt == dial[cid].waiters - 1
           h == conn[cid].hop
           pCid == conn[cid].parent
       IN
       IF nextCnt = 0 THEN
           /\ dialing' = [dialing EXCEPT ![h] = NoConn]
           /\ dial' = [dial EXCEPT ![cid] = [@ EXCEPT !.hasPlan = FALSE, !.waiters = 0, !.cancels = @ - 1]]
           /\ conn' = [x \in ConnIDs |->
                 IF x = cid THEN [conn[x] EXCEPT !.state = "dial_canceled", !.parentPinned = FALSE]
                 ELSE IF x = pCid /\ pCid /= NoConn /\ conn[cid].parentPinned
                 THEN [conn[x] EXCEPT !.leases = @ - 1]
                 ELSE conn[x]]
       ELSE
           /\ dial' = [dial EXCEPT ![cid].waiters = nextCnt, ![cid].cancels = @ - 1]
           /\ UNCHANGED <<dialing, conn>>
    /\ UNCHANGED <<poolVars, active, byPlan, tdVars, client, handleVars>>

\* Client exits WithLease, aborts while holding parent, or finishes abort_parent cleanup
ClientReleaseLease(c) ==
    /\ client[c].pc \in {"hold_lease", "hold_parent", "abort_parent"}
    /\ client[c].releasing = NoConn
    /\ LET cid == client[c].held IN
       IF life.actorStopped THEN
           /\ conn' = [conn EXCEPT ![cid].leases = @ - 1]
           /\ CompactClient(c, NoConn)
       ELSE
           /\ UNCHANGED conn
           /\ CompactClient(c, cid)
    /\ UNCHANGED <<poolVars, mapVars, tdVars, handleVars>>

\* Actor processes ctrlReleaseLease and closes doneCh (actor_control.go)
ActorOnReleaseLease(c) ==
    /\ ~life.actorStopped /\ client[c].releasing /= NoConn
    /\ conn' = [conn EXCEPT ![client[c].releasing].leases = @ - 1]
    /\ SetClients([client EXCEPT ![c].releasing = NoConn])
    /\ UNCHANGED <<poolVars, mapVars, tdVars, handleVars>>

\* ---------------------------------------------------------------------------
\* Decoupled SlotMap, 2-Phase Handle Registration, Slot Reuse & Generation Fencing
\* (slotmap.go & pinned.go & actor_control.go)
\* ---------------------------------------------------------------------------

HandleAllocateStrict(c, h) ==
    /\ CanAllocateHandle(h)
    /\ client[c].pc = "hold_lease" /\ client[c].releasing = NoConn
    /\ conn[client[c].held].state = "active"
    /\ LET cid == client[c].held IN
       /\ reg' = [reg EXCEPT ![h] = [phase |-> "pre_pin", mode |-> "strict", targetCid |-> cid, planHop |-> "NONE"]]
       /\ slot' = [slot EXCEPT ![h] = [occ |-> TRUE, gen |-> @.gen + 1, planHop |-> conn[cid].hop,
                                       boundCid |-> NoConn, hasRes |-> ModelPrePinRegister]]
       /\ resPoolClosed' = [resPoolClosed EXCEPT ![h] = 0]
    /\ UNCHANGED <<poolVars, mapVars, conn, tdVars, client, pinVars, rollbackPending, resCloseState>>

HandleAllocateNonStrict(h, planHop) ==
    /\ CanAllocateHandle(h)
    /\ planHop \in Hops /\ ChildHopAllowed(planHop)
    /\ (planHop = "root" \/ active[planHop] /= NoConn)
    /\ reg' = [reg EXCEPT ![h] = [phase |-> "pre_pin", mode |-> "nonstrict", targetCid |-> NoConn, planHop |-> planHop]]
    /\ slot' = [slot EXCEPT ![h] = [occ |-> TRUE, gen |-> @.gen + 1, planHop |-> planHop,
                                    boundCid |-> NoConn, hasRes |-> ModelPrePinRegister]]
    /\ resPoolClosed' = [resPoolClosed EXCEPT ![h] = 0]
    /\ UNCHANGED <<poolVars, mapVars, conn, tdVars, client, pinVars, rollbackPending, resCloseState>>

HandleActorPin(h) ==
    /\ reg[h].phase = "pre_pin"
    /\ LET isStrict == (reg[h].mode = "strict")
           tCid == reg[h].targetCid
           resolvedCid ==
               IF isStrict THEN IF conn[tCid].state = "active" THEN tCid ELSE NoConn
               ELSE IF byPlan[reg[h].planHop] THEN active[reg[h].planHop] ELSE NoConn
           pinOK == ~stopping /\ ~life.actorStopped
                    /\ (isStrict => resolvedCid /= NoConn)
                    /\ (resolvedCid /= NoConn => slot[h].occ)
       IN
       IF pinOK THEN
           /\ slot' = IF resolvedCid /= NoConn THEN [slot EXCEPT ![h].boundCid = resolvedCid] ELSE slot
           /\ actorPinned' = IF resolvedCid /= NoConn
                             THEN [actorPinned EXCEPT ![resolvedCid][h] = slot[h].gen]
                             ELSE actorPinned
           /\ IF ModelPrePinRegister THEN
                  reg' = [reg EXCEPT ![h] = [phase |-> "done_ok", mode |-> "none", targetCid |-> NoConn, planHop |-> "NONE"]] \* cov:hazard-only
              ELSE
                  reg' = [reg EXCEPT ![h].phase = "pinned", ![h].targetCid = NoConn, ![h].planHop = "NONE"]
           /\ UNCHANGED rollbackPending
       ELSE
           /\ reg' = [reg EXCEPT ![h] = [phase |-> "done_err", mode |-> "none", targetCid |-> NoConn, planHop |-> "NONE"]]
           /\ rollbackPending' = IF slot[h].occ
                                 THEN [rollbackPending EXCEPT ![h] = @ \cup {slot[h].gen}]
                                 ELSE rollbackPending
           /\ UNCHANGED <<slot, actorPinned>>
    /\ UNCHANGED <<poolVars, mapVars, conn, tdVars, client, unpinPending, resVars>>

HandleWithCbStartFail(h) ==
    /\ ~ModelPrePinRegister
    /\ reg[h].phase = "pinned" /\ reg[h].mode = "strict"
    /\ reg' = [reg EXCEPT ![h].phase = "done_err", ![h].mode = "none"]
    /\ rollbackPending' = [rollbackPending EXCEPT ![h] = @ \cup {slot[h].gen}]
    /\ UNCHANGED <<poolVars, mapVars, conn, tdVars, client, slot, pinVars, resVars>>

HandleAttachSuccess(h) ==
    /\ ~ModelPrePinRegister
    /\ reg[h].phase = "pinned" /\ ~stopping /\ slot[h].occ
    /\ slot' = [slot EXCEPT ![h].hasRes = TRUE]
    /\ reg' = [reg EXCEPT ![h].phase = "done_ok", ![h].mode = "none"]
    /\ UNCHANGED <<poolVars, mapVars, conn, tdVars, client, pinVars, rollbackPending, resVars>>

HandleAttachFailCore(h) ==
    /\ ~ModelPrePinRegister
    /\ reg[h].phase = "pinned" /\ (stopping \/ ~slot[h].occ)
    /\ DropSlotAndUnpin(h)
    /\ reg' = [reg EXCEPT ![h].phase = "done_err", ![h].mode = "none"]
    /\ UNCHANGED <<nextCid, mapVars, conn, tdVars, client, actorPinned, rollbackPending, resVars>>

HandleAttachFailWithCb(h) ==
    /\ ~ModelPrePinRegister
    /\ reg[h].phase = "pinned" /\ reg[h].mode = "strict" /\ (stopping \/ ~slot[h].occ)
    /\ DropSlotAndUnpin(h)
    /\ resPoolClosed' = [resPoolClosed EXCEPT ![h] = @ + 1]
    /\ IF ~life.tdSealed THEN
           /\ resCloseState' = [resCloseState EXCEPT ![h][slot[h].gen] = "grace_wait"]
           /\ tdPending' = tdPending + 1
       ELSE
           UNCHANGED <<resCloseState, tdPending>>
    /\ reg' = [reg EXCEPT ![h].phase = "done_err_cb_closed", ![h].mode = "none"]
    /\ UNCHANGED <<nextCid, mapVars, conn, batch, client, actorPinned, rollbackPending>>

HandleRollbackSlot(h, g) ==
    /\ g \in rollbackPending[h]
    /\ rollbackPending' = [rollbackPending EXCEPT ![h] = @ \ {g}]
    /\ IF slot[h].occ /\ slot[h].gen = g /\ ~slot[h].hasRes
       THEN DropSlotAndUnpin(h)
       ELSE UNCHANGED <<slot, life, unpinPending>>
    /\ UNCHANGED <<nextCid, mapVars, conn, tdVars, client, reg, actorPinned, resVars>>

HandleRelease(h) ==
    /\ reg[h].phase = "done_ok" /\ slot[h].occ /\ slot[h].hasRes
    /\ DropSlotAndUnpin(h)
    /\ QueueResClose({h})
    /\ tdPending' = tdPending + 1
    /\ UNCHANGED <<nextCid, mapVars, conn, batch, client, reg, actorPinned, rollbackPending>>

RevokeHandlesByPlan(planHop) ==
    /\ planHop \in Hops
    /\ LET matching == {h \in Handles : slot[h].occ /\ slot[h].planHop = planHop}
           withRes == {h \in matching : slot[h].hasRes}
           nextSlot == ClearSlots(matching)
       IN
       /\ matching /= {}
       /\ slot' = nextSlot
       /\ life' = [life EXCEPT !.slotsRevoked = @ \/ (stopping /\ \A x \in Handles : ~nextSlot[x].occ)]
       /\ QueueResClose(withRes)
       /\ tdPending' = tdPending + Cardinality(withRes)
       /\ unpinPending' = [cid \in ConnIDs |-> [h \in Handles |->
             IF h \in matching /\ slot[h].boundCid = cid /\ ~life.actorStopped
             THEN unpinPending[cid][h] \cup {slot[h].gen}
             ELSE unpinPending[cid][h]]]
    /\ UNCHANGED <<nextCid, mapVars, conn, batch, client, reg, actorPinned, rollbackPending>>

ActorOnUnpinHandle(cid, h, g) ==
    /\ ~life.actorStopped /\ cid \in ConnIDs /\ h \in Handles /\ g \in unpinPending[cid][h]
    /\ unpinPending' = [unpinPending EXCEPT ![cid][h] = @ \ {g}]
    /\ IF actorPinned[cid][h] = g THEN
           actorPinned' = [actorPinned EXCEPT ![cid][h] = 0]
       ELSE
           UNCHANGED actorPinned \* cov:cfg-ConnectionPool_CrossCid-only
    /\ UNCHANGED <<poolVars, mapVars, conn, tdVars, client, reg, slot, rollbackPending, resVars>>

\* Managed-resource closeCloserBounded completes within 90ms grace
ResourceCloseNormal(h, g) ==
    /\ h \in Handles /\ g \in GenRange /\ resCloseState[h][g] = "grace_wait"
    /\ resCloseState' = [resCloseState EXCEPT ![h][g] = "idle"]
    /\ tdPending' = tdPending - 1
    /\ UNCHANGED <<poolVars, mapVars, conn, batch, client, reg, slot, pinVars, rollbackPending, resPoolClosed>>

\* Managed-resource closeCloserBounded hits 90ms grace timeout (teardown.go)
ResourceCloseGraceTimeout(h, g) ==
    /\ h \in Handles /\ g \in GenRange /\ resCloseState[h][g] = "grace_wait"
    /\ resCloseState' = [resCloseState EXCEPT ![h][g] = "bg_closing"]
    /\ tdPending' = tdPending - 1
    /\ UNCHANGED <<poolVars, mapVars, conn, batch, client, reg, slot, pinVars, rollbackPending, resPoolClosed>>

\* Background inner c.Close() goroutine finishes in teardownNursery
ResourceBgCloseComplete(h, g) ==
    /\ h \in Handles /\ g \in GenRange /\ resCloseState[h][g] = "bg_closing"
    /\ resCloseState' = [resCloseState EXCEPT ![h][g] = "idle"]
    /\ UNCHANGED <<poolVars, mapVars, conn, tdVars, client, reg, slot, pinVars, rollbackPending, resPoolClosed>>

\* ---------------------------------------------------------------------------
\* Eviction, Multi-Hop Subtree Retirement, Sequential Leaves-First Teardown
\* Batches, closing.Swap(true) Concurrency & 90ms Root Escalation
\* ---------------------------------------------------------------------------

ActorEvictIdleLeaf(h) ==
    /\ ~life.actorStopped /\ h \in Hops
    /\ LET cid == active[h] IN
       /\ cid /= NoConn /\ IsIdleLeaf(cid)
       /\ active' = [active EXCEPT ![h] = NoConn]
       /\ byPlan' = [byPlan EXCEPT ![h] = FALSE]
       /\ conn' = [conn EXCEPT ![cid].state = "detached", ![cid].alive = FALSE]
       /\ batch' = StartBatchMap(batch, <<"td", cid>>, <<cid>>)
       /\ tdPending' = tdPending + 1
    /\ UNCHANGED <<poolVars, dialVars, client, handleVars>>

ActorRetireHop(h) ==
    /\ ~life.actorStopped /\ h \in Hops /\ active[h] /= NoConn
    /\ RetireSubtreeEffect(active[h])
    /\ UNCHANGED <<nextCid, reg, rollbackPending>>

\* Teardown batch fast-path close of Head(batch[b].rem) within 90ms grace (teardown.go):
\* Wins inst.closing.Swap(true), executes close (closeCount++), and advances batch leaves-first.
TeardownBatchCloseNormal(b) ==
    /\ b \in BatchKeys /\ batch[b].state = "ready" /\ batch[b].rem /= <<>>
    /\ ~conn[Head(batch[b].rem)].closing
    /\ LET cid == Head(batch[b].rem)
           nextBatch == PopBatchMap(batch, b)
           nextConn == [conn EXCEPT ![cid].closing = TRUE, ![cid].closeCount = @ + 1, ![cid].state = "closed"]
       IN
       /\ batch' = nextBatch
       /\ conn' = PruneConns(nextConn, nextBatch)
       /\ tdPending' = IF Tail(batch[b].rem) = <<>> THEN tdPending - 1 ELSE tdPending
    /\ UNCHANGED <<poolVars, mapVars, client, handleVars>>

\* Teardown batch loses inst.closing.Swap(true) against a concurrent batch/abort: advances without duplicate close
TeardownBatchPeerAdvance(b) ==
    /\ b \in BatchKeys /\ batch[b].state = "ready" /\ batch[b].rem /= <<>>
    /\ conn[Head(batch[b].rem)].closing
    /\ LET nextBatch == PopBatchMap(batch, b) IN
       /\ batch' = nextBatch
       /\ conn' = PruneConns(conn, nextBatch)
       /\ tdPending' = IF Tail(batch[b].rem) = <<>> THEN tdPending - 1 ELSE tdPending
    /\ UNCHANGED <<poolVars, mapVars, client, handleVars>>

\* Teardown batch wins inst.closing.Swap(true) and hits 90ms grace timer:
\* non-root child marks stuck and enters "escalating"; root pops while worker continues.
TeardownBatchGraceTimeout(b) ==
    /\ b \in BatchKeys /\ batch[b].state = "ready" /\ batch[b].rem /= <<>>
    /\ ~conn[Head(batch[b].rem)].closing
    /\ LET cid == Head(batch[b].rem) IN
       IF conn[cid].parent /= NoConn THEN
           /\ conn' = [conn EXCEPT ![cid].closing = TRUE, ![cid].closeWorker = @ + 1, ![cid].stuck = TRUE]
           /\ batch' = [batch EXCEPT ![b].state = "escalating"]
           /\ UNCHANGED tdPending
       ELSE
           /\ conn' = [conn EXCEPT ![cid].closing = TRUE, ![cid].closeWorker = @ + 1]
           /\ batch' = PopBatchMap(batch, b)
           /\ tdPending' = IF Tail(batch[b].rem) = <<>> THEN tdPending - 1 ELSE tdPending
    /\ UNCHANGED <<poolVars, mapVars, client, handleVars>>

\* Background closeInstanceDirect or post-grace orphan close finishes; stuck child unblocks once root closes
ConnCloseWorkerFinish(cid) ==
    /\ cid \in ConnIDs /\ conn[cid].closeWorker > 0 /\ ~conn[cid].orphanGrace
    /\ (conn[cid].stuck => conn[RootAncestor(cid)].state = "closed")
    /\ LET nextConn == [conn EXCEPT ![cid].closeWorker = @ - 1, ![cid].stuck = FALSE,
                                    ![cid].closeCount = @ + 1, ![cid].state = "closed"] IN
       conn' = PruneConns(nextConn, batch)
    /\ UNCHANGED <<poolVars, mapVars, tdVars, client, handleVars>>

\* Actor processes synchronous ctrlAbortRoot(RootAncestor(cid)) (actor_control.go)
ActorOnAbortRoot(b) ==
    /\ ~life.actorStopped /\ b \in BatchKeys /\ batch[b].state = "escalating" /\ batch[b].rem /= <<>>
    /\ LET cid == Head(batch[b].rem)
           rCid == RootAncestor(cid)
           bDoneDelta == IF Tail(batch[b].rem) = <<>> THEN 1 ELSE 0
           popped == PopBatchMap(batch, b)
       IN
       IF ~conn[rCid].abortClaimed THEN
           LET sub == ActiveSubtreeOf(rCid)
               abortCids == sub \cup {rCid}
               abortSeq == AbortBatchSeq(rCid, sub)
               abAdd == IF abortSeq /= <<>> THEN 1 ELSE 0
               childDials == {d \in DialingSet : conn[d].parent \in abortCids}
               evicted == {h \in Handles : slot[h].occ /\ \E x \in abortCids : actorPinned[x][h] = slot[h].gen}
               withRes == {h \in evicted : slot[h].hasRes}
               canceledW == {c \in Clients :
                               client[c].pc = "wait_hop" /\ client[c].waitDial \in childDials /\ client[c].waiter = "waiting"}
               nextSlot == ClearSlots(evicted)
               nextBatch == IF abortSeq /= <<>> THEN StartBatchMap(popped, <<"abort", rCid>>, abortSeq) ELSE popped
               nextConn == [x \in ConnIDs |->
                   [conn[x] EXCEPT
                       !.abortClaimed = IF x = rCid THEN TRUE ELSE @,
                       !.state = IF x \in sub THEN "detached" ELSE IF x \in childDials THEN "dial_canceled" ELSE @,
                       !.alive = IF x \in abortCids THEN FALSE ELSE @,
                       !.parentPinned = IF x \in childDials THEN FALSE ELSE @,
                       !.leases = @ - Cardinality({d \in childDials : conn[d].parentPinned /\ conn[d].parent = x})]]
           IN
           /\ active' = [x \in Hops |-> IF active[x] \in sub THEN NoConn ELSE active[x]]
           /\ byPlan' = [x \in Hops |-> IF active[x] \in sub THEN FALSE ELSE byPlan[x]]
           /\ ClearDials(childDials)
           /\ conn' = PruneConns(nextConn, nextBatch)
           /\ CancelWaiters(canceledW)
           /\ actorPinned' = [x \in ConnIDs |-> IF x \in abortCids THEN [h \in Handles |-> 0] ELSE actorPinned[x]]
           /\ unpinPending' = [x \in ConnIDs |-> IF x \in abortCids THEN [h \in Handles |-> {}] ELSE unpinPending[x]]
           /\ slot' = nextSlot
           /\ life' = [life EXCEPT !.slotsRevoked = @ \/ (stopping /\ \A x \in Handles : ~nextSlot[x].occ)]
           /\ QueueResClose(withRes)
           /\ batch' = nextBatch
           /\ tdPending' = tdPending + abAdd + Cardinality(withRes) - bDoneDelta
       ELSE
           \* cov:cfg-ConnectionPool_CrossCid-only-start cov:cfg-ConnectionPool_3Hop-only-start
           /\ batch' = popped
           /\ tdPending' = tdPending - bDoneDelta
           /\ conn' = PruneConns(conn, popped)
           /\ UNCHANGED <<life, mapVars, client, slot, pinVars, resVars>>
           \* cov:cfg-ConnectionPool_CrossCid-only-end cov:cfg-ConnectionPool_3Hop-only-end
    /\ UNCHANGED <<nextCid, reg, rollbackPending>>

\* Actor already stopped during 90ms escalation -> fallbackAbortRootDirect(RootAncestor(cid))
FallbackAbortRootDirect(b) ==
    /\ life.actorStopped /\ b \in BatchKeys /\ batch[b].state = "escalating" /\ batch[b].rem /= <<>>
    /\ LET rCid == RootAncestor(Head(batch[b].rem))
           nextBatch == PopBatchMap(batch, b)
       IN
       /\ batch' = nextBatch
       /\ tdPending' = IF Tail(batch[b].rem) = <<>> THEN tdPending - 1 ELSE tdPending
       /\ IF ~conn[rCid].abortClaimed THEN
              LET nextConn == [conn EXCEPT ![rCid] = [@ EXCEPT
                      !.abortClaimed = TRUE,
                      !.alive = FALSE,
                      !.state = IF @ = "active" THEN "detached" ELSE @,
                      !.closing = TRUE,
                      !.closeWorker = IF ~conn[rCid].closing THEN @ + 1 ELSE @]]
              IN  conn' = PruneConns(nextConn, nextBatch)
          ELSE
              \* cov:cfg-ConnectionPool_CrossCid-only-start cov:cfg-ConnectionPool_3Hop-only-start
              conn' = PruneConns(conn, nextBatch)
              \* cov:cfg-ConnectionPool_CrossCid-only-end cov:cfg-ConnectionPool_3Hop-only-end
    /\ UNCHANGED <<poolVars, mapVars, client, handleVars>>

\* ---------------------------------------------------------------------------
\* Multi-Phase Fail-Closed Global Transitions: Overlapping GateHalted,
\* Pool.Close (with sealTeardownPending), and Context-Driven runActor(ctx) Exit
\* ---------------------------------------------------------------------------

\* GateHalted Phase 1: recordHaltReason -> p.halted.Store(true) (no ghost guard)
GateHaltSetFlag ==
    /\ ~halted
    /\ SetPoolStopMode(IF life.stopMode = "open" THEN "halted" ELSE "halt_closing")
    /\ UNCHANGED <<nextCid, mapVars, conn, tdVars, client, handleVars>>

\* External Pool.Close() Phase 1 (pool.go): sets p.closed.Store(true) and commits to sealTeardownPending().
PoolCloseCall ==
    /\ ~closeCalled
    /\ life' = [life EXCEPT
                   !.stopMode = IF halted THEN "halt_closing" ELSE "closing",
                   !.closeCalled = TRUE,
                   !.slotsRevoked = @ \/ \A h \in Handles : ~slot[h].occ,
                   !.actorDrained = @ \/ ~HasActorWork]
    /\ UNCHANGED <<nextCid, mapVars, conn, tdVars, client, handleVars>>

\* runActor(ctx) post-exit cleanup (actor_loop.go): sets p.closed.Store(true) WITHOUT calling sealTeardownPending().
RunActorPostExitClose ==
    /\ life.actorStopped /\ ~closed
    /\ SetPoolStopMode(IF halted THEN "halt_closing" ELSE "closing")
    /\ UNCHANGED <<nextCid, mapVars, conn, tdVars, client, handleVars>>

RevokeAllSlots ==
    /\ stopping /\ ~life.slotsRevoked
    /\ LET occ == {h \in Handles : slot[h].occ}
           withRes == {h \in occ : slot[h].hasRes}
       IN
       /\ life' = [life EXCEPT !.slotsRevoked = TRUE]
       /\ slot' = ClearSlots(occ)
       /\ QueueResClose(withRes)
       /\ tdPending' = tdPending + Cardinality(withRes)
    /\ UNCHANGED <<nextCid, mapVars, conn, batch, client, reg, pinVars, rollbackPending>>

ActorOnGateHalted ==
    /\ halted /\ life.slotsRevoked /\ ~life.actorStopped /\ ~life.actorDrained
    /\ life' = [life EXCEPT !.actorDrained = TRUE]
    /\ LET allAct == ActiveSet
           allDial == DialingSet
           allWaiters == {c \in Clients : client[c].pc = "wait_hop" /\ client[c].waiter = "waiting"}
           hasBatch == (allAct /= {})
       IN
       /\ active' = [h \in Hops |-> NoConn]
       /\ byPlan' = [h \in Hops |-> FALSE]
       /\ ClearDials(allDial)
       /\ conn' = [x \in ConnIDs |->
             [conn[x] EXCEPT
                 !.state = IF x \in allAct THEN "detached" ELSE IF x \in allDial THEN "dial_canceled" ELSE @,
                 !.alive = IF x \in allAct THEN FALSE ELSE @,
                 !.parentPinned = IF x \in allDial THEN FALSE ELSE @,
                 !.leases = @ - Cardinality({d \in allDial : conn[d].parentPinned /\ conn[d].parent = x})]]
       /\ CancelWaiters(allWaiters)
       /\ actorPinned' = [x \in ConnIDs |-> [h \in Handles |-> 0]]
       /\ unpinPending' = [x \in ConnIDs |-> [h \in Handles |-> {}]]
       /\ IF hasBatch THEN
              /\ batch' = StartBatchMap(batch, <<"td", MinCid(allAct)>>, SortLeavesFirst(allAct))
              /\ tdPending' = tdPending + 1
          ELSE
              UNCHANGED tdVars
    /\ UNCHANGED <<nextCid, reg, slot, rollbackPending, resVars>>

\* DualActor.closeAndDrainControls() drains queued ctrlReleaseLease before actorDone closes
DrainActorStop ==
    /\ conn' = [x \in ConnIDs |-> [conn[x] EXCEPT !.leases = @ - Cardinality({c \in Clients : client[c].releasing = x})]]
    /\ SetClients([c \in Clients |-> [client[c] EXCEPT !.releasing = NoConn]])
    /\ unpinPending' = [x \in ConnIDs |-> [h \in Handles |-> {}]]
    /\ dial' = [x \in ConnIDs |-> [dial[x] EXCEPT !.cancels = 0]]

PoolActorStop ==
    /\ closeCalled /\ closed /\ life.slotsRevoked /\ ~life.actorStopped
    /\ DrainActorStop
    /\ LET nextDrained == (life.actorDrained \/ ~HasActorWork)
           noLiveDials == \A cid \in ConnIDs : conn[cid].state \notin {"dialing", "dial_canceled"}
       IN  life' = [life EXCEPT !.actorStopped = TRUE, !.actorDrained = nextDrained,
                                !.tdSealed = @ \/ (nextDrained /\ noLiveDials)]
    /\ UNCHANGED <<nextCid, hopVars, tdVars, reg, slot, actorPinned, rollbackPending, resVars>>

ActorExitByCtx ==
    /\ ~life.actorStopped /\ ~(closed /\ life.slotsRevoked)
    /\ (HasActorWork \/ \E h \in Handles : slot[h].occ)
    /\ DrainActorStop
    /\ life' = [life EXCEPT !.actorStopped = TRUE]
    /\ UNCHANGED <<nextCid, hopVars, tdVars, reg, slot, actorPinned, rollbackPending, resVars>>

PoolCleanupAfterActorExit ==
    /\ life.actorStopped /\ closed /\ ~life.actorDrained
    /\ LET inActMap == {active[h] : h \in Hops} \ {NoConn}
           stillAct == {cid \in inActMap : conn[cid].state = "active"}
           inDialMap == {dialing[h] : h \in Hops} \ {NoConn}
           stillDial == {cid \in inDialMap : conn[cid].state = "dialing"}
           allWaiters == {c \in Clients : client[c].pc = "wait_hop" /\ client[c].waiter = "waiting"}
           evicted == {h \in Handles : slot[h].occ /\ \E cid \in ConnIDs : actorPinned[cid][h] = slot[h].gen}
           withRes == {h \in evicted : slot[h].hasRes}
           nextSlot == ClearSlots(evicted)
           nextRevoked == life.slotsRevoked \/ \A x \in Handles : ~nextSlot[x].occ
           hasBatch == (inActMap /= {})
           nextBatch == IF hasBatch THEN StartBatchMap(batch, <<"td", MinCid(inActMap)>>, SortLeavesFirst(inActMap)) ELSE batch
           nextConn == [x \in ConnIDs |->
               [conn[x] EXCEPT
                   !.state = IF x \in stillAct THEN "detached" ELSE IF x \in stillDial THEN "dial_canceled" ELSE @,
                   !.alive = IF x \in stillAct THEN FALSE ELSE @,
                   !.parentPinned = IF x \in inDialMap THEN FALSE ELSE @,
                   !.leases = @ - Cardinality({d \in inDialMap : conn[d].parentPinned /\ conn[d].parent = x})]]
       IN
       /\ active' = [h \in Hops |-> NoConn]
       /\ byPlan' = [h \in Hops |-> FALSE]
       /\ ClearDials(inDialMap)
       /\ conn' = PruneConns(nextConn, nextBatch)
       /\ CancelWaiters(allWaiters)
       /\ actorPinned' = [x \in ConnIDs |-> [h \in Handles |-> 0]]
       /\ slot' = nextSlot
       /\ QueueResClose(withRes)
       /\ batch' = nextBatch
       /\ tdPending' = tdPending + (IF hasBatch THEN 1 ELSE 0) + Cardinality(withRes)
       /\ life' = [life EXCEPT
                      !.actorDrained = TRUE,
                      !.slotsRevoked = nextRevoked,
                      !.tdSealed = @ \/ (closeCalled /\ nextRevoked /\ \A cid \in ConnIDs : nextConn[cid].state \notin {"dialing", "dial_canceled"})]
    /\ UNCHANGED <<nextCid, reg, unpinPending, rollbackPending>>

\* Pool.Close Phase 5: sealTeardownPending() after workNursery.Close() & cleanupAfterActorExit()
PoolSealTeardown ==
    /\ closeCalled /\ closed /\ life.slotsRevoked /\ life.actorStopped /\ life.actorDrained /\ ~life.tdSealed
    /\ \A cid \in ConnIDs : conn[cid].state \notin {"dialing", "dial_canceled"}
    /\ life' = [life EXCEPT !.tdSealed = TRUE]
    /\ UNCHANGED <<nextCid, mapVars, conn, tdVars, client, handleVars>>

\* Shared quiet resource state (reached both after runActor(ctx) exit and after Pool.Close()).
PoolResourcesQuiet ==
    /\ closed /\ life.slotsRevoked /\ life.actorStopped /\ life.actorDrained
    /\ tdPending = 0
    /\ ActiveSet = {} /\ DialingSet = {}
    /\ \A b \in BatchKeys : batch[b].rem = <<>>
    /\ \A h \in Handles : ~slot[h].occ
    /\ \A cid \in ConnIDs, h \in Handles : actorPinned[cid][h] = 0
    /\ \A cid \in ConnIDs : conn[cid].closeWorker = 0 /\ ~conn[cid].orphanGrace
    /\ \A cid \in 1..nextCid : conn[cid].state \in {"closed", "dial_failed"}
    /\ \A h \in Handles, g \in GenRange : resCloseState[h][g] = "idle"

\* Full post-Pool.Close() pool-tracked drained state (caller-owned post-seal res.Close() is synchronous
\* outside tdPending) — GENUINELY STABLE ([][PoolDrained => PoolDrained']_vars).
PoolDrained == closeCalled /\ life.tdSealed /\ PoolResourcesQuiet

QuiescentClosed ==
    /\ PoolResourcesQuiet
    /\ (closeCalled => life.tdSealed)
    /\ \A h \in Handles : reg[h].phase \notin {"pre_pin", "pinned"}
    /\ UNCHANGED vars

Next ==
    \/ \E c \in Clients :
           \/ \E g \in Hops :
                  \/ AcquireCacheHit(c, g)
                  \/ AcquireFastPathDeadRetire(c, g)
                  \/ AcquireCoalesceDial(c, g)
                  \/ AcquireStartFreshDial(c, g)
           \/ \E g \in ChildHops :
                  \/ AcquireRootParentCached(c, g)
                  \/ AcquireCapacityExceeded(c, g)                          \* cov:profile-branch-only
                  \/ \E v \in ConnIDs : AcquireDialWithLRUEviction(c, g, v) \* cov:cfg-ConnectionPool_CrossCid-only
           \/ AcquireChildCachedFromParent(c)
           \/ AcquireHopDeadRetire(c)
           \/ AcquireParentEpochChanged(c)
           \/ ClientConsumeGrant(c)
           \/ ClientCancelWaiter(c)
           \/ ClientReleaseLease(c)
           \/ ActorOnReleaseLease(c)
           \/ \E hid \in Handles : HandleAllocateStrict(c, hid)
    \/ \E h \in Hops :
           \/ ActorEvictIdleLeaf(h)
           \/ ActorRetireHop(h)
           \/ RevokeHandlesByPlan(h)
           \/ \E hid \in Handles : HandleAllocateNonStrict(hid, h)
    \/ \E hid \in Handles :
           \/ HandleActorPin(hid)
           \/ HandleWithCbStartFail(hid)
           \/ HandleAttachSuccess(hid)
           \/ HandleAttachFailCore(hid)
           \/ HandleAttachFailWithCb(hid)
           \/ HandleRelease(hid)
           \/ \E g \in GenRange :
                  \/ HandleRollbackSlot(hid, g)
                  \/ ResourceCloseNormal(hid, g)
                  \/ ResourceCloseGraceTimeout(hid, g)
                  \/ ResourceBgCloseComplete(hid, g)
                  \/ \E cid \in ConnIDs : ActorOnUnpinHandle(cid, hid, g)
    \/ \E cid \in ConnIDs :
           \/ ConnTransportDie(cid)
           \/ DialWorkerPublish(cid)
           \/ DialWorkerFailNoConn(cid)
           \/ DialWorkerOrphanConn(cid)
           \/ OrphanConnCloseNormal(cid)
           \/ OrphanConnGraceTimeout(cid)
           \/ ConnCloseWorkerFinish(cid)
           \/ ActorOnCancelWaiter(cid)
    \/ \E b \in BatchKeys :
           \/ TeardownBatchCloseNormal(b)
           \/ TeardownBatchPeerAdvance(b)
           \/ TeardownBatchGraceTimeout(b)
           \/ ActorOnAbortRoot(b)
           \/ FallbackAbortRootDirect(b)
    \/ GateHaltSetFlag
    \/ PoolCloseCall
    \/ RunActorPostExitClose
    \/ RevokeAllSlots
    \/ ActorOnGateHalted
    \/ PoolActorStop
    \/ ActorExitByCtx
    \/ PoolCleanupAfterActorExit
    \/ PoolSealTeardown
    \/ QuiescentClosed

\* ---------------------------------------------------------------------------
\* Split Per-Action-Kind Fairness (NO grouped multi-subsystem WF_vars)
\* ---------------------------------------------------------------------------

Fairness ==
    /\ WF_vars(RunActorPostExitClose)
    /\ WF_vars(RevokeAllSlots)
    /\ WF_vars(PoolActorStop)
    /\ WF_vars(PoolCleanupAfterActorExit)
    /\ WF_vars(PoolSealTeardown)
    /\ WF_vars(ActorOnGateHalted)
    /\ WF_vars(\E c \in Clients : ActorOnReleaseLease(c))
    /\ WF_vars(\E cid \in ConnIDs : ActorOnCancelWaiter(cid))
    /\ WF_vars(\E h \in Handles : HandleActorPin(h))
    /\ WF_vars(\E cid \in ConnIDs, h \in Handles :
                   \E g \in unpinPending[cid][h] : ActorOnUnpinHandle(cid, h, g))
    /\ \A cid \in ConnIDs :
           WF_vars(DialWorkerPublish(cid) \/ DialWorkerOrphanConn(cid)
                   \/ OrphanConnCloseNormal(cid) \/ ConnCloseWorkerFinish(cid))
    /\ WF_vars(\E b \in {k \in BatchKeys : batch[k].state /= "idle"} :
                   TeardownBatchCloseNormal(b) \/ TeardownBatchPeerAdvance(b)
                   \/ ActorOnAbortRoot(b) \/ FallbackAbortRootDirect(b))
    /\ WF_vars(\E h \in Handles, g \in GenRange :
                   ResourceCloseNormal(h, g) \/ ResourceBgCloseComplete(h, g))
    /\ WF_vars(\E h \in Handles, g \in GenRange : HandleRollbackSlot(h, g))

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

TypeOK ==
    /\ life \in LifeRecs
    /\ nextCid \in 0..MaxDials
    /\ active \in [Hops -> OptCids]
    /\ byPlan \in [Hops -> BOOLEAN]
    /\ dialing \in [Hops -> OptCids]
    /\ dial \in [ConnIDs -> DialRecs]
    /\ DOMAIN conn = ConnIDs
    /\ \A cid \in ConnIDs :
          /\ DOMAIN conn[cid] = ConnFields
          /\ conn[cid].hop \in OptHops /\ conn[cid].parent \in OptCids
          /\ conn[cid].state \in ConnStates /\ conn[cid].alive \in BOOLEAN
          /\ conn[cid].leases \in Nat /\ conn[cid].parentPinned \in BOOLEAN
          /\ conn[cid].stuck \in BOOLEAN /\ conn[cid].closing \in BOOLEAN
          /\ conn[cid].closeWorker \in 0..2 /\ conn[cid].closeCount \in 0..2
          /\ conn[cid].orphanGrace \in BOOLEAN /\ conn[cid].abortClaimed \in BOOLEAN
    /\ DOMAIN batch = BatchKeys
    /\ \A b \in BatchKeys :
          /\ DOMAIN batch[b] = {"rem", "state"}
          /\ batch[b].rem \in Seq(ConnIDs) /\ Len(batch[b].rem) <= MaxDials
          /\ batch[b].state \in BatchStates
          /\ (batch[b].rem = <<>>) <=> (batch[b].state = "idle")
    /\ tdPending \in Nat
    /\ client \in [Clients -> ClientRecs]
    /\ reg \in [Handles -> RegRecs]
    /\ slot \in [Handles -> SlotRecs]
    /\ actorPinned \in [ConnIDs -> [Handles -> 0..MaxSlotGen]]
    /\ unpinPending \in [ConnIDs -> [Handles -> SUBSET GenRange]]
    /\ rollbackPending \in [Handles -> SUBSET GenRange]
    /\ resCloseState \in [Handles -> [GenRange -> ResCloseStates]]
    /\ resPoolClosed \in [Handles -> 0..2]

TreeEpochIntegrity ==
    ~life.actorStopped =>
        /\ \A h \in Hops :
              /\ (byPlan[h] => active[h] /= NoConn)
              /\ (active[h] /= NoConn => conn[active[h]].state = "active" /\ conn[active[h]].hop = h)
        /\ \A h \in ChildHops :
              active[h] /= NoConn =>
                 LET childCid == active[h]
                     pCid == conn[childCid].parent
                 IN /\ pCid /= NoConn /\ active[ParentHop(h)] = pCid
                    /\ conn[pCid].state = "active" /\ pCid < childCid

CapacityBound == Cardinality(ActiveSet) + Cardinality(DialingSet) <= MaxConns

LeaseConservation == \A cid \in ConnIDs : conn[cid].leases = ExpectedLeasesOf(cid)

WaiterCountConservation ==
    ~life.actorStopped =>
        /\ \A cid \in DialingSet : dial[cid].waiters = Cardinality(LiveWaitersOf(cid)) + dial[cid].cancels
        /\ \A cid \in ConnIDs : conn[cid].state /= "dialing" => LiveWaitersOf(cid) = {}

PinningIntegrity ==
    /\ (~life.actorStopped =>
           \A cid \in ConnIDs, h \in Handles :
               actorPinned[cid][h] /= 0 => conn[cid].state = "active")
    /\ \A h \in Handles :
           slot[h].boundCid /= NoConn =>
               /\ slot[h].occ
               /\ actorPinned[slot[h].boundCid][h] = slot[h].gen
               /\ (~life.actorStopped => conn[slot[h].boundCid].state = "active")
    /\ \A cid \in ConnIDs, h \in Handles :
           (actorPinned[cid][h] /= 0
            /\ (~slot[h].occ \/ slot[h].boundCid /= cid \/ slot[h].gen /= actorPinned[cid][h])) =>
               (actorPinned[cid][h] \in unpinPending[cid][h] \/ stopping \/ life.actorStopped)

ActiveConnsBeforeClose ==
    /\ (~life.actorStopped =>
           /\ \A cid \in ConnIDs :
                 (conn[cid].state = "active") <=> (conn[cid].hop \in Hops /\ active[conn[cid].hop] = cid)
           /\ \A cid \in ConnIDs :
                 conn[cid].state \in {"detached", "closed"} => \A h \in Hops : active[h] /= cid)
    /\ \A cid \in ConnIDs : conn[cid].state \in {"detached", "closed"} => ~conn[cid].alive
    /\ (life.actorDrained => (\A h \in Hops : active[h] = NoConn /\ ~byPlan[h]) /\ ActiveSet = {})

TdPendingHandoffSafety ==
    /\ tdPending = ExpectedTdPending
    /\ \A cid \in ConnIDs :
          (conn[cid].stuck /\ conn[cid].state /= "closed"
           /\ (\A b \in BatchKeys :
                 ~(batch[b].rem /= <<>> /\ Head(batch[b].rem) = cid /\ batch[b].state = "escalating"))) =>
              LET rCid == RootAncestor(cid) IN
              /\ rCid /= NoConn
              /\ (~life.actorStopped => conn[rCid].state /= "active")
              /\ (conn[rCid].state /= "closed" =>
                     conn[rCid].closeWorker > 0 \/ \E b \in BatchKeys : InSeq(rCid, batch[b].rem))

NoOrphanOrDoubleClose ==
    \A cid \in ConnIDs :
        /\ (cid <= nextCid) <=> (conn[cid].state /= "unused")
        /\ conn[cid].closeWorker <= 1
        /\ conn[cid].closeCount <= 1
        /\ (conn[cid].state = "closed") <=> (conn[cid].closeCount = 1)
        /\ (conn[cid].state = "closed" => conn[cid].closeWorker = 0)
        /\ (conn[cid].state = "active" => conn[cid].closeCount = 0 /\ conn[cid].closeWorker = 0)

SingleflightIntegrity ==
    /\ \A h \in Hops : ~(active[h] /= NoConn /\ dialing[h] /= NoConn)
    /\ \A a, b \in DialingSet : a /= b => conn[a].hop /= conn[b].hop
    /\ ~life.actorStopped =>
           \A cid \in ConnIDs :
               (conn[cid].state = "dialing") <=> (conn[cid].hop \in Hops /\ dialing[conn[cid].hop] = cid)

FailClosedIrreversibility ==
    /\ (life.slotsRevoked => stopping /\ \A h \in Handles : ~slot[h].occ)
    /\ (life.actorDrained =>
            stopping /\ ActiveSet = {} /\ DialingSet = {}
            /\ (\A cid \in ConnIDs : LiveWaitersOf(cid) = {})
            /\ (\A cid \in ConnIDs, h \in Handles : actorPinned[cid][h] = 0))
    /\ (life.tdSealed =>
            closeCalled /\ closed /\ life.slotsRevoked /\ life.actorStopped /\ life.actorDrained
            /\ \A cid \in ConnIDs : conn[cid].state \notin {"dialing", "dial_canceled"})

UnambiguousResourceCloseOwnership ==
    \A h \in Handles :
        /\ resPoolClosed[h] <= 1
        /\ (reg[h].phase = "done_err") => (resPoolClosed[h] = 0)
        /\ (reg[h].phase = "done_err_cb_closed") => (resPoolClosed[h] = 1)
        /\ (reg[h].phase = "done_ok") => (IF slot[h].hasRes THEN resPoolClosed[h] = 0 ELSE resPoolClosed[h] = 1)

\* ---------------------------------------------------------------------------
\* Temporal / Action & Liveness Properties
\* ---------------------------------------------------------------------------

FailClosedMonotonic ==
    [][ /\ (halted => halted')
        /\ (closed => closed')
        /\ (closeCalled => closeCalled')
        /\ (life.slotsRevoked => life'.slotsRevoked)
        /\ (life.actorStopped => life'.actorStopped)
        /\ (life.actorDrained => life'.actorDrained)
        /\ (life.tdSealed => life'.tdSealed)
        /\ (\A cid \in ConnIDs : conn[cid].abortClaimed => conn'[cid].abortClaimed)
      ]_vars

PoolDrainedStable == [][PoolDrained => PoolDrained']_vars

\* Independent ground-truth chain-health predicate (decoupled from action helper IsCurrentParent)
ChainHealthy(cid) ==
    /\ cid /= NoConn
    /\ \A anc \in ChainOf(cid) :
           /\ conn[anc].hop \in Hops /\ active[conn[anc].hop] = anc
           /\ conn[anc].state = "active" /\ conn[anc].alive

NoPublishOrGrantOnDeadAncestor ==
    [][ /\ \A cid \in ConnIDs :
              (conn[cid].state = "dialing" /\ conn'[cid].state = "active") =>
                  (conn[cid].parent = NoConn \/ ChainHealthy(conn[cid].parent))
        /\ \A cid \in ConnIDs :
              (conn[cid].state = "unused" /\ conn'[cid].state = "dialing" /\ conn'[cid].parent /= NoConn) =>
                  ChainHealthy(conn'[cid].parent)
        /\ \A cid \in ConnIDs :
              (dial'[cid].waiters > dial[cid].waiters /\ conn'[cid].parent /= NoConn) =>
                  ChainHealthy(conn'[cid].parent)
        /\ \A cid \in ConnIDs :
              (conn'[cid].leases > conn[cid].leases) => ChainHealthy(cid)'
      ]_vars

StuckChildEscalationProgress ==
    (\E cid \in ConnIDs : conn[cid].state \in {"detached", "orphan_closing"}) ~>
        (\A cid \in ConnIDs : conn[cid].state \notin {"detached", "orphan_closing"})

PerDialProgress ==
    (\E cid \in ConnIDs : conn[cid].state = "dialing") ~>
        (\A cid \in ConnIDs : conn[cid].state /= "dialing")

HandleWorkProgress ==
    ((\E h \in Handles : reg[h].phase = "pre_pin" \/ rollbackPending[h] /= {})
     \/ (\E cid \in ConnIDs, h \in Handles : unpinPending[cid][h] /= {})
     \/ (\E h \in Handles, g \in GenRange : resCloseState[h][g] /= "idle")) ~>
        (/\ \A h \in Handles : reg[h].phase /= "pre_pin" /\ rollbackPending[h] = {}
         /\ \A cid \in ConnIDs, h \in Handles : unpinPending[cid][h] = {}
         /\ \A h \in Handles, g \in GenRange : resCloseState[h][g] = "idle")

CloseDrainsPoolResources == closeCalled ~> []PoolDrained

\* Companion liveness for non-Pool.Close() exits (parent ctx cancel and Gate.Halt).
ActorExitEventuallyCloses == life.actorStopped ~> []closed

StopEventuallyDrainsAndRevokes ==
    (life.actorStopped \/ stopping) ~> [](life.slotsRevoked /\ life.actorDrained)

=============================================================================
