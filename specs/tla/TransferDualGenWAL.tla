------------------------- MODULE TransferDualGenWAL -------------------------
(*
 * Formal TLA+ specification of XOps v2's Resumable Streaming Transfer FSM and
 * Multi-Generation Hash-Chained WAL Crash-Recovery Protocol.
 *
 * Source mapping:
 *   - core/domain/fsm/transfer.go                                (TransitionTransfer,
 *                                                                 RecoverTransferFromDualJournal,
 *                                                                 selectBothValidDualJournal dual-Committed split-brain)
 *   - core/domain/fsm/transfer_journal.go                        (RecoverTransferFromJournal)
 *   - core/osfs/scoped_fs.go                                     (AppendLine, AppendLineExisting, CreateExclusive,
 *                                                                 Remove, rollbackAppendTruncate)
 *   - core/osfs/fs_unix.go, core/osfs/fs_windows.go              (leafOpAppendExisting without O_CREAT / FILE_OPEN,
 *                                                                 syncRootParentDirOS)
 *   - core/osfs/internal/osfsutil/io.go                          (WriteAndSyncClose, WriteAndSyncCloseWithRollback)
 *   - core/osfs/internal/osfsutil/rootops.go                     (WriteScopedFile cleanup, RenameInRoot opaque post-sync err)
 *   - internal/host/store/wal_frame.go                           (parseWALGenerationBytes full scan, isWALCommitMarker)
 *   - internal/host/store/journal_store.go                       (WALJournalStore.Append no-O_CREAT + CreateExclusive +
 *                                                                 verifyCommitBarrierLocked, PruneSupersededGeneration)
 *   - core/internal/usecase/transfer/recovery.go                 (RecoverTransfer, resumeAuthorizedTransfer,
 *                                                                 prepareResumeTarget, handleExistingLiveTransfer,
 *                                                                 fenceAndDropLiveTransfer, recoverFromStore, pruneSupersededList)
 *   - core/internal/usecase/transfer/internal/xfrcore/recovery.go (RecoverFromGenerationSnapshots,
 *                                                                  detectAnyCommitUncertainty, detectCorruptSnapUncertainty,
 *                                                                  verifyCorruptLowerSafe)
 *   - core/internal/usecase/transfer/internal/xfrstream/ops.go   (DriveCommit, transitionCommitWALFailure,
 *                                                                 finalizeCommitState, AbortSession,
 *                                                                 applyChunkWithWriter, advanceTransferFSM MarkSuperseded)
 *   - core/internal/sshnet/sftp/ops_write.go                     (commitNoClobber, tryHardlinkNoClobber,
 *                                                                 atomicRenameOverwrite, tryFsyncHandle)
 *
 * Models crash consistency across 3 non-atomic durable domains:
 *   1. Per-generation staging file (written BEFORE WAL Chunk record; best-effort cleanup on abort).
 *   2. Per-generation SHA-256 hash-chained WAL serialized by per-TransferID exclusive sidecar lock:
 *      - Seq == 1 (Init) rejects creating a lower/equal generation when any higher generation exists
 *        on disk (no pruned-gen resurrection) and uses CreateExclusive (O_CREAT|O_EXCL / FILE_CREATE),
 *        attempting to remove partial/0-byte files on Write/Sync failure.
 *      - Seq > 1 uses AppendLineExisting (no O_CREAT / FILE_OPEN) and verifySameGenAppendLocked
 *        (strict monotonic Seq, V2 PrevDigest chain, valid non-terminal FSM transition under the
 *        exclusive stripe lock), serializing same-generation cross-process WAL appends (not writes
 *        to the shared staging file).
 *      - CommitStarted enforces cross-generation and same-generation mutual exclusion under the
 *        exclusive sidecar lock (verifyCommitBarrierLocked), rejecting CommitStarted if any peer
 *        generation has unclosed CommitStarted, Committed, logical corruption, or unsafe physical
 *        corruption, or if the target generation is already terminal (including Aborted).
 *      - Media bit-rot / corruption is modeled WITHOUT fsync immunity within bounded recovery/prune
 *        windows: tail corruption in {"crashed", "fenced", "pruning"} (or peer gen in "commit_start_wal")
 *        at any pos \in 0..Len(recs), and mid-file corruption in {"crashed", "fenced"} on WALs containing
 *        CommitStarted at pos \in {1, 2} \cup {Verified, CommitStarted, Committed}. Active-phase bit-rot
 *        on drv.gen and DropUnsyncedWALTail dropping an un-dir-synced Init (minKeep >= 1) are outside
 *        this bounded fault model; DropUnsyncedWALTail shares budget.corruptions with InjectWALCorruption.
 *   3. Destination commit RenameAtomic (succeed, not_applied, or unknown_applied/unknown_not_applied).
 *
 * Explicit platform, transport, and verification boundaries (honest scope disclosures):
 *   - Local Windows parent-directory fsync: syncRootParentDirOS is a no-op on Windows (NTFS relies
 *     on OS metadata journaling rather than directory fsync). On Windows, append-only rollback
 *     uses a separate non-reparse RW handle (rollbackAppendTruncate in scoped_fs.go) to preserve
 *     FILE_APPEND_DATA without FILE_WRITE_DATA on the append handle.
 *   - Remote SFTP durability boundaries: SFTP has no parent-directory fsync extension; file-handle
 *     fsync@openssh.com is optional per server (tolerates FX_OP_UNSUPPORTED while surfacing I/O
 *     errors); legacy SFTP v3 servers lacking posix-rename@openssh.com fall back to non-atomic
 *     Remove(dst)+fxpRename(src,dst) where post-Remove failures are masked as opaque errors
 *     (DurabilityOutcomeUnknown -> UncertainCommit).
 *   - Cross-host / lockless remote boundary: Commit-barrier mutual exclusion (WALCanAppendCommitStarted)
 *     and conditional pruning rely on processes sharing the same local WALJournalStore directory and
 *     sidecar stripe lock. Two completely separate hosts with independent local WAL directories
 *     targeting the same remote path require external distributed coordination (out of local WAL scope).
 *   - Idealized rollback & staging/peer abstractions:
 *     * PreCommitWALFail keeps UNCHANGED diskVars (in Go, crash/failed Remove or failed
 *       rollbackAppendTruncate / Close / syncParent can leave a 0-byte orphan or partial/intact line,
 *       on which recovery fails closed).
 *     * StaleLowerGenAdvance collapses Verified -> CommitStarted -> RenameAtomic -> Committed/Aborted
 *       into one atomic step for a lower generation in "verifying" (including uncertain_applied dest
 *       writes; same-generation cross-process WAL append serialization is verified in Go
 *       (journal_store.go), whereas two live processes sharing the same generation can still race
 *       on the deterministic staging path outside this model (out of scope).
 *     * StaleLowerGenAdvance omits kind = "not_applied_abort" during driverPC = "chunk_wal"
 *       (disjunct deduplication); ProcessCrash from {"done_committed", "done_aborted"} requires
 *       Cardinality(UnprunedGens) > 1. Local download NoClobber checks Lstat before Rename
 *       (non-atomic against external creators, out of scope).
 *     * Fresh uploads trust the in-memory sess.hasher digest in VerifyStagedDigest without re-hashing
 *       the remote staging file; external modification/truncation of an active stage is out of scope.
 *   - Finite fault budgets & bounded-fault liveness: MaxCrashes, MaxCorruptions, MaxStaleFaults,
 *     and MaxWALFaults are finite for exhaustive TLC checking. Liveness properties
 *     (PostCrashEventuallyTerminates, LiveResumeEventuallyResolves, TransferEventuallyTerminates)
 *     verify convergence once faults quiesce under weak fairness on normal/recovery progress steps.
 *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    MaxGen,          \* Maximum transfer generation (e.g., 3)
    TotalChunks,     \* Number of chunks in the transfer payload (e.g., 2)
    MaxCrashes,      \* Finite crash budget for exhaustive verification (e.g., 2)
    MaxCorruptions,  \* Finite disk WAL corruption / tail-drop budget (e.g., 1)
    MaxStaleFaults,  \* Finite cross-process stale lower-gen fault budget (e.g., 1)
    MaxWALFaults,    \* Finite pre-commit WAL write I/O failure budget (e.g., 1)
    ModelBlindPrune  \* FALSE = hardened conditional exclusive-lock prune; TRUE = pre-fix TOCTOU hazard

ASSUME MaxGen \in Nat /\ MaxGen >= 2
ASSUME TotalChunks \in Nat /\ TotalChunks >= 1
ASSUME MaxCrashes \in Nat /\ MaxCrashes >= 1
ASSUME MaxCorruptions \in Nat /\ MaxCorruptions >= 1
ASSUME MaxStaleFaults \in Nat /\ MaxStaleFaults >= 1
ASSUME MaxWALFaults \in Nat /\ MaxWALFaults >= 1
ASSUME ModelBlindPrune \in BOOLEAN

Gens         == 1..MaxGen
RecKinds     == {"Init", "Chunk", "Verified", "CommitStarted", "Committed", "Aborted"}
CorruptKinds == {"none", "tail", "mid"}

\* Upper bound on records in a single generation's WAL:
\*   Init (1) + Chunks (TotalChunks) + Verified (1 + MaxCrashes + MaxWALFaults re-verifies)
\*   + CommitStarted (1) + Terminal (1)
MaxWALRecs == TotalChunks + MaxCrashes + MaxWALFaults + 4

\* Every DriverPC sits on an observable disk-I/O, crash, live-resume, stale-peer, or terminal boundary.
TerminalPCs == {
    "done_committed", "done_aborted", "done_uncertain",
    "done_uncertain_wal_commit", "done_uncertain_wal_abort", "done_corrupt_reject"
}
DriverPCs == {
    "idle", "write_init", "streaming", "chunk_wal", "verifying",
    "commit_start_wal", "atomic_rename", "commit_done_wal",
    "abort_after_commit_wal", "cleanup_aborted_stage",
    "pruning", "fenced", "handle_dropped", "crashed"
} \cup TerminalPCs

ResumePCs      == {"idle", "pre_fence", "post_fence"}
PostPrunePCs   == {"none", "write_init", "streaming", "verifying",
                   "done_committed", "cleanup_aborted_stage"}
RenameOutcomes == {"succeed", "not_applied", "unknown_applied", "unknown_not_applied"}
StaleKinds     == {"uncertain", "uncertain_applied", "commit", "not_applied_abort"}

PreCommitOrAbortPCs == {"write_init", "streaming", "chunk_wal", "verifying",
                        "commit_start_wal", "cleanup_aborted_stage", "done_aborted"}
ActiveLivePCs       == {"streaming", "chunk_wal", "verifying", "commit_start_wal",
                        "atomic_rename", "commit_done_wal", "abort_after_commit_wal",
                        "cleanup_aborted_stage"}
StaleRacePCs        == {"crashed", "fenced", "handle_dropped", "pruning", "write_init",
                        "streaming", "chunk_wal", "verifying", "commit_start_wal",
                        "cleanup_aborted_stage", "done_aborted"}

\* Record domains (dest.renameCount stays 0..2 so TypeOK never shadows AtMostOneCommit's <= 1)
StageRecs  == [chunks : 0..TotalChunks, cleaned : BOOLEAN]
WALRecs    == [recs : Seq(RecKinds), synced : 0..MaxWALRecs,
               corrupt : CorruptKinds, corruptAt : 0..MaxWALRecs, pruned : BOOLEAN]
DestRecs   == [committed : BOOLEAN, gen : 0..MaxGen, renameCount : 0..2]
DrvRecs    == [gen : 0..MaxGen, resumePC : ResumePCs,
               prunePending : SUBSET Gens, postPrunePC : PostPrunePCs]
BudgetRecs == [crashes : 0..MaxCrashes, corruptions : 0..MaxCorruptions,
               stale : 0..MaxStaleFaults, wal : 0..MaxWALFaults]

VARIABLES
    stage,    \* [Gens -> StageRecs]: staged payload chunks & best-effort cleanup flag per gen
    wal,      \* [Gens -> WALRecs]: WAL records, fsynced prefix, corruption kind/offset, pruned flag
    dest,     \* DestRecs: RenameAtomic commit state, committed generation, and commit count (0..2)
    driverPC, \* DriverPCs: active session / recovery driver program counter
    drv,      \* DrvRecs: active gen, live-resume phase, and non-atomic pruning cursor
    budget    \* BudgetRecs: finite fault budgets (crashes, corruptions, stale peers, WAL I/O)

\* Flat tuple inside `vars == << ... >>` so check.sh skips short-circuited `_vars` stutter tokens.
vars     == <<stage, wal, dest, driverPC, drv, budget>>
diskVars == <<stage, wal, dest>>
drvVars  == <<driverPC, drv>>
metaVars == <<stage, dest, drv, budget>>

\* ---------------------------------------------------------------------------
\* WAL Inspection & Shared Transition Helpers
\* ---------------------------------------------------------------------------

IsCorrupt(g) == wal[g].corrupt /= "none"

\* Full-file frame rescue (wal_frame.go parseWALGenerationBytes):
\* - "tail": intact prefix 1..corruptAt (including 0 for line-1 corrupt / >MaxFileBytes)
\* - "mid":  corrupt line at index corruptAt, with all other valid frames rescued
ReadableRecs(g) ==
    LET w == wal[g] IN
    IF w.corrupt = "tail" THEN
        SubSeq(w.recs, 1, w.corruptAt)
    ELSE IF w.corrupt = "mid" THEN
        SubSeq(w.recs, 1, w.corruptAt - 1) \o SubSeq(w.recs, w.corruptAt + 1, Len(w.recs))
    ELSE
        w.recs

HasRecKind(seq, k)   == \E i \in 1..Len(seq) : seq[i] = k
HasCommitMarker(seq) == HasRecKind(seq, "CommitStarted") \/ HasRecKind(seq, "Committed")
CountRecKind(seq, k) == Cardinality({i \in 1..Len(seq) : seq[i] = k})
SyncedPrefix(g)      == SubSeq(wal[g].recs, 1, wal[g].synced)
UnprunedGens         == {g \in Gens : ~wal[g].pruned /\ Len(wal[g].recs) > 0}
MaxOf(S)             == CHOOSE x \in S : \A y \in S : y <= x

\* Intact sequential prefix with no seq gap before the corrupted tail/last line.
PrefixIntact(g) ==
    wal[g].corrupt = "tail" \/ (wal[g].corrupt = "mid" /\ wal[g].corruptAt = Len(wal[g].recs))

\* Mirrors xfrcore/recovery.go (detectCorruptSnapUncertainty) &
\* journal_store.go (verifySnapNoUncertaintyForPrune):
\* If a corrupt WAL's intact prefix reached Verifying/Verified, CommitStarted may sit in the tail.
CorruptAtVerifying(g) ==
    LET recs == ReadableRecs(g) IN
    /\ PrefixIntact(g) /\ Len(recs) > 0 /\ recs[1] = "Init" /\ ~HasRecKind(recs, "Aborted")
    /\ (recs[Len(recs)] = "Verified" \/ CountRecKind(recs, "Chunk") = TotalChunks)

\* Mirrors xfrcore/recovery.go (verifyCorruptLowerSafe) &
\* journal_store.go (verifyCorruptLowerSafeToSupersedeLocked):
\* Only a corrupt lower gen whose intact prefix replays to pre-commit Aborted is safe to supersede.
CorruptProvenPreCommitAborted(g) ==
    LET recs == ReadableRecs(g) IN
    wal[g].corrupt = "tail" /\ Len(recs) > 0 /\ recs[Len(recs)] = "Aborted" /\ ~HasCommitMarker(recs)

GenRecoveredKind(g) ==
    LET recs == ReadableRecs(g) IN
    IF IsCorrupt(g) THEN
        IF HasCommitMarker(recs) \/ CorruptAtVerifying(g) THEN "uncertain"
        ELSE IF CorruptProvenPreCommitAborted(g) THEN "corrupt_aborted"
        ELSE "corrupt"
    ELSE LET last == recs[Len(recs)] IN
         IF last = "Committed" THEN "committed"
         ELSE IF last = "CommitStarted" THEN "uncertain"
         ELSE IF last = "Aborted" THEN "aborted"
         ELSE IF last = "Verified" \/ CountRecKind(recs, "Chunk") = TotalChunks THEN "verifying"
         ELSE "streaming"

AnyGenUncertain == \E g \in UnprunedGens : GenRecoveredKind(g) = "uncertain"

\* Unsafe snapshot: corrupt highest gen, dual-Committed split-brain, or unproven corrupt lower gen.
IsUnsafeSnapshot(hi, lowers) ==
    \/ IsCorrupt(hi)
    \/ \E lo \in lowers : GenRecoveredKind(lo) \in {"committed", "corrupt"}

\* Prunable lowers (xfrcore/recovery.go recoverHealthyHighestWithLowers):
\* Excludes any gen with CommitStarted/Committed (e.g. CommitStarted->Aborted) to preserve forensic
\* evidence and align with PruneSupersededGeneration's isWALCommitMarker guardrail.
PrunableLowers(lowers) == {lo \in lowers : ~HasCommitMarker(wal[lo].recs)}

\* Mirrors WALJournalStore.verifyCommitBarrierLocked & appendLocked Seq==1 barrier (journal_store.go):
\* Under the exclusive sidecar lock, every peer o /= g must have no unclosed CommitStarted,
\* Committed, or unsafe physical corruption.
WALPeersSafeForBarrier(g) ==
    \A o \in UnprunedGens \ {g} :
        GenRecoveredKind(o) \in {"streaming", "verifying", "aborted", "corrupt_aborted"}

\* Persisting CommitStarted for g additionally requires g to exist (not pruned, no O_CREAT
\* for Seq > 1) and be intact.
WALCanAppendCommitStarted(g) ==
    /\ g \in UnprunedGens /\ ~IsCorrupt(g)
    /\ WALPeersSafeForBarrier(g)

AppendWAL(g, rec, doSync) ==
    LET newRecs == Append(wal[g].recs, rec) IN
    wal' = [wal EXCEPT ![g] = [@ EXCEPT !.recs = newRecs,
                                        !.synced = IF doSync THEN Len(newRecs) ELSE @]]

DropHandle ==
    /\ driverPC' = "handle_dropped"
    /\ drv' = [drv EXCEPT !.gen = 0]

ApplyRename(g) ==
    dest' = [committed |-> TRUE, gen |-> g, renameCount |-> dest.renameCount + 1]

ClearPrune(targetPC) ==
    /\ driverPC' = targetPC
    /\ drv' = [drv EXCEPT !.prunePending = {}, !.postPrunePC = "none"]

AdvancePrune(g) ==
    LET rem == drv.prunePending \ {g} IN
    IF rem = {} THEN ClearPrune(drv.postPrunePC)
    ELSE /\ drv' = [drv EXCEPT !.prunePending = rem]
         /\ UNCHANGED driverPC

Init ==
    /\ stage    = [g \in Gens |-> [chunks |-> 0, cleaned |-> FALSE]]
    /\ wal      = [g \in Gens |-> [recs |-> <<>>, synced |-> 0,
                                   corrupt |-> "none", corruptAt |-> 0, pruned |-> FALSE]]
    /\ dest     = [committed |-> FALSE, gen |-> 0, renameCount |-> 0]
    /\ driverPC = "idle"
    /\ drv      = [gen |-> 0, resumePC |-> "idle", prunePending |-> {}, postPrunePC |-> "none"]
    /\ budget   = [crashes |-> MaxCrashes, corruptions |-> MaxCorruptions,
                   stale |-> MaxStaleFaults, wal |-> MaxWALFaults]

\* ---------------------------------------------------------------------------
\* Normal Transfer Execution (Start -> Stream -> Verify -> Commit -> Done)
\* ---------------------------------------------------------------------------

StartGen1 ==
    /\ driverPC = "idle" /\ drv.gen = 0
    /\ driverPC' = "write_init" /\ drv' = [drv EXCEPT !.gen = 1]
    /\ UNCHANGED <<diskVars, budget>>

\* Persist WriteJournal(Init) via CreateExclusive (stream_transfer.go, journal_store.go appendLocked).
\* Rejects with ErrRevisionConflict (DropHandle) if a peer generation already committed, became
\* uncertain, or suffered unsafe corruption before Seq==1 ran.
WriteInitWAL ==
    /\ driverPC = "write_init" /\ drv.gen \in Gens
    /\ IF WALPeersSafeForBarrier(drv.gen) THEN
           /\ AppendWAL(drv.gen, "Init", FALSE)
           /\ driverPC' = "streaming"
           /\ UNCHANGED drv
       ELSE
           /\ DropHandle
           /\ UNCHANGED wal
    /\ UNCHANGED <<stage, dest, budget>>

\* Step A of chunk apply (xfrstream/ops.go): write chunk to stage BEFORE WAL append.
WriteChunkToStage ==
    /\ driverPC = "streaming" /\ drv.gen \in Gens
    /\ LET walChunks == CountRecKind(wal[drv.gen].recs, "Chunk") IN
       /\ walChunks < TotalChunks
       /\ stage' = [stage EXCEPT ![drv.gen].chunks = walChunks + 1]
       /\ driverPC' = "chunk_wal"
    /\ UNCHANGED <<wal, dest, drv, budget>>

\* Step B of chunk apply (xfrstream/ops.go): PersistJournalEffects(Chunk) succeeds.
WriteChunkToWAL ==
    /\ driverPC = "chunk_wal" /\ drv.gen \in Gens
    /\ AppendWAL(drv.gen, "Chunk", FALSE)
    /\ driverPC' = IF CountRecKind(wal[drv.gen].recs, "Chunk") + 1 = TotalChunks
                   THEN "verifying" ELSE "streaming"
    /\ UNCHANGED metaVars

\* Abort while streaming (AbortSession) or verify mismatch/abort at Verifying -> fsynced Aborted.
PreCommitAbort ==
    /\ drv.gen \in Gens
    /\ \/ driverPC = "streaming"
       \/ (driverPC = "verifying" /\ stage[drv.gen].chunks = TotalChunks)
    /\ AppendWAL(drv.gen, "Aborted", TRUE)
    /\ driverPC' = "cleanup_aborted_stage"
    /\ UNCHANGED metaVars

\* Verifying -> VerifyResult(ok=true): PersistJournalEffects(Verified) succeeds.
VerifyAndWriteWAL ==
    /\ driverPC = "verifying" /\ drv.gen \in Gens /\ stage[drv.gen].chunks = TotalChunks
    /\ Len(wal[drv.gen].recs) + 2 <= MaxWALRecs
    /\ AppendWAL(drv.gen, "Verified", FALSE)
    /\ driverPC' = "commit_start_wal"
    /\ UNCHANGED metaVars

\* Pre-commit WAL I/O failure across Init (CreateExclusive unlinks 0-byte orphan), Chunk, Verified,
\* and CommitStarted (WriteAndSyncCloseWithRollback rolls back): marks superseded and drops handle.
PreCommitWALFail ==
    /\ drv.gen \in Gens /\ budget.wal > 0
    /\ \/ (driverPC = "write_init" /\ WALPeersSafeForBarrier(drv.gen))
       \/ driverPC = "chunk_wal"
       \/ (driverPC = "verifying" /\ stage[drv.gen].chunks = TotalChunks)
       \/ (driverPC = "commit_start_wal" /\ WALCanAppendCommitStarted(drv.gen))
    /\ DropHandle
    /\ budget' = [budget EXCEPT !.wal = @ - 1]
    /\ UNCHANGED diskVars

\* DriveCommit Step 1a: verifyCommitBarrierLocked succeeds -> fsync CommitStarted BEFORE RenameAtomic.
WriteCommitStartedWAL ==
    /\ driverPC = "commit_start_wal" /\ drv.gen \in Gens
    /\ WALCanAppendCommitStarted(drv.gen)
    /\ AppendWAL(drv.gen, "CommitStarted", TRUE)
    /\ driverPC' = "atomic_rename"
    /\ UNCHANGED metaVars

\* DriveCommit Step 1b: verifyCommitBarrierLocked -> ErrRevisionConflict before RenameAtomic.
WriteCommitStartedWALConflict ==
    /\ driverPC = "commit_start_wal" /\ drv.gen \in Gens
    /\ ~WALCanAppendCommitStarted(drv.gen)
    /\ DropHandle
    /\ UNCHANGED <<diskVars, budget>>

\* DriveCommit Step 2: RenameAtomic succeeds, returns NotApplied, or returns OutcomeUnknown
\* (actually applied or not — transitions to UncertainCommit with zero staging cleanup).
RenameAtomic(outcome) ==
    /\ driverPC = "atomic_rename" /\ drv.gen \in Gens
    /\ IF outcome \in {"succeed", "unknown_applied"} THEN ApplyRename(drv.gen)
       ELSE UNCHANGED dest
    /\ driverPC' = CASE outcome = "succeed"     -> "commit_done_wal"
                     [] outcome = "not_applied" -> "abort_after_commit_wal"
                     [] OTHER                   -> "done_uncertain"
    /\ UNCHANGED <<stage, wal, drv, budget>>

\* DriveCommit Step 3: Append(Committed) succeeds or fails (DurabilityAppliedNotDurable -> no cleanup).
WriteCommittedWAL(ok) ==
    /\ driverPC = "commit_done_wal" /\ drv.gen \in Gens
    /\ IF ok THEN
           /\ AppendWAL(drv.gen, "Committed", FALSE)
           /\ driverPC' = "done_committed"
       ELSE
           /\ driverPC' = "done_uncertain_wal_commit"
           /\ UNCHANGED wal
    /\ UNCHANGED metaVars

\* DriveCommit Step 2b: after NotApplied, fsync Aborted or fail (DurabilityOutcomeUnknown -> no cleanup).
WriteAbortedAfterNotApplied(ok) ==
    /\ driverPC = "abort_after_commit_wal" /\ drv.gen \in Gens
    /\ IF ok THEN
           /\ AppendWAL(drv.gen, "Aborted", TRUE)
           /\ driverPC' = "cleanup_aborted_stage"
       ELSE
           /\ driverPC' = "done_uncertain_wal_abort"
           /\ UNCHANGED wal
    /\ UNCHANGED metaVars

\* Best-effort CleanupStaging after durable Aborted WAL record (models both removal success & failure).
CleanupAbortedStage(succeeded) ==
    /\ driverPC = "cleanup_aborted_stage" /\ drv.gen \in Gens
    /\ stage' = IF succeeded THEN [stage EXCEPT ![drv.gen] = [chunks |-> 0, cleaned |-> TRUE]]
                ELSE stage
    /\ driverPC' = "done_aborted"
    /\ UNCHANGED <<wal, dest, drv, budget>>

\* ---------------------------------------------------------------------------
\* Live Same-Process ResumeTransfer(StartNextGen=TRUE) Serialization (recovery.go)
\* ---------------------------------------------------------------------------

LiveResumeStart ==
    /\ drv.resumePC = "idle" /\ drv.gen \in Gens /\ drv.gen < MaxGen
    /\ driverPC \in ActiveLivePCs
    /\ drv' = [drv EXCEPT !.resumePC = "pre_fence"]
    /\ UNCHANGED <<diskVars, driverPC, budget>>

LiveResumeFence ==
    /\ drv.resumePC = "pre_fence" /\ driverPC /= "chunk_wal"
    /\ IF driverPC \in {"streaming", "verifying"} THEN
           /\ driverPC' = "fenced"
           /\ drv' = [drv EXCEPT !.gen = 0, !.resumePC = "post_fence"]
       ELSE IF driverPC \in (TerminalPCs \cup {"handle_dropped"}) THEN
           /\ drv' = [drv EXCEPT !.resumePC = "post_fence"]
           /\ UNCHANGED driverPC
       ELSE \* In-flight commit/abort rejects StartNextGen under lock
           /\ drv' = [drv EXCEPT !.resumePC = "idle"]
           /\ UNCHANGED driverPC
    /\ UNCHANGED <<diskVars, budget>>

LiveResumeReloadWAL ==
    /\ drv.resumePC = "post_fence" /\ UnprunedGens /= {}
    /\ LET hi == MaxOf(UnprunedGens)
           lowers == UnprunedGens \ {hi}
           hiKind == GenRecoveredKind(hi)
       IN
       IF AnyGenUncertain THEN
           /\ driverPC' = IF driverPC \in {"fenced", "handle_dropped"} THEN "done_uncertain" ELSE driverPC
           /\ drv' = [drv EXCEPT !.gen = hi, !.resumePC = "idle"]
       ELSE IF IsUnsafeSnapshot(hi, lowers) THEN
           /\ driverPC' = "done_corrupt_reject"
           /\ drv' = [drv EXCEPT !.gen = hi, !.resumePC = "idle"]
       ELSE IF hiKind \in {"committed", "aborted"} THEN
           /\ drv' = [drv EXCEPT !.resumePC = "idle"]
           /\ UNCHANGED driverPC
       ELSE
           /\ driverPC' = "write_init"
           /\ drv' = [drv EXCEPT !.gen = hi + 1, !.resumePC = "idle"]
    /\ UNCHANGED <<diskVars, budget>>

\* ---------------------------------------------------------------------------
\* Fault Injection: Process Crash, Unbounded-Offset Bit-Rot, Tail-Drop & Stale Peers
\* ---------------------------------------------------------------------------

ProcessCrash ==
    /\ budget.crashes > 0
    /\ \/ driverPC \in ({"write_init", "pruning", "fenced",
                         "done_uncertain_wal_commit", "done_uncertain_wal_abort"} \cup ActiveLivePCs)
       \/ (driverPC = "handle_dropped" /\ drv.resumePC /= "idle")
       \/ (driverPC \in {"done_committed", "done_aborted"} /\ Cardinality(UnprunedGens) > 1)
    /\ driverPC' = "crashed"
    /\ drv' = [gen |-> 0, resumePC |-> "idle", prunePending |-> {}, postPrunePC |-> "none"]
    /\ budget' = [budget EXCEPT !.crashes = @ - 1]
    /\ UNCHANGED diskVars

\* Disk corruption / bit-rot WITHOUT fsync immunity:
\* - "tail": intact prefix 1..pos for ANY pos \in 0..Len(recs) (including pos < synced).
\* - "mid":  single-line bit-rot on Init, Chunk, Verified, CommitStarted, or Committed in a WAL
\*           containing CommitStarted (explicitly including the CommitStarted line itself).
InjectWALCorruption(g, kind, pos) ==
    LET recs == wal[g].recs IN
    /\ budget.corruptions > 0 /\ g \in UnprunedGens /\ wal[g].corrupt = "none"
    /\ IF kind = "tail" THEN
           /\ (driverPC \in {"crashed", "fenced", "pruning"}
               \/ (g /= drv.gen /\ driverPC = "commit_start_wal"))
           /\ pos \in 0..Len(recs)
       ELSE \* kind = "mid"
           /\ driverPC \in {"crashed", "fenced"}
           /\ HasRecKind(recs, "CommitStarted")
           /\ pos \in ({1, 2} \cup {i \in 1..Len(recs) : recs[i] \in {"Verified", "CommitStarted", "Committed"}})
    /\ wal' = [wal EXCEPT ![g] = [@ EXCEPT !.corrupt = kind, !.corruptAt = pos]]
    /\ budget' = [budget EXCEPT !.corruptions = @ - 1]
    /\ UNCHANGED <<stage, dest, drvVars>>

\* Clean unsynced WAL tail drop on crash (power loss dropping records > wal[g].synced).
DropUnsyncedWALTail(g) ==
    LET minKeep == IF wal[g].synced > 0 THEN wal[g].synced ELSE 1 IN
    /\ budget.corruptions > 0 /\ driverPC = "crashed"
    /\ g \in UnprunedGens /\ wal[g].corrupt = "none" /\ minKeep < Len(wal[g].recs)
    /\ wal' = [wal EXCEPT ![g].recs = SubSeq(@, 1, minKeep)]
    /\ budget' = [budget EXCEPT !.corruptions = @ - 1]
    /\ UNCHANGED <<stage, dest, drvVars>>

\* Cross-process stale lower-gen peer actions (NO circular magic guards):
\* Enabled during recovery/pruning AND active higher-gen execution; all CommitStarted attempts
\* pass through Go's real WALCanAppendCommitStarted exclusive-lock barrier.
StaleLowerGenEligible(lo) ==
    /\ budget.stale > 0 /\ UnprunedGens /= {}
    /\ LET activeMax == IF drv.gen \in Gens THEN MaxOf(UnprunedGens \cup {drv.gen})
                        ELSE MaxOf(UnprunedGens)
       IN lo \in (UnprunedGens \ {activeMax})
    /\ ~IsCorrupt(lo) /\ GenRecoveredKind(lo) = "verifying"
    /\ stage[lo].chunks = TotalChunks /\ ~stage[lo].cleaned

StaleLowerGenAdvance(lo, kind) ==
    LET baseLen == Len(wal[lo].recs)
        needLen == IF kind \in {"uncertain", "uncertain_applied"} THEN 2 ELSE 3
        suffix  == CASE kind \in {"uncertain", "uncertain_applied"} -> <<"Verified", "CommitStarted">>
                     [] kind = "commit"                             -> <<"Verified", "CommitStarted", "Committed">>
                     [] OTHER                                       -> <<"Verified", "CommitStarted", "Aborted">>
        newRecs == wal[lo].recs \o suffix
        syncAt  == IF kind = "not_applied_abort" THEN baseLen + 3 ELSE baseLen + 2
    IN
    /\ StaleLowerGenEligible(lo)
    /\ driverPC \in StaleRacePCs
    /\ (kind = "not_applied_abort" => driverPC /= "chunk_wal")
    /\ WALCanAppendCommitStarted(lo) /\ baseLen + needLen <= MaxWALRecs
    /\ wal' = [wal EXCEPT ![lo] = [@ EXCEPT !.recs = newRecs, !.synced = syncAt]]
    /\ IF kind \in {"commit", "uncertain_applied"} THEN ApplyRename(lo) ELSE UNCHANGED dest
    /\ budget' = [budget EXCEPT !.stale = @ - 1]
    /\ UNCHANGED <<stage, drvVars>>

\* Stale lower-gen peer rejected either by verifyCommitBarrierLocked (after higher gen entered
\* CommitStarted or unsafe corruption) or by AppendLineExisting post-prune (no O_CREAT -> never recreated).
StaleLowerGenBlocked(lo) ==
    /\ \/ /\ StaleLowerGenEligible(lo)
          /\ driverPC \notin {"done_uncertain", "done_uncertain_wal_commit",
                              "done_uncertain_wal_abort", "done_corrupt_reject"}
          /\ ~WALCanAppendCommitStarted(lo)
       \/ /\ budget.stale > 0 /\ driverPC \notin TerminalPCs /\ wal[lo].pruned
    /\ budget' = [budget EXCEPT !.stale = @ - 1]
    /\ UNCHANGED <<diskVars, drvVars>>

\* ---------------------------------------------------------------------------
\* Multi-Generation Crash Recovery & Non-Atomic Conditional Pruning
\* ---------------------------------------------------------------------------

RecoverEmpty ==
    /\ driverPC \in {"crashed", "handle_dropped"} /\ drv.resumePC = "idle" /\ UnprunedGens = {}
    /\ driverPC' = "write_init" /\ drv' = [drv EXCEPT !.gen = 1]
    /\ UNCHANGED <<diskVars, budget>>

RecoverMultiGen(startNextGen, pruneSuperseded) ==
    /\ driverPC \in {"crashed", "handle_dropped"} /\ drv.resumePC = "idle" /\ UnprunedGens /= {}
    /\ LET hi       == MaxOf(UnprunedGens)
           lowers   == UnprunedGens \ {hi}
           hiKind   == GenRecoveredKind(hi)
           unsafe   == IsUnsafeSnapshot(hi, lowers)
           prunable == PrunableLowers(lowers)
           healthy  == ~AnyGenUncertain /\ ~unsafe
       IN
       /\ startNextGen \in IF healthy /\ hiKind \in {"streaming", "verifying"} /\ hi < MaxGen
                           THEN BOOLEAN ELSE {FALSE}
       \* prepareResumeTarget always passes pruneSuperseded = false when starting a next gen.
       /\ pruneSuperseded \in IF healthy /\ prunable /= {} /\ ~startNextGen THEN BOOLEAN ELSE {FALSE}
       /\ IF AnyGenUncertain \/ unsafe THEN
              /\ driverPC' = IF AnyGenUncertain THEN "done_uncertain" ELSE "done_corrupt_reject"
              /\ drv' = [drv EXCEPT !.gen = hi]
          ELSE
              LET targetPC ==
                      IF hiKind = "committed" THEN "done_committed"
                      ELSE IF hiKind = "aborted" THEN "cleanup_aborted_stage"
                      ELSE IF startNextGen THEN "write_init"
                      ELSE IF hiKind = "verifying" THEN "verifying"
                      ELSE "streaming"
                  targetGen == IF startNextGen THEN hi + 1 ELSE hi
              IN
              /\ driverPC' = IF pruneSuperseded THEN "pruning" ELSE targetPC
              /\ drv' = [drv EXCEPT !.gen = targetGen,
                                    !.prunePending = IF pruneSuperseded THEN prunable ELSE {},
                                    !.postPrunePC = IF pruneSuperseded THEN targetPC ELSE "none"]
    /\ UNCHANGED <<diskVars, budget>>

\* Non-atomic per-generation prune step (PruneSupersededGeneration & pruneSupersededList):
\* ModelBlindPrune = FALSE re-verifies all unpruned gens under the exclusive sidecar lock
\* (fail-closed on uncertainty/corruption/split-brain; skips g if CommitMarker present).
\* ModelBlindPrune = TRUE blindly unlinks g without re-checking (historical TOCTOU hazard).
PruneOneLowerGen(g) ==
    /\ driverPC = "pruning" /\ g \in drv.prunePending
    /\ LET hi == MaxOf(UnprunedGens)
           lowers == UnprunedGens \ {hi}
           unsafe == IsUnsafeSnapshot(hi, lowers)
       IN
       IF ~ModelBlindPrune /\ (AnyGenUncertain \/ unsafe) THEN
           /\ ClearPrune(IF AnyGenUncertain THEN "done_uncertain" ELSE "done_corrupt_reject")
           /\ UNCHANGED wal
       ELSE IF ~ModelBlindPrune /\ HasCommitMarker(wal[g].recs) THEN
           \* isTarget && isWALCommitMarker skips g (e.g. raced CommitStarted->Aborted) without unlinking
           /\ AdvancePrune(g)
           /\ UNCHANGED wal
       ELSE
           /\ wal' = [wal EXCEPT ![g].pruned = TRUE]
           /\ AdvancePrune(g)
    /\ UNCHANGED <<stage, dest, budget>>

Quiescent ==
    /\ driverPC \in TerminalPCs /\ drv.resumePC = "idle"
    /\ UNCHANGED vars

Next ==
    \/ StartGen1
    \/ WriteInitWAL
    \/ WriteChunkToStage
    \/ WriteChunkToWAL
    \/ PreCommitAbort
    \/ VerifyAndWriteWAL
    \/ PreCommitWALFail
    \/ WriteCommitStartedWAL
    \/ WriteCommitStartedWALConflict
    \/ \E o \in RenameOutcomes : RenameAtomic(o)
    \/ \E ok \in BOOLEAN : WriteCommittedWAL(ok)
    \/ \E ok \in BOOLEAN : WriteAbortedAfterNotApplied(ok)
    \/ \E ok \in BOOLEAN : CleanupAbortedStage(ok)
    \/ LiveResumeStart
    \/ LiveResumeFence
    \/ LiveResumeReloadWAL
    \/ ProcessCrash
    \/ \E g \in UnprunedGens : \E kind \in {"tail", "mid"} :
           \E pos \in 0..Len(wal[g].recs) : InjectWALCorruption(g, kind, pos)
    \/ \E g \in UnprunedGens : DropUnsyncedWALTail(g)
    \/ \E lo \in UnprunedGens : \E kind \in StaleKinds : StaleLowerGenAdvance(lo, kind)
    \/ \E lo \in Gens : StaleLowerGenBlocked(lo)
    \/ RecoverEmpty
    \/ \E nxt \in BOOLEAN : \E pr \in BOOLEAN : RecoverMultiGen(nxt, pr)
    \/ \E g \in Gens : PruneOneLowerGen(g)
    \/ Quiescent

\* Bounded-fault progress fairness: once finite fault budgets quiesce, normal execution,
\* commit-barrier conflict fencing, live-resume fencing/reload, recovery, and pruning progress.
Fairness ==
    /\ WF_vars(StartGen1)
    /\ WF_vars(WriteInitWAL)
    /\ WF_vars(WriteChunkToStage)
    /\ WF_vars(WriteChunkToWAL)
    /\ WF_vars(VerifyAndWriteWAL)
    /\ WF_vars(WriteCommitStartedWAL)
    /\ WF_vars(WriteCommitStartedWALConflict)
    /\ WF_vars(RenameAtomic("succeed"))
    /\ WF_vars(WriteCommittedWAL(TRUE))
    /\ WF_vars(WriteAbortedAfterNotApplied(TRUE))
    /\ WF_vars(CleanupAbortedStage(TRUE))
    /\ WF_vars(LiveResumeFence)
    /\ WF_vars(LiveResumeReloadWAL)
    /\ WF_vars(RecoverEmpty)
    /\ WF_vars(RecoverMultiGen(FALSE, FALSE))
    /\ \A g \in Gens : WF_vars(PruneOneLowerGen(g))

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---------------------------------------------------------------------------
\* Complete TypeOK & Safety Invariants (ZERO ghost bug flags!)
\* ---------------------------------------------------------------------------

TypeOK ==
    /\ stage \in [Gens -> StageRecs]
    /\ wal \in [Gens -> WALRecs]
    /\ \A g \in Gens : Len(wal[g].recs) <= MaxWALRecs /\ wal[g].synced <= Len(wal[g].recs)
    /\ dest \in DestRecs
    /\ driverPC \in DriverPCs
    /\ drv \in DrvRecs
    /\ budget \in BudgetRecs

\* 1. Write-Ahead Commit Barrier: RenameAtomic NEVER commits before CommitStarted is fsynced.
CommitStartedPrecedesRename ==
    dest.committed =>
        dest.gen \in Gens /\ HasRecKind(SyncedPrefix(dest.gen), "CommitStarted")

\* 2. At most one generation EVER commits to dest (zero double-commit).
AtMostOneCommit == dest.renameCount <= 1

\* 3. Zero silent overwrite / resume / prune-evasion after dest.committed became TRUE.
NoSilentOverwriteAfterCommit ==
    dest.committed =>
        /\ dest.gen \in UnprunedGens
        /\ (driverPC = "atomic_rename") => (drv.gen = dest.gen)
        /\ driverPC /= "abort_after_commit_wal"
        /\ (driverPC \in PreCommitOrAbortPCs) => (drv.gen /= dest.gen)
        /\ (driverPC = "pruning" /\ drv.postPrunePC \notin {"done_committed", "none"}) =>
               (\E g \in drv.prunePending : g = dest.gen /\ ~wal[g].pruned)

\* 4. Uncertain Commit Dominance (Iron Rule 2).
UncertainCommitDominates ==
    AnyGenUncertain =>
        /\ driverPC \notin {"done_committed", "done_corrupt_reject"}
        /\ (driverPC = "atomic_rename") =>
               (drv.gen \in UnprunedGens /\ GenRecoveredKind(drv.gen) = "uncertain")
        /\ (driverPC \in PreCommitOrAbortPCs) =>
               (\E g \in UnprunedGens : g /= drv.gen /\ GenRecoveredKind(g) = "uncertain")
        /\ (driverPC = "pruning") => (drv.prunePending /= {})

\* 5. Staging is NEVER cleaned up while commit outcome is uncertain or applied.
NoCleanupWhileUncertain ==
    \A g \in Gens :
        /\ stage[g].cleaned => (HasRecKind(SyncedPrefix(g), "Aborted") /\ dest.gen /= g)
        /\ (g \in UnprunedGens /\ GenRecoveredKind(g) = "uncertain"
            /\ ~HasRecKind(SyncedPrefix(g), "Aborted")) =>
               (~stage[g].cleaned /\ stage[g].chunks = TotalChunks)

\* 6. No Generation Rollback (Iron Rules 1 & 3).
NoGenerationRollback ==
    /\ (UnprunedGens /= {} /\ driverPC \notin {"idle", "crashed", "fenced", "handle_dropped"}) =>
           drv.gen >= MaxOf(UnprunedGens)
    /\ (UnprunedGens /= {} /\ IsCorrupt(MaxOf(UnprunedGens))) =>
           /\ driverPC \notin ({"write_init", "done_aborted", "done_committed"} \cup ActiveLivePCs)
           /\ (driverPC = "pruning") => (drv.prunePending /= {})

\* 7. Done-Committed & WAL-Failure Durability Soundness.
DoneCommittedMeansDurableDest ==
    /\ (driverPC \in {"done_committed", "done_uncertain_wal_commit"}) =>
           (dest.committed = TRUE /\ dest.gen \in Gens /\ dest.gen = drv.gen)
    /\ (driverPC = "done_uncertain_wal_abort") => ~dest.committed

\* 8. Conditional Prune Safety: a gen with CommitStarted/Committed is NEVER pruned.
NoPrunedCommitEvidence ==
    \A g \in Gens : HasCommitMarker(wal[g].recs) => ~wal[g].pruned

\* ---------------------------------------------------------------------------
\* Action-Monotonicity & Temporal / Liveness Properties
\* ---------------------------------------------------------------------------

DestCommittedIsMonotonic ==
    [][dest.committed => (dest'.committed /\ dest'.gen = dest.gen)]_vars

WalPrunedIsMonotonic ==
    [][\A g \in Gens : wal[g].pruned => wal'[g].pruned]_vars

PostCrashEventuallyTerminates ==
    (driverPC \in {"crashed", "handle_dropped"}) ~> (driverPC \in TerminalPCs)

LiveResumeEventuallyResolves ==
    (drv.resumePC /= "idle") ~> (drv.resumePC = "idle")

TransferEventuallyTerminates ==
    <>(driverPC \in TerminalPCs)

=============================================================================
