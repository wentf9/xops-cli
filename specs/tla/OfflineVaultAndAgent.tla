----------------------- MODULE OfflineVaultAndAgent -----------------------
(*
 * Formal TLA+ specification of XOps v2's Multi-Process Offline AEAD Vault
 * (Shared/Exclusive Locking on vault.meta.json.lock, Monotonic Session Epoch
 * Fencing, Explicit items_dir Slots, Older/Same/Higher-Gen, True ABA &
 * Same-DEK Restore, Distinct Passphrase vs KeyFile Rewrap with Multi-Rewrap
 * Keyfile Rollback Safety, 2-Step Disk-Verification Rollback for Reencrypt /
 * Rewrap / Restore including EIO Fail-Safe Retention, Legacy & Modern
 * (gen, dek_key_id, items_dir, wrap_fp) Fencing + Credential Revocation,
 * Synchronized Vault.Lock Exclusive Eviction, autoUnlockFromSessionCache
 * Shared-Lock Re-Verification) and Cross-Process Vault Agent DEK Cache
 * (Async Socket-Buffered opStore vs Monotonic minEpoch Eviction Barrier,
 * Separate Empty Spawn & Post-Respawn StartupGrace, Shutdown-Window &
 * Auto-Exit Protocol, Genuine Multi-Step Bounded Retry Counters under WF).
 *
 * Source mapping:
 *   - internal/host/vault/offline/format.go                (activeItemsDir, wrapFingerprint,
 *                                                           matchesMetaIdentity, sessionCacheDEKKeyID(epoch),
 *                                                           itemsDirNameForGenSlot)
 *   - internal/host/vault/offline/storage.go               (readSessionEpochLocked / bumpSessionEpochLocked
 *                                                           in vault.meta.json.lock, verifyDiskGenerationLocked
 *                                                           4-tuple fencing, verifyDiskMetaAndEpochUnchangedThen,
 *                                                           verifyAndCachePassphraseUnlock, withCheckedMetaShared)
 *   - internal/host/vault/offline/vault.go                 (Unlock two-phase KDF + kdfArgon2id gate +
 *                                                           (meta, epoch) re-check under LockShared,
 *                                                           Lock exclusive epoch bump + Agent eviction)
 *   - internal/host/vault/offline/keyfile.go               (unlockKeyFile kdfHKDFSHA256 gate + (meta, epoch) re-check)
 *   - internal/host/vault/offline/session_cache.go         (sessionCacheKey(meta, epoch), autoUnlockFromSessionCache
 *                                                           re-verification under LockShared, evictSessionCacheEpoch)
 *   - internal/host/vault/offline/maintenance_reencrypt.go (Reencrypt stage -> epoch bump -> commit / 2-step
 *                                                           rollbackReencryptTargetIfUncommitted -> evict under LockExclusive)
 *   - internal/host/vault/offline/maintenance_rewrap.go    (rewrapToPassphraseLocked vs rewrapToKeyFileLocked,
 *                                                           CreateExclusive keyfile + epoch bump + 2-step
 *                                                           removeKeyFileIfMetaUncommitted -> evict under LockExclusive)
 *   - internal/host/vault/offline/maintenance_backup.go    (Restore chooseSnapshotTargetDir, canUseDefaultSnapshotDir,
 *                                                           epoch bump + 2-step rollbackStagedTargetIfUncommitted,
 *                                                           cleanInactiveItemDirsBestEffort -> evict under LockExclusive)
 *   - internal/host/vault/offline/maintenance_prune.go     (Prune inactive dirs under LockExclusive preserving activeDir)
 *   - internal/host/vault/agent/server.go                  (handleStore/Fetch/Status/Evict, monotonic minEpochs barrier
 *                                                           rejecting stale delayed opStore frames with statusStale,
 *                                                           SweepExpired, StartupGrace, shouldNotifyEmptyLocked, tryNotifyEmpty)
 *   - internal/host/vault/agent/client.go                  (dialEnsureStarted empty spawn separate from opStore,
 *                                                           Store bounded backoff retry & statusStale fail-fast,
 *                                                           Fetch/Status fail-closed & EvictAtEpoch closing-window retry/error)
 *
 * 4-tuple fencing dimensions (honest roles — no exaggerated redundancy claims):
 *   - items_dir:  protects against accessing an inactive/deleted directory after a Same-DEK / Same-FP
 *                 Clone Restore where (gen, DEK, dekKeyID, wrapFP, KF) are all identical.
 *   - wrapFP:     hashes (kdf, salt, wrapNonce, wrappedDEK); enforces KEK/credential revocation across
 *                 passphrase & keyfile Rewrap (where gen, DEK, dekKeyID, items_dir are unchanged) and
 *                 distinguishes different DEKs/wraps even on legacy dek_key_id == "" vaults across ABA Restore.
 *   - gen:        binds generation AAD (itemAAD(gen, ref)) and provides defense-in-depth with items_dir.
 *   - dekKeyID:   explicit rotation/lineage identity fence (distinguishes legacy "" vs modern "dek-..."
 *                 metadata lineage even when (gen, dir, wrapFP) match); note that wrapFP hashes wrappedDEK,
 *                 so identical wrapFP already implies identical plaintext DEK.
 *
 * Configurable hazard switch (historical pre-fix regression counterexample proof):
 *   - ModelRestoreSwapBeforeMeta:
 *       FALSE -> current hardened Go implementation: Restore selects a non-colliding
 *                items_dir slot (canonical DefaultDir when absent & inactive, else free
 *                SlotDir items-gen-<gen>-<16hex>) and commits atomically via vault.meta.json
 *                Rename; failed writeAtomicBytes enters a 2-step disk-verification rollback
 *                with EIO fail-safe retention.
 *       TRUE  -> historical pre-fix hazard where Restore overwrote the active canonical dir
 *                in-place BEFORE replacing vault.meta.json, violating DiskMetaMatchesActiveDirDEK
 *                on SIGKILL or meta write error.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    VaultProcs,                  \* Concurrent CLI processes accessing the vault (e.g., {p1, p2})
    MaxGen,                      \* Max vault generation (e.g., 1 -> Gens = {0, 1}; 2 -> {0, 1, 2})
    MaxMaintOps,                 \* Shared exclusive mutation/lock budget per trace (>= 2)
    MaxStoreRetries,             \* Bounded Client.Store retry attempts before exhaustion (>= 2)
    MaxEvictRetries,             \* Bounded Client.Evict closing-window retry attempts before failure (>= 1)
    MaxNotifyCallers,            \* Max concurrent in-flight tryNotifyEmpty callers (>= 2)
    ModelRestoreSwapBeforeMeta,  \* FALSE = hardened Go; TRUE = historical in-place swap hazard
    ModelSkipFetchPhase2Verify   \* FALSE = hardened Go; TRUE = hazard skipping autoUnlock Phase 2 re-verify

ASSUME VaultProcs /= {}
ASSUME MaxGen \in Nat /\ MaxGen >= 1
ASSUME MaxMaintOps \in Nat /\ MaxMaintOps >= 2
ASSUME MaxStoreRetries \in Nat /\ MaxStoreRetries >= 2
ASSUME MaxEvictRetries \in Nat /\ MaxEvictRetries >= 1
ASSUME MaxNotifyCallers \in Nat /\ MaxNotifyCallers >= 2
ASSUME ModelRestoreSwapBeforeMeta \in BOOLEAN
ASSUME ModelSkipFetchPhase2Verify \in BOOLEAN

MaxDEK   == MaxMaintOps + 1
MaxFP    == MaxMaintOps + 1
MaxEpoch == MaxMaintOps

Gens    == 0..MaxGen
DEKs    == 1..MaxDEK
FPs     == 1..MaxFP
Epochs  == 0..MaxEpoch
KFs     == {1, 2}                \* Two CreateExclusive keyfile slots on disk (supports 2+ Rewraps)
NoDEK   == 0
NoFP    == 0
NoKF    == 0
KeyIDs  == {0} \cup DEKs         \* 0 = legacy dek_key_id == ""; d \in DEKs = modern "dek-<d>"
SlotIds == {1, 2}                \* Two non-canonical items-gen-<g>-<16hex> slots per generation

DefaultDir(g) == <<g, 0>>        \* Canonical items/ (g=0) or items-gen-<g>/ (g>=1)
SlotDirs(g)   == {<<g, s>> : s \in SlotIds}
Dirs          == UNION {{DefaultDir(g)} \cup SlotDirs(g) : g \in Gens}

SharedPCs   == {"shared_op", "unlock_store_retry"}
MaintPCs    == {"reenc_staged", "reenc_rollback", "rewrap_pass_staged",
                "rewrap_kf_staged", "rewrap_kf_rollback",
                "restore_staged", "restore_rollback"}
EvictPCs    == {"evict_agent", "evict_agent_retry"}
ExclPCs     == MaintPCs \cup EvictPCs
ProcPCs     == {"idle", "agent_fetch_verify", "unlock_kdf"} \cup SharedPCs \cup ExclPCs
AgentStates == {"running", "closing", "stopped"}

RewrapModes   == {"pass", "kf"}
WriteErrKinds == {"reenc", "rewrap_pass", "rewrap_kf", "restore"}
RollbackKinds == {"reenc", "rewrap_kf", "restore"}
EvictNoEnts   == {"closing_ok", "retry_fail", "stopped"}
NotifyNoops   == {"refilled", "closing"}

\* MetaIdentity record domains (fp decoupled from dek; kf = NoKF for passphrase mode)
MetaIdentities      == [gen : Gens, dek : DEKs, keyID : KeyIDs, dir : Dirs, fp : FPs, kf : KFs \cup {NoKF}]
OptMetaIdentities   == [gen : Gens, dek : DEKs \cup {NoDEK}, keyID : KeyIDs, dir : Dirs, fp : FPs \cup {NoFP}, kf : KFs \cup {NoKF}]
CacheMetaIdentities == [gen : Gens, dek : DEKs \cup {NoDEK}, keyID : KeyIDs, dir : Dirs, fp : FPs \cup {NoFP}, kf : {NoKF}]
PendingEntries      == [meta : OptMetaIdentities, epoch : Epochs]
CacheEntries        == [present : BOOLEAN, meta : CacheMetaIdentities, epoch : Epochs]
DirEntries          == [dek : DEKs \cup {NoDEK}, gen : Gens]
BudgetRecs          == [nextDEK : 2..(MaxDEK + 1), nextFP : 2..(MaxFP + 1), ops : 0..MaxMaintOps]
AgentRecs           == [state : AgentStates, everStored : BOOLEAN, graceElapsed : BOOLEAN,
                        minEpoch : Epochs, notifyCount : 0..MaxNotifyCallers, evictSkipped : BOOLEAN]

EmptyMeta    == [gen |-> 0, dek |-> NoDEK, keyID |-> 0, dir |-> DefaultDir(0), fp |-> NoFP, kf |-> NoKF]
EmptyPending == [meta |-> EmptyMeta, epoch |-> 0]
EmptyCache   == [present |-> FALSE, meta |-> EmptyMeta, epoch |-> 0]
EmptyDir     == [dek |-> NoDEK, gen |-> 0]

VARIABLES
    \* Persistent on-disk vault lock (vault.meta.json.lock)
    metaLock,           \* "free" | "shared" | "exclusive"
    sharedHolders,      \* SUBSET VaultProcs: processes currently holding LockShared
    exclHolders,        \* SUBSET VaultProcs: processes currently holding LockExclusive

    \* Persistent on-disk metadata, items_dir slots, keyfiles, session epoch & allocators
    diskMeta,           \* MetaIdentities: active vault.meta.json
    diskKeyFiles,       \* SUBSET KFs: keyfiles currently present on disk
    diskDir,            \* [Dirs -> DirEntries]: DEK & generation AAD encrypting dir d (NoDEK = absent)
    diskSessionEpoch,   \* Epochs: monotonic session epoch persisted in vault.meta.json.lock
    budget,             \* BudgetRecs: fresh DEK/FP allocators & exclusive op budget counter

    \* Per-process in-memory vault session, in-flight KDF/Fetch/maintenance state & bounded retry counters
    procPC,             \* [VaultProcs -> ProcPCs]
    mem,                \* [VaultProcs -> OptMetaIdentities]: local unlocked session
    pending,            \* [VaultProcs -> PendingEntries]: staged/fetched metadata + snapshotted epoch
    storeRetryAttempts, \* [VaultProcs -> 0..MaxStoreRetries]: Client.Store closing-window retry count
    evictRetryAttempts, \* [VaultProcs -> 0..MaxEvictRetries]: Client.Evict closing-window retry count
    staleReadWriteBug,  \* BOOLEAN: non-circular ground-truth DEK / Gen / Dir / Rewrap-revocation check

    \* Cross-process Vault Agent DEK cache daemon & async kernel socket buffer
    agent,              \* AgentRecs: daemon lifecycle, StartupGrace, minEpoch barrier, notifyCount, evictSkipped
    agentEntry,         \* CacheEntries: cached passphrase DEK entry (present = (len(s.entries) == 1))
    inflightStore       \* CacheEntries: timed-out/canceled Client.Store frame buffered in Unix socket

lockVars       == <<metaLock, sharedHolders, exclHolders>>
diskVars       == <<diskMeta, diskKeyFiles, diskDir, diskSessionEpoch, budget>>
retryVars      == <<storeRetryAttempts, evictRetryAttempts>>
procTailVars   == <<storeRetryAttempts, evictRetryAttempts, staleReadWriteBug>>
procVars       == <<procPC, mem, pending, storeRetryAttempts, evictRetryAttempts, staleReadWriteBug>>
agentCacheVars == <<agentEntry, inflightStore>>
agentVars      == <<agent, agentEntry, inflightStore>>

\* Flat tuple inside `vars == << ... >>` so check.sh skips short-circuited `_vars` stutter tokens.
vars == <<
    metaLock, sharedHolders, exclHolders,
    diskMeta, diskKeyFiles, diskDir, diskSessionEpoch, budget,
    procPC, mem, pending, storeRetryAttempts, evictRetryAttempts, staleReadWriteBug,
    agent, agentEntry, inflightStore
>>

\* ---------------------------------------------------------------------------
\* Helper Operators
\* ---------------------------------------------------------------------------

Max2(a, b) == IF a >= b THEN a ELSE b

\* Lossless dead-allocator canonicalization once the maintenance/lock budget is exhausted:
\* Once ops = MaxMaintOps, no action reads nextDEK or nextFP again.
AdvanceBudget(useDEK, useFP) ==
    LET newOps == budget.ops + 1
        nd     == IF useDEK THEN budget.nextDEK + 1 ELSE budget.nextDEK
        nf     == IF useFP  THEN budget.nextFP + 1  ELSE budget.nextFP
    IN  [nextDEK |-> IF newOps = MaxMaintOps THEN MaxDEK + 1 ELSE nd,
         nextFP  |-> IF newOps = MaxMaintOps THEN MaxFP + 1  ELSE nf,
         ops     |-> newOps]

\* Lossless symmetry canonicalization for identical idle-locked processes
CanonicalProc    == CHOOSE p \in VaultProcs : TRUE
IsIdleLocked(p)  == procPC[p] = "idle" /\ mem[p].dek = NoDEK
CanStartIdle(p)  == (p = CanonicalProc) \/ ~IsIdleLocked(CanonicalProc)

CanStartMaint(p) ==
    /\ procPC[p] = "idle"
    /\ IsIdleLocked(p) => CanStartIdle(p)
    /\ metaLock = "free"
    /\ budget.ops < MaxMaintOps
    \* Finite pruning (disclosed in manifest.json / README.md): do not start a 2nd maintenance/lock
    \* op while an inflightStore frame from ops=0 is still buffered (keeps state space tractable).
    /\ (budget.ops = 0 \/ ~inflightStore.present)

AcquireExclBudget(p, useDEK, useFP) ==
    /\ metaLock' = "exclusive"
    /\ exclHolders' = {p}
    /\ budget' = AdvanceBudget(useDEK, useFP)

ReleaseShared(p) ==
    LET rem == sharedHolders \ {p} IN
    /\ sharedHolders' = rem
    /\ metaLock' = IF rem = {} THEN "free" ELSE "shared"

ReleaseExcl == metaLock' = "free" /\ exclHolders' = {}

ClearMem(p)         == mem' = [mem EXCEPT ![p] = EmptyMeta]
ClearPending(p)     == pending' = [pending EXCEPT ![p] = EmptyPending]
SetPending(p, m, e) == pending' = [pending EXCEPT ![p] = [meta |-> m, epoch |-> e]]
SetPendingMeta(p,m) == pending' = [pending EXCEPT ![p] = [@ EXCEPT !.meta = m]]
SetPC(p, pc)        == procPC' = [procPC EXCEPT ![p] = pc]
MarkEvictSkipped    == IF agentEntry.present \/ inflightStore.present THEN TRUE ELSE agent.evictSkipped

StageRestore(p, useDEK, useFP, m) ==
    /\ AcquireExclBudget(p, useDEK, useFP)
    /\ diskDir' = [diskDir EXCEPT ![m.dir] = [dek |-> m.dek, gen |-> m.gen]]
    /\ ClearMem(p) \* lockForRestore(snap.meta, false)
    /\ SetPendingMeta(p, m)
    /\ SetPC(p, "restore_staged")

\* Shared Commit of a verified pending passphrase unlock into running Agent & local mem
CommitPendingStoreToAgent(p) ==
    /\ agentEntry' = [present |-> TRUE, meta |-> pending[p].meta, epoch |-> pending[p].epoch]
    /\ agent' = [agent EXCEPT
                    !.everStored = TRUE,
                    !.graceElapsed = FALSE, \* Dead once everStored = TRUE (lossless canonicalization)
                    !.minEpoch = Max2(@, pending[p].epoch),
                    !.evictSkipped = IF inflightStore.present THEN @ ELSE FALSE]
    /\ mem' = [mem EXCEPT ![p] = pending[p].meta]
    /\ ClearPending(p)
    /\ procPC' = [procPC EXCEPT ![p] = "idle"]

\* maintenance_backup.go: canUseDefaultSnapshotDir & deterministic lowest-free-slot selector
CanUseDefaultDir(g) == diskDir[DefaultDir(g)].dek = NoDEK /\ diskMeta.dir /= DefaultDir(g)
FreeSlotDirs(g)     == {d \in SlotDirs(g) : diskDir[d].dek = NoDEK /\ d /= diskMeta.dir}
PickTargetDir(g)    ==
    IF CanUseDefaultDir(g) THEN DefaultDir(g)
    ELSE IF <<g, 1>> \in FreeSlotDirs(g) THEN <<g, 1>> ELSE <<g, 2>>

\* format.go: matchesMetaIdentity / storage.go: verifyDiskGenerationLocked — observable 4-tuple (NO DEK!)
FenceMatches(a, b) ==
    /\ a.gen   = b.gen
    /\ a.keyID = b.keyID
    /\ a.dir   = b.dir
    /\ a.fp    = b.fp

\* storage.go: verifyDiskMetaAndEpochUnchangedThen / session_cache.go: sessionCacheKey
PendingMatchesDisk(p)       == FenceMatches(pending[p].meta, diskMeta) /\ pending[p].epoch = diskSessionEpoch
AgentEntryMatchesDisk       == FenceMatches(agentEntry.meta, diskMeta) /\ agentEntry.epoch = diskSessionEpoch

\* agent/server.go: shouldNotifyEmptyLocked
ShouldNotifyEmpty == agent.state = "running" /\ ~agentEntry.present /\ (agent.everStored \/ agent.graceElapsed)

StagedPCOf(k) ==
    CASE k = "reenc"       -> "reenc_staged"
      [] k = "rewrap_pass" -> "rewrap_pass_staged"
      [] k = "rewrap_kf"   -> "rewrap_kf_staged"
      [] k = "restore"     -> "restore_staged"

RollbackPCOf(k) ==
    CASE k = "reenc"       -> "reenc_rollback"
      [] k = "rewrap_pass" -> "idle"
      [] k = "rewrap_kf"   -> "rewrap_kf_rollback"
      [] k = "restore"     -> "restore_rollback"

\* ---------------------------------------------------------------------------
\* Initial State (legacy gen-0 passphrase vault with dek_key_id == "" at items/)
\* ---------------------------------------------------------------------------

Init ==
    /\ metaLock = "free"
    /\ sharedHolders = {}
    /\ exclHolders = {}
    /\ diskMeta = [gen |-> 0, dek |-> 1, keyID |-> 0, dir |-> DefaultDir(0), fp |-> 1, kf |-> NoKF]
    /\ diskKeyFiles = {}
    /\ diskDir = [d \in Dirs |-> [dek |-> IF d = DefaultDir(0) THEN 1 ELSE NoDEK, gen |-> 0]]
    /\ diskSessionEpoch = 0
    /\ budget = [nextDEK |-> 2, nextFP |-> 2, ops |-> 0]
    /\ procPC = [p \in VaultProcs |-> "idle"]
    /\ mem = [p \in VaultProcs |-> EmptyMeta]
    /\ pending = [p \in VaultProcs |-> EmptyPending]
    /\ storeRetryAttempts = [p \in VaultProcs |-> 0]
    /\ evictRetryAttempts = [p \in VaultProcs |-> 0]
    /\ staleReadWriteBug = FALSE
    /\ agent = [state |-> "running", everStored |-> FALSE, graceElapsed |-> FALSE,
                minEpoch |-> 0, notifyCount |-> 0, evictSkipped |-> FALSE]
    /\ agentEntry = EmptyCache
    /\ inflightStore = EmptyCache

\* ---------------------------------------------------------------------------
\* Part 1: Cold Access (2-Phase Agent Fetch + Re-Verify, Passphrase Unlock with
\*         Real LockShared & Async Socket-Buffer Delay, KeyFile Unlock,
\*         Vault.Close vs Exclusive Vault.Lock, Shared-Lock Data Operations)
\* ---------------------------------------------------------------------------

\* autoUnlockFromSessionCache Phase 1 (session_cache.go):
\* Loads (meta, epoch) under LockShared, checks kdfArgon2id (kf = NoKF), fetches matching entry
\* from running Agent, then pauses BEFORE Phase 2 LockShared re-verification.
AgentFetchBegin(p) ==
    /\ IsIdleLocked(p)
    /\ CanStartIdle(p)
    /\ metaLock /= "exclusive"
    /\ diskMeta.kf = NoKF
    /\ agent.state = "running"
    /\ agentEntry.present
    /\ AgentEntryMatchesDisk
    /\ SetPending(p, agentEntry.meta, agentEntry.epoch)
    /\ procPC' = [procPC EXCEPT ![p] = "agent_fetch_verify"]
    /\ UNCHANGED <<lockVars, diskVars, mem, retryVars, staleReadWriteBug, agentVars>>

\* autoUnlockFromSessionCache Phase 2a (session_cache.go): re-verifies (meta, epoch) under LockShared.
AgentFetchCommit(p) ==
    /\ procPC[p] = "agent_fetch_verify"
    /\ metaLock /= "exclusive"
    /\ (ModelSkipFetchPhase2Verify \/ PendingMatchesDisk(p))
    /\ mem' = [mem EXCEPT ![p] = pending[p].meta]
    /\ ClearPending(p)
    /\ procPC' = [procPC EXCEPT ![p] = "idle"]
    /\ UNCHANGED <<lockVars, diskVars, retryVars, staleReadWriteBug, agentVars>>

\* Explicit Vault.Unlock(pass) Phase 1 (vault.go): reads (meta, epoch) under LockShared, then runs KDF unlocked.
ProcPassphraseUnlockBegin(p) ==
    /\ IsIdleLocked(p)
    /\ CanStartIdle(p)
    /\ metaLock /= "exclusive"
    /\ diskMeta.kf = NoKF
    /\ SetPending(p, diskMeta, diskSessionEpoch)
    /\ procPC' = [procPC EXCEPT ![p] = "unlock_kdf"]
    /\ UNCHANGED <<lockVars, diskVars, mem, retryVars, staleReadWriteBug, agentVars>>

\* Phase 2 abort under LockShared when concurrent Lock/Reencrypt/Rewrap/Restore mutated (meta, epoch)
\* (shared by autoUnlockFromSessionCache and Vault.Unlock).
ProcAbortStalePending(p) ==
    /\ procPC[p] \in {"agent_fetch_verify", "unlock_kdf"}
    /\ metaLock /= "exclusive"
    /\ ~PendingMatchesDisk(p)
    /\ ClearPending(p)
    /\ procPC' = [procPC EXCEPT ![p] = "idle"]
    /\ UNCHANGED <<lockVars, diskVars, mem, retryVars, staleReadWriteBug, agentVars>>

\* Client cancellation / KDF timeout / crash during slow KDF (including right after AgentSpawnEmpty).
ProcUnlockCancel(p) ==
    /\ procPC[p] = "unlock_kdf"
    /\ PendingMatchesDisk(p)
    /\ ClearPending(p)
    /\ procPC' = [procPC EXCEPT ![p] = "idle"]
    /\ UNCHANGED <<lockVars, diskVars, mem, retryVars, staleReadWriteBug, agentVars>>

\* Client.dialEnsureStarted (agent/client.go): spawns a fresh EMPTY Agent daemon separate from opStore.
AgentSpawnEmpty ==
    /\ agent.state = "stopped"
    /\ \E p \in VaultProcs :
           \/ (procPC[p] = "unlock_kdf" /\ metaLock /= "exclusive" /\ PendingMatchesDisk(p))
           \/ (procPC[p] = "unlock_store_retry" /\ p \in sharedHolders)
    /\ agent' = [agent EXCEPT !.state = "running", !.everStored = FALSE, !.graceElapsed = FALSE, !.minEpoch = 0]
    /\ UNCHANGED <<lockVars, diskVars, procVars, agentEntry, inflightStore>>

\* Unlock Phase 2b (verifyAndCachePassphraseUnlock -> Client.Store hitting running Agent under LockShared).
ProcUnlockStoreRunning(p) ==
    /\ procPC[p] = "unlock_kdf"
    /\ metaLock /= "exclusive"
    /\ PendingMatchesDisk(p)
    /\ agent.state = "running"
    /\ CommitPendingStoreToAgent(p)
    /\ UNCHANGED <<lockVars, diskVars, retryVars, staleReadWriteBug, inflightStore>>

\* Unlock Phase 2c: under LockShared, writes opStore frame to Unix socket buffer, then ctx times out
\* before reading response -> releases LockShared without installing mem, leaving frame buffered.
\* Scoped to budget.ops = 0 so subsequent Lock/maintenance races delivery without cross-product explosion.
ProcUnlockStoreWriteAndTimeout(p) ==
    /\ procPC[p] = "unlock_kdf"
    /\ metaLock /= "exclusive"
    /\ PendingMatchesDisk(p)
    /\ agent.state = "running"
    /\ ~agentEntry.present       \* Finite pruning (disclosed in manifest.json / README.md): buffer only when Agent empty
    /\ ~inflightStore.present
    /\ budget.ops = 0
    /\ inflightStore' = [present |-> TRUE, meta |-> pending[p].meta, epoch |-> pending[p].epoch]
    /\ ClearPending(p)
    /\ procPC' = [procPC EXCEPT ![p] = "idle"]
    /\ UNCHANGED <<lockVars, diskVars, mem, retryVars, staleReadWriteBug, agent, agentEntry>>

\* Unlock Phase 2d: holds LockShared across Client.Store closing-window bounded retry loop.
ProcUnlockStoreHitClosing(p) ==
    /\ procPC[p] = "unlock_kdf"
    /\ metaLock /= "exclusive"
    /\ p \notin sharedHolders
    /\ PendingMatchesDisk(p)
    /\ agent.state = "closing"
    /\ metaLock' = "shared"
    /\ sharedHolders' = sharedHolders \cup {p}
    /\ storeRetryAttempts' = [storeRetryAttempts EXCEPT ![p] = 0]
    /\ procPC' = [procPC EXCEPT ![p] = "unlock_store_retry"]
    /\ UNCHANGED <<exclHolders, diskVars, mem, pending, evictRetryAttempts, staleReadWriteBug, agentVars>>

\* Bounded Client.Store backoff retry attempt (agent/client.go)
AgentStoreRetryBackoff(p) ==
    /\ procPC[p] = "unlock_store_retry"
    /\ p \in sharedHolders
    /\ agent.state \in {"closing", "stopped"}
    /\ storeRetryAttempts[p] < MaxStoreRetries
    /\ storeRetryAttempts' = [storeRetryAttempts EXCEPT ![p] = @ + 1]
    /\ UNCHANGED <<lockVars, diskVars, procPC, mem, pending, evictRetryAttempts, staleReadWriteBug, agentVars>>

\* Retrying Client.Store succeeds once daemon respawns ("running"), installs mem, releases LockShared.
AgentStoreRetrySucceed(p) ==
    /\ procPC[p] = "unlock_store_retry"
    /\ p \in sharedHolders
    /\ agent.state = "running"
    /\ ReleaseShared(p)
    /\ CommitPendingStoreToAgent(p)
    /\ storeRetryAttempts' = [storeRetryAttempts EXCEPT ![p] = 0]
    /\ UNCHANGED <<exclHolders, diskVars, evictRetryAttempts, staleReadWriteBug, inflightStore>>

\* Bounded Client.Store retry exhaustion (only enabled at MaxStoreRetries); releases LockShared cleanly.
AgentStoreRetryFail(p) ==
    /\ procPC[p] = "unlock_store_retry"
    /\ p \in sharedHolders
    /\ agent.state \in {"closing", "stopped"}
    /\ storeRetryAttempts[p] = MaxStoreRetries
    /\ ReleaseShared(p)
    /\ ClearPending(p)
    /\ storeRetryAttempts' = [storeRetryAttempts EXCEPT ![p] = 0]
    /\ procPC' = [procPC EXCEPT ![p] = "idle"]
    /\ UNCHANGED <<exclHolders, diskVars, mem, evictRetryAttempts, staleReadWriteBug, agentVars>>

\* Async socket delivery Phase A (agent/server.go:handleStore): epoch >= minEpoch -> accepted.
AgentDeliverInflightStoreAccept ==
    /\ inflightStore.present
    /\ agent.state = "running"
    /\ inflightStore.epoch >= agent.minEpoch
    /\ agentEntry' = inflightStore
    /\ agent' = [agent EXCEPT
                    !.everStored = TRUE,
                    !.graceElapsed = FALSE, \* Dead once everStored = TRUE (lossless canonicalization)
                    !.minEpoch = inflightStore.epoch,
                    !.evictSkipped = IF inflightStore.epoch = diskSessionEpoch THEN FALSE ELSE @]
    /\ inflightStore' = EmptyCache
    /\ UNCHANGED <<lockVars, diskVars, procVars>>

\* Async socket delivery Phase B: arrives when closing or epoch < minEpoch -> rejected (statusStale).
AgentDeliverInflightStoreReject ==
    /\ inflightStore.present
    /\ (agent.state = "closing" \/ inflightStore.epoch < agent.minEpoch)
    /\ inflightStore' = EmptyCache
    /\ agent' = [agent EXCEPT !.evictSkipped = IF agentEntry.present THEN @ ELSE FALSE]
    /\ UNCHANGED <<lockVars, diskVars, procVars, agentEntry>>

\* UnlockWithKeyFile / auto-unlock via keyfile (keyfile.go): installs mem under LockShared without Agent.
ProcKeyFileUnlock(p) ==
    /\ IsIdleLocked(p)
    /\ CanStartIdle(p)
    /\ metaLock /= "exclusive"
    /\ diskMeta.kf /= NoKF
    /\ diskMeta.kf \in diskKeyFiles
    /\ mem' = [mem EXCEPT ![p] = diskMeta]
    /\ UNCHANGED <<lockVars, diskVars, procPC, pending, retryVars, staleReadWriteBug, agentVars>>

\* Vault.Close() / cold CLI exit: clears local mem without evicting cross-process Agent cache.
ProcCloseLocal(p) ==
    /\ procPC[p] = "idle"
    /\ mem[p].dek /= NoDEK
    /\ ClearMem(p)
    /\ UNCHANGED <<lockVars, diskVars, procPC, pending, retryVars, staleReadWriteBug, agentVars>>

\* Vault.Lock(ctx) (vault.go): clears local mem, acquires LockExclusive, bumps diskSessionEpoch,
\* then evicts Agent BEFORE releasing LockExclusive. Skips no-op Lock on idle empty-agent vault.
ProcVaultLockAcquire(p) ==
    /\ CanStartMaint(p)
    /\ (agentEntry.present \/ inflightStore.present
        \/ \E q \in VaultProcs : mem[q].dek /= NoDEK \/ procPC[q] \in {"unlock_kdf", "agent_fetch_verify"})
    /\ AcquireExclBudget(p, FALSE, FALSE)
    /\ diskSessionEpoch' = diskSessionEpoch + 1
    /\ ClearMem(p)
    /\ procPC' = [procPC EXCEPT ![p] = "evict_agent"]
    /\ UNCHANGED <<sharedHolders, diskMeta, diskKeyFiles, diskDir, pending, retryVars, staleReadWriteBug, agentVars>>

\* Shared-lock Read/Put Phase 1 (storage.go: withCheckedMetaShared -> LockShared acquire).
ProcSharedOpAcquire(p) ==
    /\ procPC[p] = "idle"
    /\ mem[p].dek /= NoDEK
    /\ metaLock /= "exclusive"
    /\ p \notin sharedHolders
    /\ metaLock' = "shared"
    /\ sharedHolders' = sharedHolders \cup {p}
    /\ procPC' = [procPC EXCEPT ![p] = "shared_op"]
    /\ UNCHANGED <<exclHolders, diskVars, mem, pending, retryVars, staleReadWriteBug, agentVars>>

\* Shared-lock Read/Put Phase 2a: 4-tuple fence PASSES -> check independent ground-truth DEK, Gen, Dir,
\* and Rewrap credential revocation (wrapFP + unlock-mode/keyfile binding) — NO circular keyID check.
ProcSharedOpExecAccess(p) ==
    /\ procPC[p] = "shared_op"
    /\ p \in sharedHolders
    /\ FenceMatches(mem[p], diskMeta)
    /\ ReleaseShared(p)
    /\ staleReadWriteBug' = (staleReadWriteBug
                             \/ (diskDir[mem[p].dir].dek /= mem[p].dek)
                             \/ (diskDir[mem[p].dir].gen /= mem[p].gen)
                             \/ (mem[p].dir /= diskMeta.dir)
                             \/ (mem[p].fp  /= diskMeta.fp)
                             \/ (mem[p].kf  /= diskMeta.kf))
    /\ procPC' = [procPC EXCEPT ![p] = "idle"]
    /\ UNCHANGED <<exclHolders, diskVars, mem, pending, retryVars, agentVars>>

\* Shared-lock Read/Put Phase 2b: 4-tuple fence FAILS -> invalidate local session and release LockShared.
ProcSharedOpFenceReject(p) ==
    /\ procPC[p] = "shared_op"
    /\ p \in sharedHolders
    /\ ~FenceMatches(mem[p], diskMeta)
    /\ ReleaseShared(p)
    /\ ClearMem(p)
    /\ procPC' = [procPC EXCEPT ![p] = "idle"]
    /\ UNCHANGED <<exclHolders, diskVars, pending, retryVars, staleReadWriteBug, agentVars>>

\* SIGKILL crash while holding LockShared (shared_op or unlock_store_retry).
ProcCrashSharedHolder(p) ==
    /\ procPC[p] \in SharedPCs
    /\ p \in sharedHolders
    /\ ReleaseShared(p)
    /\ ClearMem(p)
    /\ ClearPending(p)
    /\ storeRetryAttempts' = [storeRetryAttempts EXCEPT ![p] = 0]
    /\ procPC' = [procPC EXCEPT ![p] = "idle"]
    /\ UNCHANGED <<exclHolders, diskVars, evictRetryAttempts, staleReadWriteBug, agentVars>>

\* ---------------------------------------------------------------------------
\* Part 2: Exclusive Maintenance (Reencrypt, Passphrase/KeyFile Rewrap,
\*         Restore [Fresh, Same-DEK, True ABA / Same-FP], Prune) & Crashes
\* ---------------------------------------------------------------------------

\* Reencrypt Phase 1 (maintenance_reencrypt.go): allocate fresh DEK & wrapFP, stage DefaultDir(gen + 1).
ProcReencryptStage(p) ==
    /\ CanStartMaint(p)
    /\ diskMeta.gen < MaxGen
    /\ LET nGen == diskMeta.gen + 1
           nDEK == budget.nextDEK
           nFP  == budget.nextFP
           nDir == DefaultDir(nGen)
       IN
       /\ AcquireExclBudget(p, TRUE, TRUE)
       /\ diskDir' = [diskDir EXCEPT ![nDir] = [dek |-> nDEK, gen |-> nGen]]
       /\ SetPendingMeta(p, [gen |-> nGen, dek |-> nDEK, keyID |-> nDEK,
                             dir |-> nDir, fp |-> nFP, kf |-> diskMeta.kf])
       /\ procPC' = [procPC EXCEPT ![p] = "reenc_staged"]
    /\ UNCHANGED <<sharedHolders, diskMeta, diskKeyFiles, diskSessionEpoch,
                   mem, retryVars, staleReadWriteBug, agentVars>>

\* Reencrypt Phase 2a: bump epoch, replace vault.meta.json, clean old dir, update caller's mem, evict.
ProcReencryptCommit(p) ==
    /\ procPC[p] = "reenc_staged"
    /\ p \in exclHolders
    /\ diskMeta' = pending[p].meta
    /\ diskSessionEpoch' = diskSessionEpoch + 1
    /\ diskDir' = [diskDir EXCEPT ![diskMeta.dir] = EmptyDir]
    /\ mem' = [mem EXCEPT ![p] = pending[p].meta]
    /\ ClearPending(p)
    /\ procPC' = [procPC EXCEPT ![p] = "evict_agent"]
    /\ UNCHANGED <<lockVars, diskKeyFiles, budget, retryVars, staleReadWriteBug, agentVars>>

\* Rewrap Phase 1 (maintenance_rewrap.go): mode="pass" rotates wrapFP with kf=NoKF;
\* mode="kf" also provisions a CreateExclusive keyfile slot (supports 2+ consecutive keyfile rewraps).
ProcRewrapStage(p, mode) ==
    /\ CanStartMaint(p)
    /\ (mode = "kf") => (diskKeyFiles /= KFs)
    /\ LET nFP == budget.nextFP
           nKF == IF mode = "pass" THEN NoKF ELSE IF 1 \notin diskKeyFiles THEN 1 ELSE 2
       IN
       /\ AcquireExclBudget(p, FALSE, TRUE)
       /\ diskKeyFiles' = IF mode = "kf" THEN diskKeyFiles \cup {nKF} ELSE diskKeyFiles
       /\ SetPendingMeta(p, [diskMeta EXCEPT !.fp = nFP, !.kf = nKF])
       /\ procPC' = [procPC EXCEPT ![p] = IF mode = "pass" THEN "rewrap_pass_staged" ELSE "rewrap_kf_staged"]
    /\ UNCHANGED <<sharedHolders, diskMeta, diskDir, diskSessionEpoch,
                   mem, retryVars, staleReadWriteBug, agentVars>>

\* Rewrap Phase 2a (passphrase & keyfile): bump epoch, commit new (fp, kf), refresh matching caller mem.
ProcRewrapCommit(p) ==
    /\ procPC[p] \in {"rewrap_pass_staged", "rewrap_kf_staged"}
    /\ p \in exclHolders
    /\ LET pm          == pending[p].meta
           matchCaller == mem[p].dek /= NoDEK /\ FenceMatches(mem[p], diskMeta)
       IN
       /\ diskMeta' = pm
       /\ diskSessionEpoch' = diskSessionEpoch + 1
       /\ mem' = [mem EXCEPT ![p] = IF matchCaller THEN [@ EXCEPT !.fp = pm.fp, !.kf = pm.kf] ELSE @]
    /\ ClearPending(p)
    /\ procPC' = [procPC EXCEPT ![p] = "evict_agent"]
    /\ UNCHANGED <<lockVars, diskKeyFiles, diskDir, budget, retryVars, staleReadWriteBug, agentVars>>

\* Restore Phase 1a (fresh-DEK passphrase backup; maintenance_backup.go: chooseSnapshotTargetDir):
\* ModelRestoreSwapBeforeMeta = TRUE reproduces historical in-place overwrite of DefaultDir(snapGen).
ProcRestoreStageOrSwap(p) ==
    /\ CanStartMaint(p)
    /\ \E snapGen \in Gens :
            /\ (~ModelRestoreSwapBeforeMeta /\ ~CanUseDefaultDir(snapGen)) => (FreeSlotDirs(snapGen) /= {})
            /\ LET targetDir ==
                       IF ModelRestoreSwapBeforeMeta THEN
                           DefaultDir(snapGen) \* cov:hazard-only
                       ELSE
                           PickTargetDir(snapGen)
                   snapDEK == budget.nextDEK
                   snapFP  == budget.nextFP
               IN  StageRestore(p, TRUE, TRUE, [gen |-> snapGen, dek |-> snapDEK, keyID |-> snapDEK,
                                                dir |-> targetDir, fp |-> snapFP, kf |-> NoKF])
    /\ UNCHANGED <<sharedHolders, diskMeta, diskKeyFiles, diskSessionEpoch, procTailVars, agentVars>>

\* Restore Phase 1b (same-DEK Clone Restore): rotates ONLY items_dir (proves items_dir fence is non-redundant).
ProcRestoreSameDEKStage(p) ==
    /\ CanStartMaint(p)
    /\ (~CanUseDefaultDir(diskMeta.gen)) => (FreeSlotDirs(diskMeta.gen) /= {})
    /\ StageRestore(p, FALSE, FALSE, [diskMeta EXCEPT !.dir = PickTargetDir(diskMeta.gen)])
    /\ UNCHANGED <<sharedHolders, diskMeta, diskKeyFiles, diskSessionEpoch, procTailVars, agentVars>>

\* Restore Phase 1c (true ABA & legacy/modern lineage Restore of saved initial envelope DEK=1, FP=1).
ProcRestoreInitABAStage(p) ==
    /\ CanStartMaint(p)
    /\ (~CanUseDefaultDir(0)) => (FreeSlotDirs(0) /= {})
    /\ \E snapKeyID \in (IF diskMeta.fp = 1 THEN {1} ELSE {0, 1}) :
         /\ (diskMeta.fp = 1) => (snapKeyID /= diskMeta.keyID)
         /\ StageRestore(p, FALSE, FALSE, [gen |-> 0, dek |-> 1, keyID |-> snapKeyID,
                                           dir |-> PickTargetDir(0), fp |-> 1, kf |-> NoKF])
    /\ UNCHANGED <<sharedHolders, diskMeta, diskKeyFiles, diskSessionEpoch, procTailVars, agentVars>>

\* Restore Phase 2a: bump epoch, commit vault.meta.json, clean inactive dirs, enter evict_agent.
ProcRestoreCommitMeta(p) ==
    /\ procPC[p] = "restore_staged"
    /\ p \in exclHolders
    /\ LET actDir == pending[p].meta.dir IN
       /\ diskMeta' = pending[p].meta
       /\ diskSessionEpoch' = diskSessionEpoch + 1
       /\ diskDir' = [d \in Dirs |-> IF d = actDir THEN diskDir[d] ELSE EmptyDir]
    /\ ClearPending(p)
    /\ procPC' = [procPC EXCEPT ![p] = "evict_agent"]
    /\ UNCHANGED <<lockVars, diskKeyFiles, budget, mem, retryVars, staleReadWriteBug, agentVars>>

\* Maintenance Phase 2b Step 1 (shared by Reencrypt, RewrapPass, RewrapKF, Restore):
\* bumpSessionEpochLocked succeeded, then writeAtomicBytes fails before or after Rename;
\* marks evictSkipped if an entry/inflight frame exists. RewrapPass has no artifact to roll back
\* and releases LockExclusive directly; the other three enter their 2-step rollback state.
ProcMaintMetaWriteErr(p, kind) ==
    /\ procPC[p] = StagedPCOf(kind)
    /\ p \in exclHolders
    /\ diskSessionEpoch' = diskSessionEpoch + 1
    /\ \E renameCommitted \in BOOLEAN :
           diskMeta' = IF renameCommitted THEN pending[p].meta ELSE diskMeta
    /\ agent' = [agent EXCEPT !.evictSkipped = MarkEvictSkipped]
    /\ procPC' = [procPC EXCEPT ![p] = RollbackPCOf(kind)]
    /\ IF kind = "rewrap_pass"
       THEN ClearPending(p) /\ ReleaseExcl
       ELSE UNCHANGED <<metaLock, exclHolders, pending>>
    /\ UNCHANGED <<sharedHolders, diskKeyFiles, diskDir, budget, mem, retryVars,
                   staleReadWriteBug, agentEntry, inflightStore>>

\* Maintenance Phase 2b Step 2 (shared 2-step disk-verification rollback + EIO fail-safe retention):
\*   - reenc:     rollbackReencryptTargetIfUncommitted (retains on readErr or gen/dir/fp match)
\*   - rewrap_kf: removeKeyFileIfMetaUncommitted (retains on readErr or fp match)
\*   - restore:   rollbackStagedTargetIfUncommitted (retains on readErr, dir match, or 4-tuple match)
ProcMaintRollback(p, kind) ==
    /\ procPC[p] = RollbackPCOf(kind)
    /\ p \in exclHolders
    /\ \E readErr \in BOOLEAN :
        LET pm == pending[p].meta
            metaCommitted ==
                CASE kind = "reenc"     -> diskMeta.gen = pm.gen \/ diskMeta.dir = pm.dir \/ diskMeta.fp = pm.fp
                  [] kind = "rewrap_kf" -> diskMeta.fp = pm.fp
                  [] kind = "restore"   -> diskMeta.dir = pm.dir \/ FenceMatches(pm, diskMeta)
            retain == readErr \/ metaCommitted
        IN
        IF kind = "rewrap_kf" THEN
            /\ diskKeyFiles' = IF retain THEN diskKeyFiles ELSE diskKeyFiles \ {pm.kf}
            /\ UNCHANGED diskDir
        ELSE
            /\ diskDir' = IF retain THEN diskDir ELSE [diskDir EXCEPT ![pm.dir] = EmptyDir]
            /\ UNCHANGED diskKeyFiles
    /\ ClearPending(p)
    /\ ReleaseExcl
    /\ procPC' = [procPC EXCEPT ![p] = "idle"]
    /\ UNCHANGED <<sharedHolders, diskMeta, diskSessionEpoch, budget, mem, retryVars,
                   staleReadWriteBug, agentVars>>

\* Vault.Prune (maintenance_prune.go): cleans inactive dirs while preserving diskMeta.dir.
ProcPruneInactiveDirs(p) ==
    /\ procPC[p] = "idle"
    /\ IsIdleLocked(p) => CanStartIdle(p)
    /\ metaLock = "free"
    /\ \E d \in Dirs : d /= diskMeta.dir /\ diskDir[d].dek /= NoDEK
    /\ diskDir' = [d \in Dirs |-> IF d = diskMeta.dir THEN diskDir[d] ELSE EmptyDir]
    /\ UNCHANGED <<lockVars, diskMeta, diskKeyFiles, diskSessionEpoch, budget, procVars, agentVars>>

\* SIGKILL crash mid-maintenance while holding LockExclusive (staged or mid-rollback).
ProcCrashMidMaintenance(p) ==
    /\ procPC[p] \in MaintPCs
    /\ p \in exclHolders
    /\ ReleaseExcl
    /\ ClearMem(p)
    /\ ClearPending(p)
    /\ procPC' = [procPC EXCEPT ![p] = "idle"]
    /\ UNCHANGED <<sharedHolders, diskVars, retryVars, staleReadWriteBug, agentVars>>

\* ---------------------------------------------------------------------------
\* Part 3: Cross-Process Vault Agent Evict (Under LockExclusive, with Closing
\*         Retry/Error & Crash Paths), Shutdown Window & Auto-Exit
\* ---------------------------------------------------------------------------

\* EvictAtEpoch hitting running Agent (cached entry or empty; server.go:handleEvict):
\* Wipes entry if present, raises minEpoch >= diskSessionEpoch, schedules tryNotifyEmpty, releases lock.
AgentEvictRunning(p) ==
    /\ procPC[p] \in EvictPCs
    /\ p \in exclHolders
    /\ agent.state = "running"
    /\ LET bumpNotify == (agentEntry.present \/ ShouldNotifyEmpty)
                         /\ agent.notifyCount < MaxNotifyCallers
       IN
       /\ agentEntry' = IF agentEntry.present THEN EmptyCache ELSE agentEntry
       /\ agent' = [agent EXCEPT
                       !.minEpoch = Max2(@, diskSessionEpoch),
                       !.notifyCount = IF bumpNotify THEN @ + 1 ELSE @,
                       !.evictSkipped = FALSE]
    /\ evictRetryAttempts' = [evictRetryAttempts EXCEPT ![p] = 0]
    /\ ReleaseExcl
    /\ procPC' = [procPC EXCEPT ![p] = "idle"]
    /\ UNCHANGED <<sharedHolders, diskVars, mem, pending, storeRetryAttempts,
                   staleReadWriteBug, inflightStore>>

\* EvictAtEpoch finishing without hitting a running Agent:
\*   - closing_ok: handleEvict observes s.closed == true (statusOK; unfair, races ConnErr)
\*   - retry_fail: closing-socket retry exhausted at MaxEvictRetries (non-silent error, fair)
\*   - stopped:    ports.ErrNotFound confirms daemon absence (fair)
AgentEvictDoneNoEntry(p, kind) ==
    /\ p \in exclHolders
    /\ CASE kind = "closing_ok" -> procPC[p] = "evict_agent" /\ agent.state = "closing"
         [] kind = "retry_fail" -> procPC[p] = "evict_agent_retry" /\ agent.state = "closing"
                                   /\ evictRetryAttempts[p] = MaxEvictRetries
         [] kind = "stopped"    -> procPC[p] \in EvictPCs /\ agent.state = "stopped"
    /\ agent' = [agent EXCEPT !.evictSkipped = FALSE]
    /\ evictRetryAttempts' = [evictRetryAttempts EXCEPT ![p] = 0]
    /\ ReleaseExcl
    /\ SetPC(p, "idle")
    /\ UNCHANGED <<sharedHolders, diskVars, mem, pending, storeRetryAttempts,
                   staleReadWriteBug, agentCacheVars>>

\* EvictAtEpoch hitting closing-socket EOF / ECONNRESET (client.go): enters bounded retry loop.
AgentEvictHitClosingConnErr(p) ==
    /\ procPC[p] = "evict_agent"
    /\ p \in exclHolders
    /\ agent.state = "closing"
    /\ evictRetryAttempts' = [evictRetryAttempts EXCEPT ![p] = 0]
    /\ SetPC(p, "evict_agent_retry")
    /\ UNCHANGED <<lockVars, diskVars, mem, pending, storeRetryAttempts, staleReadWriteBug, agentVars>>

\* Bounded Client.Evict closing-window retry attempt (client.go).
AgentEvictRetryBackoff(p) ==
    /\ procPC[p] = "evict_agent_retry"
    /\ p \in exclHolders
    /\ agent.state = "closing"
    /\ evictRetryAttempts[p] < MaxEvictRetries
    /\ evictRetryAttempts' = [evictRetryAttempts EXCEPT ![p] = @ + 1]
    /\ UNCHANGED <<lockVars, diskVars, procPC, mem, pending, storeRetryAttempts, staleReadWriteBug, agentVars>>

\* SIGKILL crash during evict_agent / evict_agent_retry (holding LockExclusive).
ProcCrashDuringEvict(p) ==
    /\ procPC[p] \in EvictPCs
    /\ p \in exclHolders
    /\ agent' = [agent EXCEPT !.evictSkipped = MarkEvictSkipped]
    /\ evictRetryAttempts' = [evictRetryAttempts EXCEPT ![p] = 0]
    /\ ReleaseExcl
    /\ ClearMem(p)
    /\ procPC' = [procPC EXCEPT ![p] = "idle"]
    /\ UNCHANGED <<sharedHolders, diskVars, pending, storeRetryAttempts, staleReadWriteBug,
                   agentEntry, inflightStore>>

\* Background SweepExpired (server.go) evicting TTL-expired entry & scheduling tryNotifyEmpty.
AgentSweepEntry ==
    /\ agent.state = "running"
    /\ agentEntry.present
    /\ agentEntry' = EmptyCache
    /\ agent' = [agent EXCEPT
                    !.evictSkipped = IF inflightStore.present THEN @ ELSE FALSE,
                    !.notifyCount = IF @ < MaxNotifyCallers THEN @ + 1 ELSE MaxNotifyCallers]
    /\ UNCHANGED <<lockVars, diskVars, procVars, inflightStore>>

\* Second concurrent caller observes empty daemon outside s.mu and schedules another tryNotifyEmpty().
AgentSecondNotifyCaller ==
    /\ ShouldNotifyEmpty
    /\ agent.notifyCount > 0
    /\ agent.notifyCount < MaxNotifyCallers
    /\ agent' = [agent EXCEPT !.notifyCount = @ + 1]
    /\ UNCHANGED <<lockVars, diskVars, procVars, agentEntry, inflightStore>>

\* StartupGrace timer expires on an idle daemon that has never stored an entry.
AgentStartupGraceExpire ==
    /\ agent.state = "running"
    /\ ~agent.everStored
    /\ ~agent.graceElapsed
    /\ agent' = [agent EXCEPT !.graceElapsed = TRUE]
    /\ UNCHANGED <<lockVars, diskVars, procVars, agentEntry, inflightStore>>

\* SweepExpired after StartupGrace elapses with ~everStored schedules tryNotifyEmpty().
AgentSweepStartupGrace ==
    /\ agent.state = "running"
    /\ ~agentEntry.present
    /\ ~agent.everStored
    /\ agent.graceElapsed
    /\ agent.notifyCount = 0
    /\ agent' = [agent EXCEPT !.notifyCount = 1]
    /\ UNCHANGED <<lockVars, diskVars, procVars, agentEntry, inflightStore>>

\* tryNotifyEmpty Phase 2a (server.go): re-verifies shouldNotifyEmptyLocked(), marks "closing",
\* and canonically resets dead-while-closing fields (zeroed upon process exit).
AgentTryNotifyEmptyClose ==
    /\ agent.notifyCount > 0
    /\ ShouldNotifyEmpty
    /\ agent' = [state |-> "closing", everStored |-> FALSE, graceElapsed |-> FALSE,
                 minEpoch |-> 0, notifyCount |-> agent.notifyCount - 1, evictSkipped |-> FALSE]
    /\ UNCHANGED <<lockVars, diskVars, procVars, agentEntry, inflightStore>>

\* tryNotifyEmpty Phase 2b/2c no-op: reason="refilled" (concurrent Store refilled cache, unfair);
\* reason="closing" (second caller arrives after first already set "closing", fair).
AgentTryNotifyEmptyNoop(reason) ==
    /\ agent.notifyCount > 0
    /\ IF reason = "refilled" THEN agent.state = "running" /\ agentEntry.present
       ELSE agent.state = "closing"
    /\ agent' = [agent EXCEPT !.notifyCount = @ - 1]
    /\ UNCHANGED <<lockVars, diskVars, procVars, agentCacheVars>>

\* Async listener teardown completes after in-flight handlers drain; old daemon drops unread socket buffer.
AgentFinishListenerClose ==
    /\ agent.state = "closing"
    /\ agent.notifyCount = 0
    /\ agent' = [agent EXCEPT !.state = "stopped"]
    /\ inflightStore' = EmptyCache
    /\ UNCHANGED <<lockVars, diskVars, procVars, agentEntry>>

Next ==
    \/ \E p \in VaultProcs :
           \/ AgentFetchBegin(p)
           \/ AgentFetchCommit(p)
           \/ ProcPassphraseUnlockBegin(p)
           \/ ProcAbortStalePending(p)
           \/ ProcUnlockCancel(p)
           \/ ProcUnlockStoreRunning(p)
           \/ ProcUnlockStoreWriteAndTimeout(p)
           \/ ProcUnlockStoreHitClosing(p)
           \/ AgentStoreRetryBackoff(p)
           \/ AgentStoreRetrySucceed(p)
           \/ AgentStoreRetryFail(p)
           \/ ProcKeyFileUnlock(p)
           \/ ProcCloseLocal(p)
           \/ ProcVaultLockAcquire(p)
           \/ ProcSharedOpAcquire(p)
           \/ ProcSharedOpExecAccess(p)
           \/ ProcSharedOpFenceReject(p)
           \/ ProcCrashSharedHolder(p)
           \/ ProcReencryptStage(p)
           \/ ProcReencryptCommit(p)
           \/ \E m \in RewrapModes : ProcRewrapStage(p, m)
           \/ ProcRewrapCommit(p)
           \/ ProcRestoreStageOrSwap(p)
           \/ ProcRestoreSameDEKStage(p)
           \/ ProcRestoreInitABAStage(p)
           \/ ProcRestoreCommitMeta(p)
           \/ \E k \in WriteErrKinds : ProcMaintMetaWriteErr(p, k)
           \/ \E k \in RollbackKinds : ProcMaintRollback(p, k)
           \/ ProcPruneInactiveDirs(p)
           \/ ProcCrashMidMaintenance(p)
           \/ AgentEvictRunning(p)
           \/ \E k \in EvictNoEnts : AgentEvictDoneNoEntry(p, k)
           \/ AgentEvictHitClosingConnErr(p)
           \/ AgentEvictRetryBackoff(p)
           \/ ProcCrashDuringEvict(p)
    \/ AgentSpawnEmpty
    \/ AgentDeliverInflightStoreAccept
    \/ AgentDeliverInflightStoreReject
    \/ AgentSweepEntry
    \/ AgentSecondNotifyCaller
    \/ AgentStartupGraceExpire
    \/ AgentSweepStartupGrace
    \/ AgentTryNotifyEmptyClose
    \/ \E r \in NotifyNoops : AgentTryNotifyEmptyNoop(r)
    \/ AgentFinishListenerClose

\* Pure Weak Fairness (WF_vars only — NO SF_vars!)
AgentStoreRetryStep(p) ==
    AgentStoreRetrySucceed(p) \/ AgentStoreRetryBackoff(p) \/ AgentStoreRetryFail(p)

AgentEvictRetryStep(p) ==
    \/ AgentEvictRunning(p)
    \/ AgentEvictDoneNoEntry(p, "stopped")
    \/ AgentEvictDoneNoEntry(p, "retry_fail")
    \/ AgentEvictRetryBackoff(p)

Fairness ==
    /\ WF_vars(AgentSweepStartupGrace)
    /\ WF_vars(AgentTryNotifyEmptyClose)
    /\ WF_vars(AgentTryNotifyEmptyNoop("closing"))
    /\ WF_vars(AgentFinishListenerClose)
    /\ \A p \in VaultProcs : WF_vars(AgentStoreRetryStep(p))
    /\ \A p \in VaultProcs : WF_vars(AgentEvictRetryStep(p))

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

TypeOK ==
    /\ metaLock \in {"free", "shared", "exclusive"}
    /\ sharedHolders \subseteq VaultProcs
    /\ exclHolders \subseteq VaultProcs
    /\ diskMeta \in MetaIdentities
    /\ diskKeyFiles \subseteq KFs
    /\ diskDir \in [Dirs -> DirEntries]
    /\ diskSessionEpoch \in Epochs
    /\ budget \in BudgetRecs
    /\ procPC \in [VaultProcs -> ProcPCs]
    /\ mem \in [VaultProcs -> OptMetaIdentities]
    /\ pending \in [VaultProcs -> PendingEntries]
    /\ storeRetryAttempts \in [VaultProcs -> 0..MaxStoreRetries]
    /\ evictRetryAttempts \in [VaultProcs -> 0..MaxEvictRetries]
    /\ staleReadWriteBug \in BOOLEAN
    /\ agent \in AgentRecs
    /\ agentEntry \in CacheEntries
    /\ inflightStore \in CacheEntries

\* 1. Crash-Safe & 2-Step Disk-Verification Rollback On-Disk DEK/Gen/Dir Consistency
\*    (Passes for ModelRestoreSwapBeforeMeta=FALSE; VIOLATED when TRUE)
DiskMetaMatchesActiveDirDEK ==
    (metaLock /= "exclusive") =>
        /\ diskDir[diskMeta.dir].dek = diskMeta.dek
        /\ diskDir[diskMeta.dir].gen = diskMeta.gen

\* 2. Non-Vacuous Multi-Rewrap Keyfile Fail-Safe Rollback Safety
CommittedKeyFileNeverDeleted ==
    (diskMeta.kf /= NoKF) => (diskMeta.kf \in diskKeyFiles)

\* 3. Unconditional 4-Tuple Fencing & Rewrap Credential-Revocation Safety (NON-CIRCULAR)
NoStaleDEKAccess ==
    ~staleReadWriteBug

\* 4. Real Shared/Exclusive Lock Mutual Exclusion (Prune, Vault.Lock, UnlockStore, Evict)
ExclusiveLockMutex ==
    /\ (metaLock = "free")      <=> (sharedHolders = {} /\ exclHolders = {})
    /\ (metaLock = "shared")    <=> (sharedHolders /= {} /\ exclHolders = {})
    /\ (metaLock = "exclusive") <=> (sharedHolders = {} /\ Cardinality(exclHolders) = 1)
    /\ sharedHolders \cap exclHolders = {}
    /\ \A p \in VaultProcs :
           /\ (p \in sharedHolders) <=> (procPC[p] \in SharedPCs)
           /\ (p \in exclHolders)   <=> (procPC[p] \in ExclPCs)

\* 5. Vault Agent Atomic Auto-Exit, Shutdown-Window & Monotonic Epoch Barrier Safety
AgentAutoExitSafety ==
    /\ (agent.state /= "running") => ~agentEntry.present
    /\ agentEntry.present => (agent.everStored /\ agentEntry.meta.dek /= NoDEK /\ agentEntry.epoch = agent.minEpoch)
    /\ (agent.state = "running" /\ agent.notifyCount > 0) => (agent.everStored \/ agent.graceElapsed)
    /\ (agent.state = "running" /\ ~agentEntry.present /\ agent.everStored) => (agent.notifyCount > 0)
    /\ (agent.state = "stopped") =>
           (agent.notifyCount = 0 /\ ~agent.everStored /\ ~agent.graceElapsed
            /\ agent.minEpoch = 0 /\ ~inflightStore.present)
    /\ \A p \in VaultProcs :
           (procPC[p] = "unlock_store_retry") =>
               (p \in sharedHolders /\ pending[p].meta.dek /= NoDEK
                /\ PendingMatchesDisk(p) /\ pending[p].epoch >= agent.minEpoch)

\* 6. Agent Cache Cryptographic Binding Soundness (unconditional, even when evictSkipped = TRUE)
AgentCacheBindingSoundness ==
    (agentEntry.present /\ AgentEntryMatchesDisk) =>
        /\ agentEntry.meta.dek = diskMeta.dek
        /\ ((metaLock /= "exclusive") =>
                /\ diskDir[agentEntry.meta.dir].dek = agentEntry.meta.dek
                /\ diskDir[agentEntry.meta.dir].gen = agentEntry.meta.gen)

\* 7. Anti-Poisoning & Post-Evict/Post-Lock No-Resurrection Invariant (NON-VACUOUS)
AgentCacheNeverStaleWhenEvicted ==
    (agentEntry.present /\ metaLock /= "exclusive" /\ ~agent.evictSkipped) =>
        /\ AgentEntryMatchesDisk
        /\ agentEntry.meta.dek = diskMeta.dek
        /\ diskDir[agentEntry.meta.dir].dek = agentEntry.meta.dek
        /\ diskDir[agentEntry.meta.dir].gen = agentEntry.meta.gen

\* ---------------------------------------------------------------------------
\* Temporal / Action & Liveness Properties (Pure WF_vars — Genuine Multi-Step Progress)
\* ---------------------------------------------------------------------------

\* Non-vacuous check on autoUnlockFromSessionCache Phase 2 (AgentFetchCommit):
\* installing a fetched DEK into local mem must match current diskMeta, DEK, and diskSessionEpoch.
\* (Passes when ModelSkipFetchPhase2Verify=FALSE; VIOLATED when TRUE.)
NoStaleSessionCacheInstall ==
    [][\A p \in VaultProcs :
        (procPC[p] = "agent_fetch_verify" /\ procPC'[p] = "idle" /\ mem'[p].dek /= NoDEK) =>
            (FenceMatches(mem'[p], diskMeta) /\ diskMeta.dek = mem'[p].dek
             /\ pending[p].epoch = diskSessionEpoch)]_vars

EmptyDaemonEventuallyStopsOrRepopulates ==
    (agent.state = "running" /\ ~agentEntry.present /\ (agent.notifyCount > 0 \/ agent.graceElapsed))
        ~> (agent.state = "stopped" \/ agentEntry.present)

ClosingAgentEventuallyStops ==
    (agent.state = "closing") ~> (agent.state = "stopped")

RetryingStoreEventuallyCompletes ==
    \A p \in VaultProcs :
        (procPC[p] = "unlock_store_retry") ~> (procPC[p] = "idle" /\ p \notin sharedHolders)

RetryingEvictEventuallyCompletes ==
    \A p \in VaultProcs :
        (procPC[p] = "evict_agent_retry") ~> (procPC[p] = "idle" /\ p \notin exclHolders)

=============================================================================
