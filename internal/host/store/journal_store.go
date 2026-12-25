package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	walKeyPrefix             = "j_"
	walFileSuffix            = ".wal"
	walGenMarker             = ".g"
	walLockExt               = ".lock"
	walLockStripeCount       = 64
	walMinFrameLen           = len(walFrameVersionPrefix) + walCRC32HexLen + 1
	walInitAbortReserveDelta = int64(128)
)

// WALJournalStore 按 (TransferID, Generation) 物理分文件隔离单代损坏，绝不对 .wal 本身加锁以避开 Windows 共享删文件冲突。
//
//xops:opaque
//xops:failclosed
type WALJournalStore struct {
	fs         ports.ScopedRootFS
	rootDir    pathalg.LocalDir
	journalDir pathalg.LocalRootedDest
	limits     ports.ReadLimits
	valid      bool
}

func NewWALJournalStore(spec JournalStoreSpec) (*WALJournalStore, error) {
	if spec.ScopedFS == nil || !spec.RootDir.IsValid() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "ScopedFS/RootDir"))
	}
	dirDest, err := resolveRootedPath(spec.JournalDir, defaultJournalDirName, "JournalDir")
	if err != nil {
		return nil, err
	}
	maxBytes, err := normalizeBoundedLimit(spec.MaxFileBytes, defaultMaxJournalBytes, maxAllowedJournalBytes, "MaxFileBytes")
	if err != nil {
		return nil, err
	}
	limits, err := ports.NewReadLimits(maxBytes)
	if err != nil {
		return nil, err
	}
	return &WALJournalStore{
		fs:         spec.ScopedFS,
		rootDir:    spec.RootDir,
		journalDir: dirDest,
		limits:     limits,
		valid:      true,
	}, nil
}

func (s *WALJournalStore) JournalGenerationFile(transferID security.OperationID, generation uint64) (pathalg.LocalRootedDest, error) {
	if s == nil || !s.valid || !transferID.IsValid() || generation == 0 {
		return algebraic.Zero[pathalg.LocalRootedDest](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "WALJournalStore/transferID/generation"))
	}
	return s.walFileDest(transferID, generation)
}

func (s *WALJournalStore) Append(ctx context.Context, record fsm.TransferJournalRecord) error {
	if err := checkCtxReady(ctx, s != nil && s.valid, "WALJournalStore"); err != nil {
		return err
	}
	if !record.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "TransferJournalRecord"))
	}
	frame, err := encodeWALFrame(record)
	if err != nil {
		return err
	}
	lockTarget, err := s.transferLockTarget(record.TransferID())
	if err != nil {
		return err
	}
	walDest, err := s.walFileDest(record.TransferID(), record.Generation())
	if err != nil {
		return err
	}
	if err := s.fs.EnsureRoot(s.rootDir, storeDirPerm); err != nil {
		return err
	}
	return s.fs.WithRoot(s.rootDir, func(root ports.RootHandle) error {
		if mErr := root.MkdirAll(s.journalDir, storeDirPerm); mErr != nil {
			return mErr
		}
		return osfs.WithSidecarLock(ctx, root, lockTarget, ports.LockExclusive, storeFilePerm, func(ports.LockedFile) error {
			return s.appendLocked(root, record, walDest, frame)
		})
	})
}

func (s *WALJournalStore) appendLocked(root ports.RootHandle, record fsm.TransferJournalRecord, walDest pathalg.LocalRootedDest, frame []byte) error {
	exists, cErr := checkLstatRegular(root, walDest)
	if cErr != nil {
		return cErr
	}
	lineLen := int64(len(frame)) + 1
	if record.Seq() == 1 {
		if exists {
			return ports.ErrRevisionConflict
		}
		if err := s.verifyInitGenerationBarrierLocked(root, record.TransferID(), record.Generation()); err != nil {
			return err
		}
		if err := s.checkAppendSizeHeadroom(0, record.Kind(), lineLen); err != nil {
			return err
		}
		lineFrame := append(bytes.Clone(frame), '\n')
		err := root.CreateExclusive(walDest, storeFilePerm, func(w io.Writer) error {
			return writeAll(w, lineFrame)
		})
		if errors.Is(err, ports.ErrAlreadyExists) {
			return domi18n.WrapSentinel(ports.ErrRevisionConflict, err)
		}
		return err
	}
	// Seq > 1 MUST NEVER silently recreate a missing/pruned WAL file via O_CREAT.
	if !exists {
		return ports.ErrRevisionConflict
	}
	curSnap, curSize, sErr := s.readSingleGenerationWithSizeLocked(root, record.TransferID(), record.Generation())
	if errors.Is(sErr, ports.ErrNotFound) {
		return ports.ErrRevisionConflict
	}
	if sErr != nil {
		return sErr
	}
	if err := verifySameGenAppendLocked(curSnap, record); err != nil {
		return err
	}
	if record.Kind() == fsm.JournalRecordCommitStarted {
		if err := s.verifyCommitBarrierLocked(root, record.TransferID(), record.Generation()); err != nil {
			return err
		}
	}
	if err := s.checkAppendSizeHeadroom(curSize, record.Kind(), lineLen); err != nil {
		return err
	}
	err := osfs.AppendLineExisting(root, walDest, storeFilePerm, frame)
	if errors.Is(err, ports.ErrNotFound) {
		return domi18n.WrapSentinel(ports.ErrRevisionConflict, err)
	}
	return err
}

// checkAppendSizeHeadroom ensures an Append never pushes a WAL file past s.limits.MaxBytes()
// and reserves terminal-record headroom on non-terminal writes so Aborted (or Committed after
// CommitStarted) always fits within the bounded read limit.
func (s *WALJournalStore) checkAppendSizeHeadroom(curSize int64, kind fsm.JournalRecordKind, lineLen int64) error {
	maxBytes := s.limits.MaxBytes()
	var tailReserve int64
	switch kind {
	case fsm.JournalRecordInit:
		// V2 Init omits prev_digest while Aborted(Seq=2) carries prev_digest (~48B max delta).
		tailReserve = lineLen + walInitAbortReserveDelta
	case fsm.JournalRecordChunk, fsm.JournalRecordVerified, fsm.JournalRecordCommitStarted:
		// Committed/Aborted lines are strictly shorter than Chunk/Verified/CommitStarted lines.
		tailReserve = lineLen
	case fsm.JournalRecordCommitted, fsm.JournalRecordAborted:
		tailReserve = 0
	default:
		tailReserve = lineLen
	}
	if curSize > maxBytes-lineLen || curSize+lineLen > maxBytes-tailReserve {
		return i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Int64("max", maxBytes))
	}
	return nil
}

// verifySameGenAppendLocked serializes same-generation cross-process writers under the
// exclusive stripe lock by requiring strict monotonic Seq, valid V2 PrevDigest chaining,
// and a valid FSM transition from the current non-corrupt, non-terminal generation log.
func verifySameGenAppendLocked(snap ports.JournalGenerationSnapshot, record fsm.TransferJournalRecord) error {
	if snap.Corrupt() {
		return ports.ErrRevisionConflict
	}
	recs := snap.Records()
	if len(recs) == 0 {
		return ports.ErrRevisionConflict
	}
	candidate := make([]fsm.TransferJournalRecord, len(recs)+1)
	copy(candidate, recs)
	candidate[len(recs)] = record
	if _, _, _, rErr := fsm.RecoverTransferFromJournal(candidate); rErr != nil {
		return ports.ErrRevisionConflict
	}
	return nil
}

// verifyInitGenerationBarrierLocked rejects creating a lower/equal generation once a higher
// generation exists on disk (preventing delayed Seq==1 Init resurrection of pruned superseded WALs)
// and rejects creating a higher generation when any existing generation is Committed,
// UncertainCommit, or unsafe-corrupt (preventing dual-gen split-brain poisoning).
func (s *WALJournalStore) verifyInitGenerationBarrierLocked(root ports.RootHandle, transferID security.OperationID, gen uint64) error {
	gens, err := s.listGenerationsLocked(root, transferID)
	if err != nil || len(gens) == 0 {
		return err
	}
	if gens[len(gens)-1] >= gen {
		return ports.ErrRevisionConflict
	}
	zeroMeta := algebraic.Zero[fsm.TransferMeta]()
	for _, existing := range gens {
		snap, sErr := s.readSingleGenerationLocked(root, transferID, existing)
		if sErr != nil {
			return sErr
		}
		if bErr := verifyPeerSafeForCommitBarrier(snap, zeroMeta, false); bErr != nil {
			return bErr
		}
	}
	return nil
}

// verifyCommitBarrierLocked enforces cross-generation and same-generation mutual exclusion under the
// exclusive sidecar lock before persisting CommitStarted, refusing to enter commit if any generation
// has unclosed CommitStarted, Committed, logical corruption, unsafe physical corruption, or if the
// target generation is already terminal (including Aborted).
func (s *WALJournalStore) verifyCommitBarrierLocked(root ports.RootHandle, transferID security.OperationID, gen uint64) error {
	snaps, err := s.loadGenerationsLocked(root, transferID)
	if err != nil {
		return err
	}
	var (
		targetMeta    fsm.TransferMeta
		hasTargetMeta bool
	)
	for _, snap := range snaps {
		if snap.Generation() != gen {
			continue
		}
		if snap.Corrupt() {
			return ports.ErrRevisionConflict
		}
		st, _, _, rErr := fsm.RecoverTransferFromJournal(snap.Records())
		if rErr != nil || st == nil || st.Kind() == fsm.TransferKindUncertainCommit ||
			st.Kind() == fsm.TransferKindCommitted || st.Kind() == fsm.TransferKindAborted {
			return ports.ErrRevisionConflict
		}
		targetMeta = fsm.TransferMetaOf(st)
		hasTargetMeta = true
		break
	}
	for _, snap := range snaps {
		if snap.Generation() == gen {
			continue
		}
		if err := verifyPeerSafeForCommitBarrier(snap, targetMeta, hasTargetMeta); err != nil {
			return err
		}
	}
	return nil
}

func verifyPeerSafeForCommitBarrier(snap ports.JournalGenerationSnapshot, targetMeta fsm.TransferMeta, hasTargetMeta bool) error {
	var (
		st   fsm.TransferState
		rErr error
	)
	if snap.Corrupt() {
		if errors.Is(snap.Err(), ports.ErrLimitExceeded) || slices.ContainsFunc(snap.PartialRecords(), isWALCommitMarker) {
			return ports.ErrRevisionConflict
		}
		st, _, _, rErr = fsm.RecoverTransferFromJournal(snap.PartialRecords())
		if rErr != nil || st == nil || st.Kind() != fsm.TransferKindAborted {
			return ports.ErrRevisionConflict
		}
	} else {
		st, _, _, rErr = fsm.RecoverTransferFromJournal(snap.Records())
		if rErr != nil || st == nil || st.Kind() == fsm.TransferKindUncertainCommit || st.Kind() == fsm.TransferKindCommitted {
			return ports.ErrRevisionConflict
		}
	}
	if hasTargetMeta && !sameTransferMetaIdentity(fsm.TransferMetaOf(st), targetMeta) {
		return ports.ErrRevisionConflict
	}
	return nil
}

func (s *WALJournalStore) Load(ctx context.Context, transferID security.OperationID) ([]fsm.TransferJournalRecord, error) {
	snaps, err := s.LoadGenerations(ctx, transferID)
	if err != nil {
		return nil, err
	}
	var out []fsm.TransferJournalRecord
	for _, snap := range snaps {
		if snap.Corrupt() {
			return nil, i18n.WrapS(ports.ErrCorruptData, snap.Err(), i18n.KeyHostStoreWALGenerationCorrupt, i18n.Uint64("generation", snap.Generation()))
		}
		out = append(out, snap.Records()...)
	}
	return out, nil
}

func (s *WALJournalStore) LoadGenerations(ctx context.Context, transferID security.OperationID) ([]ports.JournalGenerationSnapshot, error) {
	lockTarget, err := s.prepareTransferOp(ctx, transferID)
	if err != nil {
		return nil, err
	}
	var snaps []ports.JournalGenerationSnapshot
	err = s.fs.WithRoot(s.rootDir, func(root ports.RootHandle) error {
		if dErr := s.requireJournalDir(root); dErr != nil {
			return dErr
		}
		if gens, gErr := s.listGenerationsLocked(root, transferID); gErr != nil {
			return gErr
		} else if len(gens) == 0 {
			return ports.ErrNotFound
		}
		return osfs.WithSidecarLock(ctx, root, lockTarget, ports.LockShared, storeFilePerm, func(ports.LockedFile) error {
			var lErr error
			snaps, lErr = s.loadGenerationsLocked(root, transferID)
			return lErr
		})
	})
	return snaps, err
}

func (s *WALJournalStore) requireJournalDir(root ports.RootHandle) error {
	exists, err := checkLstatDirWithAncestors(root, s.journalDir)
	if err != nil {
		return err
	}
	if !exists {
		return ports.ErrNotFound
	}
	return nil
}

func (s *WALJournalStore) PruneGeneration(ctx context.Context, transferID security.OperationID, generation uint64) error {
	lockTarget, err := s.prepareTransferOp(ctx, transferID)
	if err != nil {
		return err
	}
	if generation == 0 {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostValueMustBeNonZero, i18n.Str("field", "generation"))
	}
	walDest, err := s.walFileDest(transferID, generation)
	if err != nil {
		return err
	}
	return s.fs.WithRoot(s.rootDir, func(root ports.RootHandle) error {
		return s.pruneInRoot(ctx, root, lockTarget, walDest)
	})
}

func (s *WALJournalStore) pruneInRoot(ctx context.Context, root ports.RootHandle, lockTarget, walDest pathalg.LocalRootedDest) error {
	if err := s.requireJournalDir(root); err != nil {
		return err
	}
	if exists, cErr := checkLstatRegular(root, walDest); cErr != nil {
		return cErr
	} else if !exists {
		return ports.ErrNotFound
	}
	return osfs.WithSidecarLock(ctx, root, lockTarget, ports.LockExclusive, storeFilePerm, func(ports.LockedFile) error {
		return root.Remove(walDest)
	})
}

// PruneSupersededGeneration 在排他条带锁内原子重读并复核目标世代仍严格低于磁盘最高世代、
// 不含 CommitStarted/Committed 标记且无不确定/不可验证状态后才执行删除，根除 LoadGenerations -> PruneGeneration TOCTOU。
func (s *WALJournalStore) PruneSupersededGeneration(ctx context.Context, transferID security.OperationID, generation uint64) error {
	lockTarget, err := s.prepareTransferOp(ctx, transferID)
	if err != nil {
		return err
	}
	if generation == 0 {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostValueMustBeNonZero, i18n.Str("field", "generation"))
	}
	walDest, err := s.walFileDest(transferID, generation)
	if err != nil {
		return err
	}
	return s.fs.WithRoot(s.rootDir, func(root ports.RootHandle) error {
		return s.pruneSupersededInRoot(ctx, root, transferID, generation, lockTarget, walDest)
	})
}

func (s *WALJournalStore) pruneSupersededInRoot(
	ctx context.Context,
	root ports.RootHandle,
	transferID security.OperationID,
	generation uint64,
	lockTarget, walDest pathalg.LocalRootedDest,
) error {
	if err := s.requireJournalDir(root); err != nil {
		return err
	}
	if exists, cErr := checkLstatRegular(root, walDest); cErr != nil {
		return cErr
	} else if !exists {
		return ports.ErrNotFound
	}
	return osfs.WithSidecarLock(ctx, root, lockTarget, ports.LockExclusive, storeFilePerm, func(ports.LockedFile) error {
		snaps, lErr := s.loadGenerationsLocked(root, transferID)
		if lErr != nil {
			return lErr
		}
		if err := verifySafeToPruneSupersededLocked(transferID, generation, snaps); err != nil {
			return err
		}
		return root.Remove(walDest)
	})
}

func verifySafeToPruneSupersededLocked(transferID security.OperationID, targetGen uint64, snaps []ports.JournalGenerationSnapshot) error {
	if len(snaps) == 0 {
		return ports.ErrNotFound
	}
	targetIdx := slices.IndexFunc(snaps, func(s ports.JournalGenerationSnapshot) bool { return s.Generation() == targetGen })
	if targetIdx < 0 {
		return ports.ErrNotFound
	}
	highest := snaps[len(snaps)-1]
	if targetGen >= highest.Generation() || highest.Corrupt() {
		return ports.ErrRevisionConflict
	}
	for _, snap := range snaps {
		if err := verifySnapNoUncertaintyForPrune(snap); err != nil {
			return err
		}
	}
	hiRecs := highest.Records()
	hiSt, _, _, hiErr := fsm.RecoverTransferFromJournal(hiRecs)
	if hiErr != nil || hiSt == nil || !fsm.TransferMetaOf(hiSt).TransferID().Equal(transferID) {
		return ports.ErrRevisionConflict
	}
	hiMeta := fsm.TransferMetaOf(hiSt)
	for _, lo := range snaps[:len(snaps)-1] {
		if err := verifyLowerSafeToSupersedeLocked(lo, lo.Generation() == targetGen, hiRecs, hiMeta); err != nil {
			return err
		}
	}
	return nil
}

func verifySnapNoUncertaintyForPrune(snap ports.JournalGenerationSnapshot) error {
	if snap.Corrupt() {
		if errors.Is(snap.Err(), ports.ErrLimitExceeded) || slices.ContainsFunc(snap.PartialRecords(), isWALCommitMarker) {
			return ports.ErrRevisionConflict
		}
		if st, _, _, rErr := fsm.RecoverTransferFromJournal(snap.PartialRecords()); rErr == nil && st != nil && st.Kind() == fsm.TransferKindVerifying {
			return ports.ErrRevisionConflict
		}
		return nil
	}
	if st, _, _, rErr := fsm.RecoverTransferFromJournal(snap.Records()); rErr != nil || st == nil || st.Kind() == fsm.TransferKindUncertainCommit {
		return ports.ErrRevisionConflict
	}
	return nil
}

func verifyLowerSafeToSupersedeLocked(
	lo ports.JournalGenerationSnapshot,
	isTarget bool,
	hiRecs []fsm.TransferJournalRecord,
	hiMeta fsm.TransferMeta,
) error {
	if lo.Corrupt() {
		return verifyCorruptLowerSafeToSupersedeLocked(lo, hiMeta)
	}
	recs := lo.Records()
	if isTarget && slices.ContainsFunc(recs, isWALCommitMarker) {
		return ports.ErrRevisionConflict
	}
	if _, _, _, dErr := fsm.RecoverTransferFromDualJournal(recs, hiRecs); dErr != nil {
		return ports.ErrRevisionConflict
	}
	return nil
}

// verifyCorruptLowerSafeToSupersedeLocked permits superseding a corrupt lower generation ONLY when
// its intact prefix validly replays to pre-commit TransferKindAborted with matching transfer identity,
// proving the corrupted tail could never have held CommitStarted/Committed.
func verifyCorruptLowerSafeToSupersedeLocked(lo ports.JournalGenerationSnapshot, hiMeta fsm.TransferMeta) error {
	partial := lo.PartialRecords()
	if len(partial) == 0 || slices.ContainsFunc(partial, isWALCommitMarker) {
		return ports.ErrRevisionConflict
	}
	loSt, _, _, loErr := fsm.RecoverTransferFromJournal(partial)
	if loErr != nil || loSt == nil || loSt.Kind() != fsm.TransferKindAborted {
		return ports.ErrRevisionConflict
	}
	loMeta := fsm.TransferMetaOf(loSt)
	if loMeta.Generation() != lo.Generation() || !sameTransferMetaIdentity(loMeta, hiMeta) {
		return ports.ErrRevisionConflict
	}
	return nil
}

func sameTransferMetaIdentity(a, b fsm.TransferMeta) bool {
	expA, okA := a.ExpectedDigest().Get()
	expB, okB := b.ExpectedDigest().Get()
	return a.TransferID().Equal(b.TransferID()) &&
		a.Dest().Equal(b.Dest()) &&
		a.TotalBytes() == b.TotalBytes() &&
		okA == okB && (!okA || expA.Equal(expB))
}

func (s *WALJournalStore) ListActive(ctx context.Context) ([]security.OperationID, error) {
	if err := checkCtxReady(ctx, s != nil && s.valid, "WALJournalStore"); err != nil {
		return nil, err
	}
	var ids []security.OperationID
	err := s.fs.WithRoot(s.rootDir, func(root ports.RootHandle) error {
		if exists, cErr := checkLstatDirWithAncestors(root, s.journalDir); cErr != nil || !exists {
			return cErr
		}
		entries, rErr := root.ReadDir(algebraic.Some(s.journalDir))
		if rErr != nil {
			return rErr
		}
		var lErr error
		ids, lErr = collectActiveTransferIDs(entries)
		return lErr
	})
	if errors.Is(err, ports.ErrNotFound) {
		return nil, nil
	}
	return ids, err
}

func collectActiveTransferIDs(entries []ports.LocalDirEntry) ([]security.OperationID, error) {
	seen := make(map[security.OperationID]struct{})
	for _, e := range entries {
		id, _, pErr := parseWALFileName(e.Name())
		if pErr != nil {
			continue
		}
		if err := ensureRegularWALEntry(e); err != nil {
			return nil, err
		}
		seen[id] = struct{}{}
	}
	if len(seen) == 0 {
		return nil, nil
	}
	ids := slices.Collect(maps.Keys(seen))
	slices.SortFunc(ids, security.OperationID.Compare)
	return ids, nil
}

func (s *WALJournalStore) Delete(ctx context.Context, transferID security.OperationID) error {
	lockTarget, err := s.prepareTransferOp(ctx, transferID)
	if err != nil {
		return err
	}
	return s.fs.WithRoot(s.rootDir, func(root ports.RootHandle) error {
		return s.deleteInRoot(ctx, root, transferID, lockTarget)
	})
}

func (s *WALJournalStore) prepareTransferOp(ctx context.Context, transferID security.OperationID) (pathalg.LocalRootedDest, error) {
	if err := checkCtxReady(ctx, s != nil && s.valid, "WALJournalStore"); err != nil {
		return algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	if !transferID.IsValid() {
		return algebraic.Zero[pathalg.LocalRootedDest](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "transferID"))
	}
	return s.transferLockTarget(transferID)
}

func (s *WALJournalStore) deleteInRoot(ctx context.Context, root ports.RootHandle, transferID security.OperationID, lockTarget pathalg.LocalRootedDest) error {
	if err := s.requireJournalDir(root); err != nil {
		return err
	}
	if gens, gErr := s.listGenerationsLocked(root, transferID); gErr != nil {
		return gErr
	} else if len(gens) == 0 {
		return ports.ErrNotFound
	}
	return osfs.WithSidecarLock(ctx, root, lockTarget, ports.LockExclusive, storeFilePerm, func(ports.LockedFile) error {
		return s.removeAllGenerationsLocked(root, transferID)
	})
}

func (s *WALJournalStore) removeAllGenerationsLocked(root ports.RootHandle, transferID security.OperationID) error {
	gens, err := s.listGenerationsLocked(root, transferID)
	if err != nil {
		return err
	}
	if len(gens) == 0 {
		return ports.ErrNotFound
	}
	for _, gen := range gens {
		walDest, dErr := s.walFileDest(transferID, gen)
		if dErr != nil {
			return dErr
		}
		if rmErr := root.Remove(walDest); rmErr != nil && !errors.Is(rmErr, ports.ErrNotFound) {
			return rmErr
		}
	}
	return nil
}

func (s *WALJournalStore) loadGenerationsLocked(root ports.RootHandle, transferID security.OperationID) ([]ports.JournalGenerationSnapshot, error) {
	gens, err := s.listGenerationsLocked(root, transferID)
	if err != nil {
		return nil, err
	}
	if len(gens) == 0 {
		return nil, ports.ErrNotFound
	}
	snaps := make([]ports.JournalGenerationSnapshot, 0, len(gens))
	for _, gen := range gens {
		snap, gErr := s.readSingleGenerationLocked(root, transferID, gen)
		if gErr != nil {
			return nil, gErr
		}
		snaps = append(snaps, snap)
	}
	return snaps, nil
}

func (s *WALJournalStore) listGenerationsLocked(root ports.RootHandle, transferID security.OperationID) ([]uint64, error) {
	entries, err := root.ReadDir(algebraic.Some(s.journalDir))
	if errors.Is(err, ports.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var gens []uint64
	for _, e := range entries {
		id, gen, pErr := parseWALFileName(e.Name())
		if pErr != nil || !id.Equal(transferID) {
			continue
		}
		if err := ensureRegularWALEntry(e); err != nil {
			return nil, err
		}
		gens = append(gens, gen)
	}
	slices.Sort(gens)
	return slices.Compact(gens), nil
}

func ensureRegularWALEntry(e ports.LocalDirEntry) error {
	if e.IsRegular() {
		return nil
	}
	if e.IsSymlink() {
		return i18n.EF(ports.ErrSymlinkRejected, i18n.KeyHostPathIsSymlink, i18n.BoundStr("path", e.Name()))
	}
	return i18n.EF(ports.ErrNotRegularFile, i18n.KeyHostPathNotRegular, i18n.BoundStr("path", e.Name()))
}

func (s *WALJournalStore) readSingleGenerationLocked(root ports.RootHandle, transferID security.OperationID, gen uint64) (ports.JournalGenerationSnapshot, error) {
	snap, _, err := s.readSingleGenerationWithSizeLocked(root, transferID, gen)
	return snap, err
}

func (s *WALJournalStore) readSingleGenerationWithSizeLocked(root ports.RootHandle, transferID security.OperationID, gen uint64) (ports.JournalGenerationSnapshot, int64, error) {
	walDest, err := s.walFileDest(transferID, gen)
	if err != nil {
		return algebraic.Zero[ports.JournalGenerationSnapshot](), 0, err
	}
	raw, err := root.ReadAllBounded(walDest, s.limits)
	if err != nil {
		if errors.Is(err, ports.ErrLimitExceeded) || errors.Is(err, ports.ErrCorruptData) {
			snap, sErr := ports.NewCorruptJournalGenerationSnapshot(gen, domi18n.WrapSentinel(ports.ErrCorruptData, err))
			return snap, 0, sErr
		}
		return algebraic.Zero[ports.JournalGenerationSnapshot](), 0, err
	}
	snap, pErr := parseWALGenerationBytes(transferID, gen, raw)
	return snap, int64(len(raw)), pErr
}

// transferLockTarget 将 TransferID 哈希至 64 个固定永不删除的条带锁，根除 Unix flock+unlink 竞态与孤儿锁泄漏。
func (s *WALJournalStore) transferLockTarget(id security.OperationID) (pathalg.LocalRootedDest, error) {
	bucket := crc32.ChecksumIEEE([]byte(id.String())) % walLockStripeCount
	return s.journalDir.JoinComponent(fmt.Sprintf(".stripe_%02x", bucket))
}

func (s *WALJournalStore) walFileDest(id security.OperationID, gen uint64) (pathalg.LocalRootedDest, error) {
	name := fmt.Sprintf("%s%s%d%s", encodeJournalKey(id), walGenMarker, gen, walFileSuffix)
	return s.journalDir.JoinComponent(name)
}
