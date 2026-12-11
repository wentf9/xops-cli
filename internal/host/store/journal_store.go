package store

import (
	"context"
	"errors"
	"fmt"
	"hash/crc32"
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
	walKeyPrefix       = "j_"
	walFileSuffix      = ".wal"
	walGenMarker       = ".g"
	walLockExt         = ".lock"
	walLockStripeCount = 64
	walMinFrameLen     = len(walFrameVersionPrefix) + walCRC32HexLen + 1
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
			return root.AppendLine(walDest, storeFilePerm, frame)
		})
	})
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
	walDest, err := s.walFileDest(transferID, gen)
	if err != nil {
		return algebraic.Zero[ports.JournalGenerationSnapshot](), err
	}
	raw, err := root.ReadAllBounded(walDest, s.limits)
	if err != nil {
		if errors.Is(err, ports.ErrLimitExceeded) || errors.Is(err, ports.ErrCorruptData) {
			return ports.NewCorruptJournalGenerationSnapshot(gen, domi18n.WrapSentinel(ports.ErrCorruptData, err))
		}
		return algebraic.Zero[ports.JournalGenerationSnapshot](), err
	}
	return parseWALGenerationBytes(transferID, gen, raw)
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
