package offline

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type verifiedVaultSnapshot struct {
	meta    parsedVaultMeta
	metaRaw []byte
	items   []verifiedVaultSnapshotItem
}

type verifiedVaultSnapshotItem struct {
	fileName string
	raw      []byte
}

func (v *Vault) Clone(ctx context.Context, req ports.VaultCloneRequest) (ports.VaultCloneReport, error) {
	var zero ports.VaultCloneReport
	if err := v.checkControlArgs(ctx, nil, false); err != nil {
		return zero, err
	}
	if !req.IsValid() || req.DestDir().Equal(v.rootDir) {
		return zero, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "VaultCloneRequest"))
	}
	snap, err := v.readVerifiedSnapshotLocked(ctx, v.rootDir, true)
	if err != nil {
		return zero, err
	}
	copiedItems, verifiedFiles, err := v.writeVerifiedSnapshot(ctx, req.DestDir(), snap, req.Overwrite(), false)
	if err != nil {
		return zero, err
	}
	return ports.NewVaultCloneReport(ports.VaultCloneReportSpec{
		DestDir: req.DestDir(), Generation: snap.meta.generation,
		CopiedItems: copiedItems, VerifiedFiles: verifiedFiles,
	})
}

func (v *Vault) Restore(ctx context.Context, req ports.VaultRestoreRequest) (ports.VaultRestoreReport, error) {
	var zero ports.VaultRestoreReport
	if err := v.checkControlArgs(ctx, nil, false); err != nil {
		return zero, err
	}
	if !req.IsValid() || req.SourceDir().Equal(v.rootDir) {
		return zero, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "VaultRestoreRequest"))
	}
	if v.readOnly {
		return zero, errReadOnlyAction("restore")
	}
	snap, err := v.readVerifiedSnapshotLocked(ctx, req.SourceDir(), false)
	if err != nil {
		return zero, err
	}
	restoredItems, verifiedFiles, err := v.writeVerifiedSnapshot(ctx, v.rootDir, snap, req.Force(), true)
	if err != nil {
		return zero, err
	}
	return ports.NewVaultRestoreReport(ports.VaultRestoreReportSpec{
		SourceDir: req.SourceDir(), Generation: snap.meta.generation,
		RestoredItems: restoredItems, VerifiedFiles: verifiedFiles,
	})
}

func (v *Vault) lockForRestore(meta parsedVaultMeta, updateMetaState bool) {
	v.mu.Lock()
	v.clearSessionLocked(true)
	if updateMetaState {
		v.storeNames = slices.Clone(meta.stores)
		if meta.kdf == kdfArgon2id {
			v.unlockMode, v.kdfParams = UnlockModePassphrase, meta.params
			v.keyFileFS, v.keyFileDir, v.keyFileName = nil, algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest]()
		} else if meta.kdf == kdfHKDFSHA256 && v.keyFileDir.IsValid() && v.keyFileName.IsValid() {
			v.unlockMode = UnlockModeKeyFile
		}
	}
	v.mu.Unlock()
}

func (v *Vault) readVerifiedSnapshotLocked(ctx context.Context, srcDir pathalg.LocalDir, useExclusiveLock bool) (verifiedVaultSnapshot, error) {
	md, err := metaDest()
	if err != nil {
		return verifiedVaultSnapshot{}, err
	}
	var snap verifiedVaultSnapshot
	err = v.fs.WithRoot(srcDir, func(root ports.RootHandle) error {
		if _, sErr := root.Stat(md); errors.Is(sErr, ports.ErrNotFound) {
			return ports.ErrNotFound
		} else if sErr != nil {
			return sErr
		}
		if useExclusiveLock {
			return osfs.WithSidecarLock(ctx, root, md, ports.LockExclusive, vaultFilePerm, func(ports.LockedFile) error {
				var rErr error
				snap, rErr = collectVerifiedSnapshotInRoot(root, md)
				return rErr
			})
		}
		var rErr error
		snap, rErr = readSnapshotWithSharedSidecarLock(ctx, root, md)
		return rErr
	})
	return snap, err
}

func readSnapshotWithSharedSidecarLock(ctx context.Context, root ports.RootHandle, md pathalg.LocalRootedDest) (verifiedVaultSnapshot, error) {
	lockDest, err := osfs.SidecarLockDest(md)
	if err != nil {
		return verifiedVaultSnapshot{}, err
	}
	var snap verifiedVaultSnapshot
	// Prefer read-only open when the sidecar lock file already exists so read-only backup directories still acquire a shared lock.
	entered := false
	err = root.WithLockedFile(ctx, lockDest, ports.LockShared, false, 0, func(ports.LockedFile) error {
		entered = true
		var rErr error
		snap, rErr = collectVerifiedSnapshotInRoot(root, md)
		return rErr
	})
	if entered || err == nil {
		return snap, err
	}
	if sys.IsReadOnlyFSErr(err) {
		// Exotic read-only mount where locking an existing sidecar file returns EROFS/ERROR_WRITE_PROTECT;
		// no concurrent local writer can mutate a read-only filesystem.
		return collectVerifiedSnapshotInRoot(root, md)
	}
	if !errors.Is(err, ports.ErrNotFound) {
		return snap, err
	}
	entered = false
	err = osfs.WithSidecarLock(ctx, root, md, ports.LockShared, vaultFilePerm, func(ports.LockedFile) error {
		entered = true
		var rErr error
		snap, rErr = collectVerifiedSnapshotInRoot(root, md)
		return rErr
	})
	if !entered && isReadOnlySidecarLockErr(err) {
		// Source directory is read-only and has no sidecar lock file; no concurrent local writer can mutate it.
		return collectVerifiedSnapshotInRoot(root, md)
	}
	return snap, err
}

func isReadOnlySidecarLockErr(err error) bool {
	return err != nil && (errors.Is(err, ports.ErrPermissionDenied) || errors.Is(err, fs.ErrPermission) || sys.IsReadOnlyFSErr(err))
}

func collectVerifiedSnapshotInRoot(root ports.RootHandle, md pathalg.LocalRootedDest) (verifiedVaultSnapshot, error) {
	meta, metaRaw, err := readMetaInRootLocked(root, md)
	if err != nil {
		return verifiedVaultSnapshot{}, err
	}
	dirDest, files, err := listActiveItemFiles(root, meta.activeItemsDir())
	if err != nil {
		return verifiedVaultSnapshot{}, err
	}
	limits, err := ports.NewReadLimits(vaultItemMaxBytes)
	if err != nil {
		return verifiedVaultSnapshot{}, err
	}
	items := make([]verifiedVaultSnapshotItem, 0, len(files))
	for _, fileName := range files {
		itemDest, jErr := dirDest.JoinComponent(fileName)
		if jErr != nil {
			return verifiedVaultSnapshot{}, jErr
		}
		raw, rErr := root.ReadAllBounded(itemDest, limits)
		if rErr != nil {
			return verifiedVaultSnapshot{}, rErr
		}
		ref, _, dErr := decodeVaultItemAnyRef(raw)
		if dErr != nil {
			return verifiedVaultSnapshot{}, dErr
		}
		if itemFileNameForRef(ref) != fileName {
			return verifiedVaultSnapshot{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "ref"))
		}
		items = append(items, verifiedVaultSnapshotItem{fileName: fileName, raw: raw})
	}
	return verifiedVaultSnapshot{meta: meta, metaRaw: metaRaw, items: items}, nil
}

func (v *Vault) writeVerifiedSnapshot(ctx context.Context, dstDir pathalg.LocalDir, snap verifiedVaultSnapshot, allowOverwrite, isRestore bool) (uint64, uint64, error) {
	md, err := metaDest()
	if err != nil {
		return 0, 0, err
	}
	txHex, err := v.generateTxHex()
	if err != nil {
		return 0, 0, err
	}
	if err := v.fs.EnsureRoot(dstDir, vaultDirPerm); err != nil {
		return 0, 0, err
	}
	var copiedItems, verifiedFiles uint64
	err = v.fs.WithRoot(dstDir, func(root ports.RootHandle) error {
		return osfs.WithSidecarLock(ctx, root, md, ports.LockExclusive, vaultFilePerm, func(lf ports.LockedFile) error {
			var (
				nextEpoch uint64
				wErr      error
			)
			copiedItems, verifiedFiles, nextEpoch, wErr = v.writeVerifiedSnapshotUnderLock(root, lf, md, snap, txHex, allowOverwrite, isRestore)
			if wErr != nil {
				if isRestore {
					return v.evictAfterMaintErr(ctx, nextEpoch, wErr)
				}
				return wErr
			}
			if isRestore {
				return v.evictSessionCacheCleanup(ctx, nextEpoch)
			}
			return nil
		})
	})
	return copiedItems, verifiedFiles, err
}

func (v *Vault) writeVerifiedSnapshotUnderLock(
	root ports.RootHandle,
	lf ports.LockedFile,
	md pathalg.LocalRootedDest,
	snap verifiedVaultSnapshot,
	txHex string,
	allowOverwrite, isRestore bool,
) (uint64, uint64, uint64, error) {
	if err := checkSnapshotOverwriteGuard(root, md, allowOverwrite); err != nil {
		return 0, 0, 0, err
	}
	if isRestore {
		v.lockForRestore(snap.meta, false)
		defer v.lockForRestore(snap.meta, false)
	}
	copiedItems, verifiedFiles, nextEpoch, wErr := writeSnapshotFilesAtomicLocked(root, lf, md, snap, txHex, isRestore)
	if wErr == nil && isRestore {
		v.lockForRestore(snap.meta, true)
	}
	return copiedItems, verifiedFiles, nextEpoch, wErr
}

func checkSnapshotOverwriteGuard(root ports.RootHandle, md pathalg.LocalRootedDest, allowOverwrite bool) error {
	if allowOverwrite {
		return nil
	}
	if _, err := root.Stat(md); err == nil {
		return ports.ErrAlreadyExists
	} else if !errors.Is(err, ports.ErrNotFound) {
		return err
	}
	return nil
}

func writeSnapshotFilesAtomicLocked(root ports.RootHandle, lf ports.LockedFile, md pathalg.LocalRootedDest, snap verifiedVaultSnapshot, txHex string, isRestore bool) (uint64, uint64, uint64, error) {
	activeDir, itemsDirField, dirDest, err := chooseSnapshotTargetDir(root, md, snap.meta.generation, txHex)
	if err != nil {
		return 0, 0, 0, err
	}
	metaBytes, err := snapshotMetaBytesForTarget(snap, itemsDirField)
	if err != nil {
		return 0, 0, 0, err
	}
	metaLimits, err := ports.NewReadLimits(vaultMetaMaxBytes)
	if err != nil {
		return 0, 0, 0, err
	}
	stageDest, err := pathalg.ParseLocalRootedDest(restoreStagePrefix + "stage-" + txHex)
	if err != nil {
		return 0, 0, 0, err
	}
	if _, sErr := root.Lstat(stageDest); sErr == nil {
		return 0, 0, 0, ports.ErrAlreadyExists
	} else if !errors.Is(sErr, ports.ErrNotFound) {
		return 0, 0, 0, sErr
	}
	copiedItems, verifiedFiles, err := stageVerifiedSnapshotItems(root, stageDest, snap.items)
	if err != nil {
		_, _, _, _ = removeDirTreeInRoot(root, stageDest, 0)
		return copiedItems, verifiedFiles, 0, err
	}
	if err := root.Rename(stageDest, dirDest); err != nil {
		_, _, _, _ = removeDirTreeInRoot(root, stageDest, 0)
		return copiedItems, verifiedFiles, 0, err
	}
	var nextEpoch uint64
	if isRestore {
		nextEpoch, err = bumpSessionEpochLocked(lf)
		if err != nil {
			_, _, _, _ = removeDirTreeInRoot(root, dirDest, 0)
			return copiedItems, verifiedFiles, 0, err
		}
	}
	if err := commitAndVerifySnapshotMeta(root, md, dirDest, activeDir, metaBytes, metaLimits); err != nil {
		return copiedItems, verifiedFiles, nextEpoch, err
	}
	cleanInactiveItemDirsBestEffort(root, activeDir)
	return copiedItems, verifiedFiles + 1, nextEpoch, nil
}

func chooseSnapshotTargetDir(root ports.RootHandle, md pathalg.LocalRootedDest, snapGen uint64, txHex string) (activeDir, itemsDirField string, dirDest pathalg.LocalRootedDest, err error) {
	defaultDir := itemsDirNameForGen(snapGen)
	defaultDest, err := pathalg.ParseLocalRootedDest(defaultDir)
	if err != nil {
		return "", "", dirDest, err
	}
	canUseDefault, err := canUseDefaultSnapshotDir(root, md, defaultDir, defaultDest)
	if err != nil {
		return "", "", dirDest, err
	}
	if canUseDefault {
		return defaultDir, "", defaultDest, nil
	}
	slotDir := itemsDirNameForGenSlot(snapGen, txHex)
	slotDest, err := pathalg.ParseLocalRootedDest(slotDir)
	if err != nil {
		return "", "", dirDest, err
	}
	if _, sErr := root.Lstat(slotDest); sErr == nil {
		return "", "", dirDest, ports.ErrAlreadyExists
	} else if !errors.Is(sErr, ports.ErrNotFound) {
		return "", "", dirDest, sErr
	}
	return slotDir, slotDir, slotDest, nil
}

func canUseDefaultSnapshotDir(root ports.RootHandle, md pathalg.LocalRootedDest, defaultDir string, defaultDest pathalg.LocalRootedDest) (bool, error) {
	if _, sErr := root.Lstat(defaultDest); sErr == nil {
		return false, nil
	} else if !errors.Is(sErr, ports.ErrNotFound) {
		return false, sErr
	}
	if _, mErr := root.Lstat(md); errors.Is(mErr, ports.ErrNotFound) {
		return true, nil
	} else if mErr != nil {
		return false, mErr
	}
	curMeta, _, err := readMetaInRootLocked(root, md)
	if err != nil {
		return false, nil
	}
	return curMeta.activeItemsDir() != defaultDir, nil
}

func snapshotMetaBytesForTarget(snap verifiedVaultSnapshot, targetItemsDirField string) ([]byte, error) {
	if snap.meta.itemsDir == targetItemsDirField {
		return snap.metaRaw, nil
	}
	metaToWrite := snap.meta
	metaToWrite.itemsDir = targetItemsDirField
	return encodeVaultMeta(metaToWrite)
}

func commitAndVerifySnapshotMeta(
	root ports.RootHandle,
	md, dirDest pathalg.LocalRootedDest,
	activeDir string,
	metaBytes []byte,
	metaLimits ports.ReadLimits,
) error {
	if err := writeAtomicBytes(root, md, metaBytes); err != nil {
		rollbackStagedTargetIfUncommitted(root, md, dirDest, activeDir, metaBytes)
		return err
	}
	got, err := root.ReadAllBounded(md, metaLimits)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, metaBytes) {
		return ports.ErrCorruptData
	}
	return nil
}

func rollbackStagedTargetIfUncommitted(root ports.RootHandle, md, dirDest pathalg.LocalRootedDest, activeDir string, targetMetaBytes []byte) {
	meta, raw, err := readMetaInRootLocked(root, md)
	if errors.Is(err, ports.ErrNotFound) {
		// No vault.meta.json exists on disk (e.g., brand-new Clone failed before meta commit); proven uncommitted.
		_, _, _, _ = removeDirTreeInRoot(root, dirDest, 0)
		return
	}
	if err != nil {
		// Fail-safe: cannot prove vault.meta.json remained uncommitted; retain dirDest.
		return
	}
	if meta.activeItemsDir() == activeDir || bytes.Equal(raw, targetMetaBytes) {
		return
	}
	_, _, _, _ = removeDirTreeInRoot(root, dirDest, 0)
}

func stageVerifiedSnapshotItems(root ports.RootHandle, stageDest pathalg.LocalRootedDest, items []verifiedVaultSnapshotItem) (uint64, uint64, error) {
	if err := root.MkdirAll(stageDest, vaultDirPerm); err != nil {
		return 0, 0, err
	}
	itemLimits, err := ports.NewReadLimits(vaultItemMaxBytes)
	if err != nil {
		return 0, 0, err
	}
	var copiedItems, verifiedFiles uint64
	for _, it := range items {
		dst, jErr := stageDest.JoinComponent(it.fileName)
		if jErr != nil {
			return copiedItems, verifiedFiles, jErr
		}
		if err := writeAndVerifyRawBytes(root, dst, it.raw, itemLimits); err != nil {
			return copiedItems, verifiedFiles, err
		}
		copiedItems++
		verifiedFiles++
	}
	return copiedItems, verifiedFiles, nil
}

func writeAndVerifyRawBytes(root ports.RootHandle, dest pathalg.LocalRootedDest, want []byte, limits ports.ReadLimits) error {
	if err := writeAtomicBytes(root, dest, want); err != nil {
		return err
	}
	got, err := root.ReadAllBounded(dest, limits)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return ports.ErrCorruptData
	}
	return nil
}

func cleanInactiveItemDirsBestEffort(root ports.RootHandle, activeDirName string) {
	entries, err := root.ReadDir(algebraic.None[pathalg.LocalRootedDest]())
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() && isStaleReencryptDirName(e.Name(), activeDirName) {
			if dirDest, dErr := pathalg.ParseLocalRootedDest(e.Name()); dErr == nil {
				_, _, _, _ = removeDirTreeInRoot(root, dirDest, 0)
			}
		}
	}
}
