package offline

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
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

// Clone 将当前离线凭据库在 vault.meta.lock 排他锁下以点时刻一致性快照拷贝至受 ScopedRootFS 约束的目标目录
// （绝不拷贝 .lock 与暂存文件，逐文件回读校验）。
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

// Restore 先完整校验备份源目录的元数据与全部密文条目格式，再持排他锁以独立暂存目录原子切换恢复至目标离线凭据库；
// 安全红线：一旦越过前置校验进入磁盘变更（无论成功还是中途失败），均在排他锁内无条件置入 fail-closed 显式锁定态。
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
	v.aead, v.generation, v.dekKeyID, v.lastActive, v.explicitlyLocked = nil, 0, "", time.Time{}, true
	if updateMetaState {
		v.storeNames = slices.Clone(meta.stores)
		if meta.kdf == kdfArgon2id {
			v.unlockMode, v.kdfParams = UnlockModePassphrase, meta.params
			v.keyFileFS, v.keyFileDir, v.keyFileName = nil, zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest]()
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
		if !useExclusiveLock {
			var rErr error
			snap, rErr = collectVerifiedSnapshotInRoot(root, md)
			return rErr
		}
		return osfs.WithSidecarLock(ctx, root, md, ports.LockExclusive, vaultFilePerm, func(ports.LockedFile) error {
			var rErr error
			snap, rErr = collectVerifiedSnapshotInRoot(root, md)
			return rErr
		})
	})
	return snap, err
}

func collectVerifiedSnapshotInRoot(root ports.RootHandle, md pathalg.LocalRootedDest) (verifiedVaultSnapshot, error) {
	meta, metaRaw, err := readMetaInRootLocked(root, md)
	if err != nil {
		return verifiedVaultSnapshot{}, err
	}
	dirDest, files, err := listActiveItemFiles(root, meta.generation)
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
	txID, err := v.generateDEKKeyID()
	if err != nil {
		return 0, 0, err
	}
	if err := v.fs.EnsureRoot(dstDir, vaultDirPerm); err != nil {
		return 0, 0, err
	}
	var copiedItems, verifiedFiles uint64
	err = v.fs.WithRoot(dstDir, func(root ports.RootHandle) error {
		return osfs.WithSidecarLock(ctx, root, md, ports.LockExclusive, vaultFilePerm, func(ports.LockedFile) error {
			var wErr error
			copiedItems, verifiedFiles, wErr = v.writeVerifiedSnapshotUnderLock(root, md, snap, txID, allowOverwrite, isRestore)
			return wErr
		})
	})
	return copiedItems, verifiedFiles, err
}

func (v *Vault) writeVerifiedSnapshotUnderLock(root ports.RootHandle, md pathalg.LocalRootedDest, snap verifiedVaultSnapshot, txID string, allowOverwrite, isRestore bool) (uint64, uint64, error) {
	if err := checkSnapshotOverwriteGuard(root, md, allowOverwrite); err != nil {
		return 0, 0, err
	}
	if isRestore {
		// 维持 vault.meta.lock -> v.mu 锁序：变更前即置入 fail-closed 锁定态，且 defer 兜底保证任何后续失败均维持锁定态。
		v.lockForRestore(snap.meta, false)
		defer v.lockForRestore(snap.meta, false)
	}
	copiedItems, verifiedFiles, wErr := writeSnapshotFilesAtomicLocked(root, md, snap, txID)
	if wErr == nil && isRestore {
		v.lockForRestore(snap.meta, true)
	}
	return copiedItems, verifiedFiles, wErr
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

func writeSnapshotFilesAtomicLocked(root ports.RootHandle, md pathalg.LocalRootedDest, snap verifiedVaultSnapshot, txID string) (uint64, uint64, error) {
	activeDir := itemsDirNameForGen(snap.meta.generation)
	dirDest, err := pathalg.ParseLocalRootedDest(activeDir)
	if err != nil {
		return 0, 0, err
	}
	stageDest, err := pathalg.ParseLocalRootedDest(restoreStagePrefix + "stage-" + txID)
	if err != nil {
		return 0, 0, err
	}
	oldDest, err := pathalg.ParseLocalRootedDest(restoreStagePrefix + "old-" + txID)
	if err != nil {
		return 0, 0, err
	}
	copiedItems, verifiedFiles, err := stageVerifiedSnapshotItems(root, stageDest, snap.items)
	if err != nil {
		_, _, _, _ = removeDirTreeInRoot(root, stageDest, 0)
		return copiedItems, verifiedFiles, err
	}
	movedOld, err := swapActiveDirForSnapshot(root, dirDest, stageDest, oldDest)
	if err != nil {
		_, _, _, _ = removeDirTreeInRoot(root, stageDest, 0)
		return copiedItems, verifiedFiles, err
	}
	metaLimits, err := ports.NewReadLimits(vaultMetaMaxBytes)
	if err != nil {
		rollbackSnapshotDirSwap(root, dirDest, stageDest, oldDest, movedOld)
		return copiedItems, verifiedFiles, err
	}
	if err := writeAndVerifyRawBytes(root, md, snap.metaRaw, metaLimits); err != nil {
		rollbackSnapshotDirSwap(root, dirDest, stageDest, oldDest, movedOld)
		return copiedItems, verifiedFiles, err
	}
	if movedOld {
		_, _, _, _ = removeDirTreeInRoot(root, oldDest, 0)
	}
	cleanInactiveItemDirsBestEffort(root, activeDir)
	return copiedItems, verifiedFiles + 1, nil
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

func swapActiveDirForSnapshot(root ports.RootHandle, dirDest, stageDest, oldDest pathalg.LocalRootedDest) (bool, error) {
	movedOld := false
	if _, sErr := root.Lstat(dirDest); sErr == nil {
		if rErr := root.Rename(dirDest, oldDest); rErr != nil {
			return false, rErr
		}
		movedOld = true
	} else if !errors.Is(sErr, ports.ErrNotFound) {
		return false, sErr
	}
	if err := root.Rename(stageDest, dirDest); err != nil {
		if movedOld {
			_ = root.Rename(oldDest, dirDest)
		}
		return false, err
	}
	return movedOld, nil
}

func rollbackSnapshotDirSwap(root ports.RootHandle, dirDest, stageDest, oldDest pathalg.LocalRootedDest, movedOld bool) {
	_ = root.Rename(dirDest, stageDest)
	if movedOld {
		_ = root.Rename(oldDest, dirDest)
	}
	_, _, _, _ = removeDirTreeInRoot(root, stageDest, 0)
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
