package offline

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// Prune 清理离线凭据库中已确认孤立的暂存文件与中断重加密残余目录（支持 DryRun 只读规划）；
// 安全红线：物理禁止删除活跃 .lock 旁路锁文件或有效数据条目。
func (v *Vault) Prune(ctx context.Context, req ports.VaultPruneRequest) (ports.VaultPruneReport, error) {
	var zero ports.VaultPruneReport
	if err := v.checkControlArgs(ctx, nil, false); err != nil {
		return zero, err
	}
	if !req.IsValid() {
		return zero, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "VaultPruneRequest"))
	}
	if !req.DryRun() && v.readOnly {
		return zero, errReadOnlyAction("prune")
	}
	md, err := metaDest()
	if err != nil {
		return zero, err
	}
	lockMode := ports.LockExclusive
	if req.DryRun() {
		lockMode = ports.LockShared
	}
	spec := ports.VaultPruneReportSpec{DryRun: req.DryRun()}
	err = v.withMetaLocked(ctx, md, lockMode, func(root ports.RootHandle) error {
		meta, _, rErr := readMetaInRootLocked(root, md)
		if rErr != nil {
			return rErr
		}
		return pruneInRootLocked(root, meta.generation, req.DryRun(), &spec)
	})
	if err != nil {
		return zero, err
	}
	return ports.NewVaultPruneReport(spec)
}

func pruneInRootLocked(root ports.RootHandle, activeGen uint64, dryRun bool, spec *ports.VaultPruneReportSpec) error {
	activeDir := itemsDirNameForGen(activeGen)
	entries, err := root.ReadDir(algebraic.None[pathalg.LocalRootedDest]())
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := pruneRootEntry(root, e, activeDir, dryRun, spec); err != nil {
			return err
		}
	}
	return pruneActiveItemsDir(root, activeDir, dryRun, spec)
}

func pruneRootEntry(root ports.RootHandle, e ports.LocalDirEntry, activeDir string, dryRun bool, spec *ports.VaultPruneReportSpec) error {
	name := e.Name()
	if isLockFileName(name) {
		spec.SkippedActiveLocks++
		return nil
	}
	if e.IsRegular() && isOrphanTempFileName(name) {
		return pruneTempFile(root, algebraic.None[pathalg.LocalRootedDest](), e, dryRun, spec)
	}
	if e.IsDir() && isStaleReencryptDirName(name, activeDir) {
		dirDest, err := pathalg.ParseLocalRootedDest(name)
		if err != nil {
			return err
		}
		return pruneStaleDir(root, dirDest, dryRun, spec)
	}
	return nil
}

func pruneActiveItemsDir(root ports.RootHandle, activeDir string, dryRun bool, spec *ports.VaultPruneReportSpec) error {
	dirDest, err := pathalg.ParseLocalRootedDest(activeDir)
	if err != nil {
		return err
	}
	entries, err := root.ReadDir(algebraic.Some(dirDest))
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if isLockFileName(e.Name()) {
			spec.SkippedActiveLocks++
		} else if e.IsRegular() && isOrphanTempFileName(e.Name()) {
			if err := pruneTempFile(root, algebraic.Some(dirDest), e, dryRun, spec); err != nil {
				return err
			}
		}
	}
	return nil
}

func pruneTempFile(root ports.RootHandle, parent algebraic.Option[pathalg.LocalRootedDest], e ports.LocalDirEntry, dryRun bool, spec *ports.VaultPruneReportSpec) error {
	dest, err := joinOptionalParent(parent, e.Name())
	if err != nil {
		return err
	}
	if !dryRun {
		if rmErr := root.Remove(dest); rmErr != nil && !errors.Is(rmErr, ports.ErrNotFound) {
			return rmErr
		}
	}
	spec.RemovedTempFiles++
	if e.Size() > 0 {
		spec.ReclaimedBytes += uint64(e.Size())
	}
	return nil
}

func pruneStaleDir(root ports.RootHandle, dirDest pathalg.LocalRootedDest, dryRun bool, spec *ports.VaultPruneReportSpec) error {
	if dryRun {
		reclaimed, err := measureDirTreeBytes(root, dirDest, 0)
		if err != nil {
			return err
		}
		spec.RemovedReencryptDirs++
		spec.ReclaimedBytes += reclaimed
		return nil
	}
	reclaimed, skippedLocks, removedAll, err := removeDirTreeInRoot(root, dirDest, 0)
	if err != nil {
		return err
	}
	spec.SkippedActiveLocks += skippedLocks
	spec.ReclaimedBytes += reclaimed
	if removedAll {
		spec.RemovedReencryptDirs++
	}
	return nil
}

func measureDirTreeBytes(root ports.RootHandle, dirDest pathalg.LocalRootedDest, depth int) (uint64, error) {
	if depth > 4 {
		return 0, nil
	}
	entries, err := root.ReadDir(algebraic.Some(dirDest))
	if errors.Is(err, ports.ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var total uint64
	for _, e := range entries {
		n, mErr := measureDirEntryBytes(root, dirDest, e, depth)
		if mErr != nil {
			return 0, mErr
		}
		total += n
	}
	return total, nil
}

func measureDirEntryBytes(root ports.RootHandle, parent pathalg.LocalRootedDest, e ports.LocalDirEntry, depth int) (uint64, error) {
	if !e.IsDir() {
		return uint64(max(e.Size(), 0)), nil
	}
	subDest, err := parent.JoinComponent(e.Name())
	if err != nil {
		return 0, err
	}
	return measureDirTreeBytes(root, subDest, depth+1)
}

func removeDirTreeInRoot(root ports.RootHandle, dirDest pathalg.LocalRootedDest, depth int) (uint64, uint64, bool, error) {
	if depth > 4 {
		return 0, 0, false, nil
	}
	entries, err := root.ReadDir(algebraic.Some(dirDest))
	if errors.Is(err, ports.ErrNotFound) {
		return 0, 0, true, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	var reclaimed, skippedLocks uint64
	allEmpty := true
	for _, e := range entries {
		childDest, jErr := dirDest.JoinComponent(e.Name())
		if jErr != nil {
			return reclaimed, skippedLocks, false, jErr
		}
		subBytes, subSkipped, ok, cErr := removeDirEntryInRoot(root, childDest, e, depth)
		reclaimed, skippedLocks = reclaimed+subBytes, skippedLocks+subSkipped
		if cErr != nil {
			return reclaimed, skippedLocks, false, cErr
		}
		allEmpty = allEmpty && ok
	}
	if !allEmpty {
		return reclaimed, skippedLocks, false, nil
	}
	if rmErr := root.Remove(dirDest); rmErr != nil && !errors.Is(rmErr, ports.ErrNotFound) {
		return reclaimed, skippedLocks, false, rmErr
	}
	return reclaimed, skippedLocks, true, nil
}

func removeDirEntryInRoot(root ports.RootHandle, childDest pathalg.LocalRootedDest, e ports.LocalDirEntry, depth int) (uint64, uint64, bool, error) {
	if e.IsDir() {
		return removeDirTreeInRoot(root, childDest, depth+1)
	}
	var size uint64
	if e.Size() > 0 {
		size = uint64(e.Size())
	}
	if isLockFileName(e.Name()) {
		removed, err := osfs.RemoveLockedFileSafely(root, childDest)
		if err != nil || !removed {
			return 0, 1, false, err
		}
		return size, 0, true, nil
	}
	if err := root.Remove(childDest); err != nil && !errors.Is(err, ports.ErrNotFound) {
		return 0, 0, false, err
	}
	return size, 0, true, nil
}
