package applypath

import (
	"encoding/hex"
	"errors"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

const backupSuffixPrefix = ".xops-migrate-bak-"

// StashedEntry 描述 Overwrite=true 期间经同根目录原子 Rename 暂存的既有常规文件或离线库目录，
// 全程零密文入内存；迁移失败时原子 Rename 恢复原位，Dry-Load 与句柄关闭全通过后清理。
type StashedEntry struct {
	Dir      pathalg.LocalDir
	OrigDest pathalg.LocalRootedDest
	BakDest  pathalg.LocalRootedDest
	IsDir    bool
}

// StashExistingFile 在目标常规文件已存在时于同目录生成随机备份名并原子 Rename 暂存（拒绝符号链接与非常规对象）。
func StashExistingFile(
	scopedFS ports.ScopedRootFS,
	entropy ports.Entropy,
	dir pathalg.LocalDir,
	dest pathalg.LocalRootedDest,
) (StashedEntry, bool, error) {
	var stashed StashedEntry
	var didStash bool
	err := scopedFS.WithRoot(dir, func(root ports.RootHandle) error {
		info, lErr := root.Lstat(dest)
		if errors.Is(lErr, ports.ErrNotFound) {
			return nil
		}
		if lErr != nil {
			return lErr
		}
		if info.IsSymlink() {
			return ports.ErrSymlinkRejected
		}
		if !info.IsRegular() {
			return ports.ErrNotRegularFile
		}
		bakDest, bErr := allocUniqueBackupDest(root, entropy, dest.String())
		if bErr != nil {
			return bErr
		}
		if rErr := root.Rename(dest, bakDest); rErr != nil {
			return rErr
		}
		stashed = StashedEntry{Dir: dir, OrigDest: dest, BakDest: bakDest, IsDir: false}
		didStash = true
		return nil
	})
	if errors.Is(err, ports.ErrNotFound) {
		return StashedEntry{}, false, nil
	}
	return stashed, didStash, err
}

// StashExistingVaultDir 在目标离线库目录独立于 targetDir 且可拆分为 (parent, leaf) 时，
// 先核验目录不含旧版 CURRENT 且非符号链接，再于父目录内原子 Rename 暂存；
// 若 vaultDir 与 targetDir 重合或不可拆分，返回 canStash=false 交由上层走原地清理回退。
func StashExistingVaultDir(
	scopedFS ports.ScopedRootFS,
	entropy ports.Entropy,
	vaultDir, targetDir pathalg.LocalDir,
) (stash StashedEntry, didStash, canStash bool, err error) {
	same, err := SamePhysicalPath(vaultDir.String(), targetDir.String())
	if err != nil {
		return StashedEntry{}, false, false, err
	}
	if same {
		return StashedEntry{}, false, false, nil
	}
	parent, leaf, splittable, err := SplitDirParent(vaultDir)
	if err != nil {
		return StashedEntry{}, false, false, err
	}
	if !splittable {
		return StashedEntry{}, false, false, nil
	}
	exists, err := inspectVaultDirForStash(scopedFS, parent, leaf, vaultDir)
	if err != nil || !exists {
		return StashedEntry{}, false, true, err
	}
	err = scopedFS.WithRoot(parent, func(root ports.RootHandle) error {
		bakLeaf, bErr := allocUniqueBackupDest(root, entropy, leaf.String())
		if bErr != nil {
			return bErr
		}
		if rErr := root.Rename(leaf, bakLeaf); rErr != nil {
			return rErr
		}
		stash = StashedEntry{Dir: parent, OrigDest: leaf, BakDest: bakLeaf, IsDir: true}
		didStash = true
		return nil
	})
	return stash, didStash, true, err
}

func inspectVaultDirForStash(
	scopedFS ports.ScopedRootFS,
	parent pathalg.LocalDir,
	leaf pathalg.LocalRootedDest,
	vaultDir pathalg.LocalDir,
) (bool, error) {
	exists := false
	err := scopedFS.WithRoot(parent, func(root ports.RootHandle) error {
		ok, vErr := VerifyRegularDir(root, leaf)
		exists = ok
		return vErr
	})
	if errors.Is(err, ports.ErrNotFound) || !exists || err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	if err := scopedFS.WithRoot(vaultDir, EnsureNoLegacyCurrent); err != nil {
		return false, err
	}
	return true, nil
}

// RestoreStashedEntry 将暂存的既有文件或离线库目录原子 Rename 恢复至原路径。
func RestoreStashedEntry(scopedFS ports.ScopedRootFS, entry StashedEntry) error {
	return scopedFS.WithRoot(entry.Dir, func(root ports.RootHandle) error {
		err := root.Rename(entry.BakDest, entry.OrigDest)
		if errors.Is(err, ports.ErrNotFound) {
			return nil
		}
		return err
	})
}

// CleanupStashedEntry 在迁移与 Dry-Load 全部成功后安全删除暂存的旧文件或旧离线库目录。
func CleanupStashedEntry(scopedFS ports.ScopedRootFS, entry StashedEntry) error {
	if !entry.IsDir {
		return RemoveScopedRegularFile(scopedFS, entry.Dir, entry.BakDest.String())
	}
	bakDir, err := entry.Dir.JoinDest(entry.BakDest)
	if err != nil {
		return err
	}
	parsedDir, err := pathalg.ParseLocalDir(bakDir.String())
	if err != nil {
		return err
	}
	return RemoveVaultDirSafely(scopedFS, parsedDir)
}

// EnsureNoLegacyCurrent 纵深校验目标目录不含旧版离线库标记文件 CURRENT（防止误触旧资产）。
func EnsureNoLegacyCurrent(root ports.RootHandle) error {
	curDest, err := pathalg.ParseLocalRootedDest("CURRENT")
	if err != nil {
		return err
	}
	if _, sErr := root.Lstat(curDest); sErr == nil || !errors.Is(sErr, ports.ErrNotFound) {
		return ports.ErrInvalidArgument
	}
	return nil
}

// VerifyRegularDir 检查沙箱内相对路径是否存在且为常规目录（严格拒绝符号链接与非常规对象）。
func VerifyRegularDir(root ports.RootHandle, dir pathalg.LocalRootedDest) (bool, error) {
	info, err := root.Lstat(dir)
	if errors.Is(err, ports.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.IsSymlink() {
		return false, ports.ErrSymlinkRejected
	}
	if !info.IsDir() {
		return false, ports.ErrNotRegularFile
	}
	return true, nil
}

// RemoveRegularIfExists 在目标为常规文件时安全删除（拒绝符号链接与目录，目标不存在返回 nil）。
func RemoveRegularIfExists(root ports.RootHandle, rel string) error {
	dest, err := pathalg.ParseLocalRootedDest(rel)
	if err != nil {
		return err
	}
	info, err := root.Lstat(dest)
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.IsSymlink() {
		return ports.ErrSymlinkRejected
	}
	if !info.IsRegular() {
		return ports.ErrNotRegularFile
	}
	if rmErr := root.Remove(dest); rmErr != nil && !errors.Is(rmErr, ports.ErrNotFound) {
		return rmErr
	}
	return nil
}

// RemoveScopedRegularFile 经 ScopedRootFS 删除指定目录内的常规文件（目录或文件不存在均幂等返回 nil）。
func RemoveScopedRegularFile(scopedFS ports.ScopedRootFS, dir pathalg.LocalDir, rel string) error {
	err := scopedFS.WithRoot(dir, func(root ports.RootHandle) error {
		return RemoveRegularIfExists(root, rel)
	})
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	return err
}

// RemoveVaultDirSafely 安全删除 v2 离线库目录（二次校验不含旧版 CURRENT 且拒软链，依次清理 items/、常规文件与空目录）。
func RemoveVaultDirSafely(scopedFS ports.ScopedRootFS, vaultDir pathalg.LocalDir) error {
	if err := scopedFS.WithRoot(vaultDir, clearVaultRootForRemove); err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return nil
		}
		return err
	}
	parent, leaf, splittable, pErr := SplitDirParent(vaultDir)
	if pErr != nil || !splittable {
		return pErr
	}
	err := scopedFS.WithRoot(parent, func(root ports.RootHandle) error {
		return removeEmptyRegularDir(root, leaf)
	})
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	return err
}

func clearVaultRootForRemove(root ports.RootHandle) error {
	if err := EnsureNoLegacyCurrent(root); err != nil {
		return err
	}
	if err := clearAndRemoveSubdir(root, "items"); err != nil {
		return err
	}
	return removeRegularDirEntries(root, algebraic.None[pathalg.LocalRootedDest]())
}

func clearAndRemoveSubdir(root ports.RootHandle, sub string) error {
	subDest, err := pathalg.ParseLocalRootedDest(sub)
	if err != nil {
		return err
	}
	exists, err := VerifyRegularDir(root, subDest)
	if err != nil || !exists {
		return err
	}
	if err := removeRegularDirEntries(root, algebraic.Some(subDest)); err != nil {
		return err
	}
	return removeEmptyRegularDir(root, subDest)
}

func removeEmptyRegularDir(root ports.RootHandle, dir pathalg.LocalRootedDest) error {
	exists, err := VerifyRegularDir(root, dir)
	if err != nil || !exists {
		return err
	}
	if rmErr := root.Remove(dir); rmErr != nil && !errors.Is(rmErr, ports.ErrNotFound) {
		return rmErr
	}
	return nil
}

func removeRegularDirEntries(root ports.RootHandle, dirOpt algebraic.Option[pathalg.LocalRootedDest]) error {
	entries, err := root.ReadDir(dirOpt)
	if err != nil {
		return err
	}
	base, hasBase := dirOpt.Get()
	for _, ent := range entries {
		if ent.IsSymlink() || !ent.IsRegular() {
			continue
		}
		child, pErr := resolveChildDest(base, hasBase, ent.Name())
		if pErr != nil {
			return pErr
		}
		if rmErr := root.Remove(child); rmErr != nil && !errors.Is(rmErr, ports.ErrNotFound) {
			return rmErr
		}
	}
	return nil
}

func resolveChildDest(base pathalg.LocalRootedDest, hasBase bool, name string) (pathalg.LocalRootedDest, error) {
	if hasBase {
		return base.JoinComponent(name)
	}
	return pathalg.ParseLocalRootedDest(name)
}

func allocUniqueBackupDest(root ports.RootHandle, entropy ports.Entropy, baseName string) (pathalg.LocalRootedDest, error) {
	var raw [4]byte
	for range 16 {
		if _, err := io.ReadFull(entropy, raw[:]); err != nil {
			return zeroVal[pathalg.LocalRootedDest](), err
		}
		cand, err := pathalg.ParseLocalRootedDest(baseName + backupSuffixPrefix + hex.EncodeToString(raw[:]))
		if err != nil {
			return zeroVal[pathalg.LocalRootedDest](), err
		}
		if _, lErr := root.Lstat(cand); errors.Is(lErr, ports.ErrNotFound) {
			return cand, nil
		} else if lErr != nil {
			return zeroVal[pathalg.LocalRootedDest](), lErr
		}
	}
	return zeroVal[pathalg.LocalRootedDest](), ports.ErrAlreadyExists
}
