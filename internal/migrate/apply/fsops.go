package apply

import (
	"encoding/hex"
	"errors"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

const backupSuffixPrefix = ".xops-migrate-bak-"

type stashedEntry struct {
	Dir      pathalg.LocalDir
	OrigDest pathalg.LocalRootedDest
	BakDest  pathalg.LocalRootedDest
	IsDir    bool
}

func stashExistingFile(
	scopedFS ports.ScopedRootFS,
	entropy ports.Entropy,
	dir pathalg.LocalDir,
	dest pathalg.LocalRootedDest,
) (stashedEntry, bool, error) {
	var stashed stashedEntry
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
		stashed = stashedEntry{Dir: dir, OrigDest: dest, BakDest: bakDest, IsDir: false}
		didStash = true
		return nil
	})
	if errors.Is(err, ports.ErrNotFound) {
		return stashedEntry{}, false, nil
	}
	return stashed, didStash, err
}

func stashExistingVaultDir(
	scopedFS ports.ScopedRootFS,
	entropy ports.Entropy,
	vaultDir, targetDir pathalg.LocalDir,
) (stash stashedEntry, didStash, canStash bool, err error) {
	same, err := samePhysicalPath(vaultDir.String(), targetDir.String())
	if err != nil {
		return stashedEntry{}, false, false, err
	}
	if same {
		return stashedEntry{}, false, false, nil
	}
	parent, leaf, splittable, err := splitDirParent(vaultDir)
	if err != nil {
		return stashedEntry{}, false, false, err
	}
	if !splittable {
		return stashedEntry{}, false, false, nil
	}
	exists, err := inspectVaultDirForStash(scopedFS, parent, leaf, vaultDir)
	if err != nil || !exists {
		return stashedEntry{}, false, true, err
	}
	err = scopedFS.WithRoot(parent, func(root ports.RootHandle) error {
		bakLeaf, bErr := allocUniqueBackupDest(root, entropy, leaf.String())
		if bErr != nil {
			return bErr
		}
		if rErr := root.Rename(leaf, bakLeaf); rErr != nil {
			return rErr
		}
		stash = stashedEntry{Dir: parent, OrigDest: leaf, BakDest: bakLeaf, IsDir: true}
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
		ok, vErr := verifyRegularDir(root, leaf)
		exists = ok
		return vErr
	})
	if errors.Is(err, ports.ErrNotFound) || !exists || err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	if err := scopedFS.WithRoot(vaultDir, ensureNoLegacyCurrent); err != nil {
		return false, err
	}
	return true, nil
}

func restoreStashedEntry(scopedFS ports.ScopedRootFS, entry stashedEntry) error {
	return scopedFS.WithRoot(entry.Dir, func(root ports.RootHandle) error {
		err := root.Rename(entry.BakDest, entry.OrigDest)
		if errors.Is(err, ports.ErrNotFound) {
			return nil
		}
		return err
	})
}

func cleanupStashedEntry(scopedFS ports.ScopedRootFS, entry stashedEntry) error {
	if !entry.IsDir {
		return removeScopedRegularFile(scopedFS, entry.Dir, entry.BakDest.String())
	}
	bakDir, err := entry.Dir.JoinDest(entry.BakDest)
	if err != nil {
		return err
	}
	parsedDir, err := pathalg.ParseLocalDir(bakDir.String())
	if err != nil {
		return err
	}
	return removeVaultDirSafely(scopedFS, parsedDir)
}

func ensureNoLegacyCurrent(root ports.RootHandle) error {
	curDest, err := pathalg.ParseLocalRootedDest("CURRENT")
	if err != nil {
		return err
	}
	if _, sErr := root.Lstat(curDest); sErr == nil || !errors.Is(sErr, ports.ErrNotFound) {
		return ports.ErrInvalidArgument
	}
	return nil
}

func verifyRegularDir(root ports.RootHandle, dir pathalg.LocalRootedDest) (bool, error) {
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

func removeRegularIfExists(root ports.RootHandle, rel string) error {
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

func removeScopedRegularFile(scopedFS ports.ScopedRootFS, dir pathalg.LocalDir, rel string) error {
	err := scopedFS.WithRoot(dir, func(root ports.RootHandle) error {
		return removeRegularIfExists(root, rel)
	})
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	return err
}

func removeVaultDirSafely(scopedFS ports.ScopedRootFS, vaultDir pathalg.LocalDir) error {
	if err := scopedFS.WithRoot(vaultDir, clearVaultRootForRemove); err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return nil
		}
		return err
	}
	parent, leaf, splittable, pErr := splitDirParent(vaultDir)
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
	if err := ensureNoLegacyCurrent(root); err != nil {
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
	exists, err := verifyRegularDir(root, subDest)
	if err != nil || !exists {
		return err
	}
	if err := removeRegularDirEntries(root, algebraic.Some(subDest)); err != nil {
		return err
	}
	return removeEmptyRegularDir(root, subDest)
}

func removeEmptyRegularDir(root ports.RootHandle, dir pathalg.LocalRootedDest) error {
	exists, err := verifyRegularDir(root, dir)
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
			return algebraic.Zero[pathalg.LocalRootedDest](), err
		}
		cand, err := pathalg.ParseLocalRootedDest(baseName + backupSuffixPrefix + hex.EncodeToString(raw[:]))
		if err != nil {
			return algebraic.Zero[pathalg.LocalRootedDest](), err
		}
		if _, lErr := root.Lstat(cand); errors.Is(lErr, ports.ErrNotFound) {
			return cand, nil
		} else if lErr != nil {
			return algebraic.Zero[pathalg.LocalRootedDest](), lErr
		}
	}
	return algebraic.Zero[pathalg.LocalRootedDest](), ports.ErrAlreadyExists
}
