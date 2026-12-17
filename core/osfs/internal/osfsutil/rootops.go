package osfsutil

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

type RootOps interface {
	Lstat(name string) (fs.FileInfo, error)
	Stat(name string) (fs.FileInfo, error)
	Rename(oldname, newname string) error
	Remove(name string) error
	Symlink(oldname, newname string) error
	Chtimes(name string, atime, mtime time.Time) error
}

type StatReadCloser interface {
	io.Reader
	io.ReaderAt
	io.Closer
	Stat() (fs.FileInfo, error)
}

func CheckLstatKind(root RootOps, rel string, wantDir, allowMissing bool) (fs.FileInfo, error) {
	lst, err := root.Lstat(rel)
	if err != nil {
		if allowMissing && errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, MapOSError(err)
	}
	if err := CheckLstatInfo(rel, lst, wantDir); err != nil {
		return nil, err
	}
	return lst, nil
}

func PrepareDest(root RootOps, activeDestErr error, dest pathalg.LocalRootedDest) error {
	if activeDestErr != nil {
		return activeDestErr
	}
	segs := dest.Segments()
	for i := range len(segs) - 1 {
		if _, err := CheckLstatKind(root, strings.Join(segs[:i+1], "/"), true, false); err != nil {
			return err
		}
	}
	return nil
}

//xops:syncclosure
//xops:borrowed
func RunWithReadRegular(f StatReadCloser, dest string, maxBytes int64, fn func(r ports.BoundedReadHandle, size int64) error) error {
	var active atomic.Bool
	defer func() { active.Store(false); _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return MapOSError(err)
	}
	if err := CheckReadSizeLimit(dest, st.Size(), maxBytes); err != nil {
		return err
	}
	active.Store(true)
	return fn(NewBorrowedReader(f, maxBytes, true, &active), st.Size())
}

//xops:syncclosure
//xops:borrowed
func WriteScopedFile(
	root RootOps,
	f SyncCloseWriter,
	writeDest, renameTarget pathalg.LocalRootedDest,
	syncParent func(pathalg.LocalRootedDest) error,
	fn func(w io.Writer) error,
) error {
	var active atomic.Bool
	active.Store(true)
	openFile, committed := f, false
	defer func() {
		active.Store(false)
		if openFile != nil {
			_ = openFile.Close()
		}
		if !committed {
			_ = root.Remove(writeDest.String())
		}
	}()
	if err := fn(NewBorrowedWriter(f, &active)); err != nil {
		return err
	}
	active.Store(false)
	syncErr := f.Sync()
	openFile = nil
	if err := errors.Join(syncErr, f.Close()); err != nil {
		return MapOSError(err)
	}
	syncDest := writeDest
	if renameTarget.IsValid() {
		if err := root.Rename(writeDest.String(), renameTarget.String()); err != nil {
			return MapOSError(err)
		}
		syncDest = renameTarget
	}
	committed = true
	if err := syncParent(syncDest); err != nil {
		if renameTarget.IsValid() {
			return WrapPostRenameSyncError(err)
		}
		return err
	}
	return nil
}

func RenameInRoot(
	root RootOps,
	oldPrepErr, newPrepErr error,
	oldDest, newDest pathalg.LocalRootedDest,
	syncParent func(pathalg.LocalRootedDest) error,
) error {
	if err := errors.Join(oldPrepErr, newPrepErr); err != nil {
		return err
	}
	srcInfo, err := root.Lstat(oldDest.String())
	if err != nil {
		return MapOSError(err)
	}
	if srcInfo.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symbolic link or reparse point", ports.ErrSymlinkRejected, oldDest.String())
	}
	if _, err := CheckLstatKind(root, newDest.String(), srcInfo.IsDir(), true); err != nil {
		return err
	}
	if err := root.Rename(oldDest.String(), newDest.String()); err != nil {
		return MapOSError(err)
	}
	err = syncParent(newDest)
	if NeedsDualParentSync(oldDest, newDest) {
		err = errors.Join(err, syncParent(oldDest))
	}
	return WrapPostRenameSyncError(err)
}

func StatDestInRoot(root RootOps, activeDestErr error, dest pathalg.LocalRootedDest, lstat bool) (ports.LocalFileInfo, error) {
	return StatDestInRootFor(root, activeDestErr, dest, lstat, pathalg.LocalPathFlavorWindows)
}

func StatDestInRootFor(root RootOps, activeDestErr error, dest pathalg.LocalRootedDest, lstat bool, flavor pathalg.LocalPathFlavor) (ports.LocalFileInfo, error) {
	if activeDestErr != nil {
		return algebraic.Zero[ports.LocalFileInfo](), activeDestErr
	}
	statFn := root.Stat
	if lstat {
		statFn = root.Lstat
	}
	fi, err := statFn(dest.String())
	if err != nil {
		return algebraic.Zero[ports.LocalFileInfo](), MapOSError(err)
	}
	return FileInfoToLocalFileInfoFor(dest.Base(), fi, flavor)
}

func MkdirAllInRoot(
	root RootOps,
	activeDestErr error,
	dir pathalg.LocalRootedDest,
	perm fs.FileMode,
	mkdirSeg func(parentSegs []string, leaf string, mode fs.FileMode) error,
) error {
	if activeDestErr != nil {
		return activeDestErr
	}
	mode, segs := SanitizeFilePerm(perm, DefaultDirPerm), dir.Segments()
	for i := range segs {
		if err := mkdirSeg(segs[:i], segs[i], mode); err == nil {
			continue
		} else if !errors.Is(err, fs.ErrExist) && !errors.Is(err, ports.ErrAlreadyExists) {
			return MapOSError(err)
		}
		if _, err := CheckLstatKind(root, strings.Join(segs[:i+1], "/"), true, false); err != nil {
			return err
		}
	}
	return nil
}

func CreateSymlinkInRoot(root RootOps, prepErr error, link pathalg.LocalRootedDest, target string) error {
	if prepErr != nil {
		return prepErr
	}
	if err := ValidateCreateSymlinkTarget(link, target); err != nil {
		return err
	}
	return MapOSError(root.Symlink(target, link.String()))
}

func ChtimesInRoot(root RootOps, prepErr error, dest pathalg.LocalRootedDest, atime, mtime time.Time) error {
	if prepErr != nil {
		return prepErr
	}
	if err := ValidateChtimesArgs(atime, mtime); err != nil {
		return err
	}
	lst, err := root.Lstat(dest.String())
	if err != nil {
		return MapOSError(err)
	}
	if err := CheckChtimesLstatInfo(dest.String(), lst); err != nil {
		return err
	}
	return MapOSError(root.Chtimes(dest.String(), atime, mtime))
}

//xops:syncclosure
//xops:borrowed
func RunWithLockedFile(f SyncTruncateStatFile, baseName string, unlockAndClose func() error, fn func(f ports.LockedFile) error) (retErr error) {
	var active atomic.Bool
	active.Store(true)
	defer func() {
		active.Store(false)
		retErr = errors.Join(retErr, MapOSError(unlockAndClose()))
	}()
	return fn(NewLockedFile(f, baseName, &active))
}

func AcquireLockedHandle[F any](
	dest string,
	maxRetries int,
	openFn func() (F, error),
	tryLockFn func(F) error,
	verifySameFn func(F) (bool, error),
	closeFn func(F),
	unlockCloseFn func(F),
	errMismatch error,
) (F, bool, error) {
	var zero F
	for range maxRetries {
		f, err := openFn()
		if err != nil {
			return zero, false, err
		}
		if lockErr := tryLockFn(f); lockErr != nil {
			closeFn(f)
			if errors.Is(lockErr, ports.ErrLockBusy) {
				return zero, false, nil
			}
			return zero, false, MapOSError(lockErr)
		}
		same, vErr := verifySameFn(f)
		if vErr == nil && same {
			return f, true, nil
		}
		unlockCloseFn(f)
		if vErr != nil {
			return zero, false, vErr
		}
	}
	return zero, false, fmt.Errorf("%w: lock target %s was concurrently replaced", errMismatch, dest)
}
