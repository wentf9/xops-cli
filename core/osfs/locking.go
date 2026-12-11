package osfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
)

const maxSameFileLockRetries = 16

type lockedFile = osfsutil.LockedFile

//xops:syncclosure
//xops:borrowed
func (h *rootHandle) WithLockedFile(ctx context.Context, dest pathalg.LocalRootedDest, mode ports.LockMode, create bool, perm fs.FileMode, fn func(f ports.LockedFile) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := osfsutil.CheckLockArgs(h.checkActiveDest(dest), mode, fn == nil); err != nil {
		return err
	}
	var f *os.File
	if err := osfsutil.RetryLockBackoff(ctx, func() (ok bool, tErr error) {
		f, ok, tErr = h.tryAcquireLockedHandle(dest, mode, create, perm)
		return ok, tErr
	}); err != nil {
		return err
	}
	return runWithLockedFile(f, dest.Base(), func(lf ports.LockedFile) error { return fn(lf) })
}

//xops:syncclosure
//xops:borrowed
func (h *rootHandle) TryWithLockedFile(dest pathalg.LocalRootedDest, mode ports.LockMode, create bool, perm fs.FileMode, fn func(f ports.LockedFile) error) (bool, error) {
	if err := osfsutil.CheckLockArgs(h.checkActiveDest(dest), mode, fn == nil); err != nil {
		return false, err
	}
	f, acquired, err := h.tryAcquireLockedHandle(dest, mode, create, perm)
	if err != nil || !acquired {
		return false, err
	}
	return true, runWithLockedFile(f, dest.Base(), func(lf ports.LockedFile) error { return fn(lf) })
}

//xops:syncclosure
//xops:borrowed
func runWithLockedFile(f *os.File, baseName string, fn func(f ports.LockedFile) error) error {
	return osfsutil.RunWithLockedFileFor(f, baseName, HostLocalPathFlavor(), func() error { return errors.Join(unlockFileOS(f), f.Close()) }, func(lf ports.LockedFile) error { return fn(lf) })
}

func (h *rootHandle) tryAcquireLockedHandle(dest pathalg.LocalRootedDest, mode ports.LockMode, create bool, perm fs.FileMode) (*os.File, bool, error) {
	op := leafOpLockRO
	if mode == ports.LockExclusive {
		op = leafOpLockRW
	}
	var createPerm fs.FileMode
	if create {
		op = leafOpLockCreate
		createPerm = osfsutil.SanitizeFilePerm(perm, defaultFilePerm)
	}
	return osfsutil.AcquireLockedHandle(dest.String(), maxSameFileLockRetries,
		func() (*os.File, error) { return openLeafInRootOS(h.root, dest, op, createPerm) },
		func(f *os.File) error { return tryLockFileOS(f, mode == ports.LockExclusive) },
		func(f *os.File) (bool, error) { return verifyRegularSameFile(h.root, dest.String(), f, true) },
		func(f *os.File) { _ = f.Close() },
		func(f *os.File) { _ = errors.Join(unlockFileOS(f), f.Close()) },
		ErrSameFileMismatch)
}

func SidecarLockDest(dest pathalg.LocalRootedDest) (pathalg.LocalRootedDest, error) {
	return osfsutil.SidecarLockDestFor(dest, HostLocalPathFlavor())
}

// Windows-safe lock removal: truncate+sync under exclusive lock -> unlock+close -> Remove (avoids ERROR_SHARING_VIOLATION).
func RemoveLockedFileSafely(root ports.RootHandle, lockDest pathalg.LocalRootedDest) (bool, error) {
	return osfsutil.RemoveLockedFileSafely(root, lockDest)
}

//xops:syncclosure
//xops:borrowed
type OpenRegularFunc func(r ports.BoundedReadHandle, size int64) error

//xops:syncclosure
//xops:borrowed
type WriteFileFunc func(w io.Writer) error

//xops:syncclosure
//xops:borrowed
type LockedFileFunc func(f ports.LockedFile) error

//xops:syncclosure
//xops:borrowed
func OpenRegular(r ports.RootHandle, d pathalg.LocalRootedDest, l ports.ReadLimits, fn OpenRegularFunc) error {
	if err := osfsutil.CheckRootCB(r, fn == nil); err != nil {
		return err
	}
	return r.WithReadRegular(d, l, fn)
}

//xops:syncclosure
//xops:borrowed
func CreateExclusive(r ports.RootHandle, d pathalg.LocalRootedDest, p fs.FileMode, fn WriteFileFunc) error {
	if err := osfsutil.CheckRootCB(r, fn == nil); err != nil {
		return err
	}
	return r.CreateExclusive(d, p, fn)
}

//xops:syncclosure
//xops:borrowed
func OpenLockedContext(ctx context.Context, r ports.RootHandle, d pathalg.LocalRootedDest, m ports.LockMode, c bool, p fs.FileMode, fn LockedFileFunc) error {
	if err := osfsutil.CheckRootCB(r, fn == nil); err != nil {
		return err
	}
	return r.WithLockedFile(ctx, d, m, c, p, fn)
}

//xops:syncclosure
//xops:borrowed
func AtomicReplace(r ports.RootHandle, d pathalg.LocalRootedDest, p fs.FileMode, fn WriteFileFunc) error {
	if err := osfsutil.CheckRootCB(r, fn == nil); err != nil {
		return err
	}
	return r.AtomicReplace(d, p, fn)
}

//xops:syncclosure
//xops:borrowed
func WithSidecarLock(ctx context.Context, root ports.RootHandle, target pathalg.LocalRootedDest, mode ports.LockMode, perm fs.FileMode, fn LockedFileFunc) error {
	if fn == nil {
		return osfsutil.CheckRootCB(root, true)
	}
	return osfsutil.WithSidecarLockFor(ctx, root, target, mode, perm, HostLocalPathFlavor(), func(f ports.LockedFile) error { return fn(f) })
}

// Locks sidecar <dest>.lock (never target file, avoiding Windows Rename sharing violation) via pure ports.RootHandle.
//
//xops:syncclosure
//xops:borrowed
func AtomicReplaceWithSidecarLock(ctx context.Context, root ports.RootHandle, dest pathalg.LocalRootedDest, perm fs.FileMode, fn WriteFileFunc) error {
	if fn == nil {
		if ctx == nil {
			return ports.ErrNilContext
		}
		return osfsutil.CheckRootCB(root, true)
	}
	return osfsutil.AtomicReplaceWithSidecarLockFor(ctx, root, dest, perm, HostLocalPathFlavor(), func(w io.Writer) error { return fn(w) })
}

func verifyRegularSameFile(root *os.Root, rel string, f *os.File, allowMissing bool) (bool, error) {
	openSt, err := f.Stat()
	if err != nil {
		return false, osfsutil.MapOSError(err)
	}
	if !openSt.Mode().IsRegular() {
		return false, fmt.Errorf("%w: %s is not a regular file", ports.ErrNotRegularFile, rel)
	}
	pathSt, err := osfsutil.CheckLstatKind(root, rel, false, allowMissing)
	if err != nil || pathSt == nil {
		return false, err
	}
	return os.SameFile(openSt, pathSt), nil
}
