package osfsutil

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	initialLockBackoff = time.Millisecond
	maxLockBackoff     = 25 * time.Millisecond
)

type SyncTruncateStatFile interface {
	io.ReadWriteSeeker
	Sync() error
	Truncate(size int64) error
	Stat() (fs.FileInfo, error)
}

type LockedFile struct {
	file   SyncTruncateStatFile
	name   string
	flavor pathalg.LocalPathFlavor
	active *atomic.Bool
}

func NewLockedFile(f SyncTruncateStatFile, name string, active *atomic.Bool) *LockedFile {
	return NewLockedFileFor(f, name, pathalg.LocalPathFlavorWindows, active)
}

func NewLockedFileFor(f SyncTruncateStatFile, name string, flavor pathalg.LocalPathFlavor, active *atomic.Bool) *LockedFile {
	if !flavor.IsValid() {
		flavor = pathalg.LocalPathFlavorWindows
	}
	return &LockedFile{file: f, name: name, flavor: flavor, active: active}
}

//xops:syncclosure
//xops:borrowed
func RunWithLockedFileFor(f SyncTruncateStatFile, baseName string, flavor pathalg.LocalPathFlavor, unlockAndClose func() error, fn func(f ports.LockedFile) error) (retErr error) {
	var active atomic.Bool
	active.Store(true)
	defer func() {
		active.Store(false)
		retErr = errors.Join(retErr, MapOSError(unlockAndClose()))
	}()
	return fn(NewLockedFileFor(f, baseName, flavor, &active))
}

func (l *LockedFile) checkActive() error {
	if l != nil && l.active != nil && l.active.Load() && l.file != nil {
		return nil
	}
	return ports.ErrHandleExpired
}
func lockedIO[T any](l *LockedFile, fn func(SyncTruncateStatFile) (T, error)) (T, error) {
	if err := l.checkActive(); err != nil {
		return algebraic.Zero[T](), err
	}
	return fn(l.file)
}
func (l *LockedFile) Read(p []byte) (int, error) {
	return lockedIO(l, func(f SyncTruncateStatFile) (int, error) { return f.Read(p) })
}
func (l *LockedFile) Write(p []byte) (int, error) {
	return lockedIO(l, func(f SyncTruncateStatFile) (int, error) { return f.Write(p) })
}
func (l *LockedFile) Seek(off int64, w int) (int64, error) {
	return lockedIO(l, func(f SyncTruncateStatFile) (int64, error) { return f.Seek(off, w) })
}
func (l *LockedFile) Sync() error {
	_, err := lockedIO(l, func(f SyncTruncateStatFile) (int, error) { return 0, MapOSError(f.Sync()) })
	return err
}
func (l *LockedFile) Truncate(size int64) error {
	if err := l.checkActive(); err != nil {
		return err
	}
	if err := ValidateTruncateSize(size); err != nil {
		return err
	}
	return MapOSError(l.file.Truncate(size))
}
func (l *LockedFile) Stat() (ports.LocalFileInfo, error) {
	return lockedIO(l, func(f SyncTruncateStatFile) (ports.LocalFileInfo, error) {
		fi, err := f.Stat()
		if err != nil {
			return algebraic.Zero[ports.LocalFileInfo](), MapOSError(err)
		}
		flavor := l.flavor
		if !flavor.IsValid() {
			flavor = pathalg.LocalPathFlavorWindows
		}
		return FileInfoToLocalFileInfoFor(l.name, fi, flavor)
	})
}

func CheckOperatorReadArgs(ctx context.Context, valid bool, path pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy, fnNil bool) error {
	switch {
	case ctx == nil:
		return ports.ErrNilContext
	case fnNil:
		return ports.ErrNilCallback
	case !valid || !path.IsValid() || !policy.AllowsOperatorRead():
		return ErrField(ports.ErrInvalidArgument, "operator_read")
	default:
		return ctx.Err()
	}
}

func ShouldRejectOperatorSymlink(policy pathalg.SymlinkPolicy) (bool, error) {
	switch policy {
	case pathalg.SymlinkReject, pathalg.SymlinkContainedRelative:
		return true, nil
	case pathalg.SymlinkFollowOperatorSource:
		return false, nil
	default:
		return false, ErrField(ports.ErrInvalidArgument, "symlink_policy")
	}
}

func IsActiveHandle(active *atomic.Bool, nonNil bool) bool {
	return nonNil && active != nil && active.Load()
}

func ReadBounded(r ports.BoundedReadHandle, p []byte, remaining *int64, limited bool, active *atomic.Bool) (int, error) {
	if !IsActiveHandle(active, r != nil) {
		return 0, ports.ErrHandleExpired
	}
	if !limited {
		return r.Read(p)
	}
	if *remaining <= 0 {
		var probe [1]byte
		return 0, MapProbeEOF(r.Read(probe[:]))
	}
	if int64(len(p)) > *remaining {
		p = p[:*remaining]
	}
	n, err := r.Read(p)
	*remaining -= int64(n)
	return n, err
}

func ReadAtBounded(r ports.BoundedReadHandle, p []byte, off, maxBytes int64, limited bool, active *atomic.Bool) (int, error) {
	if !IsActiveHandle(active, r != nil) {
		return 0, ports.ErrHandleExpired
	}
	if off < 0 {
		return 0, fmt.Errorf("%w: offset cannot be negative", ports.ErrInvalidArgument)
	}
	if len(p) == 0 {
		return 0, nil
	}
	if !limited {
		return r.ReadAt(p, off)
	}
	if off >= maxBytes {
		var probe [1]byte
		return 0, MapProbeEOF(r.ReadAt(probe[:], off))
	}
	if avail := maxBytes - off; int64(len(p)) > avail {
		n, err := r.ReadAt(p[:avail], off)
		if err != nil || int64(n) < avail {
			return n, err
		}
		var probe [1]byte
		return n, MapProbeEOF(r.ReadAt(probe[:], maxBytes))
	}
	return r.ReadAt(p, off)
}

func MapProbeEOF(n int, err error) error {
	if n > 0 {
		return ports.ErrLimitExceeded
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return io.EOF
}

func WriteBorrowed(w io.Writer, p []byte, active *atomic.Bool) (int, error) {
	if !IsActiveHandle(active, w != nil) {
		return 0, ports.ErrHandleExpired
	}
	return w.Write(p)
}

type SyncCloseWriter interface {
	io.Writer
	Sync() error
	Close() error
}

type AppendSyncCloseWriter interface {
	SyncCloseWriter
	Stat() (fs.FileInfo, error)
	Truncate(size int64) error
}

func CopyChunkAt(w io.WriteSeeker, offset int64, r io.Reader, length int64) (int64, error) {
	if length == 0 {
		return 0, nil
	}
	if _, err := w.Seek(offset, io.SeekStart); err != nil {
		return 0, err
	}
	written, err := io.CopyN(w, r, length)
	if errors.Is(err, io.EOF) {
		return written, io.ErrUnexpectedEOF
	}
	return written, err
}

//xops:syncclosure
func WriteAndSyncClose(w AppendSyncCloseWriter, frame []byte, syncParent func() error) error {
	return WriteAndSyncCloseWithRollback(w, frame, syncParent, nil)
}

//xops:syncclosure
func WriteAndSyncCloseWithRollback(
	w AppendSyncCloseWriter,
	frame []byte,
	syncParent func() error,
	rollbackTruncate func(origSize int64),
) error {
	st, stErr := w.Stat()
	if stErr != nil {
		return MapOSError(errors.Join(stErr, w.Close()))
	}
	origSize := st.Size()
	var err error
	if n, wErr := w.Write(frame); wErr != nil {
		err = wErr
	} else if n != len(frame) {
		err = io.ErrShortWrite
	} else {
		err = w.Sync()
	}
	if err != nil {
		truncErr := w.Truncate(origSize)
		if truncErr == nil {
			_ = w.Sync()
		}
		closeErr := w.Close()
		if truncErr != nil && rollbackTruncate != nil {
			rollbackTruncate(origSize)
		}
		return MapOSError(errors.Join(err, closeErr))
	}
	if closeErr := w.Close(); closeErr != nil {
		if rollbackTruncate != nil {
			rollbackTruncate(origSize)
		}
		return MapOSError(closeErr)
	}
	if origSize == 0 && syncParent != nil {
		if pErr := syncParent(); pErr != nil {
			if rollbackTruncate != nil {
				rollbackTruncate(origSize)
			}
			return pErr
		}
	}
	return nil
}

func CheckLockArgs(activeDestErr error, mode ports.LockMode, fnNil bool) error {
	if activeDestErr != nil {
		return activeDestErr
	}
	if fnNil {
		return ports.ErrNilCallback
	}
	if !mode.IsValid() {
		return ports.ErrInvalidLockMode
	}
	return nil
}

func CheckRootCB(root ports.RootHandle, fnNil bool) error {
	if root == nil {
		return ErrFieldNil(ports.ErrInvalidArgument, "root")
	}
	if fnNil {
		return ports.ErrNilCallback
	}
	return nil
}

func ValidateTruncateSize(size int64) error {
	if size < 0 {
		return fmt.Errorf("%w: size cannot be negative", ports.ErrInvalidArgument)
	}
	return nil
}

//xops:syncclosure
func RetryLockBackoff(ctx context.Context, tryFn func() (bool, error)) error {
	for backoff := initialLockBackoff; ; backoff = min(backoff*2, maxLockBackoff) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if ok, err := tryFn(); err != nil || ok {
			return err
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func SidecarLockDest(dest pathalg.LocalRootedDest) (pathalg.LocalRootedDest, error) {
	return SidecarLockDestFor(dest, pathalg.LocalPathFlavorWindows)
}

func SidecarLockDestFor(dest pathalg.LocalRootedDest, flavor pathalg.LocalPathFlavor) (pathalg.LocalRootedDest, error) {
	if !dest.IsValid() {
		return algebraic.Zero[pathalg.LocalRootedDest](), ErrField(ports.ErrInvalidArgument, "dest")
	}
	return SiblingDestFor(dest, dest.Base()+".lock", flavor)
}

// Windows-safe lock removal: truncate+sync under exclusive lock -> unlock+close -> Remove (avoids ERROR_SHARING_VIOLATION).
func RemoveLockedFileSafely(root ports.RootHandle, lockDest pathalg.LocalRootedDest) (bool, error) {
	if root == nil || !lockDest.IsValid() {
		return false, ErrField(ports.ErrInvalidArgument, "root/lock_dest")
	}
	acquired, err := root.TryWithLockedFile(lockDest, ports.LockExclusive, false, 0, func(lf ports.LockedFile) error {
		return errors.Join(lf.Truncate(0), lf.Sync())
	})
	if errors.Is(err, ports.ErrNotFound) || (err == nil && !acquired) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if rmErr := root.Remove(lockDest); rmErr != nil && !errors.Is(rmErr, ports.ErrNotFound) {
		return false, rmErr
	}
	return true, nil
}

//xops:syncclosure
//xops:borrowed
type LockedFileFunc func(f ports.LockedFile) error

//xops:syncclosure
//xops:borrowed
type WriteFileFunc func(w io.Writer) error

//xops:syncclosure
//xops:borrowed
func WithSidecarLock(ctx context.Context, root ports.RootHandle, target pathalg.LocalRootedDest, mode ports.LockMode, perm fs.FileMode, fn LockedFileFunc) error {
	return WithSidecarLockFor(ctx, root, target, mode, perm, pathalg.LocalPathFlavorWindows, fn)
}

//xops:syncclosure
//xops:borrowed
func WithSidecarLockFor(ctx context.Context, root ports.RootHandle, target pathalg.LocalRootedDest, mode ports.LockMode, perm fs.FileMode, flavor pathalg.LocalPathFlavor, fn LockedFileFunc) error {
	if err := CheckRootCB(root, fn == nil); err != nil {
		return err
	}
	lockDest, err := SidecarLockDestFor(target, flavor)
	if err != nil {
		return err
	}
	return root.WithLockedFile(ctx, lockDest, mode, true, SanitizeFilePerm(perm, DefaultFilePerm), fn)
}

//xops:syncclosure
//xops:borrowed
func AtomicReplaceWithSidecarLock(ctx context.Context, root ports.RootHandle, dest pathalg.LocalRootedDest, perm fs.FileMode, fn WriteFileFunc) error {
	return AtomicReplaceWithSidecarLockFor(ctx, root, dest, perm, pathalg.LocalPathFlavorWindows, fn)
}

//xops:syncclosure
//xops:borrowed
func AtomicReplaceWithSidecarLockFor(ctx context.Context, root ports.RootHandle, dest pathalg.LocalRootedDest, perm fs.FileMode, flavor pathalg.LocalPathFlavor, fn WriteFileFunc) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := CheckRootCB(root, fn == nil); err != nil {
		return err
	}
	if !dest.IsValid() {
		return ErrField(ports.ErrInvalidArgument, "dest")
	}
	mode := SanitizeFilePerm(perm, DefaultFilePerm)
	return WithSidecarLockFor(ctx, root, dest, ports.LockExclusive, mode, flavor, func(ports.LockedFile) error {
		return root.AtomicReplace(dest, mode, func(w io.Writer) error { return fn(w) })
	})
}

type SyncCloseWriteSeeker interface {
	io.WriteSeeker
	Sync() error
	Close() error
}

func WriteChunkSyncClose(f SyncCloseWriteSeeker, offset int64, r io.Reader, length int64) (int64, error) {
	written, err := CopyChunkAt(f, offset, r, length)
	syncErr, closeErr := f.Sync(), f.Close()
	if err != nil {
		return written, MapOSError(err)
	}
	return written, MapOSError(errors.Join(syncErr, closeErr))
}

//xops:syncclosure
func CollectMissingDirChain(
	target string,
	checkExisting func(cur string) (exists bool, err error),
	splitParent func(cur string) (parent, item string),
	onRootMissing func(cur string) error,
) (string, []string, error) {
	var missing []string
	for cur := target; ; {
		exists, err := checkExisting(cur)
		if err != nil {
			return "", nil, err
		}
		if exists {
			return cur, missing, nil
		}
		parent, item := splitParent(cur)
		if parent == cur {
			return "", nil, onRootMissing(cur)
		}
		missing, cur = append(missing, item), parent
	}
}

func ReadAllBoundedZeroing(r io.Reader, sizeHint, maxBytes int64, dest string) ([]byte, error) {
	if r == nil {
		return nil, ErrFieldNil(ports.ErrInvalidArgument, "reader")
	}
	if maxBytes <= 0 {
		return nil, ports.ErrInvalidReadLimits
	}
	const maxPrealloc int64 = 1 << 20
	initCap := min(max(sizeHint, 0), maxBytes, maxPrealloc)
	out := make([]byte, 0, int(initCap))
	var chunk [4096]byte
	defer clear(chunk[:])
	for {
		n, err := r.Read(chunk[:])
		if n > 0 {
			if int64(len(out)) > maxBytes-int64(n) {
				clear(out)
				return nil, fmt.Errorf("%w: %s size %d exceeds limit %d", ports.ErrLimitExceeded, dest, saturatingIncInt64(maxBytes), maxBytes)
			}
			out = appendZeroingOld(out, chunk[:n])
		}
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			clear(out)
			return nil, MapOSError(err)
		}
	}
}

func saturatingIncInt64(v int64) int64 {
	if v < math.MaxInt64 {
		return v + 1
	}
	return math.MaxInt64
}

func appendZeroingOld(dst, src []byte) []byte {
	if len(dst)+len(src) <= cap(dst) {
		return append(dst, src...)
	}
	nextCap := max(len(dst)+len(src), cap(dst)*2)
	grown := make([]byte, len(dst)+len(src), nextCap)
	copy(grown, dst)
	copy(grown[len(dst):], src)
	clear(dst)
	return grown
}
