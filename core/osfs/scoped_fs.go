package osfs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
)

var (
	_ ports.PermissionTightener     = (*ScopedFS)(nil)
	_ ports.LocalPathFlavorProvider = (*ScopedFS)(nil)
)

//xops:opaque
//xops:failclosed
type ScopedFS struct{ valid bool }

func NewScopedRootFS() *ScopedFS { return &ScopedFS{valid: true} }

func (s *ScopedFS) LocalPathFlavor() pathalg.LocalPathFlavor {
	if s == nil || !s.valid {
		return pathalg.LocalPathFlavorWindows
	}
	return HostLocalPathFlavor()
}

func (s *ScopedFS) EnsureRoot(dir pathalg.LocalDir, perm fs.FileMode) error {
	if s == nil || !s.valid {
		return fmt.Errorf("%w: ScopedFS is not initialized or already closed", ports.ErrInvalidArgument)
	}
	return EnsureDir(dir, perm)
}

func (s *ScopedFS) TightenOwnerOnly(rootDir pathalg.LocalDir, dest algebraic.Option[pathalg.LocalRootedDest]) error {
	if s == nil || !s.valid {
		return fmt.Errorf("%w: ScopedFS is not initialized or already closed", ports.ErrInvalidArgument)
	}
	if !rootDir.IsValid() {
		return osfsutil.ErrField(ports.ErrInvalidArgument, "root_dir")
	}
	if d, ok := dest.Get(); ok && !d.IsValid() {
		return osfsutil.ErrField(ports.ErrInvalidArgument, "dest")
	}
	nativeDir, err := localPathToNativeOS(rootDir.Kind(), rootDir.String())
	if err != nil {
		return err
	}
	return tightenOwnerOnlyOS(nativeDir, dest)
}

//xops:syncclosure
//xops:borrowed
func (s *ScopedFS) WithRoot(dir pathalg.LocalDir, fn func(root ports.RootHandle) error) (retErr error) {
	if fn == nil {
		return ports.ErrNilCallback
	}
	if s == nil || !s.valid || !dir.IsValid() {
		return osfsutil.ErrField(ports.ErrInvalidArgument, "root_dir")
	}
	nativeDir, err := localPathToNativeOS(dir.Kind(), dir.String())
	if err != nil {
		return err
	}
	osRoot, err := os.OpenRoot(nativeDir)
	if err != nil {
		return mapRootOpenError(nativeDir, err)
	}
	handle := &rootHandle{root: osRoot}
	handle.active.Store(true)
	defer func() {
		handle.active.Store(false)
		if closeErr := osRoot.Close(); closeErr != nil && !errors.Is(closeErr, os.ErrClosed) {
			retErr = errors.Join(retErr, osfsutil.MapOSError(closeErr))
		}
	}()
	return fn(handle)
}

type rootHandle struct {
	root   *os.Root
	active atomic.Bool
}

func (h *rootHandle) checkActive() error {
	if h != nil && h.active.Load() && h.root != nil {
		return nil
	}
	return ports.ErrHandleExpired
}
func (h *rootHandle) checkActiveDest(dest pathalg.LocalRootedDest) error {
	if err := h.checkActive(); err != nil {
		return err
	}
	if dest.IsValid() {
		return nil
	}
	return osfsutil.ErrField(ports.ErrInvalidArgument, "dest")
}
func (h *rootHandle) prepareDest(dest pathalg.LocalRootedDest) error {
	return osfsutil.PrepareDest(h.root, h.checkActiveDest(dest), dest)
}

func (h *rootHandle) ReadAllBounded(dest pathalg.LocalRootedDest, limits ports.ReadLimits) (data []byte, err error) {
	err = h.WithReadRegular(dest, limits, func(r ports.BoundedReadHandle, _ int64) (rErr error) {
		data, rErr = io.ReadAll(r)
		return osfsutil.MapOSError(rErr)
	})
	return data, err
}
func (h *rootHandle) checkDestCB(d pathalg.LocalRootedDest, fnNil bool) error {
	if fnNil {
		return ports.ErrNilCallback
	}
	return h.checkActiveDest(d)
}

//xops:syncclosure
//xops:borrowed
func (h *rootHandle) WithReadRegular(dest pathalg.LocalRootedDest, limits ports.ReadLimits, fn func(r ports.BoundedReadHandle, size int64) error) error {
	if err := h.checkDestCB(dest, fn == nil); err != nil {
		return err
	}
	if !limits.IsValid() {
		return ports.ErrInvalidReadLimits
	}
	f, err := openLeafInRootOS(h.root, dest, leafOpRead, 0)
	if err != nil {
		return err
	}
	return osfsutil.RunWithReadRegular(f, dest.String(), limits.MaxBytes(), func(r ports.BoundedReadHandle, size int64) error { return fn(r, size) })
}

//xops:syncclosure
//xops:borrowed
func (h *rootHandle) CreateExclusive(dest pathalg.LocalRootedDest, perm fs.FileMode, fn func(w io.Writer) error) error {
	if err := h.checkDestCB(dest, fn == nil); err != nil {
		return err
	}
	f, err := openLeafInRootOS(h.root, dest, leafOpCreateExcl, osfsutil.SanitizeFilePerm(perm, defaultFilePerm))
	if err != nil {
		return err
	}
	return h.writeScopedFile(f, dest, algebraic.Zero[pathalg.LocalRootedDest](), func(w io.Writer) error { return fn(w) })
}

// AtomicReplace writes temp file in same dir, fsyncs, and renames (never lock target file itself).
//
//xops:syncclosure
//xops:borrowed
func (h *rootHandle) AtomicReplace(dest pathalg.LocalRootedDest, perm fs.FileMode, fn func(w io.Writer) error) error {
	if fn == nil {
		return ports.ErrNilCallback
	}
	if err := h.prepareDest(dest); err != nil {
		return err
	}
	if _, err := osfsutil.CheckLstatKind(h.root, dest.String(), false, true); err != nil {
		return err
	}
	tmpDest, err := osfsutil.MakeTempDestInSameDir(dest)
	if err != nil {
		return err
	}
	f, err := openLeafInRootOS(h.root, tmpDest, leafOpCreateExcl, osfsutil.SanitizeFilePerm(perm, defaultFilePerm))
	if err != nil {
		return err
	}
	return h.writeScopedFile(f, tmpDest, dest, func(w io.Writer) error { return fn(w) })
}

func (h *rootHandle) WriteChunk(dest pathalg.LocalRootedDest, offset int64, r io.Reader, length int64, perm fs.FileMode) (int64, error) {
	if err := h.checkActiveDest(dest); err != nil {
		return 0, err
	}
	if err := osfsutil.ValidateWriteChunkArgs(r, offset, length, perm); err != nil {
		return 0, err
	}
	f, err := openLeafInRootOS(h.root, dest, leafOpWriteChunk, perm)
	if err != nil {
		return 0, err
	}
	return osfsutil.WriteChunkSyncClose(f, offset, r, length)
}

func (h *rootHandle) Rename(oldDest, newDest pathalg.LocalRootedDest) error {
	return osfsutil.RenameInRoot(h.root, h.prepareDest(oldDest), h.prepareDest(newDest), oldDest, newDest, func(d pathalg.LocalRootedDest) error {
		return syncRootParentDirOS(h.root, d)
	})
}

//xops:syncclosure
//xops:borrowed
func (h *rootHandle) writeScopedFile(f *os.File, writeDest, renameTarget pathalg.LocalRootedDest, fn func(w io.Writer) error) error {
	return osfsutil.WriteScopedFile(h.root, f, writeDest, renameTarget, func(d pathalg.LocalRootedDest) error {
		return syncRootParentDirOS(h.root, d)
	}, func(w io.Writer) error { return fn(w) })
}

// ExistingLineAppender is an optional RootHandle capability that appends a line
// strictly to an existing regular file without O_CREAT / FILE_OPEN_IF.
type ExistingLineAppender interface {
	AppendLineExisting(dest pathalg.LocalRootedDest, perm fs.FileMode, line []byte) error
}

// AppendLineExisting appends line only if dest already exists as a regular file.
// On OS-backed handles it opens without O_CREAT (Unix) / with FILE_OPEN (Windows).
func AppendLineExisting(root ports.RootHandle, dest pathalg.LocalRootedDest, perm fs.FileMode, line []byte) error {
	if root == nil {
		return osfsutil.ErrFieldNil(ports.ErrInvalidArgument, "root")
	}
	if !dest.IsValid() {
		return osfsutil.ErrField(ports.ErrInvalidArgument, "dest")
	}
	if app, ok := root.(ExistingLineAppender); ok {
		return app.AppendLineExisting(dest, perm, line)
	}
	info, err := root.Lstat(dest)
	if err != nil {
		return err
	}
	if info.IsSymlink() {
		return fmt.Errorf("%w: %s is a symbolic link or reparse point", ports.ErrSymlinkRejected, dest.String())
	}
	if !info.IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ports.ErrNotRegularFile, dest.String())
	}
	return root.AppendLine(dest, perm, line)
}

func (h *rootHandle) AppendLine(dest pathalg.LocalRootedDest, perm fs.FileMode, line []byte) error {
	return h.appendLineWithOp(dest, leafOpAppend, perm, line)
}

func (h *rootHandle) AppendLineExisting(dest pathalg.LocalRootedDest, perm fs.FileMode, line []byte) error {
	return h.appendLineWithOp(dest, leafOpAppendExisting, perm, line)
}

func (h *rootHandle) appendLineWithOp(dest pathalg.LocalRootedDest, op rootLeafOp, perm fs.FileMode, line []byte) error {
	frame, err := osfsutil.BuildAppendFrame(line)
	if err != nil {
		return err
	}
	if err := h.checkActiveDest(dest); err != nil {
		return err
	}
	f, err := openLeafInRootOS(h.root, dest, op, osfsutil.SanitizeFilePerm(perm, defaultFilePerm))
	if err != nil {
		return err
	}
	return osfsutil.WriteAndSyncCloseWithRollback(f, frame, func() error {
		return syncRootParentDirOS(h.root, dest)
	}, func(origSize int64) {
		h.rollbackAppendTruncate(dest, origSize)
	})
}

func (h *rootHandle) rollbackAppendTruncate(dest pathalg.LocalRootedDest, origSize int64) {
	rf, err := openLeafInRootOS(h.root, dest, leafOpLockRW, 0)
	if err != nil {
		return
	}
	defer func() { _ = rf.Close() }()
	if st, sErr := rf.Stat(); sErr == nil && st.Size() > origSize {
		if rf.Truncate(origSize) == nil {
			_ = rf.Sync()
		}
	}
}
func mapRootOpenError(nativeDir string, err error) error {
	mapped := mapRootOpenErrorOS(nativeDir, err)
	if osfsutil.IsAlreadyNormalizedError(mapped) {
		return mapped
	}
	// Go os.OpenRoot returns errno-less PathError('not a directory') on non-dirs; fall back to os.Stat for uniform error mapping.
	fi, stErr := os.Stat(nativeDir)
	if stErr == nil && !fi.IsDir() {
		return osfsutil.WrapS(ports.ErrNotRegularFile, err)
	}
	if errors.Is(stErr, fs.ErrNotExist) {
		return osfsutil.WrapS(ports.ErrNotFound, err)
	}
	return mapped
}

func (h *rootHandle) Stat(d pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	info, err := osfsutil.StatDestInRootFor(h.root, h.checkActiveDest(d), d, false, HostLocalPathFlavor())
	if err != nil && !osfsutil.IsAlreadyNormalizedError(err) {
		return info, mapRootOpenErrorOS(d.String(), err)
	}
	return info, err
}
func (h *rootHandle) Lstat(d pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	info, err := osfsutil.StatDestInRootFor(h.root, h.checkActiveDest(d), d, true, HostLocalPathFlavor())
	if err != nil && !osfsutil.IsAlreadyNormalizedError(err) {
		return info, mapRootOpenErrorOS(d.String(), err)
	}
	return info, err
}

func (h *rootHandle) ReadDir(dir algebraic.Option[pathalg.LocalRootedDest]) ([]ports.LocalDirEntry, error) {
	if err := h.checkActive(); err != nil {
		return nil, err
	}
	rel := "."
	if d, ok := dir.Get(); ok {
		if err := h.prepareDest(d); err != nil {
			return nil, err
		}
		if _, err := osfsutil.CheckLstatKind(h.root, d.String(), true, false); err != nil {
			return nil, err
		}
		rel = d.String()
	}
	f, err := h.root.Open(rel)
	if err != nil {
		return nil, osfsutil.MapOSError(err)
	}
	defer func() { _ = f.Close() }()
	raw, err := f.ReadDir(-1)
	if err != nil {
		return nil, osfsutil.MapOSError(err)
	}
	return osfsutil.CollectDirEntriesFor(raw, HostLocalPathFlavor())
}

func (h *rootHandle) MkdirAll(dir pathalg.LocalRootedDest, perm fs.FileMode) error {
	return osfsutil.MkdirAllInRoot(h.root, h.checkActiveDest(dir), dir, perm, func(parentSegs []string, leaf string, mode fs.FileMode) error {
		return mkdirSegmentInRootOS(h.root, parentSegs, leaf, mode)
	})
}

func (h *rootHandle) CreateSymlink(link pathalg.LocalRootedDest, target string) error {
	return osfsutil.CreateSymlinkInRoot(h.root, h.prepareDest(link), link, target)
}

func (h *rootHandle) ReadLink(dest pathalg.LocalRootedDest) (string, error) {
	if err := h.prepareDest(dest); err != nil {
		return "", err
	}
	target, err := h.root.Readlink(dest.String())
	return target, osfsutil.MapOSError(err)
}

func (h *rootHandle) Chtimes(dest pathalg.LocalRootedDest, atime, mtime time.Time) error {
	return osfsutil.ChtimesInRoot(h.root, h.prepareDest(dest), dest, atime, mtime)
}

func (h *rootHandle) Remove(dest pathalg.LocalRootedDest) error {
	if err := h.prepareDest(dest); err != nil {
		return err
	}
	if err := h.root.Remove(dest.String()); err != nil {
		return osfsutil.MapOSError(err)
	}
	return syncRootParentDirOS(h.root, dest)
}
