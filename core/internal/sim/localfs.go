package sim

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type SimScopedRootFS struct {
	simBase
	clock  ports.Clock
	enospc atomic.Bool
	roots  map[string]*memtree.Tree
}

func NewSimScopedRootFS(clk ports.Clock) *SimScopedRootFS {
	if clk == nil {
		clk = NewSimClock(DefaultBaseTime())
	}
	return &SimScopedRootFS{simBase: newSimBase(nil), clock: clk, roots: make(map[string]*memtree.Tree)}
}

func (f *SimScopedRootFS) SetENOSPC(en bool) {
	if f.ok() {
		f.enospc.Store(en)
	}
}
func (f *SimScopedRootFS) checkOp(op string) error {
	if op == "fs.write" && f.enospc.Load() {
		return ErrSimulatedENOSPC
	}
	if op != "" {
		return f.faults.Check(op)
	}
	return nil
}

func (f *SimScopedRootFS) EnsureRoot(dir pathalg.LocalDir, perm fs.FileMode) error {
	if err := f.check(context.Background(), "fs.ensure_root", dir.IsValid(), perm != 0 && perm == perm.Perm()); err != nil {
		return err
	}
	if f.enospc.Load() {
		return ErrSimulatedENOSPC
	}
	f.withLock(func() {
		if f.roots[dir.String()] == nil {
			f.roots[dir.String()] = memtree.New(f.clock, true, perm)
		}
	})
	return nil
}

//xops:syncclosure
//xops:borrowed
func (f *SimScopedRootFS) WithRoot(dir pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	if err := f.checkFn(context.Background(), fn != nil, "fs.root", dir.IsValid()); err != nil {
		return err
	}
	tree := withLockRet(&f.simBase, nil, func() *memtree.Tree {
		if f.roots[dir.String()] == nil {
			f.roots[dir.String()] = memtree.New(f.clock, true, 0o700)
		}
		return f.roots[dir.String()]
	})
	h := &simRootHandle{fs: f, tree: tree, valid: true}
	defer h.expired.Store(true)
	return fn(h)
}

func (f *SimScopedRootFS) TightenOwnerOnly(rootDir pathalg.LocalDir, dest algebraic.Option[pathalg.LocalRootedDest]) error {
	d, hasDest := dest.Get()
	if err := f.check(context.Background(), "fs.tighten", rootDir.IsValid(), !hasDest || d.IsValid()); err != nil {
		return err
	}
	tree := withLockRet(&f.simBase, nil, func() *memtree.Tree { return f.roots[rootDir.String()] })
	if tree == nil {
		return ports.ErrNotFound
	}
	tree.Mu.Lock()
	defer tree.Mu.Unlock()
	if !hasDest {
		if rootNode := tree.Nodes["/"]; rootNode != nil {
			rootNode.Mode = fs.ModeDir | 0o700
		}
		return nil
	}
	_, nd, err := tree.WalkPathLocked(memtree.NormPath(d.String()), false, false, true)
	if err != nil {
		return err
	}
	switch nd.Kind {
	case ports.RemoteFileDir:
		nd.Mode = fs.ModeDir | 0o700
	case ports.RemoteFileRegular:
		nd.Mode = 0o600
	case ports.RemoteFileSymlink:
		return ports.ErrSymlinkRejected
	default:
		return ports.ErrNotRegularFile
	}
	return nil
}

var _ ports.PermissionTightener = (*SimScopedRootFS)(nil)

type simRootHandle struct {
	fs      *SimScopedRootFS
	tree    *memtree.Tree
	valid   bool
	expired atomic.Bool
}

func (h *simRootHandle) checkHandleFn(hasFn, valid bool) error {
	switch {
	case h == nil || !h.valid || h.expired.Load():
		return ports.ErrHandleExpired
	case !hasFn:
		return ports.ErrNilCallback
	case !valid:
		return ports.ErrInvalidArgument
	default:
		return nil
	}
}
func (h *simRootHandle) withTree(op string, valid bool, fn func() error) error {
	if err := cmp.Or(h.checkHandleFn(true, valid), h.fs.checkOp(op)); err != nil {
		return err
	}
	h.tree.Mu.Lock()
	defer h.tree.Mu.Unlock()
	return fn()
}
func (h *simRootHandle) ReadAllBounded(dest pathalg.LocalRootedDest, limits ports.ReadLimits) (out []byte, err error) {
	if !limits.IsValid() {
		return nil, cmp.Or(h.checkHandleFn(true, dest.IsValid()), ports.ErrInvalidReadLimits)
	}
	return out, h.withTree("fs.read", dest.IsValid(), func() (e error) {
		out, e = h.tree.ReadRegularLocked(memtree.NormPath(dest.String()), false, false, true, limits, ports.ErrNotRegularFile)
		return e
	})
}

//xops:syncclosure
//xops:borrowed
func (h *simRootHandle) WithReadRegular(dest pathalg.LocalRootedDest, limits ports.ReadLimits, fn func(r ports.BoundedReadHandle, size int64) error) error {
	if err := h.checkHandleFn(fn != nil, true); err != nil {
		return err
	}
	data, err := h.ReadAllBounded(dest, limits)
	if err != nil {
		return err
	}
	r, expire := memtree.NewScopedReader(data, limits.MaxBytes())
	defer expire()
	return fn(r, int64(len(data)))
}

//xops:syncclosure
//xops:borrowed
func (h *simRootHandle) ReadVerifiedPrivateFile(dest pathalg.LocalRootedDest, limits ports.ReadLimits, fn func(box *secret.SecretBox) error) error {
	if err := h.checkHandleFn(fn != nil, dest.IsValid()); err != nil {
		return err
	}
	if !limits.IsValid() {
		return ports.ErrInvalidReadLimits
	}
	var raw []byte
	if err := h.withTree("fs.read", true, func() (e error) {
		raw, e = h.tree.ReadPrivateRegularLocked(memtree.NormPath(dest.String()), limits)
		return e
	}); err != nil {
		return err
	}
	defer clear(raw)
	return secret.WithBytes(raw, func(box *secret.SecretBox) error { return fn(box) })
}

//xops:syncclosure
//xops:borrowed
func (h *simRootHandle) CreateExclusive(dest pathalg.LocalRootedDest, perm fs.FileMode, fn func(w io.Writer) error) error {
	return h.writeViaCallback(dest, perm, true, fn)
}

//xops:syncclosure
//xops:borrowed
func (h *simRootHandle) AtomicReplace(dest pathalg.LocalRootedDest, perm fs.FileMode, fn func(w io.Writer) error) error {
	return h.writeViaCallback(dest, perm, false, fn)
}
func (h *simRootHandle) writeViaCallback(dest pathalg.LocalRootedDest, perm fs.FileMode, exclusive bool, fn func(w io.Writer) error) error {
	if err := cmp.Or(h.checkHandleFn(fn != nil, dest.IsValid()), h.fs.checkOp("fs.write")); err != nil {
		return err
	}
	abs := memtree.NormPath(dest.String())
	if err := h.withTree("", true, func() error { _, e := h.tree.CheckRegularSlotLocked(abs, exclusive); return e }); err != nil {
		return err
	}
	var buf bytes.Buffer
	var expired atomic.Bool
	defer expired.Store(true)
	if err := fn(memtree.NewScopedWriter(&buf, &expired, func() error { return h.fs.checkOp("fs.write") })); err != nil {
		return err
	}
	expired.Store(true)
	return h.withTree("fs.write", true, func() error {
		if _, err := h.tree.CheckRegularSlotLocked(abs, exclusive); err != nil {
			return err
		}
		h.tree.Nodes[abs] = &memtree.Node{Kind: ports.RemoteFileRegular, Mode: perm.Perm(), Data: bytes.Clone(buf.Bytes()), ModTime: h.tree.Now(), Ino: h.tree.AllocInoLocked()}
		return nil
	})
}

func (h *simRootHandle) WriteChunk(dest pathalg.LocalRootedDest, offset int64, r io.Reader, length int64, perm fs.FileMode) (int64, error) {
	validArgs := dest.IsValid() && offset >= 0 && length >= 0 && offset <= math.MaxInt64-length && r != nil && perm != 0 && perm == perm.Perm()
	if err := cmp.Or(h.checkHandleFn(true, validArgs), h.fs.checkOp("fs.write")); err != nil {
		return 0, err
	}
	chunk := make([]byte, length)
	n, readErr := io.ReadFull(r, chunk)
	if errors.Is(readErr, io.EOF) && length > 0 {
		readErr = io.ErrUnexpectedEOF
	}
	if readErr != nil && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return 0, readErr
	}
	if err := h.withTree("fs.write", true, func() error {
		return h.tree.WriteChunkLocalLocked(memtree.NormPath(dest.String()), offset, chunk[:n], perm)
	}); err != nil {
		return 0, err
	}
	return int64(n), readErr
}

func (h *simRootHandle) Rename(oldDest, newDest pathalg.LocalRootedDest) error {
	return h.withTree("fs.write", oldDest.IsValid() && newDest.IsValid(), func() error {
		return h.tree.RenameLocalLocked(memtree.NormPath(oldDest.String()), memtree.NormPath(newDest.String()))
	})
}

//xops:syncclosure
//xops:borrowed
func (h *simRootHandle) WithLockedFile(ctx context.Context, dest pathalg.LocalRootedDest, mode ports.LockMode, create bool, perm fs.FileMode, fn func(f ports.LockedFile) error) error {
	_, err := h.acquireLockAndRun(ctx, dest, mode, create, perm, true, fn)
	return err
}

//xops:syncclosure
//xops:borrowed
func (h *simRootHandle) TryWithLockedFile(dest pathalg.LocalRootedDest, mode ports.LockMode, create bool, perm fs.FileMode, fn func(f ports.LockedFile) error) (bool, error) {
	return h.acquireLockAndRun(context.Background(), dest, mode, create, perm, false, fn)
}
func (h *simRootHandle) acquireLockAndRun(
	ctx context.Context,
	dest pathalg.LocalRootedDest,
	mode ports.LockMode,
	create bool,
	perm fs.FileMode,
	blocking bool,
	fn func(f ports.LockedFile) error,
) (bool, error) {
	if err := cmp.Or(h.checkHandleFn(true, true), checkCtx(ctx), h.checkHandleFn(fn != nil, dest.IsValid())); err != nil {
		return false, err
	}
	if !mode.IsValid() {
		return false, ports.ErrInvalidLockMode
	}
	if err := h.fs.faults.Check("fs.lock"); err != nil {
		return false, err
	}
	abs := memtree.NormPath(dest.String())
	checkWrite := func() error { return h.fs.checkOp("fs.write") }
	for {
		granted, waitCh, err := h.tree.TryAcquireLock(abs, mode, create, perm, checkWrite)
		if err != nil || (!granted && !blocking) {
			return false, err
		}
		if granted {
			lf := memtree.NewLockedFile(h.tree, abs, mode == ports.LockExclusive, checkWrite)
			defer func() { lf.Expire(); h.tree.ReleaseLock(abs, mode) }()
			return true, fn(lf)
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-waitCh:
		}
	}
}
func (h *simRootHandle) AppendLine(dest pathalg.LocalRootedDest, perm fs.FileMode, line []byte) error {
	return h.withTree("fs.write", dest.IsValid() && !bytes.ContainsAny(line, "\r\n"), func() error {
		nd, err := h.tree.OpenOrCreateRegularLocked(memtree.NormPath(dest.String()), true, nil, perm)
		if err == nil {
			nd.Data, nd.ModTime = append(append(nd.Data, line...), '\n'), h.tree.Now()
		}
		return err
	})
}
func (h *simRootHandle) Stat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	return h.statPath(dest, true)
}
func (h *simRootHandle) Lstat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	return h.statPath(dest, false)
}
func (h *simRootHandle) statPath(dest pathalg.LocalRootedDest, follow bool) (out ports.LocalFileInfo, err error) {
	return out, h.withTree("", dest.IsValid(), func() error {
		_, nd, e := h.tree.WalkPathLocked(memtree.NormPath(dest.String()), follow, follow, false)
		if e == nil {
			out, e = ports.NewLocalFileInfo(ports.LocalFileInfoSpec{Name: dest.Base(), Size: int64(len(nd.Data)), Mode: nd.Mode, ModTime: nd.ModTime})
		}
		return e
	})
}
func (h *simRootHandle) ReadDir(dir algebraic.Option[pathalg.LocalRootedDest]) (out []ports.LocalDirEntry, err error) {
	abs, ok := "/", true
	if d, has := dir.Get(); has {
		abs, ok = memtree.NormPath(d.String()), d.IsValid()
	}
	return out, h.withTree("", ok, func() (e error) {
		out, e = h.tree.ListLocalDirLocked(abs)
		return e
	})
}
func (h *simRootHandle) MkdirAll(dir pathalg.LocalRootedDest, perm fs.FileMode) error {
	return h.withTree("fs.write", dir.IsValid(), func() error { return h.tree.MkdirAllLocked(memtree.NormPath(dir.String()), perm, false) })
}
func (h *simRootHandle) CreateSymlink(link pathalg.LocalRootedDest, target string) error {
	return h.withTree("fs.write", link.IsValid(), func() error { return h.tree.CreateSymlinkLocalLocked(link, target) })
}
func (h *simRootHandle) ReadLink(dest pathalg.LocalRootedDest) (target string, err error) {
	return target, h.withTree("", dest.IsValid(), func() error {
		_, nd, e := h.tree.WalkPathLocked(memtree.NormPath(dest.String()), false, false, false)
		if e != nil {
			return e
		}
		if nd.Kind != ports.RemoteFileSymlink {
			return ports.ErrInvalidArgument
		}
		target = nd.Target
		return nil
	})
}
func (h *simRootHandle) Chtimes(dest pathalg.LocalRootedDest, atime, mtime time.Time) error {
	return h.withTree("fs.write", dest.IsValid() && !atime.IsZero() && !mtime.IsZero(), func() error {
		return h.tree.ChtimesLocalLocked(memtree.NormPath(dest.String()), atime, mtime)
	})
}
func (h *simRootHandle) Remove(dest pathalg.LocalRootedDest) error {
	return h.withTree("fs.remove", dest.IsValid(), func() error { return h.tree.RemoveLocked(memtree.NormPath(dest.String()), false, true) })
}
