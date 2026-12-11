package memtree

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

func (t *Tree) CheckRegularSlotLocked(abs string, exclusive bool) (*Node, error) {
	if _, err := t.ResolveParentLocked(abs, false, true); err != nil {
		return nil, err
	}
	nd := t.Nodes[abs]
	switch {
	case nd == nil:
		return nil, nil
	case nd.Kind == ports.RemoteFileSymlink:
		return nil, ports.ErrSymlinkRejected
	case exclusive:
		return nil, ports.ErrAlreadyExists
	case nd.Kind != ports.RemoteFileRegular:
		return nil, ports.ErrNotRegularFile
	default:
		return nd, nil
	}
}

func (t *Tree) OpenOrCreateRegularLocked(abs string, create bool, checkWrite func() error, perm fs.FileMode) (*Node, error) {
	nd, err := t.CheckRegularSlotLocked(abs, false)
	if err != nil || nd != nil {
		return nd, err
	}
	if !create {
		return nil, ports.ErrNotFound
	}
	if checkWrite != nil {
		if err := checkWrite(); err != nil {
			return nil, err
		}
	}
	nd = &Node{Kind: ports.RemoteFileRegular, Mode: perm.Perm(), ModTime: t.Now(), Ino: t.AllocInoLocked()}
	t.Nodes[abs] = nd
	return nd, nil
}

func isValidRFC3339Time(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() >= 1 && t.UTC().Year() <= 9999
}

func (t *Tree) ChtimesLocalLocked(abs string, atime, mtime time.Time) error {
	if !isValidRFC3339Time(atime) || !isValidRFC3339Time(mtime) {
		return ports.ErrInvalidArgument
	}
	key, err := t.ResolveParentLocked(abs, false, true)
	if err != nil {
		return err
	}
	nd := t.Nodes[key]
	switch {
	case nd == nil:
		return ports.ErrNotFound
	case nd.Kind == ports.RemoteFileSymlink:
		return ports.ErrSymlinkRejected
	case nd.Kind != ports.RemoteFileRegular && nd.Kind != ports.RemoteFileDir:
		return ports.ErrNotRegularFile
	default:
		nd.ModTime = mtime.UTC().Round(0)
		return nil
	}
}

func (t *Tree) RenameLocalLocked(oldAbs, newAbs string) error {
	oldKey, e1 := t.ResolveParentLocked(oldAbs, false, true)
	newKey, e2 := t.ResolveParentLocked(newAbs, false, true)
	if err := cmp.Or(e1, e2); err != nil {
		return err
	}
	src := t.Nodes[oldKey]
	if err := t.checkLocalRenameTargetLocked(oldKey, newKey, src, t.Nodes[newKey]); err != nil {
		return err
	}
	if oldKey != newKey {
		t.RelocateSubtreeLocked(oldKey, newKey, src)
	}
	return nil
}

func (t *Tree) checkLocalRenameTargetLocked(oldKey, newKey string, src, dst *Node) error {
	switch {
	case src == nil:
		return ports.ErrNotFound
	case src.Kind == ports.RemoteFileSymlink || (dst != nil && dst.Kind == ports.RemoteFileSymlink):
		return ports.ErrSymlinkRejected
	case oldKey == newKey:
		return nil
	case src.Kind == ports.RemoteFileDir && strings.HasPrefix(newKey, oldKey+"/"):
		return ports.ErrInvalidArgument
	case dst == nil:
		return nil
	case src.Kind != ports.RemoteFileDir && dst.Kind == ports.RemoteFileDir:
		return ports.ErrNotRegularFile
	case src.Kind == ports.RemoteFileDir && (dst.Kind != ports.RemoteFileDir || t.HasChildrenLocked(newKey)):
		return ports.ErrInvalidArgument
	default:
		return nil
	}
}

func (t *Tree) TryAcquireLock(abs string, mode ports.LockMode, create bool, perm fs.FileMode, checkWrite func() error) (bool, <-chan struct{}, error) {
	t.Mu.Lock()
	defer t.Mu.Unlock()
	if _, err := t.OpenOrCreateRegularLocked(abs, create, checkWrite, perm); err != nil {
		return false, nil, err
	}
	lk := t.Locks[abs]
	if lk == nil {
		lk = &FileLock{Changed: make(chan struct{})}
		t.Locks[abs] = lk
	}
	switch {
	case mode == ports.LockShared && !lk.Exclusive:
		lk.Shared++
		return true, nil, nil
	case mode == ports.LockExclusive && !lk.Exclusive && lk.Shared == 0:
		lk.Exclusive = true
		return true, nil, nil
	default:
		return false, lk.Changed, nil
	}
}

func (t *Tree) ReleaseLock(abs string, mode ports.LockMode) {
	t.Mu.Lock()
	defer t.Mu.Unlock()
	lk := t.Locks[abs]
	if lk == nil {
		return
	}
	if mode == ports.LockExclusive {
		lk.Exclusive = false
	} else if lk.Shared > 0 {
		lk.Shared--
	}
	close(lk.Changed)
	lk.Changed = make(chan struct{})
	if !lk.Exclusive && lk.Shared == 0 {
		delete(t.Locks, abs)
	}
}

type LockedFile struct {
	tree       *Tree
	abs        string
	offset     int64
	writable   bool
	valid      bool
	expired    atomic.Bool
	checkWrite func() error
}

func NewLockedFile(tree *Tree, abs string, writable bool, checkWrite func() error) *LockedFile {
	return &LockedFile{tree: tree, abs: abs, writable: writable, valid: true, checkWrite: checkWrite}
}

func (lf *LockedFile) Expire() { lf.expired.Store(true) }

func (lf *LockedFile) doReg(needWrite, checkFault bool, fn func(*Node) error) error {
	if lf == nil || !lf.valid || lf.expired.Load() {
		return ports.ErrHandleExpired
	}
	if needWrite && !lf.writable {
		return ports.ErrPermissionDenied
	}
	if checkFault && lf.checkWrite != nil {
		if err := lf.checkWrite(); err != nil {
			return err
		}
	}
	lf.tree.Mu.Lock()
	defer lf.tree.Mu.Unlock()
	if nd := lf.tree.Nodes[lf.abs]; nd != nil && nd.Kind == ports.RemoteFileRegular {
		return fn(nd)
	}
	return ports.ErrNotFound
}
func (lf *LockedFile) Read(p []byte) (n int, err error) {
	return n, lf.doReg(false, false, func(nd *Node) error {
		if lf.offset >= int64(len(nd.Data)) {
			return io.EOF
		}
		n = copy(p, nd.Data[lf.offset:])
		lf.offset += int64(n)
		return nil
	})
}
func (lf *LockedFile) Write(p []byte) (n int, err error) {
	return n, lf.doReg(true, true, func(nd *Node) error {
		nd.Data = GrowBytes(nd.Data, lf.offset+int64(len(p)))
		n = copy(nd.Data[lf.offset:], p)
		lf.offset += int64(n)
		return nil
	})
}
func (lf *LockedFile) Seek(offset int64, whence int) (next int64, err error) {
	return next, lf.doReg(false, false, func(nd *Node) error {
		bases := [3]int64{0, lf.offset, int64(len(nd.Data))}
		if whence < 0 || whence > 2 || bases[whence]+offset < 0 {
			return ports.ErrInvalidArgument
		}
		next, lf.offset = bases[whence]+offset, bases[whence]+offset
		return nil
	})
}
func (lf *LockedFile) Truncate(size int64) error {
	if size < 0 {
		return ports.ErrInvalidArgument
	}
	return lf.doReg(true, true, func(nd *Node) error {
		nd.Data = bytes.Clone(GrowBytes(nd.Data, size)[:size])
		return nil
	})
}
func (lf *LockedFile) Sync() error { return lf.doReg(false, true, func(*Node) error { return nil }) }
func (lf *LockedFile) Stat() (out ports.LocalFileInfo, err error) {
	return out, lf.doReg(false, false, func(nd *Node) (e error) {
		out, e = ports.NewLocalFileInfo(ports.LocalFileInfoSpec{Name: path.Base(lf.abs), Size: int64(len(nd.Data)), Mode: nd.Mode, ModTime: nd.ModTime})
		return e
	})
}

func (t *Tree) WriteChunkLocalLocked(abs string, offset int64, chunk []byte, perm fs.FileMode) error {
	nd, err := t.OpenOrCreateRegularLocked(abs, true, nil, perm)
	if err != nil {
		return err
	}
	if len(chunk) > 0 {
		nd.Data = GrowBytes(nd.Data, offset+int64(len(chunk)))
		copy(nd.Data[offset:], chunk)
	}
	nd.ModTime = t.Now()
	return nil
}

func (t *Tree) ListLocalDirLocked(abs string) ([]ports.LocalDirEntry, error) {
	items, err := t.ListDirLocked(abs, false, false, true)
	if err != nil {
		return nil, err
	}
	out := make([]ports.LocalDirEntry, 0, len(items))
	for _, it := range items {
		ent, e := ports.NewLocalDirEntry(it.Name, it.Node.Mode, int64(len(it.Node.Data)), it.Node.ModTime)
		if e != nil {
			return nil, e
		}
		out = append(out, ent)
	}
	return out, nil
}

func (t *Tree) CreateSymlinkLocalLocked(link pathalg.LocalRootedDest, target string) error {
	abs := NormPath(link.String())
	if _, err := t.ResolveParentLocked(abs, false, true); err != nil {
		return err
	}
	if t.Nodes[abs] != nil {
		return ports.ErrAlreadyExists
	}
	if err := pathalg.ValidateContainedSymlinkChain(link, target, t.CollectSymlinksLocked()); err != nil {
		return fmt.Errorf("%w: %w", ports.ErrSymlinkRejected, err)
	}
	t.Nodes[abs] = &Node{Kind: ports.RemoteFileSymlink, Mode: fs.ModeSymlink | 0o777, Target: target, ModTime: t.Now(), Ino: t.AllocInoLocked()}
	return nil
}

func (t *Tree) ReadPrivateRegularLocked(abs string, limits ports.ReadLimits) ([]byte, error) {
	_, node, err := t.WalkPathLocked(abs, false, false, true)
	if err != nil {
		return nil, err
	}
	switch {
	case node.Kind != ports.RemoteFileRegular:
		return nil, ports.ErrNotRegularFile
	case node.Mode.Perm()&0o077 != 0:
		return nil, ports.ErrPermissionDenied
	case int64(len(node.Data)) > limits.MaxBytes():
		return nil, ports.ErrLimitExceeded
	default:
		return bytes.Clone(node.Data), nil
	}
}
