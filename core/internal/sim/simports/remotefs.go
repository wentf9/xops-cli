package simports

import (
	"cmp"
	"context"
	"io"
	"io/fs"
	"path"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type RemoteFS struct {
	simBase
	closed             bool
	enospc             atomic.Bool
	statVFSUnsupported bool
	statVFSOverride    algebraic.Option[ports.RemoteStatVFS]
	tree               *memtree.Tree
}

func NewRemoteFS(clk ports.Clock) *RemoteFS {
	return &RemoteFS{simBase: newSimBase(), tree: memtree.New(clk, false, 0o755)}
}

func (r *RemoteFS) SetENOSPC(en bool) {
	if r.ok() {
		r.enospc.Store(en)
	}
}
func (r *RemoteFS) SetStatVFS(v algebraic.Option[ports.RemoteStatVFS]) {
	if r.ok() {
		r.withLock(func() { r.statVFSOverride = v })
	}
}
func (r *RemoteFS) SetStatVFSUnsupported(unsupported bool) {
	if r.ok() {
		r.withLock(func() { r.statVFSUnsupported = unsupported })
	}
}
func (r *RemoteFS) SetWinSFTPMode(cwd pathalg.RemotePath) error {
	if !r.ok() {
		return ports.ErrClosed
	}
	return r.tree.SetWinSFTPMode(cwd)
}
func (r *RemoteFS) SetReportedStatSize(p pathalg.RemotePath, reportedSize int64) error {
	return r.doTree(context.Background(), "", p, true, func(key string) error {
		return r.tree.SetReportedStatSizeLocked(key, reportedSize)
	})
}
func (r *RemoteFS) PutSymlink(linkPath pathalg.RemotePath, target string) error {
	return r.doTree(context.Background(), "", linkPath, target != "", func(key string) error {
		if err := r.tree.MkdirAllLocked(path.Dir(key), 0o755, true); err != nil {
			return err
		}
		resolved, err := r.tree.ResolveParentLocked(key, true, false)
		if err == nil {
			r.tree.Nodes[resolved] = &memtree.Node{Kind: ports.RemoteFileSymlink, Mode: fs.ModeSymlink | 0o777, Target: target, ModTime: r.tree.Now(), Ino: r.tree.AllocInoLocked()}
		}
		return err
	})
}
func (r *RemoteFS) doTree(ctx context.Context, op string, p pathalg.RemotePath, ok bool, fn func(key string) error) error {
	if err := r.check(ctx, "", p.IsValid(), ok); err != nil {
		return err
	}
	if withLockRet(&r.simBase, true, func() bool { return r.closed }) {
		return ports.ErrClosed
	}
	if op != "" {
		if op != "rfs.remove" && op != "rfs.read" && r.enospc.Load() {
			return ErrSimulatedENOSPC
		}
		if err := r.faults.Check(op); err != nil {
			return err
		}
	}
	r.tree.Mu.Lock()
	defer r.tree.Mu.Unlock()
	key, err := r.tree.ResolveRemotePathLocked(p)
	if err != nil {
		return err
	}
	return fn(key)
}
func (r *RemoteFS) RealPath(ctx context.Context, p pathalg.RemotePath) (out pathalg.RemotePath, err error) {
	return out, r.doTree(ctx, "", p, true, func(key string) error {
		res, _, e := r.tree.WalkPathLocked(key, true, true, false)
		if e == nil {
			out, e = pathalg.ParseRemotePath(res)
		}
		return e
	})
}
func (r *RemoteFS) Stat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	return r.statRemote(ctx, p, true)
}
func (r *RemoteFS) Lstat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	return r.statRemote(ctx, p, false)
}
func (r *RemoteFS) statRemote(ctx context.Context, p pathalg.RemotePath, followLeaf bool) (out ports.RemoteFileStat, err error) {
	return out, r.doTree(ctx, "", p, true, func(key string) error {
		res, node, e := r.tree.WalkPathLocked(key, true, followLeaf, false)
		if e == nil && followLeaf {
			p, e = pathalg.ParseRemotePath(res)
		}
		if e == nil {
			out, e = memtree.BuildRemoteStat(p, node)
		}
		return e
	})
}
func (r *RemoteFS) ReadLink(ctx context.Context, p pathalg.RemotePath) (target string, err error) {
	return target, r.doTree(ctx, "", p, true, func(key string) error {
		_, n, e := r.tree.WalkPathLocked(key, true, false, false)
		if e != nil || n.Kind != ports.RemoteFileSymlink {
			return cmp.Or(e, ports.ErrInvalidArgument)
		}
		target = n.Target
		return nil
	})
}
func (r *RemoteFS) ReadDir(ctx context.Context, dir pathalg.RemotePath) (out []ports.RemoteDirEntry, err error) {
	return out, r.doTree(ctx, "", dir, true, func(key string) error {
		items, e := r.tree.ListDirLocked(key, true, true, false)
		for _, it := range items {
			if e == nil {
				rn, e1 := pathalg.ParseRemoteName(it.Name)
				ent, e2 := ports.NewRemoteDirEntry(ports.RemoteDirEntrySpec{Name: rn, FileType: it.Node.Kind, Size: it.Node.EffectiveStatSize(), Mode: it.Node.Mode, ModTime: it.Node.ModTime})
				e, out = cmp.Or(e1, e2), append(out, ent)
			}
		}
		return e
	})
}

func (r *RemoteFS) StatVFS(ctx context.Context, p pathalg.RemotePath) (out ports.RemoteStatVFS, err error) {
	return out, r.doTree(ctx, "", p, true, func(key string) error {
		if _, _, e := r.tree.WalkPathLocked(key, true, true, false); e != nil {
			return e
		}
		var unsupported bool
		var override algebraic.Option[ports.RemoteStatVFS]
		r.withLock(func() {
			unsupported = r.statVFSUnsupported
			override = r.statVFSOverride
		})
		if unsupported {
			return ports.ErrUnsupported
		}
		if v, ok := override.Get(); ok {
			out = v
			return nil
		}
		if r.enospc.Load() {
			out, err = ports.NewRemoteStatVFS(ports.RemoteStatVFSSpec{
				BlockSize: 4096, TotalBlocks: 1024, FreeBlocks: 0, AvailableBlocks: 0, NameMax: 255,
			})
			return err
		}
		out, err = ports.NewRemoteStatVFS(ports.RemoteStatVFSSpec{
			BlockSize: 4096, TotalBlocks: 1 << 20, FreeBlocks: 1 << 19, AvailableBlocks: 1 << 19,
			TotalInodes: 1 << 16, FreeInodes: 1 << 15, AvailableInodes: 1 << 15, NameMax: 255,
		})
		return err
	})
}

//xops:syncclosure
//xops:borrowed
func (r *RemoteFS) WithReadFile(ctx context.Context, p pathalg.RemotePath, limits ports.ReadLimits, fn func(rd io.Reader, size int64) error) error {
	if fn == nil {
		return ports.ErrNilCallback
	}
	if !limits.IsValid() {
		return cmp.Or(r.check(ctx, "", p.IsValid()), ports.ErrInvalidReadLimits)
	}
	var data []byte
	if err := r.doTree(ctx, "rfs.read", p, true, func(key string) (e error) {
		data, e = r.tree.ReadRemoteRegularLocked(key, limits)
		return e
	}); err != nil {
		return err
	}
	rd, expire := memtree.NewScopedReader(data, 0)
	defer expire()
	return fn(rd, int64(len(data)))
}

func (r *RemoteFS) ReadChunk(ctx context.Context, p pathalg.RemotePath, offset int64, dst io.Writer, length int64) (int64, error) {
	var chunk []byte
	var hitEOF bool
	if err := r.doTree(ctx, "rfs.read", p, offset >= 0 && length >= 0 && dst != nil, func(key string) (e error) {
		chunk, hitEOF, e = r.tree.ReadRemoteChunkLocked(key, offset, length)
		return e
	}); err != nil {
		return 0, err
	}
	if len(chunk) == 0 {
		if hitEOF {
			return 0, io.EOF
		}
		return 0, nil
	}
	n, wErr := dst.Write(chunk)
	if wErr != nil {
		return int64(n), wErr
	}
	if hitEOF {
		return int64(n), io.EOF
	}
	return int64(n), nil
}
func (r *RemoteFS) WriteFileAtomic(ctx context.Context, p pathalg.RemotePath, spec ports.RemoteWriteSpec, src io.Reader) (out ports.RemoteFileStat, err error) {
	if err = r.check(ctx, "", p.IsValid(), spec.IsValid(), src != nil); err != nil {
		return out, err
	}
	payload, err := io.ReadAll(src)
	if err != nil {
		return out, err
	}
	return out, r.doTree(ctx, "rfs.write", p, true, func(rawKey string) error {
		key, e := r.tree.CheckRemoteWriteTargetLocked(rawKey, spec)
		if e != nil {
			return e
		}
		n := &memtree.Node{Kind: ports.RemoteFileRegular, Mode: spec.Perm(), Data: payload, ModTime: r.tree.Now(), Ino: r.tree.AllocInoLocked()}
		r.tree.Nodes[key] = n
		out, e = memtree.BuildRemoteStat(p, n)
		return e
	})
}
func (r *RemoteFS) WriteChunk(ctx context.Context, p pathalg.RemotePath, offset int64, src io.Reader, length int64) error {
	if err := r.check(ctx, "", p.IsValid(), offset >= 0, length >= 0, src != nil); err != nil {
		return err
	}
	chunk := make([]byte, length)
	if _, err := io.ReadFull(src, chunk); err != nil {
		return err
	}
	return r.doTree(ctx, "rfs.write", p, true, func(rawKey string) error {
		return r.tree.WriteRemoteChunkLocked(rawKey, offset, chunk)
	})
}
func (r *RemoteFS) RenameAtomic(ctx context.Context, oldPath, newPath pathalg.RemotePath, spec ports.RemoteRenameSpec) error {
	return r.doTree(ctx, "rfs.rename", oldPath, newPath.IsValid() && spec.IsValid(), func(rawOld string) error {
		rawNew, err := r.tree.ResolveRemotePathLocked(newPath)
		if err != nil {
			return err
		}
		return r.tree.RenameRemoteLocked(rawOld, rawNew, spec)
	})
}

func (r *RemoteFS) Chmod(ctx context.Context, p pathalg.RemotePath, perm fs.FileMode) error {
	return r.doTree(ctx, "rfs.write", p, perm != 0 && perm == perm.Perm(), func(key string) error {
		return r.tree.ChmodRemoteLocked(key, perm)
	})
}

func (r *RemoteFS) Chtimes(ctx context.Context, p pathalg.RemotePath, atime, mtime time.Time) error {
	return r.doTree(ctx, "rfs.write", p, !atime.IsZero() && !mtime.IsZero(), func(key string) error {
		return r.tree.ChtimesRemoteLocked(key, atime, mtime)
	})
}
func (r *RemoteFS) MkdirAll(ctx context.Context, dir pathalg.RemotePath, perm fs.FileMode) error {
	return r.doTree(ctx, "rfs.write", dir, true, func(key string) error { return r.tree.MkdirAllLocked(key, perm, true) })
}
func (r *RemoteFS) Remove(ctx context.Context, p pathalg.RemotePath) error {
	return r.doTree(ctx, "rfs.remove", p, true, func(key string) error { return r.tree.RemoveRemoteFileLocked(key) })
}
func (r *RemoteFS) RemoveDir(ctx context.Context, dir pathalg.RemotePath) error {
	return r.doTree(ctx, "rfs.remove", dir, true, func(key string) error { return r.tree.RemoveRemoteDirLocked(key) })
}
func (r *RemoteFS) Close() error { r.withLock(func() { r.closed = true }); return nil }
