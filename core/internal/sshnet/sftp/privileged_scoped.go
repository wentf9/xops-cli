package sftp

import (
	"context"
	"io"
	"io/fs"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

type scopedRemoteFS struct {
	inner   *Client
	revoked atomic.Bool
}

var _ ports.RemoteFSPort = (*scopedRemoteFS)(nil)

func (r *scopedRemoteFS) revoke() { r.revoked.Store(true) }

func (r *scopedRemoteFS) IsAlive() bool {
	return r != nil && !r.revoked.Load() && r.inner != nil && r.inner.IsAlive()
}

func (r *scopedRemoteFS) check() error {
	if r == nil || r.revoked.Load() || r.inner == nil {
		return ports.ErrHandleExpired
	}
	return nil
}

func (r *scopedRemoteFS) RealPath(ctx context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	if err := r.check(); err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	return r.inner.RealPath(ctx, p)
}

func (r *scopedRemoteFS) Stat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	if err := r.check(); err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), err
	}
	return r.inner.Stat(ctx, p)
}

func (r *scopedRemoteFS) Lstat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	if err := r.check(); err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), err
	}
	return r.inner.Lstat(ctx, p)
}

func (r *scopedRemoteFS) StatVFS(ctx context.Context, p pathalg.RemotePath) (ports.RemoteStatVFS, error) {
	if err := r.check(); err != nil {
		return algebraic.Zero[ports.RemoteStatVFS](), err
	}
	return r.inner.StatVFS(ctx, p)
}

func (r *scopedRemoteFS) ReadLink(ctx context.Context, p pathalg.RemotePath) (string, error) {
	if err := r.check(); err != nil {
		return "", err
	}
	return r.inner.ReadLink(ctx, p)
}

func (r *scopedRemoteFS) ReadDir(ctx context.Context, dir pathalg.RemotePath) ([]ports.RemoteDirEntry, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	return r.inner.ReadDir(ctx, dir)
}

//xops:syncclosure
//xops:borrowed
func (r *scopedRemoteFS) WithReadFile(ctx context.Context, p pathalg.RemotePath, limits ports.ReadLimits, fn func(rd io.Reader, size int64) error) error {
	if err := r.check(); err != nil {
		return err
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	if err := r.inner.checkOpen(ctx); err != nil {
		return err
	}
	if !limits.IsValid() {
		return ports.ErrInvalidReadLimits
	}
	if !p.IsValid() {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "remote_path"))
	}
	_, wirePath, err := r.inner.resolveWirePath(ctx, p)
	if err != nil {
		return err
	}
	handle, st, err := r.inner.openRegularForReadWire(ctx, p, wirePath)
	if err != nil {
		return err
	}
	defer r.inner.closeHandle(ctx, handle)

	if st.Size() > limits.MaxBytes() {
		allowSysFS, sErr := r.inner.allowDeferredSysFSRead(ctx, p, st.Size())
		if sErr != nil {
			return sErr
		}
		if !allowSysFS {
			return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeySFTPRemoteSizeLimit, domi18n.Int64("size", st.Size()), domi18n.Int64("limit", limits.MaxBytes()))
		}
	}
	sr := &sftpScopedReader{
		client:   r.inner,
		ctx:      ctx,
		handle:   handle,
		maxBytes: limits.MaxBytes(),
	}
	defer sr.expired.Store(true)
	return fn(sr, st.Size())
}

func (r *scopedRemoteFS) ReadChunk(ctx context.Context, p pathalg.RemotePath, offset int64, dst io.Writer, length int64) (int64, error) {
	if err := r.check(); err != nil {
		return 0, err
	}
	return r.inner.ReadChunk(ctx, p, offset, dst, length)
}

func (r *scopedRemoteFS) WriteFileAtomic(ctx context.Context, p pathalg.RemotePath, spec ports.RemoteWriteSpec, rd io.Reader) (ports.RemoteFileStat, error) {
	if err := r.check(); err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), err
	}
	return r.inner.WriteFileAtomic(ctx, p, spec, rd)
}

func (r *scopedRemoteFS) WriteChunk(ctx context.Context, p pathalg.RemotePath, offset int64, rd io.Reader, length int64) error {
	if err := r.check(); err != nil {
		return err
	}
	return r.inner.WriteChunk(ctx, p, offset, rd, length)
}

func (r *scopedRemoteFS) RenameAtomic(ctx context.Context, oldPath, newPath pathalg.RemotePath, spec ports.RemoteRenameSpec) error {
	if err := r.check(); err != nil {
		return err
	}
	return r.inner.RenameAtomic(ctx, oldPath, newPath, spec)
}

func (r *scopedRemoteFS) Chmod(ctx context.Context, p pathalg.RemotePath, perm fs.FileMode) error {
	if err := r.check(); err != nil {
		return err
	}
	return r.inner.Chmod(ctx, p, perm)
}

func (r *scopedRemoteFS) Chtimes(ctx context.Context, p pathalg.RemotePath, atime, mtime time.Time) error {
	if err := r.check(); err != nil {
		return err
	}
	return r.inner.Chtimes(ctx, p, atime, mtime)
}

func (r *scopedRemoteFS) MkdirAll(ctx context.Context, dir pathalg.RemotePath, perm fs.FileMode) error {
	if err := r.check(); err != nil {
		return err
	}
	return r.inner.MkdirAll(ctx, dir, perm)
}

func (r *scopedRemoteFS) Remove(ctx context.Context, p pathalg.RemotePath) error {
	if err := r.check(); err != nil {
		return err
	}
	return r.inner.Remove(ctx, p)
}

func (r *scopedRemoteFS) RemoveDir(ctx context.Context, dir pathalg.RemotePath) error {
	if err := r.check(); err != nil {
		return err
	}
	return r.inner.RemoveDir(ctx, dir)
}

func (r *scopedRemoteFS) Close() error {
	if err := r.check(); err != nil {
		return err
	}
	return r.inner.Close()
}
