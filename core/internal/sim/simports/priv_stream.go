package simports

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

type RevokedPrivStreamHandle struct {
	stdin     io.WriteCloser
	stdout    io.Reader
	stderr    io.Reader
	outcome   execution.ExecutionOutcome
	onClose   func() error
	closeOnce sync.Once
	closeErr  error
	revoked   atomic.Bool
}

func NewOwnedPrivStreamHandle(outcome execution.ExecutionOutcome, onClose func() error) *RevokedPrivStreamHandle {
	h := &RevokedPrivStreamHandle{outcome: outcome, onClose: onClose}
	h.stdin = &revokedWriteCloser{revoked: &h.revoked}
	h.stdout = &revokedReader{r: bytes.NewReader(nil), revoked: &h.revoked}
	h.stderr = &revokedReader{r: bytes.NewReader(nil), revoked: &h.revoked}
	return h
}

func (h *RevokedPrivStreamHandle) Revoke() { h.revoked.Store(true) }

func (h *RevokedPrivStreamHandle) Close() error {
	if h == nil {
		return nil
	}
	h.closeOnce.Do(func() {
		h.revoked.Store(true)
		if h.onClose != nil {
			h.closeErr = h.onClose()
		}
	})
	return h.closeErr
}

func (h *RevokedPrivStreamHandle) Stdin() io.WriteCloser { return h.stdin }
func (h *RevokedPrivStreamHandle) Stdout() io.Reader     { return h.stdout }
func (h *RevokedPrivStreamHandle) Stderr() io.Reader     { return h.stderr }
func (h *RevokedPrivStreamHandle) ResizePTY(ctx context.Context, size ports.TerminalSize) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if h.revoked.Load() {
		return ports.ErrHandleExpired
	}
	if !size.IsValid() {
		return ports.ErrInvalidTTYSize
	}
	return nil
}
func (h *RevokedPrivStreamHandle) Signal(ctx context.Context, sig string) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if h.revoked.Load() {
		return ports.ErrHandleExpired
	}
	if sig == "" {
		return ports.ErrInvalidArgument
	}
	return nil
}
func (h *RevokedPrivStreamHandle) Wait(ctx context.Context) (execution.ExecutionOutcome, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	if h.revoked.Load() {
		return nil, ports.ErrHandleExpired
	}
	return h.outcome, nil
}

type revokedWriteCloser struct{ revoked *atomic.Bool }

func (w *revokedWriteCloser) Write(p []byte) (int, error) {
	if w == nil || w.revoked == nil || w.revoked.Load() {
		return 0, ports.ErrHandleExpired
	}
	return len(p), nil
}
func (w *revokedWriteCloser) Close() error {
	if w == nil || w.revoked == nil || w.revoked.Load() {
		return ports.ErrHandleExpired
	}
	return nil
}

type revokedReader struct {
	r       io.Reader
	revoked *atomic.Bool
}

func (r *revokedReader) Read(p []byte) (int, error) {
	if r == nil || r.revoked == nil || r.revoked.Load() {
		return 0, ports.ErrHandleExpired
	}
	return r.r.Read(p)
}

type RevokedRemoteFS struct {
	inner     ports.RemoteFSPort
	owned     bool
	onClose   func() error
	closeOnce sync.Once
	closeErr  error
	revoked   atomic.Bool
}

func NewRevokedRemoteFS(inner ports.RemoteFSPort) *RevokedRemoteFS {
	return &RevokedRemoteFS{inner: inner}
}

func NewOwnedRemoteFS(inner ports.RemoteFSPort, onClose func() error) *RevokedRemoteFS {
	return &RevokedRemoteFS{inner: inner, owned: true, onClose: onClose}
}

func (r *RevokedRemoteFS) Revoke() { r.revoked.Store(true) }

func (r *RevokedRemoteFS) check() error {
	if r == nil || r.inner == nil {
		return ports.ErrHandleExpired
	}
	if r.revoked.Load() {
		if r.owned {
			return ports.ErrClosed
		}
		return ports.ErrHandleExpired
	}
	return nil
}
func (r *RevokedRemoteFS) RealPath(ctx context.Context, p pathalg.RemotePath) (out pathalg.RemotePath, err error) {
	if err = r.check(); err != nil {
		return out, err
	}
	return r.inner.RealPath(ctx, p)
}
func (r *RevokedRemoteFS) Stat(ctx context.Context, p pathalg.RemotePath) (out ports.RemoteFileStat, err error) {
	if err = r.check(); err != nil {
		return out, err
	}
	return r.inner.Stat(ctx, p)
}
func (r *RevokedRemoteFS) Lstat(ctx context.Context, p pathalg.RemotePath) (out ports.RemoteFileStat, err error) {
	if err = r.check(); err != nil {
		return out, err
	}
	return r.inner.Lstat(ctx, p)
}
func (r *RevokedRemoteFS) ReadLink(ctx context.Context, p pathalg.RemotePath) (string, error) {
	if err := r.check(); err != nil {
		return "", err
	}
	return r.inner.ReadLink(ctx, p)
}
func (r *RevokedRemoteFS) ReadDir(ctx context.Context, dir pathalg.RemotePath) ([]ports.RemoteDirEntry, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	return r.inner.ReadDir(ctx, dir)
}
func (r *RevokedRemoteFS) StatVFS(ctx context.Context, p pathalg.RemotePath) (out ports.RemoteStatVFS, err error) {
	if err = r.check(); err != nil {
		return out, err
	}
	return r.inner.StatVFS(ctx, p)
}

//xops:syncclosure
//xops:borrowed
func (r *RevokedRemoteFS) WithReadFile(ctx context.Context, p pathalg.RemotePath, limits ports.ReadLimits, fn func(rd io.Reader, size int64) error) error {
	if fn == nil {
		return ports.ErrNilCallback
	}
	if err := r.check(); err != nil {
		return err
	}
	return r.inner.WithReadFile(ctx, p, limits, func(rd io.Reader, size int64) error { return fn(rd, size) })
}
func (r *RevokedRemoteFS) ReadChunk(ctx context.Context, p pathalg.RemotePath, offset int64, dst io.Writer, length int64) (int64, error) {
	if err := r.check(); err != nil {
		return 0, err
	}
	return r.inner.ReadChunk(ctx, p, offset, dst, length)
}
func (r *RevokedRemoteFS) WriteFileAtomic(ctx context.Context, p pathalg.RemotePath, spec ports.RemoteWriteSpec, rd io.Reader) (out ports.RemoteFileStat, err error) {
	if err = r.check(); err != nil {
		return out, err
	}
	return r.inner.WriteFileAtomic(ctx, p, spec, rd)
}
func (r *RevokedRemoteFS) WriteChunk(ctx context.Context, p pathalg.RemotePath, offset int64, rd io.Reader, length int64) error {
	if err := r.check(); err != nil {
		return err
	}
	return r.inner.WriteChunk(ctx, p, offset, rd, length)
}
func (r *RevokedRemoteFS) RenameAtomic(ctx context.Context, oldPath, newPath pathalg.RemotePath, spec ports.RemoteRenameSpec) error {
	if err := r.check(); err != nil {
		return err
	}
	return r.inner.RenameAtomic(ctx, oldPath, newPath, spec)
}
func (r *RevokedRemoteFS) Chmod(ctx context.Context, p pathalg.RemotePath, perm fs.FileMode) error {
	if err := r.check(); err != nil {
		return err
	}
	return r.inner.Chmod(ctx, p, perm)
}
func (r *RevokedRemoteFS) Chtimes(ctx context.Context, p pathalg.RemotePath, atime, mtime time.Time) error {
	if err := r.check(); err != nil {
		return err
	}
	return r.inner.Chtimes(ctx, p, atime, mtime)
}
func (r *RevokedRemoteFS) MkdirAll(ctx context.Context, dir pathalg.RemotePath, perm fs.FileMode) error {
	if err := r.check(); err != nil {
		return err
	}
	return r.inner.MkdirAll(ctx, dir, perm)
}
func (r *RevokedRemoteFS) Remove(ctx context.Context, p pathalg.RemotePath) error {
	if err := r.check(); err != nil {
		return err
	}
	return r.inner.Remove(ctx, p)
}
func (r *RevokedRemoteFS) RemoveDir(ctx context.Context, dir pathalg.RemotePath) error {
	if err := r.check(); err != nil {
		return err
	}
	return r.inner.RemoveDir(ctx, dir)
}
func (r *RevokedRemoteFS) Close() error {
	if r == nil {
		return nil
	}
	if r.owned {
		r.closeOnce.Do(func() {
			r.revoked.Store(true)
			if r.onClose != nil {
				r.closeErr = r.onClose()
			}
		})
		return r.closeErr
	}
	if err := r.check(); err != nil {
		return err
	}
	r.revoked.Store(true)
	return nil
}
