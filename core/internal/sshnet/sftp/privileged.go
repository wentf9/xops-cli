package sftp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	// maxPrivStderrBytes 限制提权 sftp-server 后台排空收集的 stderr 诊断缓冲上限（16 KiB）；
	// 超出部分仍持续读取并丢弃直至 EOF，防止远端日志写满 SSH extended-data 窗口引发双向死锁。
	maxPrivStderrBytes = 16 * 1024
	// privStderrDrainChunkBytes 为后台排空 stderr 协程的单次读取分片大小（4 KiB）。
	privStderrDrainChunkBytes = 4096
)

// 编译期接口断言：确保 *PrivilegedRemoteFSOpener 严格满足 ports.PrivilegedRemoteFSPort（ADR-020）。
var _ ports.PrivilegedRemoteFSPort = (*PrivilegedRemoteFSOpener)(nil)

// PrivilegedRemoteFSOpener 封装“经非 PTY 提权流启动远端 sftp-server 并交接标准 ports.RemoteFSPort”的受控工厂；
// 本适配器不接触任何口令明文，所有口令借用直接转发至 ports.PrivilegedStreamPort；零值恒失败关闭。
//
//xops:opaque
//xops:failclosed
type PrivilegedRemoteFSOpener struct {
	esc   ports.PrivilegedStreamPort
	cfg   Config
	valid bool
}

// NewPrivilegedRemoteFSOpener 校验提权流端口与 SFTP 配置并构造不可变 PrivilegedRemoteFSOpener。
func NewPrivilegedRemoteFSOpener(esc ports.PrivilegedStreamPort, cfg Config) (*PrivilegedRemoteFSOpener, error) {
	if esc == nil {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "privileged_stream_port"))
	}
	return &PrivilegedRemoteFSOpener{
		esc:   esc,
		cfg:   cfg,
		valid: true,
	}, nil
}

// WithPrivilegedRemoteFS 实现 ports.PrivilegedRemoteFSPort（仅方法级 //xops:syncclosure + 参数级 //xops:borrowed，
// 严禁方法级 //xops:borrowed）：校验 SFTPServer 模式并经提权流完成 SFTP v3 握手后，在同步回调内交付退出即吊销的 RemoteFSPort。
//
//xops:syncclosure
func (o *PrivilegedRemoteFSOpener) WithPrivilegedRemoteFS(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	fn func(ctx context.Context, rfs ports.RemoteFSPort) error,
) error {
	if err := o.validateCall(ctx, opener, req, password, fn); err != nil {
		return err
	}
	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	var (
		innerErr         error
		teardownCanceled atomic.Bool
	)
	_, streamErr := o.esc.WithPrivilegedStream(
		streamCtx, opener, req, password, ports.ExecStreams{},
		func(cbCtx context.Context, stream ports.PrivilegedStreamHandle) error {
			err := o.runSFTPOnStream(cbCtx, cancelStream, &teardownCanceled, stream, fn)
			innerErr = err
			return err
		},
	)
	if innerErr != nil {
		return innerErr
	}
	if teardownCanceled.Load() && ctx.Err() == nil && errors.Is(streamErr, context.Canceled) {
		return nil
	}
	return streamErr
}

func (o *PrivilegedRemoteFSOpener) validateCall(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	fn func(ctx context.Context, rfs ports.RemoteFSPort) error,
) error {
	if o == nil || !o.valid || o.esc == nil {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "PrivilegedRemoteFSOpener"))
	}
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	if opener == nil {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "session_opener"))
	}
	if !req.IsValid() || req.Mode() != ports.PrivilegeStreamModeSFTPServer {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege_stream_request"))
	}
	if password != nil && !password.IsValid() {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "password_box"))
	}
	return nil
}

// runSFTPOnStream 在已通过提权 READY 帧握手的流上启动 stderr 排空协程与 SFTP v3 客户端，
// 并在退出时按“吊销句柄 -> 有界宽限关闭客户端 -> 汇合 stderr 排空协程 -> 回收退出态”确定性收口（0 goleak）。
//
//xops:syncclosure
func (o *PrivilegedRemoteFSOpener) runSFTPOnStream(
	cbCtx context.Context,
	cancelStream context.CancelFunc,
	teardownCanceled *atomic.Bool,
	stream ports.PrivilegedStreamHandle,
	fn func(ctx context.Context, rfs ports.RemoteFSPort) error,
) error {
	if stream == nil || stream.Stdin() == nil || stream.Stdout() == nil {
		return domi18n.EF(ports.ErrClosed, domi18n.KeySFTPPrivStreamFailed)
	}
	drainN, err := startPrivStderrDrain(cbCtx, stream.Stderr())
	if err != nil {
		return err
	}
	rwc := &privStreamRWC{r: stream.Stdout(), w: stream.Stdin(), onAbort: cancelStream}
	client, openErr := OpenStream(cbCtx, rwc, o.cfg)
	if openErr != nil {
		preCancelErr := cbCtx.Err()
		cancelStream()
		_ = rwc.Close()
		_ = drainN.Close()
		return mapPrivOpenStreamErr(preCancelErr, openErr)
	}

	scoped := &scopedRemoteFS{inner: client}
	finishedClean := false
	defer func() {
		scoped.revoke()
		if !finishedClean {
			cancelStream()
			_ = client.Close()
			_ = drainN.Close()
		}
	}()

	cbErr := fn(cbCtx, scoped)
	scoped.revoke()
	if cbErr != nil || cbCtx.Err() != nil {
		cancelStream()
		_ = client.Close()
		_ = drainN.Close()
		finishedClean = true
		if cbErr != nil {
			return cbErr
		}
		return cbCtx.Err()
	}

	closeErr := closePrivSFTPBounded(cbCtx, cancelStream, teardownCanceled, rwc, client, drainN, stream)
	finishedClean = true
	return closeErr
}

// closePrivSFTPBounded 以 cleanupTimeoutNormal 宽限期守护正常退场收尾：
// 先以 EOF 优雅关闭 sftp-server，若对端黑洞/卡死则由看门狗触发 cancelStream 强制解阻并标记 teardownCanceled。
func closePrivSFTPBounded(
	cbCtx context.Context,
	cancelStream context.CancelFunc,
	teardownCanceled *atomic.Bool,
	rwc *privStreamRWC,
	client *Client,
	drainN *conc.Nursery,
	stream ports.PrivilegedStreamHandle,
) error {
	rwc.graceful.Store(true)
	done := make(chan struct{})
	var closeErr error
	_ = conc.RunWait(context.Background(), func(_ context.Context, wd *conc.Nursery) error {
		_ = wd.Go(func(context.Context) error {
			timer := time.NewTimer(cleanupTimeoutNormal)
			defer timer.Stop()
			select {
			case <-done:
				return nil
			case <-timer.C:
				teardownCanceled.Store(true)
				cancelStream()
				return nil
			}
		})
		defer close(done)
		closeErr = client.Close()
		_ = drainN.Close()
		waitCtx, cancelWait := context.WithTimeout(cbCtx, cleanupTimeoutNormal)
		defer cancelWait()
		_, _ = stream.Wait(waitCtx)
		return nil
	})
	if teardownCanceled.Load() || closeErr == nil ||
		errors.Is(closeErr, io.ErrClosedPipe) || errors.Is(closeErr, ports.ErrClosed) || errors.Is(closeErr, io.EOF) {
		return nil
	}
	return closeErr
}

func startPrivStderrDrain(ctx context.Context, stderr io.Reader) (*conc.Nursery, error) {
	drainN, err := conc.NewNursery(ctx)
	if err != nil {
		return nil, err
	}
	if stderr == nil {
		return drainN, nil
	}
	var diag boundedDiagBuf
	if err := drainN.Go(func(context.Context) error {
		buf := make([]byte, privStderrDrainChunkBytes)
		for {
			n, rErr := stderr.Read(buf)
			if n > 0 {
				diag.write(buf[:n])
			}
			if rErr != nil {
				return nil
			}
		}
	}); err != nil {
		_ = drainN.Close()
		return nil, err
	}
	return drainN, nil
}

func mapPrivOpenStreamErr(preCancelErr, openErr error) error {
	if preCancelErr != nil {
		return preCancelErr
	}
	if errors.Is(openErr, io.EOF) || errors.Is(openErr, io.ErrUnexpectedEOF) {
		return domi18n.WrapS(ports.ErrClosed, openErr, domi18n.KeySFTPPrivStreamFailed)
	}
	return openErr
}

type boundedDiagBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *boundedDiagBuf) write(p []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := maxPrivStderrBytes - b.buf.Len()
	if rem <= 0 {
		return
	}
	if len(p) > rem {
		p = p[:rem]
	}
	_, _ = b.buf.Write(p)
}

type privStreamRWC struct {
	r         io.Reader
	w         io.WriteCloser
	onAbort   func()
	graceful  atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

func (s *privStreamRWC) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *privStreamRWC) Write(p []byte) (int, error) { return s.w.Write(p) }
func (s *privStreamRWC) Close() error {
	s.closeOnce.Do(func() {
		s.closeErr = s.w.Close()
		if !s.graceful.Load() && s.onAbort != nil {
			s.onAbort()
		}
	})
	return s.closeErr
}

// scopedRemoteFS 是向 WithPrivilegedRemoteFS 回调交付的可吊销 RemoteFSPort 视图：
// 退出回调后立即置位 revoked，阻断任何逃逸引用继续操作远端文件系统。
type scopedRemoteFS struct {
	inner   *Client
	revoked atomic.Bool
}

func (r *scopedRemoteFS) revoke() { r.revoked.Store(true) }

func (r *scopedRemoteFS) check() error {
	if r == nil || r.revoked.Load() || r.inner == nil {
		return ports.ErrHandleExpired
	}
	return nil
}

func (r *scopedRemoteFS) RealPath(ctx context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	if err := r.check(); err != nil {
		return zeroVal[pathalg.RemotePath](), err
	}
	return r.inner.RealPath(ctx, p)
}

func (r *scopedRemoteFS) Stat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	if err := r.check(); err != nil {
		return zeroVal[ports.RemoteFileStat](), err
	}
	return r.inner.Stat(ctx, p)
}

func (r *scopedRemoteFS) Lstat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	if err := r.check(); err != nil {
		return zeroVal[ports.RemoteFileStat](), err
	}
	return r.inner.Lstat(ctx, p)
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
	handle, st, err := r.inner.openRegularForRead(ctx, p)
	if err != nil {
		return err
	}
	defer r.inner.closeHandle(ctx, handle)

	if st.Size() > limits.MaxBytes() {
		return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeySFTPRemoteSizeLimit, domi18n.Int64("size", st.Size()), domi18n.Int64("limit", limits.MaxBytes()))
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
		return zeroVal[ports.RemoteFileStat](), err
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
