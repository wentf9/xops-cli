package sftp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	maxPrivStderrBytes        = 16 * 1024
	privStderrDrainChunkBytes = 4096
)

var (
	_ ports.PrivilegedRemoteFSPort      = (*PrivilegedRemoteFSOpener)(nil)
	_ ports.PrivilegedRemoteFSReadyPort = (*PrivilegedRemoteFSOpener)(nil)
)

//xops:opaque
//xops:failclosed
type PrivilegedRemoteFSOpener struct {
	esc   ports.PrivilegedStreamPort
	cfg   Config
	valid bool
}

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

func (o *PrivilegedRemoteFSOpener) OpenPrivilegedRemoteFS(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
) (ports.RemoteFSPort, error) {
	return o.OpenPrivilegedRemoteFSOnReady(ctx, opener, req, password, nil)
}

func (o *PrivilegedRemoteFSOpener) OpenPrivilegedRemoteFSOnReady(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	onReady func(secretSubmitted bool),
) (ports.RemoteFSPort, error) {
	if err := o.validateOpenCall(ctx, opener, req, password); err != nil {
		return nil, err
	}
	return o.openOwnedPrivilegedRemoteFS(ctx, opener, req, password, onReady)
}

// WithPrivilegedRemoteFS 须用方法级 //xops:syncclosure + 参数级 //xops:borrowed（严禁方法级 //xops:borrowed）。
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
	return o.WithPrivilegedRemoteFSOnReady(ctx, opener, req, password, nil, fn)
}

//xops:syncclosure
func (o *PrivilegedRemoteFSOpener) WithPrivilegedRemoteFSOnReady(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	onReady func(secretSubmitted bool),
	fn func(ctx context.Context, rfs ports.RemoteFSPort) error,
) error {
	if err := o.validateWithCall(ctx, opener, req, password, fn); err != nil {
		return err
	}
	owned, err := o.openOwnedPrivilegedRemoteFS(ctx, opener, req, password, onReady)
	if err != nil {
		return err
	}
	defer func() { _ = owned.closeWithMode(false) }()

	scoped := &scopedRemoteFS{inner: owned.Client, owned: owned}
	cbDone := make(chan struct{})
	var cbErr error
	_ = conc.RunWait(ctx, func(nCtx context.Context, n *conc.Nursery) error {
		_ = n.Go(func(wCtx context.Context) error {
			select {
			case <-wCtx.Done():
				_ = owned.closeWithMode(false)
			case <-cbDone:
			}
			return nil
		})
		defer func() {
			scoped.revoke()
			close(cbDone)
		}()
		cbErr = fn(nCtx, scoped)
		return nil
	})
	if cbErr != nil || ctx.Err() != nil {
		_ = owned.closeWithMode(false)
		if cbErr != nil {
			return cbErr
		}
		return ctx.Err()
	}
	return owned.Close()
}

func (o *PrivilegedRemoteFSOpener) validateOpenCall(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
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

func (o *PrivilegedRemoteFSOpener) validateWithCall(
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
	return o.validateOpenCall(ctx, opener, req, password)
}

func (o *PrivilegedRemoteFSOpener) openOwnedPrivilegedRemoteFS(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	onReady func(secretSubmitted bool),
) (*ownedPrivilegedRemoteFS, error) {
	stream, err := o.esc.OpenPrivilegedStream(ctx, opener, req, password, ports.ExecStreams{OnPrivilegeReady: onReady})
	if err != nil {
		return nil, err
	}
	if stream == nil || stream.Stdin() == nil || stream.Stdout() == nil {
		if stream != nil {
			_ = stream.Close()
		}
		return nil, domi18n.EF(ports.ErrClosed, domi18n.KeySFTPPrivStreamFailed)
	}
	drainN, err := startPrivStderrDrain(context.Background(), stream.Stderr())
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	rwc := &privStreamRWC{
		r:       stream.Stdout(),
		w:       stream.Stdin(),
		onAbort: func() { _ = stream.Close() },
	}
	client, openErr := OpenStream(ctx, rwc, o.cfg)
	if openErr != nil {
		preCancelErr := ctx.Err()
		_ = rwc.Close()
		_ = stream.Close()
		_ = drainN.Close()
		return nil, mapPrivOpenStreamErr(preCancelErr, openErr)
	}
	return &ownedPrivilegedRemoteFS{
		Client: client,
		rwc:    rwc,
		stream: stream,
		drainN: drainN,
	}, nil
}

type ownedPrivilegedRemoteFS struct {
	*Client
	rwc       *privStreamRWC
	stream    ports.OwnedPrivilegedStream
	drainN    *conc.Nursery
	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

var _ ports.RemoteFSPort = (*ownedPrivilegedRemoteFS)(nil)

func (o *ownedPrivilegedRemoteFS) IsAlive() bool {
	return o != nil && !o.closed.Load() && o.Client != nil && o.Client.IsAlive()
}

func (o *ownedPrivilegedRemoteFS) Close() error {
	if o == nil {
		return nil
	}
	return o.closeWithMode(true)
}

func (o *ownedPrivilegedRemoteFS) closeWithMode(graceful bool) error {
	if o == nil {
		return nil
	}
	o.closeOnce.Do(func() {
		o.closed.Store(true)
		if !graceful {
			o.rwc.graceful.Store(false)
			_ = o.Client.Close()
			_ = o.stream.Close()
			_ = o.drainN.Close()
			return
		}
		o.closeErr = o.closeGracefulBounded()
	})
	return o.closeErr
}

func (o *ownedPrivilegedRemoteFS) closeGracefulBounded() error {
	o.rwc.graceful.Store(true)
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
				_ = o.stream.Close()
				return nil
			}
		})
		defer close(done)
		closeErr = o.Client.Close()
		waitCtx, cancelWait := context.WithTimeout(context.Background(), cleanupTimeoutNormal)
		defer cancelWait()
		_, _ = o.stream.Wait(waitCtx)
		_ = o.stream.Close()
		_ = o.drainN.Close()
		return nil
	})
	if !isBenignPrivCloseErr(closeErr) {
		return closeErr
	}
	return nil
}

func isBenignPrivCloseErr(err error) bool {
	return err == nil ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, ports.ErrClosed) ||
		errors.Is(err, ports.ErrHandleExpired) ||
		errors.Is(err, io.EOF)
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
