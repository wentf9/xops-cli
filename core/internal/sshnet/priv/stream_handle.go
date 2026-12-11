package priv

import (
	"context"
	"io"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/ports"
)

type streamWaitHolder struct {
	doneCh chan struct{}
	mu     sync.Mutex
	out    execution.ExecutionOutcome
	err    error
}

func newStreamWaitHolder() *streamWaitHolder {
	return &streamWaitHolder{doneCh: make(chan struct{})}
}

func (w *streamWaitHolder) finish(out execution.ExecutionOutcome, err error) {
	w.mu.Lock()
	w.out = out
	w.err = err
	w.mu.Unlock()
	close(w.doneCh)
}

func (w *streamWaitHolder) result() (execution.ExecutionOutcome, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.out, w.err
}

func (w *streamWaitHolder) isDone() bool {
	select {
	case <-w.doneCh:
		return true
	default:
		return false
	}
}

type privStreamHandle struct {
	sess       ports.RemoteSession
	stdin      *revocableWriteCloser
	stdout     *revocableReader
	stderr     *revocableReader
	waitHolder *streamWaitHolder
	revoked    atomic.Bool
}

func newPrivStreamHandle(
	sess ports.RemoteSession,
	stdin io.WriteCloser,
	stdout, stderr io.Reader,
	waitHolder *streamWaitHolder,
) *privStreamHandle {
	h := &privStreamHandle{
		sess:       sess,
		waitHolder: waitHolder,
	}
	h.stdin = &revocableWriteCloser{w: stdin, revoked: &h.revoked}
	h.stdout = &revocableReader{r: stdout, revoked: &h.revoked}
	if stderr != nil {
		h.stderr = &revocableReader{r: stderr, revoked: &h.revoked}
	}
	return h
}

func (h *privStreamHandle) revoke()               { h.revoked.Store(true) }
func (h *privStreamHandle) Stdin() io.WriteCloser { return h.stdin }
func (h *privStreamHandle) Stdout() io.Reader     { return h.stdout }
func (h *privStreamHandle) Stderr() io.Reader {
	if h.stderr == nil {
		return nil
	}
	return h.stderr
}

func (h *privStreamHandle) ResizePTY(ctx context.Context, size ports.TerminalSize) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if h.revoked.Load() {
		return ports.ErrHandleExpired
	}
	if !size.IsValid() {
		return ports.ErrInvalidTTYSize
	}
	return h.sess.ResizePTY(ctx, size)
}

func (h *privStreamHandle) Signal(ctx context.Context, signal string) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if h.revoked.Load() {
		return ports.ErrHandleExpired
	}
	return h.sess.Signal(ctx, signal)
}

func (h *privStreamHandle) Wait(ctx context.Context) (execution.ExecutionOutcome, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	if h.revoked.Load() {
		return nil, ports.ErrHandleExpired
	}
	select {
	case <-h.waitHolder.doneCh:
		if h.revoked.Load() {
			return nil, ports.ErrHandleExpired
		}
		return h.waitHolder.result()
	case <-ctx.Done():
		return synthesizePostReadyUnknown(ctx.Err()), ctx.Err()
	}
}

type revocableWriteCloser struct {
	w       io.WriteCloser
	revoked *atomic.Bool
}

func (r *revocableWriteCloser) Write(p []byte) (int, error) {
	if r == nil || r.revoked.Load() || r.w == nil {
		return 0, ports.ErrHandleExpired
	}
	return r.w.Write(p)
}

func (r *revocableWriteCloser) Close() error {
	if r == nil || r.revoked.Load() || r.w == nil {
		return ports.ErrHandleExpired
	}
	return r.w.Close()
}

type revocableReader struct {
	r       io.Reader
	revoked *atomic.Bool
}

func (r *revocableReader) Read(p []byte) (int, error) {
	if r == nil || r.revoked.Load() || r.r == nil {
		return 0, ports.ErrHandleExpired
	}
	return r.r.Read(p)
}

type ownedPrivStream struct {
	*privStreamHandle
	sess        ports.RemoteSession
	stdinPipe   io.WriteCloser
	errPipeR    *io.PipeReader
	cancelLife  context.CancelFunc
	lifeNursery *conc.Nursery
	closeOnce   sync.Once
	closeErr    error
}

var _ ports.OwnedPrivilegedStream = (*ownedPrivStream)(nil)

func (s *ownedPrivStream) abortSession() {
	if s == nil {
		return
	}
	if s.cancelLife != nil {
		s.cancelLife()
	}
	if s.errPipeR != nil {
		_ = s.errPipeR.Close()
	}
	if s.stdinPipe != nil {
		_ = s.stdinPipe.Close()
	}
	if s.sess != nil {
		_ = s.sess.Close()
	}
}

func (s *ownedPrivStream) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		if s.privStreamHandle != nil {
			s.revoke()
		}
		s.abortSession()
		if s.lifeNursery != nil {
			s.closeErr = s.lifeNursery.Close()
		}
	})
	return s.closeErr
}
