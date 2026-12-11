package sessrt

import (
	"cmp"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

func ClaimSessionPipes(sess ports.RemoteSession) (in io.WriteCloser, out, errR io.Reader, err error) {
	if in, err = sess.StdinPipe(); err == nil {
		out, err = sess.StdoutPipe()
	}
	if err == nil {
		errR, err = sess.StderrPipe()
	}
	if err != nil {
		return nil, nil, nil, err
	}
	return in, out, errR, nil
}

func BuildResizeCallback(sess ports.RemoteSession, wantPTY bool) func(context.Context, ports.TerminalSize) error {
	if !wantPTY {
		return nil
	}
	return func(rCtx context.Context, sz ports.TerminalSize) error {
		if err := sess.ResizePTY(rCtx, sz); err != nil && !errors.Is(err, ports.ErrClosed) && rCtx.Err() == nil {
			return err
		}
		return nil
	}
}

func CopyPipeBestEffort(dst io.Writer, src io.Reader) error {
	if src != nil {
		if _, err := io.Copy(dst, src); err != nil && !sessplan.IsRemotePipeClosedErr(err) {
			return err
		}
	}
	return nil
}

type GracefulStdinWriter struct {
	ctx    context.Context
	w      io.WriteCloser
	closed atomic.Bool
}

func NewGracefulStdinWriter(ctx context.Context, w io.WriteCloser) *GracefulStdinWriter {
	return &GracefulStdinWriter{ctx: ctx, w: w}
}

func (g *GracefulStdinWriter) Write(p []byte) (int, error) {
	if g.closed.Load() {
		if g.ctx.Err() != nil {
			return 0, g.ctx.Err()
		}
		return len(p), nil
	}
	n, err := g.w.Write(p)
	if err != nil && g.ctx.Err() == nil && sessplan.IsRemotePipeClosedErr(err) {
		g.closed.Store(true)
		return len(p), nil
	}
	return n, err
}

func (g *GracefulStdinWriter) Close() error {
	g.closed.Store(true)
	if err := g.w.Close(); err != nil && !sessplan.IsRemotePipeClosedErr(err) {
		return err
	}
	return nil
}

type SyncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func NewSyncWriter(w io.Writer) *SyncWriter { return &SyncWriter{w: w} }

func (s *SyncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

type halfWriteCloser interface{ CloseWrite() error }

func CopyMuxStream(dst io.Writer, src io.Reader, aborted *atomic.Bool) error {
	if src == nil {
		return nil
	}
	_, err := io.Copy(dst, src)
	if err == nil || sessplan.IsRemotePipeClosedErr(err) || (aborted.Load() && errors.Is(err, fs.ErrClosed)) {
		return nil
	}
	return err
}

func CopyMuxStdin(conn net.Conn, stdin io.Reader, aborted *atomic.Bool, abort func()) error {
	err := CopyMuxStream(conn, stdin, aborted)
	if err != nil && abort != nil {
		abort()
	}
	if hc, ok := conn.(halfWriteCloser); ok && stdin != nil {
		_ = hc.CloseWrite()
	}
	return err
}

func RunMuxProxyLoop(ctx context.Context, conn net.Conn, stdin io.ReadCloser, stdout io.Writer) error {
	var aborted atomic.Bool
	var abortOnce sync.Once
	abort := func() { abortOnce.Do(func() { aborted.Store(true); _ = sessplan.CloseClosers(conn, stdin) }) }
	defer abort()
	runErr := conc.RunScoped(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		defer sessplan.RegisterSyncAbort(wCtx, abort)()
		if stdout == nil {
			return CopyMuxStdin(conn, stdin, &aborted, nil)
		}
		if stdin != nil {
			if err := n.Go(func(context.Context) error { return CopyMuxStdin(conn, stdin, &aborted, abort) }); err != nil {
				abort()
				return err
			}
		}
		err := CopyMuxStream(stdout, conn, &aborted)
		abort()
		return err
	})
	return cmp.Or(runErr, ctx.Err())
}

func AdoptStdioReader(r io.Reader) io.ReadCloser {
	if r == nil {
		return nil
	}
	if rc, ok := r.(io.ReadCloser); ok {
		return rc
	}
	return io.NopCloser(r)
}

func RunStdioForwardLoop(ctx context.Context, conn net.Conn, stdin io.ReadCloser, stdout io.Writer) error {
	var aborted atomic.Bool
	var abortOnce sync.Once
	abort := func() { abortOnce.Do(func() { aborted.Store(true); _ = sessplan.CloseClosers(conn, stdin) }) }
	defer abort()
	runErr := conc.RunScoped(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		defer sessplan.RegisterSyncAbort(wCtx, abort)()
		if stdout == nil {
			return CopyMuxStdin(conn, stdin, &aborted, nil)
		}
		if stdin != nil {
			if err := n.Go(func(context.Context) error { return CopyMuxStdin(conn, stdin, &aborted, abort) }); err != nil {
				abort()
				return err
			}
		} else if hc, ok := conn.(halfWriteCloser); ok {
			_ = hc.CloseWrite()
		}
		err := CopyMuxStream(stdout, conn, &aborted)
		abort()
		return err
	})
	return cmp.Or(runErr, ctx.Err())
}
