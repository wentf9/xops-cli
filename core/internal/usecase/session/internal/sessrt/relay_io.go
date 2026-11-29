package sessrt

import (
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

// ClaimSessionPipes 原子索取 RemoteSession 的标准输入/输出/错误三路管道。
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

// BuildResizeCallback 在分配 PTY 时构造容忍会话关闭的窗口缩放回调，否则返回 nil。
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

// CopyPipeBestEffort 将远端流复制至目标写入器，忽略常规远端管道关闭终态错误。
func CopyPipeBestEffort(dst io.Writer, src io.Reader) error {
	if src != nil {
		if _, err := io.Copy(dst, src); err != nil && !sessplan.IsRemotePipeClosedErr(err) {
			return err
		}
	}
	return nil
}

// GracefulStdinWriter 包装远端 StdinPipe：当会话未被取消而远端先退出关闭 stdin 时，
// 宽容吸收并发在途按键写入，等待 remoteOut/remoteErr 完整排空并由 sess.Wait 产出精确 OutcomeCompleted。
type GracefulStdinWriter struct {
	ctx    context.Context
	w      io.WriteCloser
	closed atomic.Bool
}

// NewGracefulStdinWriter 构造可宽容吸收远端先退出关闭错误的标准输入写入器。
func NewGracefulStdinWriter(ctx context.Context, w io.WriteCloser) *GracefulStdinWriter {
	return &GracefulStdinWriter{ctx: ctx, w: w}
}

// Write 将按键字节转发至远端标准输入，并在未取消的常规关闭态下静默吸收后续按键。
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

// Close 标记关闭并尽力关闭底层写入管道。
func (g *GracefulStdinWriter) Close() error {
	g.closed.Store(true)
	if err := g.w.Close(); err != nil && !sessplan.IsRemotePipeClosedErr(err) {
		return err
	}
	return nil
}

// SyncWriter 为多源并发写入同一 io.PipeWriter 提供互斥串行化。
type SyncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

// NewSyncWriter 构造互斥串行化写入包装器。
func NewSyncWriter(w io.Writer) *SyncWriter { return &SyncWriter{w: w} }

// Write 在互斥锁保护下将数据写入底层 io.Writer。
func (s *SyncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

type halfWriteCloser interface{ CloseWrite() error }

// CopyMuxStream 复制单向字节流并过滤常规关闭及主动中止后的 fs.ErrClosed。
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

// CopyMuxStdin 将本地标准输入中继至连接，在输入结束时传播单向半关闭 CloseWrite() 或在故障时中止。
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

// RunMuxProxyLoop 在 conc.RunScoped 监督下完成 `-O proxy` 可关闭 stdin 与 stdout 的双向中继，
// 同步响应取消、远端先达 EOF 与写错打断，确保零死锁、零 goroutine 泄漏。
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
	return sessplan.FirstNonNilErr(runErr, ctx.Err())
}

// AdoptStdioReader 将标准输入适配为显式所有权的 io.ReadCloser：
// nil 原样返回 nil；若底层已实现 io.ReadCloser（如 *os.File / *io.PipeReader）则转移关闭所有权以支持远端 EOF/取消打断；
// 其余只读源（如 *strings.Reader）以 io.NopCloser 包装保证非拥有语义。
func AdoptStdioReader(r io.Reader) io.ReadCloser {
	if r == nil {
		return nil
	}
	if rc, ok := r.(io.ReadCloser); ok {
		return rc
	}
	return io.NopCloser(r)
}

// RunStdioForwardLoop 在 conc.RunScoped 监督下桥接 -W host:port 的可关闭 stdin 与 stdout 至远端 TCP 通道：
// stdin 到达 EOF 时向连接传播单向半关闭 CloseWrite() 并继续排空远端输出，远端到达 EOF 或出错时同步关闭 conn 与 stdin 防泄漏。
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
	return sessplan.FirstNonNilErr(runErr, ctx.Err())
}
