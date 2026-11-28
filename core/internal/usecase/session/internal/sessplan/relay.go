package sessplan

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"sync"
	"sync/atomic"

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
		if _, err := io.Copy(dst, src); err != nil && !IsRemotePipeClosedErr(err) {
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
	if err != nil && g.ctx.Err() == nil && IsRemotePipeClosedErr(err) {
		g.closed.Store(true)
		return len(p), nil
	}
	return n, err
}

// Close 标记关闭并尽力关闭底层写入管道。
func (g *GracefulStdinWriter) Close() error {
	g.closed.Store(true)
	if err := g.w.Close(); err != nil && !IsRemotePipeClosedErr(err) {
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

type muxHalfCloser interface{ CloseWrite() error }

// CopyMuxStream 复制 `-O proxy` 单向字节流并过滤常规关闭及主动中止后的 fs.ErrClosed。
func CopyMuxStream(dst io.Writer, src io.Reader, aborted *atomic.Bool) error {
	if src == nil {
		return nil
	}
	_, err := io.Copy(dst, src)
	if err == nil || IsRemotePipeClosedErr(err) || (aborted.Load() && errors.Is(err, fs.ErrClosed)) {
		return nil
	}
	return err
}

// CopyMuxStdin 将本地标准输入中继至 ControlMaster `-O proxy` 连接，在输入结束时触发半关闭或中止。
func CopyMuxStdin(conn net.Conn, stdin io.Reader, aborted *atomic.Bool, abort func()) error {
	err := CopyMuxStream(conn, stdin, aborted)
	if err != nil && abort != nil {
		abort()
	}
	if hc, ok := conn.(muxHalfCloser); ok && stdin != nil {
		_ = hc.CloseWrite()
	}
	return err
}
