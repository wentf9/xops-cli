package sessrt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// PTYReadSnapshot 封装 ManagedPTY 单次读取的有界输出字节、EOF 与丢弃字节数快照。
type PTYReadSnapshot struct {
	Data         []byte
	EOF          bool
	DroppedBytes uint64
}

// PTYStateSnapshot 封装 ManagedPTY 的并发安全运行态只读字段，供父包组合为公开 PTYStatus。
type PTYStateSnapshot struct {
	Term          string
	Size          ports.TerminalSize
	BufferedBytes int
	DroppedBytes  uint64
	EOF           bool
	Active        bool
}

// PrepareOpenPTY 校验并解析 OpenPTY 所需的目标跳板、节点标识、PTYRequest 与输出缓冲上限。
func PrepareOpenPTY(
	connPlan plan.SealedConnectionPlan,
	nodeID, reqTerm string,
	sizeOpt algebraic.Option[ports.TerminalSize],
	maxBuf int,
	env ports.EnvPort,
) (plan.HopSpec, string, ports.PTYRequest, int, error) {
	zh, zp := sessplan.ZeroVal[plan.HopSpec](), sessplan.ZeroVal[ports.PTYRequest]()
	if maxBuf < 0 || maxBuf > sessplan.MaxPTYBufferBytes {
		return zh, "", zp, 0, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldRange, domi18n.Str("field", "MaxBufferBytes"), domi18n.Int("value", maxBuf), domi18n.Int("min", 0), domi18n.Int("max", sessplan.MaxPTYBufferBytes))
	}
	if maxBuf == 0 {
		maxBuf = sessplan.DefaultPTYBufferBytes
	}
	sz, hasSz := sizeOpt.Get()
	if hasSz && !sz.IsValid() {
		return zh, "", zp, 0, domi18n.WrapSentinel(sessplan.ErrInvalidRequest, ports.ErrInvalidTTYSize)
	}
	ptyReq, err := sessplan.BuildPTYRequest(sessplan.ResolvePTYTerm(reqTerm, env), sz)
	if err != nil {
		return zh, "", zp, 0, domi18n.WrapSentinel(sessplan.ErrInvalidRequest, err)
	}
	targetHop, resolvedNodeID, err := sessplan.ResolvePlanTargetAndNode(connPlan, nodeID)
	return targetHop, resolvedNodeID, ptyReq, maxBuf, err
}

// ManagedPTY 封装跨请求持久 PTY 会话的池钉选 TransportConn、RemoteSession 与 core/conc.Nursery 输出泵
// （0 裸 go、两段式关闭零死锁、0 泄漏）；仅经 StartManagedPTY 合法构造，零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type ManagedPTY struct {
	valid, eof              bool
	revokeCtx               context.Context
	conn                    ports.TransportConn
	sess                    ports.RemoteSession
	inPipe                  io.WriteCloser
	nursery                 *conc.Nursery
	term                    string
	writeMu                 *conc.CtxMutex
	mu                      sync.Mutex
	size                    ports.TerminalSize
	buf                     []byte
	maxBuf, activePipes     int
	droppedBytes            uint64
	readNotify              chan struct{}
	closed                  atomic.Bool
	resCloseOnce, closeOnce sync.Once
	closeErr                error
}

// StartManagedPTY 在 leaseCtx 与 revokeCtx 双重取消监管下打开远端交互式 Shell PTY 并启动有界输出泵。
func StartManagedPTY(leaseCtx, revokeCtx context.Context, conn ports.TransportConn, ptyReq ports.PTYRequest, sendEnv map[string]string, maxBuf int) (*ManagedPTY, error) {
	if err := leaseCtx.Err(); err != nil {
		return nil, err
	}
	hsCtx, cleanupHS := sessplan.DeriveHandshakeContext(leaseCtx, revokeCtx)
	defer cleanupHS()
	sess, err := conn.OpenSession(hsCtx)
	if err != nil {
		return nil, err
	}
	if ports.UsesDirectNativeTTY(sess) {
		_ = sess.Close()
		return nil, domi18n.WrapS(sessplan.ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "direct_native_tty_managed_pty"))
	}
	inPipe, outPipe, errPipe, err := ClaimSessionPipes(sess)
	if err == nil {
		// StartShell 持留 revokeCtx 驱动会话生命周期，同时挂接 leaseCtx 同步中止钩子确保建链期及时响应调用方取消。
		stopStartAbort := sessplan.RegisterSyncAbort(leaseCtx, func() { _ = sess.Close() })
		err = sess.StartShell(revokeCtx, ports.ExecStreams{PTY: algebraic.Some(ptyReq), Env: sendEnv})
		stopStartAbort()
		err = sessplan.FirstNonNilErr(err, leaseCtx.Err())
	}
	var n *conc.Nursery
	if err == nil {
		n, err = conc.NewNursery(revokeCtx)
	}
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	mp := &ManagedPTY{valid: true, revokeCtx: revokeCtx, conn: conn, sess: sess, inPipe: inPipe, nursery: n, writeMu: conc.NewCtxMutex(), term: ptyReq.Term(), size: ptyReq.Size(), maxBuf: maxBuf, activePipes: 2, readNotify: make(chan struct{})}
	for _, fn := range []func(context.Context) error{
		func(context.Context) error { mp.pumpReader(outPipe); return nil },
		func(context.Context) error { mp.pumpReader(errPipe); return nil },
		func(wCtx context.Context) error { <-wCtx.Done(); _ = mp.closeResources(); return nil },
	} {
		if err := n.Go(fn); err != nil {
			_ = mp.Close()
			return nil, err
		}
	}
	return mp, nil
}

func (p *ManagedPTY) pumpReader(r io.Reader) {
	defer func() {
		p.mu.Lock()
		if p.activePipes--; p.activePipes <= 0 {
			p.eof = true
			p.broadcastLocked()
		}
		p.mu.Unlock()
	}()
	if r == nil {
		return
	}
	for chunk := make([]byte, 4096); ; {
		n, err := r.Read(chunk)
		if n > 0 {
			p.mu.Lock()
			p.buf = append(p.buf, chunk[:n]...)
			if over := len(p.buf) - p.maxBuf; over > 0 {
				p.droppedBytes += uint64(over)
				p.buf = p.buf[:copy(p.buf, p.buf[over:])]
			}
			p.broadcastLocked()
			p.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

func (p *ManagedPTY) broadcastLocked() { close(p.readNotify); p.readNotify = make(chan struct{}) }

// IsValid 报告受管 PTY 是否有效且尚未关闭。
func (p *ManagedPTY) IsValid() bool { return p != nil && p.valid && !p.closed.Load() }

func (p *ManagedPTY) revokedErr(ctx context.Context) error {
	if p.closed.Load() || p.revokeCtx.Err() != nil || ctx.Err() != nil {
		return sessplan.FirstNonNilErr(context.Cause(p.revokeCtx), context.Cause(ctx), ctx.Err(), sessplan.ErrPTYClosed)
	}
	return nil
}

func (p *ManagedPTY) closeResources() error {
	var err error
	p.resCloseOnce.Do(func() {
		p.closed.Store(true)
		p.mu.Lock()
		p.broadcastLocked()
		p.mu.Unlock()
		err = sessplan.CloseClosers(p.inPipe, p.sess, p.conn)
	})
	return err
}

// Close 幂等取消输出泵并关闭输入管道、远端会话与底层传输连接，确保零 goroutine 泄漏。
func (p *ManagedPTY) Close() error {
	if p == nil || !p.valid {
		return nil
	}
	p.closeOnce.Do(func() {
		p.nursery.Cancel(sessplan.ErrPTYClosed)
		p.closeErr = errors.Join(p.closeResources(), p.nursery.Close())
	})
	return p.closeErr
}

// Read 从有界环形缓冲读取至多 maxBytes 字节；wait=true 时事件驱动等待新输出、EOF 或取消/吊销。
func (p *ManagedPTY) Read(ctx context.Context, maxBytes int, wait bool) (PTYReadSnapshot, error) {
	for {
		p.mu.Lock()
		if err := p.revokedErr(ctx); err != nil {
			p.mu.Unlock()
			return PTYReadSnapshot{}, err
		}
		if len(p.buf) > 0 || p.eof || !wait {
			var out []byte
			if len(p.buf) > 0 {
				n := min(len(p.buf), maxBytes)
				out = bytes.Clone(p.buf[:n])
				p.buf = p.buf[:copy(p.buf, p.buf[n:])]
			}
			res := PTYReadSnapshot{Data: out, EOF: p.eof && len(p.buf) == 0, DroppedBytes: p.droppedBytes}
			p.mu.Unlock()
			return res, nil
		}
		ch := p.readNotify
		p.mu.Unlock()
		select {
		case <-ch:
		case <-p.revokeCtx.Done():
			return PTYReadSnapshot{}, sessplan.FirstNonNilErr(context.Cause(p.revokeCtx), context.Cause(ctx), sessplan.ErrPTYClosed)
		case <-ctx.Done():
			return PTYReadSnapshot{}, sessplan.FirstNonNilErr(context.Cause(ctx), ctx.Err(), sessplan.ErrPTYClosed)
		}
	}
}

func (p *ManagedPTY) withWriteLock(ctx context.Context, fn func() error) error {
	return p.writeMu.WithLock(ctx, func() error {
		if err := p.revokedErr(ctx); err != nil {
			return err
		}
		if !p.conn.IsAlive() {
			return ports.ErrClosed
		}
		return fn()
	})
}

// Write 在可取消写锁保护下向远端 PTY 标准输入写入字节切片。
func (p *ManagedPTY) Write(ctx context.Context, data []byte) (int, error) {
	var n int
	return n, p.withWriteLock(ctx, func() error {
		if len(data) == 0 {
			return nil
		}
		var err error
		n, err = p.inPipe.Write(data)
		return err
	})
}

// Resize 在可取消写锁保护下调整远端 PTY 窗口尺寸并更新本地快照。
func (p *ManagedPTY) Resize(ctx context.Context, sz ports.TerminalSize) error {
	return p.withWriteLock(ctx, func() error {
		if err := p.sess.ResizePTY(ctx, sz); err != nil {
			return err
		}
		p.mu.Lock()
		p.size = sz
		p.mu.Unlock()
		return nil
	})
}

// Signal 在可取消写锁保护下向远端 PTY 会话发送信号。
func (p *ManagedPTY) Signal(ctx context.Context, sig string) error {
	return p.withWriteLock(ctx, func() error { return p.sess.Signal(ctx, sig) })
}

// StateSnapshot 返回当前受管 PTY 的只读运行态快照。
func (p *ManagedPTY) StateSnapshot(handleActive bool) PTYStateSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	return PTYStateSnapshot{
		Term: p.term, Size: p.size, BufferedBytes: len(p.buf), DroppedBytes: p.droppedBytes,
		EOF: p.eof, Active: handleActive && !p.closed.Load() && p.conn.IsAlive(),
	}
}
