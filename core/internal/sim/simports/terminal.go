package simports

import (
	"bytes"
	"context"
	"io"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/ports"
)

// TerminalPort 实现 ports.TerminalPort 与具名可选接口 ports.NativeTTYFDProvider 的纯内存仿真器，
// 其 WithRawTerminal 借出句柄同时实现 ports.SuspendableTerminalHandle。
//
//xops:opaque
//xops:failclosed
type TerminalPort struct {
	simBase
	interactive      bool
	size             ports.TerminalSize
	suspendErr       error
	suspendV         security.Verdict
	suspendHandleErr error
	suspendCount     atomic.Uint64
	inData           []byte
	blockInput       bool
	ttyStdin         *simTTYStdinSource
	outBuf           bytes.Buffer
	resizes          []ports.TerminalSize
}

// NewTerminalPort 创建纯内存终端仿真器（cols/rows 为 0 时默认 80x24）。
func NewTerminalPort(interactive bool, cols, rows uint16) *TerminalPort {
	sz, err := ports.NewTerminalSize(cols, rows)
	if err != nil {
		sz, _ = ports.NewTerminalSize(80, 24)
	}
	return &TerminalPort{simBase: newSimBase(), interactive: interactive, size: sz, suspendV: security.VerdictAllow}
}

// SetSuspendResult / SetHandleSuspendErr / SuspendCount / SetInput / SetBlockInputAfterData / QueueResize / Output 配置测试夹具并观测终端状态。
func (t *TerminalPort) SetSuspendResult(v security.Verdict, err error) {
	t.withLock(func() { t.suspendV, t.suspendErr = v, err })
}
func (t *TerminalPort) SetHandleSuspendErr(err error) {
	t.withLock(func() { t.suspendHandleErr = err })
}
func (t *TerminalPort) SuspendCount() uint64 {
	if !t.ok() {
		return 0
	}
	return t.suspendCount.Load()
}
func (t *TerminalPort) SetInput(data []byte) {
	t.withLock(func() { t.inData = bytes.Clone(data) })
}
func (t *TerminalPort) SetBlockInputAfterData(block bool) {
	t.withLock(func() { t.blockInput = block })
}
func (t *TerminalPort) QueueResize(sizes ...ports.TerminalSize) {
	t.withLock(func() {
		for _, sz := range sizes {
			if sz.IsValid() {
				t.resizes = append(t.resizes, sz)
			}
		}
	})
}
func (t *TerminalPort) Output() []byte {
	return withLockRet(&t.simBase, nil, func() []byte { return bytes.Clone(t.outBuf.Bytes()) })
}
func (t *TerminalPort) IsInteractive() bool {
	return withLockRet(&t.simBase, false, func() bool { return t.interactive })
}
func (t *TerminalPort) Size() (out ports.TerminalSize, err error) {
	return out, withLockRet(&t.simBase, ErrSimNotInitialized, func() error {
		if !t.interactive {
			return ports.ErrUnsupported
		}
		out = t.size
		return nil
	})
}
func (t *TerminalPort) CanSuspendProcessGroup() (v security.Verdict, err error) {
	if !t.ok() {
		return security.VerdictDeny, ErrSimNotInitialized
	}
	t.withLock(func() { v, err = t.suspendV, t.suspendErr })
	if err != nil {
		return security.VerdictDeny, err
	}
	return v.Normalize(), nil
}

// WithRawTerminal 在同步作用域内借出带失效哨兵、双向 Relay 与可挂起能力（SuspendableTerminalHandle）的 TerminalHandle，退出时关闭 ResizeEvents。
//
//xops:syncclosure
//xops:borrowed
func (t *TerminalPort) WithRawTerminal(ctx context.Context, fn func(term ports.TerminalHandle) error) error {
	if err := t.checkFn(ctx, fn != nil, "term.raw"); err != nil {
		return err
	}
	sz, err := t.Size()
	if err != nil {
		return err
	}
	var inSnap []byte
	var blockInput bool
	var resizeSnap []ports.TerminalSize
	t.withLock(func() {
		inSnap, blockInput, resizeSnap, t.resizes = bytes.Clone(t.inData), t.blockInput, slices.Clone(t.resizes), nil
	})
	inner, expire := memtree.NewTerminalHandle(sz, inSnap, blockInput, resizeSnap, func(p []byte) {
		t.withLock(func() { _, _ = t.outBuf.Write(p) })
	})
	h := &terminalHandle{port: t, inner: inner}
	defer func() {
		h.expired.Store(true)
		expire()
	}()
	return fn(h)
}

// WithNativeTTYFiles 实现具名可选接口 ports.NativeTTYFDProvider；纯内存终端无真实 OS TTY 句柄，校验参数后失败关闭返回 ErrUnsupported。
//
//xops:syncclosure
//xops:borrowed
func (t *TerminalPort) WithNativeTTYFiles(ctx context.Context, fn func(stdin, stdout, stderr *ports.NativeTTYFile) error) error {
	if err := t.checkFn(ctx, fn != nil, "term.native_tty"); err != nil {
		return err
	}
	return ports.ErrUnsupported
}

// TTYStdin 返回绑定于该仿真终端控制 TTY 的标准输入源；在交互态终端下传入 WrapCancelableStdin 时，
// 会被包装为实现 ports.ContextReader 的可取消只读流（配合 SetInput/SetBlockInputAfterData 供测试与 TCK 校验）。
func (t *TerminalPort) TTYStdin() io.Reader {
	if !t.ok() {
		return nil
	}
	var src *simTTYStdinSource
	t.withLock(func() {
		if t.ttyStdin == nil {
			t.ttyStdin = &simTTYStdinSource{port: t}
		}
		src = t.ttyStdin
	})
	return src
}

// WrapCancelableStdin 实现 ports.TerminalPort.WrapCancelableStdin：在同步作用域内将精确绑定于
// 该仿真控制终端（TTYStdin）的输入源包装为支持 ports.ContextReader 的可取消读端（不切换 raw mode），
// 对 nil、非交互终端或非绑定流零开销原样透传，退出前唤醒并收敛所有在途读取。
//
//xops:syncclosure
func (t *TerminalPort) WrapCancelableStdin(ctx context.Context, src io.Reader, fn func(stdin io.Reader) error) error {
	if err := t.checkFn(ctx, fn != nil, "term.cancelable_stdin"); err != nil {
		return err
	}
	if src == nil {
		return fn(nil)
	}
	var interactive bool
	var bound *simTTYStdinSource
	var inSnap []byte
	var blockInput bool
	t.withLock(func() {
		interactive, bound = t.interactive, t.ttyStdin
		if interactive && bound != nil {
			inSnap, blockInput = bytes.Clone(t.inData), t.blockInput
		}
	})
	ttySrc, isBound := src.(*simTTYStdinSource)
	if !interactive || !isBound || bound == nil || ttySrc != bound {
		return fn(src)
	}
	wrapped := &cancelableStdinReader{
		scopeDone:  ctx.Done(),
		inR:        bytes.NewReader(inSnap),
		blockInput: blockInput,
		stopCh:     make(chan struct{}),
	}
	defer wrapped.close()
	return fn(wrapped)
}

// simTTYStdinSource 标识精确绑定于指定 TerminalPort 的仿真控制终端标准输入源。
type simTTYStdinSource struct {
	port *TerminalPort
}

func (s *simTTYStdinSource) Read(_ []byte) (int, error) { return 0, io.EOF }

// cancelableStdinReader 实现 io.Reader 与 ports.ContextReader，在同步作用域内零协程支持 ctx 取消唤醒。
type cancelableStdinReader struct {
	scopeDone  <-chan struct{}
	mu         sync.Mutex
	inR        *bytes.Reader
	blockInput bool
	stopCh     chan struct{}
	closeOnce  sync.Once
	closed     atomic.Bool
}

func (r *cancelableStdinReader) close() {
	r.closed.Store(true)
	r.closeOnce.Do(func() { close(r.stopCh) })
}

func (r *cancelableStdinReader) Read(p []byte) (int, error) {
	return r.readWithDone(nil, nil, p)
}

func (r *cancelableStdinReader) ReadContext(ctx context.Context, p []byte) (int, error) {
	if ctx == nil {
		return 0, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return r.readWithDone(ctx.Done(), ctx.Err, p)
}

func (r *cancelableStdinReader) readWithDone(reqDone <-chan struct{}, reqErr func() error, p []byte) (int, error) {
	if r == nil || r.closed.Load() {
		return 0, io.EOF
	}
	r.mu.Lock()
	n, err := r.inR.Read(p)
	r.mu.Unlock()
	if n > 0 || err != io.EOF || !r.blockInput {
		return n, err
	}
	select {
	case <-reqDone:
		return 0, reqErr()
	case <-r.scopeDone:
		return 0, io.EOF
	case <-r.stopCh:
		return 0, io.EOF
	}
}

// terminalHandle 包装 memtree.TerminalHandle 并额外实现具名可选接口 ports.SuspendableTerminalHandle。
type terminalHandle struct {
	port    *TerminalPort
	inner   *memtree.TerminalHandle
	expired atomic.Bool
}

func (h *terminalHandle) Read(p []byte) (int, error)              { return h.inner.Read(p) }
func (h *terminalHandle) Write(p []byte) (int, error)             { return h.inner.Write(p) }
func (h *terminalHandle) Size() (ports.TerminalSize, error)       { return h.inner.Size() }
func (h *terminalHandle) ResizeEvents() <-chan ports.TerminalSize { return h.inner.ResizeEvents() }

// Relay 在同步作用域内委托底层 memtree.TerminalHandle 驱动双向流中继。
//
//xops:syncclosure
func (h *terminalHandle) Relay(ctx context.Context, remoteIn io.Writer, remoteOut io.Reader, onResize func(ctx context.Context, size ports.TerminalSize) error) error {
	return h.inner.Relay(ctx, remoteIn, remoteOut, onResize)
}

// Suspend 实现 ports.SuspendableTerminalHandle，强制核验句柄有效性与 INV-E1 进程组挂起判定。
func (h *terminalHandle) Suspend() error {
	if h == nil || h.port == nil || h.expired.Load() {
		return ports.ErrHandleExpired
	}
	v, err := h.port.CanSuspendProcessGroup()
	if err != nil {
		return err
	}
	if !v.Allowed() {
		return ports.ErrPermissionDenied
	}
	if sErr := withLockRet(&h.port.simBase, nil, func() error { return h.port.suspendHandleErr }); sErr != nil {
		return sErr
	}
	h.port.suspendCount.Add(1)
	return nil
}
