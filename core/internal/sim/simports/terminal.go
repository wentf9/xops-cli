package simports

import (
	"bytes"
	"context"
	"io"
	"slices"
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
