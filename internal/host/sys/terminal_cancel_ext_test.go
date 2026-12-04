package sys_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"go.uber.org/goleak"
)

type funcReader func([]byte) (int, error)

func (f funcReader) Read(p []byte) (int, error) { return f(p) }

type sliceReader struct {
	chunks [][]byte
}

func (s sliceReader) Read(p []byte) (int, error) {
	if len(s.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.chunks[0])
	return n, io.EOF
}

// TestWrapCancelableStdinNonComparableReadersNoPanic 验证向 NewStreamTerminal 与 WrapCancelableStdin
// 传入不可比较 io.Reader（函数类型或含切片值结构体）时绝不触发接口比较 panic，并原样透传读取。
func TestWrapCancelableStdinNonComparableReadersNoPanic(t *testing.T) {
	defer goleak.VerifyNone(t)
	sz, err := ports.NewTerminalSize(80, 24)
	if err != nil {
		t.Fatalf("NewTerminalSize 失败: %v", err)
	}

	makeFuncReader := func(payload string) funcReader {
		var done atomic.Bool
		return func(p []byte) (int, error) {
			if !done.CompareAndSwap(false, true) {
				return 0, io.EOF
			}
			return copy(p, payload), nil
		}
	}

	t.Run("FuncReaderSelfAndOther", func(t *testing.T) {
		var out bytes.Buffer
		inFn := makeFuncReader("fn-self")
		term, tErr := sys.NewStreamTerminal(sys.StreamTerminalSpec{
			In:           inFn,
			Out:          &out,
			Interactive:  true,
			SizeFn:       func() (ports.TerminalSize, error) { return sz, nil },
			UnblockInput: func() {},
		})
		if tErr != nil {
			t.Fatalf("NewStreamTerminal 失败: %v", tErr)
		}
		assertPassthroughPayload(t, term, inFn, "fn-self")
		assertPassthroughPayload(t, term, makeFuncReader("fn-other"), "fn-other")
	})

	t.Run("SliceStructReader", func(t *testing.T) {
		var out bytes.Buffer
		sr := sliceReader{chunks: [][]byte{[]byte("slice-body")}}
		term, tErr := sys.NewStreamTerminal(sys.StreamTerminalSpec{
			In:           sr,
			Out:          &out,
			Interactive:  true,
			SizeFn:       func() (ports.TerminalSize, error) { return sz, nil },
			UnblockInput: func() {},
		})
		if tErr != nil {
			t.Fatalf("NewStreamTerminal 失败: %v", tErr)
		}
		assertPassthroughPayload(t, term, sr, "slice-body")
	})

	t.Run("ComparableTerminalWithFuncReaderSrc", func(t *testing.T) {
		var out bytes.Buffer
		blk := newBlockingStreamReader()
		term, tErr := sys.NewStreamTerminal(sys.StreamTerminalSpec{
			In:           blk,
			Out:          &out,
			Interactive:  true,
			SizeFn:       func() (ports.TerminalSize, error) { return sz, nil },
			UnblockInput: blk.Unblock,
		})
		if tErr != nil {
			t.Fatalf("NewStreamTerminal 失败: %v", tErr)
		}
		assertPassthroughPayload(t, term, makeFuncReader("mixed-fn"), "mixed-fn")
	})
}

func assertPassthroughPayload(t *testing.T, term *sys.Terminal, src io.Reader, want string) {
	t.Helper()
	err := term.WrapCancelableStdin(context.Background(), src, func(stdin io.Reader) error {
		if _, wrapped := stdin.(ports.ContextReader); wrapped {
			t.Fatalf("不可比较或非绑定 Reader 不应被包装为 ContextReader: %T", stdin)
		}
		raw, rErr := io.ReadAll(stdin)
		if rErr != nil || string(raw) != want {
			t.Fatalf("透传读出异常: raw=%q err=%v 期望 %q", string(raw), rErr, want)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WrapCancelableStdin 失败: %v", err)
	}
}

type multiWakeStreamReader struct {
	dataCh       chan []byte
	wakeCh       chan struct{}
	enteredCh    chan struct{}
	unblockCalls atomic.Int32
}

func newMultiWakeStreamReader() *multiWakeStreamReader {
	return &multiWakeStreamReader{
		dataCh:    make(chan []byte, 4),
		wakeCh:    make(chan struct{}, 8),
		enteredCh: make(chan struct{}, 8),
	}
}

func (m *multiWakeStreamReader) Read(p []byte) (int, error) {
	m.enteredCh <- struct{}{}
	select {
	case data := <-m.dataCh:
		return copy(p, data), nil
	case <-m.wakeCh:
		return 0, io.EOF
	}
}

func (m *multiWakeStreamReader) Unblock() {
	m.unblockCalls.Add(1)
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

type cancelAfterCopyReader struct {
	payload string
	onRead  func()
}

func (c *cancelAfterCopyReader) Read(p []byte) (int, error) {
	n := copy(p, c.payload)
	if c.onRead != nil {
		c.onRead()
	}
	return n, nil
}

type gatedInFlightStreamReader struct {
	enteredCh    chan struct{}
	unblockCh    chan struct{}
	releaseCh    chan struct{}
	enteredOnce  sync.Once
	unblockOnce  sync.Once
	readReturned atomic.Bool
}

func newGatedInFlightStreamReader() *gatedInFlightStreamReader {
	return &gatedInFlightStreamReader{
		enteredCh: make(chan struct{}),
		unblockCh: make(chan struct{}),
		releaseCh: make(chan struct{}),
	}
}

func (g *gatedInFlightStreamReader) Read([]byte) (int, error) {
	g.enteredOnce.Do(func() { close(g.enteredCh) })
	<-g.unblockCh
	<-g.releaseCh
	g.readReturned.Store(true)
	return 0, io.EOF
}

func (g *gatedInFlightStreamReader) Unblock() {
	g.unblockOnce.Do(func() { close(g.unblockCh) })
}

// TestStreamCancelableReaderLifecycleAndCancelSemantics 验证 streamCancelableReader 全部契约修复：
//   - 同一作用域内连续多次 ReadContext 取消及最终退出均能正常触发 UnblockInput（无单次 unblockOnce 失效）；
//   - 底层 Read 已读出 n > 0 字节且恰逢 ctx 取消时保留 (n, nil)，不丢弃已读数据；
//   - WrapCancelableStdin 退出前必须阻塞等待所有在途 ReadContext 完全返回后再结束作用域。
func TestStreamCancelableReaderLifecycleAndCancelSemantics(t *testing.T) {
	defer goleak.VerifyNone(t)
	sz, err := ports.NewTerminalSize(80, 24)
	if err != nil {
		t.Fatalf("NewTerminalSize 失败: %v", err)
	}

	t.Run("MultipleCancellationsAndFinalStop", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		verifyStreamMultipleCancellations(t, sz)
	})
	t.Run("PreserveBytesWhenCanceledAfterRead", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		verifyStreamPreserveReadBytes(t, sz)
	})
	t.Run("WaitInFlightReadsBeforeReturn", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		verifyStreamWaitsInFlightReads(t, sz)
	})
}

func verifyStreamMultipleCancellations(t *testing.T, sz ports.TerminalSize) {
	t.Helper()
	mw := newMultiWakeStreamReader()
	var out bytes.Buffer
	term, err := sys.NewStreamTerminal(sys.StreamTerminalSpec{
		In:           mw,
		Out:          &out,
		Interactive:  true,
		SizeFn:       func() (ports.TerminalSize, error) { return sz, nil },
		UnblockInput: mw.Unblock,
	})
	if err != nil {
		t.Fatalf("NewStreamTerminal 失败: %v", err)
	}
	err = term.WrapCancelableStdin(context.Background(), mw, func(stdin io.Reader) error {
		cr, ok := stdin.(ports.ContextReader)
		if !ok {
			t.Fatalf("期望 ports.ContextReader, 实际=%T", stdin)
		}
		for round := range 2 {
			if cErr := runSingleStreamCancelRound(cr, mw.enteredCh); cErr != nil {
				t.Fatalf("第 %d 次取消唤醒失败: %v", round+1, cErr)
			}
		}
		mw.dataCh <- []byte("after-two-cancels")
		var buf [32]byte
		cnt, rErr := cr.ReadContext(context.Background(), buf[:])
		if rErr != nil || string(buf[:cnt]) != "after-two-cancels" {
			t.Fatalf("两次取消后读取真实数据失败: data=%q err=%v", string(buf[:cnt]), rErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WrapCancelableStdin 失败: %v", err)
	}
	if calls := mw.unblockCalls.Load(); calls < 3 {
		t.Fatalf("UnblockInput 调用次数 = %d, 期望至少 3 次（2 次单次取消 + 1 次作用域终态收口）", calls)
	}
}

func runSingleStreamCancelRound(cr ports.ContextReader, enteredCh <-chan struct{}) error {
	rCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	return conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			var b [16]byte
			if _, rErr := cr.ReadContext(rCtx, b[:]); !errors.Is(rErr, context.Canceled) {
				return errors.New("expected context.Canceled")
			}
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(context.Context) error {
			<-enteredCh
			cancel()
			return nil
		})
	})
}

func verifyStreamPreserveReadBytes(t *testing.T, sz ports.TerminalSize) {
	t.Helper()
	readCtx, cancelRead := context.WithCancel(context.Background())
	defer cancelRead()
	src := &cancelAfterCopyReader{payload: "kept-bytes", onRead: cancelRead}
	var out bytes.Buffer
	term, err := sys.NewStreamTerminal(sys.StreamTerminalSpec{
		In:           src,
		Out:          &out,
		Interactive:  true,
		SizeFn:       func() (ports.TerminalSize, error) { return sz, nil },
		UnblockInput: func() {},
	})
	if err != nil {
		t.Fatalf("NewStreamTerminal 失败: %v", err)
	}
	err = term.WrapCancelableStdin(context.Background(), src, func(stdin io.Reader) error {
		cr, ok := stdin.(ports.ContextReader)
		if !ok {
			t.Fatalf("期望 ports.ContextReader, 实际=%T", stdin)
		}
		var buf [32]byte
		n, rErr := cr.ReadContext(readCtx, buf[:])
		if rErr != nil || string(buf[:n]) != "kept-bytes" {
			t.Fatalf("已读字节在并发取消时被丢弃: n=%d data=%q err=%v", n, string(buf[:n]), rErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WrapCancelableStdin 失败: %v", err)
	}
}

func verifyStreamWaitsInFlightReads(t *testing.T, sz ports.TerminalSize) {
	t.Helper()
	gated := newGatedInFlightStreamReader()
	var out bytes.Buffer
	term, err := sys.NewStreamTerminal(sys.StreamTerminalSpec{
		In:           gated,
		Out:          &out,
		Interactive:  true,
		SizeFn:       func() (ports.TerminalSize, error) { return sz, nil },
		UnblockInput: gated.Unblock,
	})
	if err != nil {
		t.Fatalf("NewStreamTerminal 失败: %v", err)
	}
	crCh := make(chan ports.ContextReader, 1)
	wrapDone := make(chan struct{})
	var returnedBeforeExit atomic.Bool

	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			defer close(wrapDone)
			return term.WrapCancelableStdin(context.Background(), gated, func(stdin io.Reader) error {
				cr, ok := stdin.(ports.ContextReader)
				if !ok {
					return errors.New("expected ContextReader")
				}
				crCh <- cr
				<-gated.enteredCh
				return nil
			})
		}); gErr != nil {
			return gErr
		}
		if gErr := n.Go(func(context.Context) error {
			cr := <-crCh
			var buf [16]byte
			_, _ = cr.ReadContext(context.Background(), buf[:])
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(context.Context) error {
			<-gated.unblockCh
			select {
			case <-wrapDone:
				returnedBeforeExit.Store(true)
			default:
			}
			close(gated.releaseCh)
			<-wrapDone
			return nil
		})
	})
	if runErr != nil {
		t.Fatalf("在途读收敛验证失败: %v", runErr)
	}
	if returnedBeforeExit.Load() || !gated.readReturned.Load() {
		t.Fatalf("WrapCancelableStdin 未等待在途读取完成即返回: early=%v exited=%v",
			returnedBeforeExit.Load(), gated.readReturned.Load())
	}
}

// TestRelayAwaitsAfterFuncOnCancel 验证 TerminalHandle.Relay 退出前确定性回收 parent/scope AfterFunc 协程，
// 在并发取消与远端退出竞态下零协程泄漏且绝不在 Relay 返回后触发 UnblockInput 回调。
func TestRelayAwaitsAfterFuncOnCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	sz, err := ports.NewTerminalSize(80, 24)
	if err != nil {
		t.Fatalf("NewTerminalSize 失败: %v", err)
	}
	for round := range 30 {
		verifyRelayCancelRaceRound(t, round, sz)
	}
	verifyRelayTimeoutCleanShutdown(t, sz)
}

func verifyRelayCancelRaceRound(t *testing.T, round int, sz ports.TerminalSize) {
	t.Helper()
	blk := newBlockingStreamReader()
	var out bytes.Buffer
	var relayReturned, postReturnUnblock atomic.Bool
	term, err := sys.NewStreamTerminal(sys.StreamTerminalSpec{
		In:          blk,
		Out:         &out,
		Interactive: true,
		SizeFn:      func() (ports.TerminalSize, error) { return sz, nil },
		UnblockInput: func() {
			if relayReturned.Load() {
				postReturnUnblock.Store(true)
			}
			blk.Unblock()
		},
	})
	if err != nil {
		t.Fatalf("round %d: NewStreamTerminal 失败: %v", round, err)
	}
	err = term.WithRawTerminal(context.Background(), func(h ports.TerminalHandle) error {
		relayCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var remoteIn bytes.Buffer
		return conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
			if gErr := n.Go(func(context.Context) error {
				cancel()
				return nil
			}); gErr != nil {
				return gErr
			}
			rErr := h.Relay(relayCtx, &remoteIn, strings.NewReader("bye"), nil)
			relayReturned.Store(true)
			if rErr != nil && !errors.Is(rErr, context.Canceled) {
				return rErr
			}
			return nil
		})
	})
	if err != nil {
		t.Fatalf("round %d: Relay 取消竞态失败: %v", round, err)
	}
	if postReturnUnblock.Load() {
		t.Fatalf("round %d: Relay 返回后仍触发了 UnblockInput 回调", round)
	}
}

func verifyRelayTimeoutCleanShutdown(t *testing.T, sz ports.TerminalSize) {
	t.Helper()
	blk := newBlockingStreamReader()
	var out bytes.Buffer
	term, err := sys.NewStreamTerminal(sys.StreamTerminalSpec{
		In:           blk,
		Out:          &out,
		Interactive:  true,
		SizeFn:       func() (ports.TerminalSize, error) { return sz, nil },
		UnblockInput: blk.Unblock,
	})
	if err != nil {
		t.Fatalf("NewStreamTerminal 失败: %v", err)
	}
	err = term.WithRawTerminal(context.Background(), func(h ports.TerminalHandle) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
		defer cancel()
		pr, pw := io.Pipe()
		defer func() { _ = pr.Close(); _ = pw.Close() }()
		pipeAfDone := make(chan struct{})
		stopPipe := context.AfterFunc(ctx, func() {
			defer close(pipeAfDone)
			_ = pw.Close()
		})
		defer func() {
			if !stopPipe() {
				<-pipeAfDone
			}
		}()
		var remoteIn bytes.Buffer
		if rErr := h.Relay(ctx, &remoteIn, pr, nil); !errors.Is(rErr, context.DeadlineExceeded) {
			t.Fatalf("超时 Relay = %v, 期望 DeadlineExceeded", rErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithRawTerminal 失败: %v", err)
	}
}
