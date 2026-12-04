//go:build unix

package sys

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/ports"
	"go.uber.org/goleak"
	"golang.org/x/sys/unix"
)

// TestUnixCancelableFileReaderCloseAndConcurrentReadContext 验证 unixCancelableFileReader 的并发串行化与生命周期不变量：
//   - 持槽读协程取消后确定性交棒给排队读者继续读取真实数据；
//   - 排队读者取消时零干扰正在阻塞 poll 的持槽读者；
//   - 多协程并发 ReadContext 遇到单块写入时绝不在阻塞 unix.Read 中死锁或忙等活锁；
//   - close() 在有在途阻塞 poll 与排队等待者时严格先唤醒再等待 activeReads 归零，杜绝 close-vs-poll 竞态；
//   - close() 之后继续调用 Read / ReadContext 立即失败关闭且不触碰已关闭 wakeR；
//   - 零长度缓冲区读取不误判为 io.EOF。
func TestUnixCancelableFileReaderCloseAndConcurrentReadContext(t *testing.T) {
	defer goleak.VerifyNone(t)
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() { _ = inR.Close(); _ = inW.Close() }()

	cr, _, closeReader, err := newCancelableFileReaderOS(inR)
	if err != nil {
		t.Fatalf("newCancelableFileReaderOS 失败: %v", err)
	}
	ur, ok := cr.(*unixCancelableFileReader)
	if !ok {
		t.Fatalf("期望 *unixCancelableFileReader, 实际=%T", cr)
	}
	if n, zErr := cr.ReadContext(context.Background(), nil); n != 0 || zErr != nil {
		t.Fatalf("ReadContext(nil buf) = (%d, %v), 期望 (0, nil)", n, zErr)
	}
	verifyUnixHolderCancelHandsOffToWaiter(t, ur, inW)
	verifyUnixWaiterCancelLeavesHolderIntact(t, ur, inW)
	verifyUnixMultiReaderSingleChunkNoDeadlock(t, ur, inW)
	verifyUnixCloseWaitsInFlightRead(t, ur, closeReader)

	var b [8]byte
	if _, rErr := cr.Read(b[:]); !errors.Is(rErr, errInputCanceled) {
		t.Fatalf("close 后 Read = %v, 期望 errInputCanceled", rErr)
	}
	if _, rErr := cr.ReadContext(context.Background(), b[:]); !errors.Is(rErr, errInputCanceled) {
		t.Fatalf("close 后 ReadContext = %v, 期望 errInputCanceled", rErr)
	}
}

func makeOnceSignal(ch chan struct{}) func() {
	var once sync.Once
	return func() {
		once.Do(func() { close(ch) })
	}
}

func verifyUnixHolderCancelHandsOffToWaiter(t *testing.T, ur *unixCancelableFileReader, inW *os.File) {
	t.Helper()
	g1InPoll := make(chan struct{})
	g2Waiting := make(chan struct{})
	g2InPoll := make(chan struct{})
	var pollSeq atomic.Int32
	ur.onEnterPoll = func() {
		switch pollSeq.Add(1) {
		case 1:
			close(g1InPoll)
		case 2:
			close(g2InPoll)
		}
	}
	ur.slot.onWait = makeOnceSignal(g2Waiting)
	defer func() {
		ur.onEnterPoll = nil
		ur.slot.onWait = nil
	}()

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()

	var readData string
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			var b [16]byte
			if _, rErr := ur.ReadContext(ctx1, b[:]); !errors.Is(rErr, context.Canceled) {
				return errors.New("expected holder context.Canceled")
			}
			return nil
		}); gErr != nil {
			return gErr
		}
		if gErr := n.Go(func(context.Context) error {
			<-g1InPoll
			data, rErr := readChunkWithContext(ctx2, ur)
			readData = data
			return rErr
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(context.Context) error {
			<-g2Waiting
			cancel1()
			<-g2InPoll
			_, wErr := io.WriteString(inW, "after-cancel")
			return wErr
		})
	})
	if err != nil || readData != "after-cancel" {
		t.Fatalf("持槽取消交棒失败: data=%q err=%v", readData, err)
	}
}

func verifyUnixWaiterCancelLeavesHolderIntact(t *testing.T, ur *unixCancelableFileReader, inW *os.File) {
	t.Helper()
	g1InPoll := make(chan struct{})
	g2Waiting := make(chan struct{})
	g2Done := make(chan struct{})
	ur.onEnterPoll = makeOnceSignal(g1InPoll)
	ur.slot.onWait = makeOnceSignal(g2Waiting)
	defer func() {
		ur.onEnterPoll = nil
		ur.slot.onWait = nil
	}()

	ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel1()
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()

	var holderData string
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			data, rErr := readChunkWithContext(ctx1, ur)
			holderData = data
			return rErr
		}); gErr != nil {
			return gErr
		}
		if gErr := n.Go(func(context.Context) error {
			defer close(g2Done)
			<-g1InPoll
			var b [16]byte
			if _, rErr := ur.ReadContext(ctx2, b[:]); !errors.Is(rErr, context.Canceled) {
				return errors.New("expected waiter context.Canceled")
			}
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(context.Context) error {
			<-g2Waiting
			cancel2()
			<-g2Done
			_, wErr := io.WriteString(inW, "holder-intact")
			return wErr
		})
	})
	if err != nil || holderData != "holder-intact" {
		t.Fatalf("排队取消干扰持槽读失败: data=%q err=%v", holderData, err)
	}
}

func verifyUnixMultiReaderSingleChunkNoDeadlock(t *testing.T, ur *unixCancelableFileReader, inW *os.File) {
	t.Helper()
	g1InPoll, secondInPoll, bothWaiting, g1Done := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	restoreHooks := bindUnixMultiReaderHooks(ur, g1InPoll, secondInPoll, bothWaiting)
	defer restoreHooks()

	ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel1()
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	ctx3, cancel3 := context.WithCancel(context.Background())
	defer cancel3()

	var firstData string
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			defer close(g1Done)
			data, rErr := readChunkWithContext(ctx1, ur)
			firstData = data
			return rErr
		}); gErr != nil {
			return gErr
		}
		if gErr := spawnCanceledWaiters(n, ur, g1InPoll, ctx2, ctx3); gErr != nil {
			return gErr
		}
		return n.Go(func(context.Context) error {
			<-bothWaiting
			if _, wErr := io.WriteString(inW, "single-chunk"); wErr != nil {
				return wErr
			}
			<-g1Done
			<-secondInPoll
			cancel2()
			cancel3()
			return nil
		})
	})
	if err != nil || firstData != "single-chunk" {
		t.Fatalf("多读者单块写入回归失败: data=%q err=%v", firstData, err)
	}
}

func bindUnixMultiReaderHooks(ur *unixCancelableFileReader, g1InPoll, secondInPoll, bothWaiting chan struct{}) func() {
	var pollSeq, waitSeq atomic.Int32
	ur.onEnterPoll = func() {
		switch pollSeq.Add(1) {
		case 1:
			close(g1InPoll)
		case 2:
			close(secondInPoll)
		}
	}
	ur.slot.onWait = func() {
		if waitSeq.Add(1) == 2 {
			close(bothWaiting)
		}
	}
	return func() {
		ur.onEnterPoll = nil
		ur.slot.onWait = nil
	}
}

func readChunkWithContext(ctx context.Context, cr ports.ContextReader) (string, error) {
	var b [32]byte
	cnt, err := cr.ReadContext(ctx, b[:])
	if err != nil {
		return "", err
	}
	return string(b[:cnt]), nil
}

func spawnCanceledWaiters(n *conc.Nursery, cr ports.ContextReader, after <-chan struct{}, ctxs ...context.Context) error {
	for _, wCtx := range ctxs {
		if err := n.Go(func(context.Context) error {
			<-after
			var b [16]byte
			if _, rErr := cr.ReadContext(wCtx, b[:]); !errors.Is(rErr, context.Canceled) {
				return errors.New("expected sibling context.Canceled")
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func verifyUnixCloseWaitsInFlightRead(t *testing.T, ur *unixCancelableFileReader, closeReader func()) {
	t.Helper()
	inPoll := make(chan struct{})
	waiterQueued := make(chan struct{})
	ur.onEnterPoll = makeOnceSignal(inPoll)
	ur.slot.onWait = makeOnceSignal(waiterQueued)
	defer func() {
		ur.onEnterPoll = nil
		ur.slot.onWait = nil
	}()

	var pollReadErr, queuedReadErr error
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			var b [16]byte
			_, pollReadErr = ur.ReadContext(context.Background(), b[:])
			return nil
		}); gErr != nil {
			return gErr
		}
		if gErr := n.Go(func(context.Context) error {
			<-inPoll
			var b [16]byte
			_, queuedReadErr = ur.ReadContext(context.Background(), b[:])
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(context.Context) error {
			<-waiterQueued
			closeReader()
			return nil
		})
	})
	if err != nil || !errors.Is(pollReadErr, errInputCanceled) || !errors.Is(queuedReadErr, errInputCanceled) {
		t.Fatalf("close vs ReadContext 收口异常: runErr=%v pollErr=%v queuedErr=%v", err, pollReadErr, queuedReadErr)
	}
}

// TestUnixCancelableFileReaderClosedFileAndProbe 验证两项底层防线：
//   - 已关闭 *os.File（Fd()==^uintptr(0)）传入 unixCancelableFileReader 时 ReadContext/Read 立即返回 os.ErrClosed，不挂起在 poll(2)；
//   - isCancelableInputFileOS 对 OS 管道返回 true，对普通磁盘文件、nil 与已关闭句柄失败关闭返回 false。
func TestUnixCancelableFileReaderClosedFileAndProbe(t *testing.T) {
	defer goleak.VerifyNone(t)
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() { _ = inW.Close() }()

	if !isCancelableInputFileOS(inR) {
		t.Fatal("打开的 OS 管道读端必须被识别为可取消流式句柄")
	}
	if isCancelableInputFileOS(nil) {
		t.Fatal("nil 文件句柄必须失败关闭返回 false")
	}

	regFile, err := os.CreateTemp(t.TempDir(), "probe-regular-*")
	if err != nil {
		t.Fatalf("os.CreateTemp 失败: %v", err)
	}
	defer func() { _ = regFile.Close() }()
	if isCancelableInputFileOS(regFile) {
		t.Fatal("普通磁盘文件不得被识别为可取消流式句柄")
	}
	assertUnixFIFOAndSocketProbedCancelable(t)

	if err := inR.Close(); err != nil {
		t.Fatalf("关闭管道读端失败: %v", err)
	}
	if isCancelableInputFileOS(inR) {
		t.Fatal("已关闭文件句柄必须失败关闭返回 false")
	}

	cr, _, closeReader, err := newCancelableFileReaderOS(inR)
	if err != nil {
		t.Fatalf("newCancelableFileReaderOS(closed) 失败: %v", err)
	}
	defer closeReader()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	var buf [16]byte
	if _, rErr := cr.ReadContext(ctx, buf[:]); !errors.Is(rErr, os.ErrClosed) {
		t.Fatalf("已关闭句柄 ReadContext = %v, 期望 os.ErrClosed", rErr)
	}
	if _, rErr := cr.Read(buf[:]); !errors.Is(rErr, os.ErrClosed) {
		t.Fatalf("已关闭句柄 Read = %v, 期望 os.ErrClosed", rErr)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("已关闭句柄读取耗时过长（疑似挂起 poll）: %v", elapsed)
	}
}

func assertUnixFIFOAndSocketProbedCancelable(t *testing.T) {
	t.Helper()
	fifoPath := filepath.Join(t.TempDir(), "stdin.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo 失败: %v", err)
	}
	fifoR, err := os.OpenFile(fifoPath, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("打开 FIFO 失败: %v", err)
	}
	defer func() { _ = fifoR.Close() }()
	if !isCancelableInputFileOS(fifoR) {
		t.Fatal("命名管道（FIFO）必须被识别为可取消流式句柄")
	}

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("Socketpair 失败: %v", err)
	}
	sockA := os.NewFile(uintptr(fds[0]), "sockA")
	sockB := os.NewFile(uintptr(fds[1]), "sockB")
	defer func() { _ = sockA.Close(); _ = sockB.Close() }()
	if !isCancelableInputFileOS(sockA) {
		t.Fatal("Unix 套接字句柄必须被识别为可取消流式句柄")
	}
}
