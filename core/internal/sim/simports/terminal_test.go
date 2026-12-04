package simports

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/ports"
	"go.uber.org/goleak"
)

// 编译期接口一致性：terminalHandle 同时实现 ports.TerminalHandle 与 ports.SuspendableTerminalHandle，
// cancelableStdinReader 同时实现 ports.ContextReader。
var (
	_ ports.TerminalHandle            = (*terminalHandle)(nil)
	_ ports.SuspendableTerminalHandle = (*terminalHandle)(nil)
	_ ports.ContextReader             = (*cancelableStdinReader)(nil)
)

// TestTerminalHandleExpiredSuspend 验证失效哨兵拦截：直接构造已过期 terminalHandle（不从闭包逃逸借用句柄）。
func TestTerminalHandleExpiredSuspend(t *testing.T) {
	defer goleak.VerifyNone(t)
	term := NewTerminalPort(true, 80, 24)
	expired := &terminalHandle{port: term}
	expired.expired.Store(true)
	if err := expired.Suspend(); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("过期 terminalHandle.Suspend 须返回 ErrHandleExpired，实际: %v", err)
	}
}

// TestTerminalWrapCancelableStdin_DataCancelAndNonInteractive 验证仿真终端绑定 TTY 输入先读预置数据再按 ctx 取消唤醒，
// 且非交互终端与零值终端保持严格透传/失败关闭。
func TestTerminalWrapCancelableStdin_DataCancelAndNonInteractive(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	verifyZeroAndNonInteractiveWrapStdin(t, ctx)
	verifyInteractiveWrapStdinDataAndTimeout(t, ctx)
}

func verifyZeroAndNonInteractiveWrapStdin(t *testing.T, ctx context.Context) {
	t.Helper()
	var zero TerminalPort
	if err := zero.WrapCancelableStdin(ctx, nil, func(io.Reader) error { return nil }); !errors.Is(err, ErrSimNotInitialized) {
		t.Fatalf("零值 TerminalPort.WrapCancelableStdin 须返回 ErrSimNotInitialized，实际: %v", err)
	}
	if zero.TTYStdin() != nil {
		t.Fatal("零值 TerminalPort.TTYStdin 须返回 nil")
	}

	nonInter := NewTerminalPort(false, 80, 24)
	nonInterSrc := nonInter.TTYStdin()
	if err := nonInter.WrapCancelableStdin(ctx, nonInterSrc, func(stdin io.Reader) error {
		if _, ok := stdin.(ports.ContextReader); ok {
			t.Fatal("非交互终端 WrapCancelableStdin 不得包装为 ContextReader")
		}
		if stdin != nonInterSrc {
			t.Fatal("非交互终端须原样透传输入源")
		}
		return nil
	}); err != nil {
		t.Fatalf("非交互终端 WrapCancelableStdin: %v", err)
	}
}

func verifyInteractiveWrapStdinDataAndTimeout(t *testing.T, ctx context.Context) {
	t.Helper()
	term := NewTerminalPort(true, 80, 24)
	term.SetInput([]byte("hello"))
	term.SetBlockInputAfterData(true)
	ttySrc := term.TTYStdin()
	if err := term.WrapCancelableStdin(ctx, ttySrc, func(stdin io.Reader) error {
		cr, ok := stdin.(ports.ContextReader)
		if !ok {
			t.Fatal("交互终端绑定 TTY 输入须实现 ports.ContextReader")
		}
		var nilCtx context.Context
		var buf [16]byte
		if _, err := cr.ReadContext(nilCtx, buf[:]); !errors.Is(err, ports.ErrNilContext) {
			t.Fatalf("ReadContext(nil) 须返回 ErrNilContext，实际: %v", err)
		}
		n, err := cr.ReadContext(ctx, buf[:])
		if err != nil || string(buf[:n]) != "hello" {
			t.Fatalf("首次读取 = (%q, %v)，期望 (\"hello\", nil)", string(buf[:n]), err)
		}
		rCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
		defer cancel()
		if _, err := cr.ReadContext(rCtx, buf[:]); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("数据耗尽阻塞后超时须返回 DeadlineExceeded，实际: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("交互终端 WrapCancelableStdin: %v", err)
	}
}
