package tckinteract

// 本文件承载交互式终端（TerminalPort / TerminalFixture）出站端口的 TCK 契约测试套件主干与原始终端作用域校验。

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck/internal/tckutil"
)

// TerminalFixture 描述 TerminalPort 契约测试夹具。
type TerminalFixture struct {
	// NewTerminal 返回待测 TerminalPort 实例。
	NewTerminal func(t *testing.T) ports.TerminalPort
	// NewBlockingInputTerminal 可选返回本机输入读端持续阻塞直至 Relay 终止的交互终端，用于验证远端先 EOF 不挂死与零泄漏。
	NewBlockingInputTerminal func(t *testing.T) ports.TerminalPort
	// NewCancelableStdinTerminal 可选返回“终端实例 + 绑定于其控制 TTY 的阻塞标准输入源”，
	// 用于验证 WrapCancelableStdin 将真实控制 TTY 包装为 ports.ContextReader 并在 ctx 取消时确定性唤醒。
	NewCancelableStdinTerminal func(t *testing.T) (ports.TerminalPort, io.Reader)
	// ExpectInteractive 指示待测终端是否处于交互式 TTY 状态。
	ExpectInteractive bool
	// ExerciseSuspend 显式置为 true 时才在 WithRawTerminal 内调用 SuspendableTerminalHandle.Suspend()；
	// 零值默认为 false，防止在真实交互式 PTY 上触发 SIGTSTP 挂起 go test 进程。
	ExerciseSuspend bool
	// ExpectedRelayInput 指定终端预设输入（非空时验证 Relay 将其完整泵入 remoteIn）。
	ExpectedRelayInput string
	// ExpectResizeCount 指定预期在 Relay 中触发 onResize 的最少次数（0 表示不强制）。
	ExpectResizeCount int
	// VerifyConcurrentWrite 显式置为 true 时验证 TerminalHandle.Write 与 Relay 并发调用的竞态安全契约（ADR-019 v2.2 S3-Q4a）；
	// 零值默认为 false，保持渐进兼容（S3 对 SimTerminalPort 启用，S4-T1 对宿主 sys.terminalHandle 同步启用）。
	VerifyConcurrentWrite bool
}

// RunTerminalSuite 验证 TerminalPort 的孤儿进程组安全判定（INV-E1）、尺寸查询与原始终端作用域契约。
func RunTerminalSuite(t *testing.T, fx TerminalFixture) {
	t.Helper()
	tckutil.RequireTrue(t, fx.NewTerminal != nil, "TerminalFixture.NewTerminal 不能为 nil")
	t.Run("SuspendCheckSizeAndRawScope", func(t *testing.T) {
		defer tckutil.VerifyNoLeaks(t)
		term := fx.NewTerminal(t)
		tckutil.RequireTrue(t, term.IsInteractive() == fx.ExpectInteractive, "IsInteractive 与夹具预期不符")
		verdict, suspendErr := term.CanSuspendProcessGroup()
		if suspendErr != nil {
			tckutil.RequireTrue(t, verdict == security.VerdictDeny, "INV-E1: 判定出错时必须失败关闭返回 VerdictDeny")
		} else {
			tckutil.RequireTrue(t, verdict.IsValid(), "CanSuspendProcessGroup 须返回有效 Verdict")
		}
		var nilCtx context.Context
		tckutil.RequireErrIs(t, term.WithRawTerminal(nilCtx, func(ports.TerminalHandle) error { return nil }), ports.ErrNilContext, "WithRawTerminal(nil ctx)")
		tckutil.RequireErrIs(t, term.WithRawTerminal(context.Background(), nil), ports.ErrNilCallback, "WithRawTerminal(nil fn)")
		if fx.ExpectInteractive {
			verifyInteractiveTerminalRawScope(t, fx, term, suspendErr == nil && verdict.Allowed())
			verifyTerminalHalfCloseAndRemoteEOF(t, fx)
		}
		verifyTerminalOptionalExtensions(t, term)
	})
	t.Run("WrapCancelableStdin", func(t *testing.T) {
		defer tckutil.VerifyNoLeaks(t)
		verifyTerminalWrapCancelableStdin(t, fx)
	})
	if fx.ExpectInteractive && fx.VerifyConcurrentWrite {
		t.Run("ConcurrentWriteDuringRelay", func(t *testing.T) {
			defer tckutil.VerifyNoLeaks(t)
			verifyTerminalConcurrentWriteDuringRelay(t, fx)
		})
	}
}

// verifyInteractiveTerminalRawScope 验证交互终端的尺寸查询、原始终端作用域内写入、可选挂起与 Relay 契约。
func verifyInteractiveTerminalRawScope(t *testing.T, fx TerminalFixture, term ports.TerminalPort, suspendAllowed bool) {
	t.Helper()
	sz, sErr := term.Size()
	tckutil.RequireNoErr(t, sErr, "Terminal.Size")
	tckutil.RequireTrue(t, sz.IsValid(), "交互终端 Size 必须有效")
	err := term.WithRawTerminal(context.Background(), func(h ports.TerminalHandle) error {
		tckutil.RequireTrue(t, h != nil, "TerminalHandle 不能为 nil")
		hSize, hsErr := h.Size()
		tckutil.RequireNoErr(t, hsErr, "TerminalHandle.Size")
		tckutil.RequireTrue(t, hSize.IsValid(), "句柄 Size 必须有效")
		if _, wErr := h.Write([]byte("raw-ok")); wErr != nil {
			return wErr
		}
		if fx.ExerciseSuspend && suspendAllowed {
			if sh, ok := h.(ports.SuspendableTerminalHandle); ok {
				tckutil.RequireNoErr(t, sh.Suspend(), "SuspendableTerminalHandle.Suspend")
			}
		}
		return verifyTerminalRelay(t, h, fx.ExpectedRelayInput, fx.ExpectResizeCount)
	})
	tckutil.RequireNoErr(t, err, "WithRawTerminal")
}

// verifyTerminalRelay 验证 TerminalHandle.Relay 的参数守卫、取消传播、输入泵送与 onResize 回调契约。
func verifyTerminalRelay(t *testing.T, h ports.TerminalHandle, wantIn string, minResizes int) error {
	t.Helper()
	var nilCtx context.Context
	var sink bytes.Buffer
	tckutil.RequireErrIs(t, h.Relay(nilCtx, &sink, strings.NewReader(""), nil), ports.ErrNilContext, "Relay(nil ctx)")
	tckutil.RequireErrIs(t, h.Relay(context.Background(), nil, strings.NewReader(""), nil), ports.ErrInvalidArgument, "Relay(nil remoteIn)")
	tckutil.RequireErrIs(t, h.Relay(context.Background(), &sink, nil, nil), ports.ErrInvalidArgument, "Relay(nil remoteOut)")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	tckutil.RequireErrIs(t, h.Relay(canceled, &sink, strings.NewReader("x"), nil), context.Canceled, "Relay(canceled ctx)")
	var resizeCount int
	var resizeMu sync.Mutex
	err := h.Relay(context.Background(), &sink, strings.NewReader("remote-out-ok"), func(_ context.Context, sz ports.TerminalSize) error {
		if !sz.IsValid() {
			return ports.ErrInvalidTTYSize
		}
		resizeMu.Lock()
		resizeCount++
		resizeMu.Unlock()
		return nil
	})
	tckutil.RequireNoErr(t, err, "TerminalHandle.Relay")
	if wantIn != "" {
		tckutil.RequireTrue(t, sink.String() == wantIn, "Relay 未将预设终端输入完整泵送至 remoteIn")
	}
	if minResizes > 0 {
		resizeMu.Lock()
		got := resizeCount
		resizeMu.Unlock()
		tckutil.RequireTrue(t, got >= minResizes, "Relay 未按预期触发 onResize 回调")
	}
	return nil
}

// verifyTerminalOptionalExtensions 验证可选 NativeTTYFDProvider 扩展的参数守卫与非 nil stdin/stdout 借出契约。
func verifyTerminalOptionalExtensions(t *testing.T, term ports.TerminalPort) {
	t.Helper()
	prov, ok := term.(ports.NativeTTYFDProvider)
	if !ok {
		return
	}
	var nilCtx context.Context
	tckutil.RequireErrIs(t, prov.WithNativeTTYFiles(nilCtx, func(_, _, _ *ports.NativeTTYFile) error { return nil }), ports.ErrNilContext, "WithNativeTTYFiles(nil ctx)")
	tckutil.RequireErrIs(t, prov.WithNativeTTYFiles(context.Background(), nil), ports.ErrNilCallback, "WithNativeTTYFiles(nil fn)")
	var sawStdInOutNonNil bool
	err := prov.WithNativeTTYFiles(context.Background(), func(stdin, stdout, _ *ports.NativeTTYFile) error {
		// 按 NativeTTYFDProvider 契约：stdin 与 stdout 恒非 nil；stderr 在 2 句柄终端或重定向至非 TTY 时允许为 nil。
		sawStdInOutNonNil = stdin != nil && stdout != nil
		return nil
	})
	if !errors.Is(err, ports.ErrUnsupported) {
		tckutil.RequireNoErr(t, err, "WithNativeTTYFiles")
		tckutil.RequireTrue(t, sawStdInOutNonNil, "WithNativeTTYFiles 回调不得传入 nil 的 stdin 或 stdout")
	}
}

// verifyTerminalWrapCancelableStdin 验证 TerminalPort.WrapCancelableStdin 的参数守卫、
// 非 TTY 流零开销原样透传、回调错误透传以及可选阻塞控制 TTY 的 ctx 取消唤醒契约。
func verifyTerminalWrapCancelableStdin(t *testing.T, fx TerminalFixture) {
	t.Helper()
	ctx := context.Background()
	term := fx.NewTerminal(t)
	var nilCtx context.Context
	noop := func(io.Reader) error { return nil }
	tckutil.RequireErrIs(t, term.WrapCancelableStdin(nilCtx, strings.NewReader("x"), noop), ports.ErrNilContext, "WrapCancelableStdin(nil ctx)")
	tckutil.RequireErrIs(t, term.WrapCancelableStdin(ctx, strings.NewReader("x"), nil), ports.ErrNilCallback, "WrapCancelableStdin(nil fn)")

	var sawNil bool
	tckutil.RequireNoErr(t, term.WrapCancelableStdin(ctx, nil, func(stdin io.Reader) error {
		sawNil = stdin == nil
		return nil
	}), "WrapCancelableStdin(nil src)")
	tckutil.RequireTrue(t, sawNil, "WrapCancelableStdin(nil src) 须原样透传 nil")

	nonTTY := strings.NewReader("tck-non-tty-stdin")
	var gotNonTTY string
	var sameReader bool
	tckutil.RequireNoErr(t, term.WrapCancelableStdin(ctx, nonTTY, func(stdin io.Reader) error {
		sameReader = stdin == nonTTY
		raw, err := io.ReadAll(stdin)
		if err != nil {
			return err
		}
		gotNonTTY = string(raw)
		return nil
	}), "WrapCancelableStdin(non-TTY)")
	tckutil.RequireTrue(t, sameReader && gotNonTTY == "tck-non-tty-stdin", "非 TTY 输入流须零开销原样透传且内容完整")

	sentinel := errors.New("tck wrap cancelable stdin sentinel")
	tckutil.RequireErrIs(t, term.WrapCancelableStdin(ctx, strings.NewReader("x"), func(io.Reader) error { return sentinel }), sentinel, "WrapCancelableStdin 须透传回调错误")

	if fx.NewCancelableStdinTerminal != nil {
		verifyBlockingCancelableStdin(t, fx.NewCancelableStdinTerminal)
	}
}

func verifyBlockingCancelableStdin(t *testing.T, newPair func(t *testing.T) (ports.TerminalPort, io.Reader)) {
	t.Helper()
	term, ttySrc := newPair(t)
	tckutil.RequireTrue(t, term != nil && ttySrc != nil, "NewCancelableStdinTerminal 返回的终端与源读端均不得为 nil")
	err := term.WrapCancelableStdin(context.Background(), ttySrc, func(stdin io.Reader) error {
		cr, ok := stdin.(ports.ContextReader)
		tckutil.RequireTrue(t, ok, "绑定真实 TTY 的 WrapCancelableStdin 须提供 ports.ContextReader")
		canceledCtx, cancelNow := context.WithCancel(context.Background())
		cancelNow()
		var buf [16]byte
		_, cErr := cr.ReadContext(canceledCtx, buf[:])
		tckutil.RequireErrIs(t, cErr, context.Canceled, "已取消 ctx 调用 ReadContext 须返回 context.Canceled")

		readCtx, cancelTimeout := context.WithTimeout(context.Background(), 25*time.Millisecond)
		defer cancelTimeout()
		_, tErr := cr.ReadContext(readCtx, buf[:])
		tckutil.RequireErrIs(t, tErr, context.DeadlineExceeded, "阻塞 TTY 在 ctx 超时取消时须确定性唤醒返回 context.DeadlineExceeded")
		return nil
	})
	tckutil.RequireNoErr(t, err, "WrapCancelableStdin(blocking TTY)")
}
