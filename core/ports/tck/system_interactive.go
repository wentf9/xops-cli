package tck

// 本文件承载交互式终端（TerminalPort / TerminalFixture）与操作员交互（InteractionPort / InteractionFixture）
// 出站端口的 TCK 契约测试套件。

import (
	"bytes"
	"cmp"
	"context"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

// TerminalFixture 描述 TerminalPort 契约测试夹具。
type TerminalFixture struct {
	// NewTerminal 返回待测 TerminalPort 实例。
	NewTerminal func(t *testing.T) ports.TerminalPort
	// NewBlockingInputTerminal 可选返回本机输入读端持续阻塞直至 Relay 终止的交互终端，用于验证远端先 EOF 不挂死与零泄漏。
	NewBlockingInputTerminal func(t *testing.T) ports.TerminalPort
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

// InteractionFixture 描述 InteractionPort 契约测试夹具。
type InteractionFixture struct {
	// NewInteraction 返回预设确定性回答的 InteractionPort 实例。
	NewInteraction func(t *testing.T) ports.InteractionPort
	// NewHeadlessAskpassInteraction 可选返回无真实控制 TTY 但支持 SSH_ASKPASS（CanInteract()==false 且 CanPromptSecret()==true）
	// 的 InteractionPort 实例，用于验证 ADR-019 B3 AllowAskpass 隔离契约。
	NewHeadlessAskpassInteraction func(t *testing.T) ports.InteractionPort
	// ExpectedSecret 指定 PromptSecret 预期送入回调的测试机密串（默认 TestSecretTokenA）。
	ExpectedSecret string
	// ExpectedText 指定 PromptText 预期返回的非空文本（留空则仅断言返回非空或无错）。
	ExpectedText string
}

// RunTerminalSuite 验证 TerminalPort 的孤儿进程组安全判定（INV-E1）、尺寸查询与原始终端作用域契约。
func RunTerminalSuite(t *testing.T, fx TerminalFixture) {
	t.Helper()
	requireTrue(t, fx.NewTerminal != nil, "TerminalFixture.NewTerminal 不能为 nil")
	t.Run("SuspendCheckSizeAndRawScope", func(t *testing.T) {
		defer VerifyNoLeaks(t)
		term := fx.NewTerminal(t)
		requireTrue(t, term.IsInteractive() == fx.ExpectInteractive, "IsInteractive 与夹具预期不符")
		verdict, suspendErr := term.CanSuspendProcessGroup()
		if suspendErr != nil {
			requireTrue(t, verdict == security.VerdictDeny, "INV-E1: 判定出错时必须失败关闭返回 VerdictDeny")
		} else {
			requireTrue(t, verdict.IsValid(), "CanSuspendProcessGroup 须返回有效 Verdict")
		}
		var nilCtx context.Context
		requireErrIs(t, term.WithRawTerminal(nilCtx, func(ports.TerminalHandle) error { return nil }), ports.ErrNilContext, "WithRawTerminal(nil ctx)")
		requireErrIs(t, term.WithRawTerminal(context.Background(), nil), ports.ErrNilCallback, "WithRawTerminal(nil fn)")
		if fx.ExpectInteractive {
			verifyInteractiveTerminalRawScope(t, fx, term, suspendErr == nil && verdict.Allowed())
			verifyTerminalHalfCloseAndRemoteEOF(t, fx)
		}
		verifyTerminalOptionalExtensions(t, term)
	})
	if fx.ExpectInteractive && fx.VerifyConcurrentWrite {
		t.Run("ConcurrentWriteDuringRelay", func(t *testing.T) {
			defer VerifyNoLeaks(t)
			verifyTerminalConcurrentWriteDuringRelay(t, fx)
		})
	}
}

func verifyInteractiveTerminalRawScope(t *testing.T, fx TerminalFixture, term ports.TerminalPort, suspendAllowed bool) {
	t.Helper()
	sz, sErr := term.Size()
	requireNoErr(t, sErr, "Terminal.Size")
	requireTrue(t, sz.IsValid(), "交互终端 Size 必须有效")
	err := term.WithRawTerminal(context.Background(), func(h ports.TerminalHandle) error {
		requireTrue(t, h != nil, "TerminalHandle 不能为 nil")
		hSize, hsErr := h.Size()
		requireNoErr(t, hsErr, "TerminalHandle.Size")
		requireTrue(t, hSize.IsValid(), "句柄 Size 必须有效")
		if _, wErr := h.Write([]byte("raw-ok")); wErr != nil {
			return wErr
		}
		if fx.ExerciseSuspend && suspendAllowed {
			if sh, ok := h.(ports.SuspendableTerminalHandle); ok {
				requireNoErr(t, sh.Suspend(), "SuspendableTerminalHandle.Suspend")
			}
		}
		return verifyTerminalRelay(t, h, fx.ExpectedRelayInput, fx.ExpectResizeCount)
	})
	requireNoErr(t, err, "WithRawTerminal")
}

type halfCloseSink struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	closedCh chan struct{}
	once     sync.Once
}

func (s *halfCloseSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}
func (s *halfCloseSink) Close() error { s.once.Do(func() { close(s.closedCh) }); return nil }

type waitHalfCloseReader struct {
	gate <-chan struct{}
	r    *strings.Reader
}

func (w *waitHalfCloseReader) Read(p []byte) (int, error) { <-w.gate; return w.r.Read(p) }

func verifyTerminalHalfCloseAndRemoteEOF(t *testing.T, fx TerminalFixture) {
	t.Helper()
	// 1. 本地输入先达 EOF 时须关闭实现 io.Closer 的 remoteIn（半关闭），且继续排空 remoteOut。
	termHC := fx.NewTerminal(t)
	sink := &halfCloseSink{closedCh: make(chan struct{})}
	tail := strings.NewReader("after-half-close")
	err := termHC.WithRawTerminal(context.Background(), func(h ports.TerminalHandle) error {
		return h.Relay(context.Background(), sink, &waitHalfCloseReader{gate: sink.closedCh, r: tail}, nil)
	})
	requireNoErr(t, err, "Relay(local EOF half-close)")
	select {
	case <-sink.closedCh:
	default:
		t.Fatal("localIn EOF 后 Relay 必须半关闭实现 io.Closer 的 remoteIn")
	}
	requireTrue(t, tail.Len() == 0, "localIn 半关闭后 Relay 必须将 remoteOut 剩余数据排空至 EOF")
	// 2. 远端先达 EOF 且本机输入持续阻塞时，Relay 必须确定性退出且零协程泄漏。
	if fx.NewBlockingInputTerminal != nil {
		var blkSink bytes.Buffer
		err = fx.NewBlockingInputTerminal(t).WithRawTerminal(context.Background(), func(h ports.TerminalHandle) error {
			return h.Relay(context.Background(), &blkSink, strings.NewReader("remote-exit-first"), func(context.Context, ports.TerminalSize) error { return nil })
		})
		requireNoErr(t, err, "Relay(remote EOF first with blocking localIn)")
	}
}

type concurrentRelayInSink struct {
	readyOnce sync.Once
	readyCh   chan struct{}
	burstOnce sync.Once
	onBurst   func()
}

func (s *concurrentRelayInSink) trigger() {
	s.readyOnce.Do(func() { close(s.readyCh) })
	s.burstOnce.Do(s.onBurst)
}
func (s *concurrentRelayInSink) Write(p []byte) (int, error) { s.trigger(); return len(p), nil }
func (s *concurrentRelayInSink) Close() error                { s.trigger(); return nil }

type chunkedConcurrentReader struct {
	readyCh <-chan struct{}
	waited  bool
	rem     int
}

func (r *chunkedConcurrentReader) Read(p []byte) (int, error) {
	if !r.waited {
		r.waited = true
		<-r.readyCh
	}
	if r.rem <= 0 {
		return 0, io.EOF
	}
	r.rem--
	return copy(p, "remote-stream-chunk\n"), nil
}

//xops:syncclosure
func withConcurrentWriteRelayHook(writeNotice func() error, fn func(remoteIn io.WriteCloser, remoteOut io.Reader) error) error {
	var errMu sync.Mutex
	var firstErr error
	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}
	readyCh := make(chan struct{})
	inSink := &concurrentRelayInSink{
		readyCh: readyCh,
		onBurst: func() {
			for range 32 {
				recordErr(writeNotice())
			}
		},
	}
	outSrc := &chunkedConcurrentReader{readyCh: readyCh, rem: 64}
	defer func() { inSink.onBurst = nil }()
	err := fn(inSink, outSrc)
	errMu.Lock()
	defer errMu.Unlock()
	return cmp.Or(err, firstErr)
}

func verifyTerminalConcurrentWriteDuringRelay(t *testing.T, fx TerminalFixture) {
	t.Helper()
	term := fx.NewTerminal(t)
	err := term.WithRawTerminal(context.Background(), func(h ports.TerminalHandle) error {
		return withConcurrentWriteRelayHook(
			func() error {
				_, wErr := h.Write([]byte("concurrent-notice\n"))
				return wErr
			},
			func(remoteIn io.WriteCloser, remoteOut io.Reader) error {
				return h.Relay(context.Background(), remoteIn, remoteOut, func(context.Context, ports.TerminalSize) error {
					_, wErr := h.Write([]byte("concurrent-resize-notice\n"))
					return wErr
				})
			},
		)
	})
	requireNoErr(t, err, "TerminalHandle.Write concurrent with Relay")
}

func verifyTerminalRelay(t *testing.T, h ports.TerminalHandle, wantIn string, minResizes int) error {
	t.Helper()
	var nilCtx context.Context
	var sink bytes.Buffer
	requireErrIs(t, h.Relay(nilCtx, &sink, strings.NewReader(""), nil), ports.ErrNilContext, "Relay(nil ctx)")
	requireErrIs(t, h.Relay(context.Background(), nil, strings.NewReader(""), nil), ports.ErrInvalidArgument, "Relay(nil remoteIn)")
	requireErrIs(t, h.Relay(context.Background(), &sink, nil, nil), ports.ErrInvalidArgument, "Relay(nil remoteOut)")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	requireErrIs(t, h.Relay(canceled, &sink, strings.NewReader("x"), nil), context.Canceled, "Relay(canceled ctx)")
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
	requireNoErr(t, err, "TerminalHandle.Relay")
	if wantIn != "" {
		requireTrue(t, sink.String() == wantIn, "Relay 未将预设终端输入完整泵送至 remoteIn")
	}
	if minResizes > 0 {
		resizeMu.Lock()
		got := resizeCount
		resizeMu.Unlock()
		requireTrue(t, got >= minResizes, "Relay 未按预期触发 onResize 回调")
	}
	return nil
}

// RunInteractionSuite 验证 InteractionPort 的确认、审批摘要绑定、文本输入与受管 SecretBox 机密采集契约。
// 严格遵循 ADR-011 / Plan §4.6：PromptSecret 的 secret.WithBytes 内嵌于 t.Run，零 box.Use 明文消费。
func RunInteractionSuite(t *testing.T, fx InteractionFixture) {
	t.Helper()
	requireTrue(t, fx.NewInteraction != nil, "InteractionFixture.NewInteraction 不能为 nil")
	expectedSecret := fx.ExpectedSecret
	if expectedSecret == "" {
		expectedSecret = TestSecretTokenA
	}
	t.Run("ConfirmApprovalAndText", func(t *testing.T) {
		ctx := context.Background()
		ui := fx.NewInteraction(t)
		requireTrue(t, ui.CanInteract(), "可交互夹具 CanInteract() 必须为 true")
		var nilCtx context.Context
		var zeroConfirm ports.ConfirmRequest
		var zeroEnv security.ApprovalEnvelope
		var zeroText ports.TextPromptRequest
		_, err := ui.Confirm(nilCtx, zeroConfirm)
		requireErrIs(t, err, ports.ErrNilContext, "Confirm(nil ctx)")
		_, err = ui.Confirm(ctx, zeroConfirm)
		requireErr(t, err, "Confirm(zero req)")
		cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Proceed?", Risk: security.RiskModerate})
		requireNoErr(t, err, "NewConfirmRequest")
		verdict, err := ui.Confirm(ctx, cReq)
		requireNoErr(t, err, "Confirm")
		requireTrue(t, verdict.IsValid(), "Confirm 必须返回有效 Verdict")
		_, err = ui.PromptApproval(ctx, zeroEnv)
		requireErr(t, err, "PromptApproval(zero env)")
		env := MustApprovalEnvelope(t, NewDeterministicEntropy(77))
		wantDig, err := env.Digest()
		requireNoErr(t, err, "ApprovalEnvelope.Digest")
		resp, err := ui.PromptApproval(ctx, env)
		requireNoErr(t, err, "PromptApproval")
		requireTrue(t, resp.IsValid() && resp.EnvelopeDigest().Equal(wantDig), "审批响应必须回传匹配的 ApprovalEnvelope 规范摘要")
		_, err = ui.PromptText(ctx, zeroText)
		requireErr(t, err, "PromptText(zero req)")
		tReq, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{Prompt: "Enter tag"})
		requireNoErr(t, err, "NewTextPromptRequest")
		txt, err := ui.PromptText(ctx, tReq)
		requireNoErr(t, err, "PromptText")
		if fx.ExpectedText != "" {
			requireTrue(t, txt == fx.ExpectedText, "PromptText 返回内容不匹配")
		}
	})
	t.Run("PromptSecretScopedZeroPlaintext", func(t *testing.T) {
		ctx := context.Background()
		ui := fx.NewInteraction(t)
		var nilCtx context.Context
		var zeroSec ports.SecretPromptRequest
		sReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "Password:"})
		requireNoErr(t, err, "NewSecretPromptRequest")
		requireErrIs(t, ui.PromptSecret(nilCtx, sReq, func(*secret.SecretBox) error { return nil }), ports.ErrNilContext, "PromptSecret(nil ctx)")
		requireErrIs(t, ui.PromptSecret(ctx, sReq, nil), ports.ErrNilCallback, "PromptSecret(nil fn)")
		requireErr(t, ui.PromptSecret(ctx, zeroSec, func(*secret.SecretBox) error { return nil }), "PromptSecret(zero req)")
		var matched bool
		err = secret.WithBytes([]byte(expectedSecret), func(expected *secret.SecretBox) error {
			return ui.PromptSecret(ctx, sReq, func(got *secret.SecretBox) error {
				matched = got.IsValid() && got.Len() == expected.Len() && got.Equal(expected)
				return nil
			})
		})
		requireNoErr(t, err, "PromptSecret")
		requireTrue(t, matched, "PromptSecret 借出的 SecretBox 须与预期常量时间相等")
	})
	runInteractionStructuredSuite(t, fx, expectedSecret)
	verifyInteractionAskpassContract(t, fx, expectedSecret)
}

// runInteractionStructuredSuite 验证携带结构化 TitleMessage/BodyMessage 的 Confirm、PromptText 与 PromptSecret 契约。
func runInteractionStructuredSuite(t *testing.T, fx InteractionFixture, expectedSecret string) {
	t.Helper()
	t.Run("StructuredMessagesConfirmAndText", func(t *testing.T) {
		ctx := context.Background()
		ui := fx.NewInteraction(t)
		cTitle := domi18n.NewMessage(domi18n.KeyInteractMuxConfirmTitle)
		cBody := domi18n.NewMessage(domi18n.KeyInteractMuxStartBody)
		cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{
			Title: cTitle.Canonical(), Message: cBody.Canonical(), Subject: "tck-node",
			Risk: security.RiskModerate, TitleMessage: algebraic.Some(cTitle), BodyMessage: algebraic.Some(cBody),
		})
		requireNoErr(t, err, "NewConfirmRequest(structured)")
		verdict, err := ui.Confirm(ctx, cReq)
		requireNoErr(t, err, "Confirm(structured)")
		requireTrue(t, verdict.IsValid(), "结构化 Confirm 必须返回有效 Verdict")
		env := MustApprovalEnvelope(t, NewDeterministicEntropy(78))
		wantDig, err := env.Digest()
		requireNoErr(t, err, "ApprovalEnvelope.Digest(structured)")
		resp, err := ui.PromptApproval(ctx, env)
		requireNoErr(t, err, "PromptApproval(structured)")
		requireTrue(t, resp.IsValid() && resp.EnvelopeDigest().Equal(wantDig), "结构化子测试审批响应摘要不匹配")
		tTitle := domi18n.NewMessage(domi18n.KeyInteractSSHChallengeTitle)
		tBody := domi18n.NewMessage(domi18n.KeyInteractChallengeResponse)
		tReq, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{
			Title: tTitle.Canonical(), Prompt: tBody.Canonical(), Subject: "tck-node",
			TitleMessage: algebraic.Some(tTitle), BodyMessage: algebraic.Some(tBody),
		})
		requireNoErr(t, err, "NewTextPromptRequest(structured)")
		txt, err := ui.PromptText(ctx, tReq)
		requireNoErr(t, err, "PromptText(structured)")
		if fx.ExpectedText != "" {
			requireTrue(t, txt == fx.ExpectedText, "结构化 PromptText 返回内容不匹配")
		}
	})
	t.Run("StructuredMessagesPromptSecret", func(t *testing.T) {
		ctx := context.Background()
		ui := fx.NewInteraction(t)
		sTitle := domi18n.NewMessage(domi18n.KeyInteractPrivilegeTitle)
		sBody := domi18n.NewMessage(domi18n.KeyInteractPrivilegeBody, domi18n.BoundStr("method", "sudo"), domi18n.BoundStr("node", "tck-node"))
		sReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
			Title: sTitle.Canonical(), Prompt: sBody.Canonical(), Subject: "tck-node",
			TitleMessage: algebraic.Some(sTitle), BodyMessage: algebraic.Some(sBody),
		})
		requireNoErr(t, err, "NewSecretPromptRequest(structured)")
		var matched bool
		err = secret.WithBytes([]byte(expectedSecret), func(expected *secret.SecretBox) error {
			return ui.PromptSecret(ctx, sReq, func(got *secret.SecretBox) error {
				matched = got.IsValid() && got.Len() == expected.Len() && got.Equal(expected)
				return nil
			})
		})
		requireNoErr(t, err, "PromptSecret(structured)")
		requireTrue(t, matched, "结构化 PromptSecret 借出的 SecretBox 须与预期常量时间相等")
	})
}
