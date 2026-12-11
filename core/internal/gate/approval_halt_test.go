package gate

import (
	"context"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestApprovalWaitHaltedPriorityAndZeroPostHaltAudit(t *testing.T) {
	defer verifyNoGoroutineLeak(t)
	t.Run("post_write_halt_cancels_prompt", testApprovalPostWriteHaltCancelsPrompt)
	t.Run("halt_returns_err_gate_halted", testApprovalConcurrentHaltReturnsHalted)
	t.Run("halt_and_ttl_expiry_boundary", testApprovalHaltBeatsTTLExpiryBoundary)
	t.Run("prompt_err_and_cause_halted_beat_expiry", testApprovalPromptHaltedBeatsExpiry)
	t.Run("halt_beats_approved_without_round2_reprobe", testApprovalHaltBeatsApprovedZeroReprobe)
}

func testApprovalPostWriteHaltCancelsPrompt(t *testing.T) {
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(141)
	sink := newFakeAuditSink(t, "gate-approval-halt-pw-01")
	sink.finalWriteErr = errSimulatedENOSPC
	sink.failFinalizedAtCall1Based = 1

	reqCtx, reqCancel := context.WithCancel(context.Background())
	defer reqCancel()
	promptEntered := make(chan struct{})
	approver := &fakeApprover{
		canApprove: true,
		channel:    ports.ApprovalChannelMCPElicitation,
		promptFn: func(ctx context.Context, _ ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			close(promptEntered)
			<-ctx.Done()
			return algebraic.Zero[ports.ApprovalDecisionResponse](), ctx.Err()
		},
	}
	g := mustGate(t, GateConfig{
		Profile: PolicyProfileStrictAgent, Policy: mustPolicy(t, security.RiskModerate),
		AuditSink: sink, Approver: approver, Clock: clk, Entropy: ent,
		OnHalt: func(HaltInfo) { reqCancel() },
	})
	waitReq := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding: mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "prod-01"),
		Risk:    security.RiskModerate,
	})
	safeReq := mustNewRequest(t, GateRequestSpec[security.CapInspect]{
		Binding: mustBinding(t, security.CapabilityInspect, "nodes", "list", "prod-01"),
		Risk:    security.RiskSafe,
	})

	var waitErr error
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			waitErr = WithAuthorized(reqCtx, g, waitReq, func(context.Context, Authorized[security.CapExecute]) error {
				t.Error("熔断后绝不得进入受权回调")
				return nil
			})
			return nil
		}); err != nil {
			return err
		}
		return n.Go(func(c context.Context) error {
			<-promptEntered
			sibErr := WithAuthorized(c, g, safeReq, noopRun[security.CapInspect])
			requireErrIs(t, sibErr, ports.ErrAuditPostWrite, "兄弟请求须触发 AuditPostWriteError")
			return nil
		})
	})
	requireNoErr(t, runErr, "conc.RunWait")
	requireErrIs(t, waitErr, ErrGateHalted, "审批等待期间兄弟后写熔断须返回 ErrGateHalted")
	requireTrue(t, !errors.Is(waitErr, ErrApprovalCanceled) && !errors.Is(waitErr, ErrApprovalExpired), "不可逆熔断不得降级为取消或超时")
	assertNoDeniedAuditEntries(t, sink)
}

func testApprovalConcurrentHaltReturnsHalted(t *testing.T) {
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(142)
	sink := newFakeAuditSink(t, "gate-approval-halt-explicit-01")
	promptEntered, haltDone := make(chan struct{}), make(chan struct{})
	approver := &fakeApprover{
		canApprove: true,
		channel:    ports.ApprovalChannelTTY,
		promptFn: func(context.Context, ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			close(promptEntered)
			<-haltDone
			return algebraic.Zero[ports.ApprovalDecisionResponse](), ErrGateHalted
		},
	}
	g := mustGate(t, GateConfig{
		Profile: PolicyProfileStrictAgent, Policy: mustPolicy(t, security.RiskModerate),
		AuditSink: sink, Approver: approver, Clock: clk, Entropy: ent,
	})
	req := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding: mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "prod-02"),
		Risk:    security.RiskModerate,
	})

	var gotErr error
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error {
			gotErr = WithAuthorized(c, g, req, noopRun[security.CapExecute])
			return nil
		}); err != nil {
			return err
		}
		return n.Go(func(context.Context) error {
			<-promptEntered
			g.Halt("concurrent_halt", errSimulatedENOSPC)
			close(haltDone)
			return nil
		})
	})
	requireNoErr(t, runErr, "conc.RunWait")
	requireErrIs(t, gotErr, ErrGateHalted, "审批通道显式返回 ErrGateHalted 须保持 ErrGateHalted")
	assertNoDeniedAuditEntries(t, sink)
}

func testApprovalHaltBeatsTTLExpiryBoundary(t *testing.T) {
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(143)
	sink := newFakeAuditSink(t, "gate-approval-halt-ttl-01")
	promptEntered, haltDone := make(chan struct{}), make(chan struct{})
	approver := &fakeApprover{
		canApprove: true,
		channel:    ports.ApprovalChannelTTY,
		promptFn: func(ctx context.Context, _ ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			close(promptEntered)
			<-haltDone
			clk.Advance(defaultApprovalTTL)
			<-ctx.Done()
			return algebraic.Zero[ports.ApprovalDecisionResponse](), ctx.Err()
		},
	}
	g := mustGate(t, GateConfig{
		Profile: PolicyProfileStrictAgent, Policy: mustPolicy(t, security.RiskModerate),
		AuditSink: sink, Approver: approver, Clock: clk, Entropy: ent,
	})
	req := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding: mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "prod-03"),
		Risk:    security.RiskModerate,
	})

	var gotErr error
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error {
			gotErr = WithAuthorized(c, g, req, noopRun[security.CapExecute])
			return nil
		}); err != nil {
			return err
		}
		return n.Go(func(context.Context) error {
			<-promptEntered
			g.Halt("ttl_boundary_halt", errSimulatedENOSPC)
			close(haltDone)
			return nil
		})
	})
	requireNoErr(t, runErr, "conc.RunWait")
	requireErrIs(t, gotErr, ErrGateHalted, "熔断与 TTL 到期重合时须优先返回 ErrGateHalted")
	requireTrue(t, !errors.Is(gotErr, ErrApprovalExpired), "不得降级为 ErrApprovalExpired")
	assertNoDeniedAuditEntries(t, sink)
}

func testApprovalPromptHaltedBeatsExpiry(t *testing.T) {
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(144)
	sink := newFakeAuditSink(t, "gate-approval-classify-halt-01")
	g := mustGate(t, GateConfig{
		Profile: PolicyProfileStrictAgent, Policy: mustPolicy(t, security.RiskModerate),
		AuditSink: sink, Clock: clk, Entropy: ent,
	})

	errApprover := &fakeApprover{
		canApprove: true,
		channel:    ports.ApprovalChannelMCPElicitation,
		promptFn: func(ctx context.Context, _ ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			clk.Advance(defaultApprovalTTL)
			<-ctx.Done()
			return algebraic.Zero[ports.ApprovalDecisionResponse](), ErrGateHalted
		},
	}
	req1 := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding:  mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "prod-04"),
		Risk:     security.RiskModerate,
		Approver: errApprover,
	})
	err1 := WithAuthorized(context.Background(), g, req1, noopRun[security.CapExecute])
	requireErrIs(t, err1, ErrGateHalted, "pErr=ErrGateHalted 在到期边界须优先于 ErrApprovalExpired")
	requireTrue(t, !errors.Is(err1, ErrApprovalExpired), "不得降级为 ErrApprovalExpired")

	parentCtx, parentCancel := context.WithCancelCause(context.Background())
	defer parentCancel(nil)
	causeApprover := &fakeApprover{
		canApprove: true,
		channel:    ports.ApprovalChannelMCPElicitation,
		promptFn: func(ctx context.Context, _ ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			clk.Advance(defaultApprovalTTL)
			<-ctx.Done()
			parentCancel(ErrGateHalted)
			return algebraic.Zero[ports.ApprovalDecisionResponse](), ctx.Err()
		},
	}
	req2 := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding:  mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "prod-05"),
		Risk:     security.RiskModerate,
		Approver: causeApprover,
	})
	err2 := WithAuthorized(parentCtx, g, req2, noopRun[security.CapExecute])
	requireErrIs(t, err2, ErrGateHalted, "CancelCause=ErrGateHalted 在到期边界须优先于 ErrApprovalExpired")
	requireTrue(t, !errors.Is(err2, ErrApprovalExpired), "不得降级为 ErrApprovalExpired")
	assertNoDeniedAuditEntries(t, sink)
}

func testApprovalHaltBeatsApprovedZeroReprobe(t *testing.T) {
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(145)
	sink := newFakeAuditSink(t, "gate-approval-halt-approve-01")
	var g *Gate
	reprobeCalls := 0
	approver := &fakeApprover{
		canApprove: true,
		channel:    ports.ApprovalChannelTTY,
		promptFn: func(_ context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			g.Halt("halt_before_approve_return", errSimulatedENOSPC)
			return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionApproved, req.EnvelopeDigest(), ports.ApprovalChannelTTY, "ok")
		},
	}
	g = mustGate(t, GateConfig{
		Profile: PolicyProfileStrictAgent, Policy: mustPolicy(t, security.RiskModerate),
		AuditSink: sink, Approver: approver, Clock: clk, Entropy: ent,
	})
	bind := mustBinding(t, security.CapabilityFileMut, "file", "write", "prod-06", "/tmp/a.txt")
	req := mustNewRequest(t, GateRequestSpec[security.CapFileMut]{
		Binding: bind,
		Risk:    security.RiskModerate,
		Canonicalize: func(context.Context) (CanonicalizeResult, error) {
			reprobeCalls++
			return CanonicalizeResult{Binding: bind}, nil
		},
	})
	err := WithAuthorized(context.Background(), g, req, noopRun[security.CapFileMut])
	requireErrIs(t, err, ErrGateHalted, "批准返回前触发熔断必须返回 ErrGateHalted")
	requireTrue(t, reprobeCalls == 1, "熔断后绝不得发起 Round-2 远端复检")
	assertNoDeniedAuditEntries(t, sink)
}

func assertNoDeniedAuditEntries(t *testing.T, sink *fakeAuditSink) {
	t.Helper()
	for _, entry := range sink.snapshotEntries() {
		if entry.Phase() == ports.AuditPhaseDenied {
			t.Fatalf("熔断后绝不得追加写 Denied 审计记录: code=%s reason=%s", entry.ErrorCode(), entry.Reason())
		}
	}
}
