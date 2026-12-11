package gate

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestInteractiveApprovalGrantRejectCancelMismatchAndExpired(t *testing.T) {
	defer verifyNoGoroutineLeak(t)
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(101)
	sink := newFakeAuditSink(t, "gate-interactive-01")
	pol := mustPolicy(t, security.RiskModerate, "/etc/**")

	var mode string
	approver := &fakeApprover{
		canApprove: true,
		channel:    ports.ApprovalChannelTTY,
		promptFn: func(ctx context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			return respondByMode(ctx, clk, req, mode)
		},
	}
	g := mustGate(t, GateConfig{
		Profile: PolicyProfileStrictAgent, Policy: pol, AuditSink: sink,
		Approver: approver, Clock: clk, Entropy: ent,
	})
	req := mustNewRequest(t, GateRequestSpec[security.CapFileMut]{
		Binding: mustBinding(t, security.CapabilityFileMut, "file", "write", "web-01", "/etc/nginx.conf"),
		Risk:    security.RiskModerate,
	})

	mode = "approve"
	ran := false
	requireNoErr(t, WithAuthorized(context.Background(), g, req, func(context.Context, Authorized[security.CapFileMut]) error {
		ran = true
		return nil
	}), "交互审批同意")
	requireTrue(t, ran, "同意后必须执行 run")
	entries := sink.snapshotEntries()
	requireTrue(t, len(entries) >= 2 && entries[0].Reason() == "approved_tty; comment=approved", "批准审计 Reason 应记 approved_tty; comment=approved")

	for _, tc := range []struct {
		name, mode string
		wantErr    error
		wantCode   string
	}{
		{"reject", "reject", ErrApprovalRejected, "approval_rejected"},
		{"cancel_resp", "cancel_resp", ErrApprovalCanceled, "approval_canceled"},
		{"cancel_ctx", "cancel_ctx", ErrApprovalCanceled, "approval_canceled"},
		{"wrong_digest", "wrong_digest", ErrApprovalMismatch, "approval_mismatch"},
		{"invalid_resp", "invalid_resp", ErrApprovalMismatch, "approval_mismatch"},
		{"expire_after_resp", "expire", ErrApprovalExpired, "approval_expired"},
		{"expire_timer", "expire_timer", ErrApprovalExpired, "approval_expired"},
		{"channel_drop", "channel_drop", ports.ErrApprovalChannelUnavailable, "approval_channel_unavailable"},
		{"io_err", "io_err", ErrApprovalRejected, "approval_interaction_failed"},
	} {
		mode = tc.mode
		before := len(sink.snapshotEntries())
		err := WithAuthorized(context.Background(), g, req, func(context.Context, Authorized[security.CapFileMut]) error {
			t.Fatalf("%s 不得进入 run", tc.name)
			return nil
		})
		requireErrIs(t, err, tc.wantErr, tc.name)
		if tc.mode == "cancel_resp" || tc.mode == "cancel_ctx" {
			requireErrIs(t, err, ErrApprovalRejected, tc.name+" 取消须同时命中 ErrApprovalRejected")
		}
		if tc.mode == "channel_drop" {
			requireErrIs(t, err, ErrApprovalRequired, tc.name+" 通道断开须同时命中 ErrApprovalRequired")
		}
		after := sink.snapshotEntries()
		requireTrue(t, len(after) == before+1 && after[len(after)-1].ErrorCode() == tc.wantCode, tc.name+" 审计 ErrorCode 失配: "+after[len(after)-1].ErrorCode())
	}
	assertNoOrphanAudit(t, g, sink)
}

func respondByMode(ctx context.Context, clk *fakeClock, req ports.ApprovalPromptRequest, mode string) (ports.ApprovalDecisionResponse, error) {
	dig := req.EnvelopeDigest()
	switch mode {
	case "approve":
		return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionApproved, dig, ports.ApprovalChannelTTY, "approved")
	case "reject":
		return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionDenied, dig, ports.ApprovalChannelTTY, "rejected")
	case "cancel_resp":
		return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionCanceled, dig, ports.ApprovalChannelTTY, "")
	case "cancel_ctx":
		return algebraic.Zero[ports.ApprovalDecisionResponse](), context.Canceled
	case "wrong_digest":
		return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionApproved, security.DigestBytes([]byte("wrong")), ports.ApprovalChannelTTY, "tampered")
	case "invalid_resp":
		return algebraic.Zero[ports.ApprovalDecisionResponse](), nil
	case "expire":
		clk.Advance(defaultApprovalTTL)
		return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionApproved, dig, ports.ApprovalChannelTTY, "too late")
	case "expire_timer":
		clk.Advance(defaultApprovalTTL)
		<-ctx.Done()
		return algebraic.Zero[ports.ApprovalDecisionResponse](), ctx.Err()
	case "channel_drop":
		return algebraic.Zero[ports.ApprovalDecisionResponse](), ports.ErrApprovalChannelUnavailable
	default:
		return algebraic.Zero[ports.ApprovalDecisionResponse](), ports.ErrClosed
	}
}

func TestResolveApproverNoFallbackToHostTTY(t *testing.T) {
	defer verifyNoGoroutineLeak(t)
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(109)
	sink := newFakeAuditSink(t, "gate-resolve-approver-01")

	var ttyCalls atomic.Int32
	hostTTY := &fakeApprover{
		canApprove: true,
		channel:    ports.ApprovalChannelTTY,
		promptFn: func(_ context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			ttyCalls.Add(1)
			return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionApproved, req.EnvelopeDigest(), ports.ApprovalChannelTTY, "")
		},
	}
	g := mustGate(t, GateConfig{
		Profile:   PolicyProfileStrictAgent,
		Policy:    mustPolicy(t, security.RiskModerate),
		AuditSink: sink, Approver: hostTTY, Clock: clk, Entropy: ent,
	})
	bind := mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "prod-01")

	deniedReq := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding:  bind,
		Risk:     security.RiskModerate,
		Approver: ports.DeniedApprovalPort(),
	})
	err := WithAuthorized(context.Background(), g, deniedReq, noopRun[security.CapExecute])
	requireErrIs(t, err, ErrApprovalRequired, "显式 DeniedApprovalPort 须返回 ErrApprovalRequired")
	requireErrIs(t, err, ports.ErrApprovalChannelUnavailable, "显式 DeniedApprovalPort 须包装 ErrApprovalChannelUnavailable")
	requireTrue(t, ttyCalls.Load() == 0, "显式请求级 Approver 绝不得回落至宿主 TTY")
	entries := sink.snapshotEntries()
	requireTrue(t, len(entries) == 1 && entries[0].ErrorCode() == "approval_channel_unavailable" && entries[0].Reason() == "approval channel unavailable", "无通道审计字段不匹配")

	var mcpCalls atomic.Int32
	mcpApprover := &fakeApprover{
		canApprove: true,
		channel:    ports.ApprovalChannelMCPElicitation,
		promptFn: func(_ context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			mcpCalls.Add(1)
			return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionApproved, req.EnvelopeDigest(), ports.ApprovalChannelMCPElicitation, "mcp-ok")
		},
	}
	mcpReq := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding:  bind,
		Risk:     security.RiskModerate,
		Approver: mcpApprover,
	})
	requireNoErr(t, WithAuthorized(context.Background(), g, mcpReq, noopRun[security.CapExecute]), "MCP 请求级 Approver 批准")
	requireTrue(t, mcpCalls.Load() == 1 && ttyCalls.Load() == 0, "MCP 请求必须仅走请求级通道")
	entries = sink.snapshotEntries()
	requireTrue(t, entries[1].Reason() == "approved_mcp_elicitation; comment=mcp-ok", "MCP 审批审计 Reason 失配: "+entries[1].Reason())

	defaultReq := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding: bind,
		Risk:    security.RiskModerate,
	})
	requireNoErr(t, WithAuthorized(context.Background(), g, defaultReq, noopRun[security.CapExecute]), "默认宿主 Approver 批准")
	requireTrue(t, ttyCalls.Load() == 1, "req.Approver==nil 时应使用默认宿主 Approver")
	assertNoOrphanAudit(t, g, sink)
}

func TestRound2CanonicalizationEscalationRedirectAndProbeFailure(t *testing.T) {
	defer verifyNoGoroutineLeak(t)
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(131)
	sink := newFakeAuditSink(t, "gate-round2-01")
	ruleA, err := pathalg.NewProtectedRule("/etc/**", "zone-etc")
	requireNoErr(t, err, "NewProtectedRule(A)")
	ruleB, err := pathalg.NewProtectedRule("/root/**", "zone-root")
	requireNoErr(t, err, "NewProtectedRule(B)")

	var capturedReq ports.ApprovalPromptRequest
	approver := &fakeApprover{
		canApprove: true,
		channel:    ports.ApprovalChannelTTY,
		promptFn: func(_ context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			capturedReq = req
			return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionApproved, req.EnvelopeDigest(), ports.ApprovalChannelTTY, "")
		},
	}
	g := mustGate(t, GateConfig{
		Profile:   PolicyProfileStrictAgent,
		Policy:    mustClassifiedPolicy(t, security.RiskDangerous, ruleA, ruleB),
		AuditSink: sink, Approver: approver, Clock: clk, Entropy: ent,
	})

	lexBind := mustBinding(t, security.CapabilityFileRead, "file", "read", "web-01", "/tmp/link")
	canBindA := mustBinding(t, security.CapabilityFileRead, "file", "read", "web-01", "/etc/passwd")
	canBindB := mustBinding(t, security.CapabilityFileRead, "file", "read", "web-01", "/root/.ssh/authorized_keys")

	verifyEscalatedStreamApproval(t, g, ent, lexBind, canBindA, &capturedReq)

	probes := 0
	redirectReq := mustNewRequest(t, GateRequestSpec[security.CapFileRead]{
		Binding: lexBind, Risk: security.RiskSafe,
		Canonicalize: func(context.Context) (CanonicalizeResult, error) {
			probes++
			if probes == 1 {
				return CanonicalizeResult{Binding: canBindA, Paths: []string{"/etc/passwd"}}, nil
			}
			return CanonicalizeResult{Binding: canBindB, Paths: []string{"/root/.ssh/authorized_keys"}}, nil
		},
	})
	redErr := WithAuthorized(context.Background(), g, redirectReq, noopRun[security.CapFileRead])
	requireErrIs(t, redErr, ErrScopeEscalated, "Protected-A -> Protected-B ErrScopeEscalated")
	requireErrIs(t, redErr, ErrApprovalInvalidated, "Protected-A -> Protected-B ErrApprovalInvalidated")

	probes = 0
	probeErr := errors.New("sftp lstat permission denied")
	probeFailReq := mustNewRequest(t, GateRequestSpec[security.CapFileRead]{
		Binding: lexBind, Risk: security.RiskSafe,
		Canonicalize: func(context.Context) (CanonicalizeResult, error) {
			probes++
			if probes == 1 {
				return CanonicalizeResult{Binding: canBindA, Paths: []string{"/etc/passwd"}}, nil
			}
			return CanonicalizeResult{}, probeErr
		},
	})
	gotErr := WithAuthorized(context.Background(), g, probeFailReq, noopRun[security.CapFileRead])
	requireErrIs(t, gotErr, ErrApprovalInvalidated, "Round-2 探针失败")
	requireErrIs(t, gotErr, probeErr, "Round-2 探针根因")
}

func verifyEscalatedStreamApproval(
	t *testing.T,
	g *Gate,
	ent *fakeEntropy,
	lexBind, canBindA security.OperationBinding,
	capturedReq *ports.ApprovalPromptRequest,
) {
	t.Helper()
	traceID, err := security.NewTraceIDFrom(ent)
	requireNoErr(t, err, "NewTraceIDFrom")
	explicitOp, err := security.NewOperationIDFrom(ent)
	requireNoErr(t, err, "NewOperationIDFrom")
	stream, err := events.NewOperationStream(events.OperationStreamConfig{
		TraceID: traceID, OperationID: explicitOp, OperationBuffer: 16,
	})
	requireNoErr(t, err, "NewOperationStream")
	defer stream.Close()

	req := mustNewRequest(t, GateRequestSpec[security.CapFileRead]{
		TraceID: algebraic.Some(traceID), OperationID: algebraic.Some(explicitOp),
		Binding: lexBind, Risk: security.RiskSafe, OperationStream: stream,
		Canonicalize: func(context.Context) (CanonicalizeResult, error) {
			return CanonicalizeResult{Binding: canBindA, Paths: []string{"/etc/passwd"}}, nil
		},
	})
	requireNoErr(t, WithAuthorized(context.Background(), g, req, noopRun[security.CapFileRead]), "升级后同步批准放行")
	requireTrue(t, capturedReq.IsValid() && capturedReq.Escalated() && len(capturedReq.EscalationReasons()) > 0, "ApprovalPromptRequest 必须携带 Escalated 与升级原因")

	stream.Close()
	sawChallengeEv := false
	for ev, sErr := range stream.All(context.Background()) {
		requireNoErr(t, sErr, "stream.All")
		if _, ok := ev.(*events.ApprovalChallengeEvent); ok {
			sawChallengeEv = true
		}
	}
	requireTrue(t, sawChallengeEv, "期望 OperationStream 收到 ApprovalChallengeEvent")
}

func TestUnavailableChannelFailClosedAndNodeOverridesDeny(t *testing.T) {
	defer verifyNoGoroutineLeak(t)
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(141)
	sink := newFakeAuditSink(t, "gate-deny-01")
	ruleDeny, err := security.NewNodeOverrideRuleWithFloor("prod-*", security.RiskSafe, security.DecisionKindDeny)
	requireNoErr(t, err, "NewNodeOverrideRuleWithFloor")
	ov, err := security.NewNodeOverrides(ruleDeny)
	requireNoErr(t, err, "NewNodeOverrides")
	pol, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		NodeOverrides:     algebraic.Some(ov),
	})
	requireNoErr(t, err, "NewGuardrailPolicy")
	g := mustGate(t, GateConfig{
		Profile: PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: ent,
	})

	prodReq := mustNewRequest(t, GateRequestSpec[security.CapInspect]{
		Binding: mustBinding(t, security.CapabilityInspect, "nodes", "inspect", "prod-db-01"),
		Risk:    security.RiskSafe,
	})
	requireErrIs(t, WithAuthorized(context.Background(), g, prodReq, noopRun[security.CapInspect]), ErrAuthorizationDenied, "NodeOverride Deny")

	devReq := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding: mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "dev-01"),
		Risk:    security.RiskModerate,
	})
	gotErr := WithAuthorized(context.Background(), g, devReq, noopRun[security.CapExecute])
	requireErrIs(t, gotErr, ErrApprovalRequired, "无审批通道必须 Fail-Closed")
	requireErrIs(t, gotErr, ports.ErrApprovalChannelUnavailable, "无审批通道根因")
	entries := sink.snapshotEntries()
	last := entries[len(entries)-1]
	requireTrue(
		t,
		last.Phase() == ports.AuditPhaseDenied && last.Decision() == security.DecisionKindNeedApproval &&
			last.ErrorCode() == "approval_channel_unavailable" && last.Reason() == "approval channel unavailable",
		"无审批通道审计归因不匹配",
	)
}

func noopRun[C security.Capability](context.Context, Authorized[C]) error { return nil }

var _ time.Duration = defaultApprovalTTL
