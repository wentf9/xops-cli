package gate

import (
	"context"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestIsGateErrorInternalTypes(t *testing.T) {
	panicErr := newOperationPanicError("boom", []byte("stack"))
	if !IsGateError(panicErr) {
		t.Fatal("newOperationPanicError 必须命中 IsGateError")
	}
	if !IsGateError(domi18n.WrapSentinel(ports.ErrClosed, panicErr)) {
		t.Fatal("包装后的 *OperationPanicError 必须命中 IsGateError")
	}

	var zeroApproval ApprovalRequiredError
	var nilApproval *ApprovalRequiredError
	if zeroApproval.IsValid() || !zeroApproval.IsZero() || zeroApproval.Risk() != security.RiskUnknown || zeroApproval.Capability() != security.CapabilityInvalid || zeroApproval.Reason() != "" {
		t.Fatalf("零值 ApprovalRequiredError 必须失败关闭: %+v", zeroApproval)
	}
	if nilApproval.IsValid() || !nilApproval.IsZero() || nilApproval.Risk() != security.RiskUnknown || nilApproval.Capability() != security.CapabilityInvalid || nilApproval.Reason() != "" {
		t.Fatal("typed-nil *ApprovalRequiredError 必须失败关闭")
	}
	if !IsGateError(&zeroApproval) || !errors.Is(&zeroApproval, ErrApprovalRequired) {
		t.Fatal("零值 *ApprovalRequiredError 必须命中 IsGateError 与 ErrApprovalRequired")
	}
	validApproval := newApprovalRequiredError(security.RiskModerate, security.CapabilityExecute, "operation risk meets or exceeds approval threshold", ports.ErrApprovalChannelUnavailable)
	if !validApproval.IsValid() || validApproval.IsZero() || validApproval.Risk() != security.RiskModerate ||
		validApproval.Capability() != security.CapabilityExecute || validApproval.Reason() != "operation risk meets or exceeds approval threshold" {
		t.Fatalf("有效 ApprovalRequiredError 访问器失配: %+v", validApproval)
	}
	if !IsGateError(validApproval) || !errors.Is(validApproval, ErrApprovalRequired) || !errors.Is(validApproval, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("有效 ApprovalRequiredError 哨兵链失配: %v", validApproval)
	}
}

func TestRound1CanonicalizeProbeFailedErrorDomainSeparation(t *testing.T) {
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(197)
	sink := newFakeAuditSink(t, "gate-r1-probe-01")
	g := mustGate(t, GateConfig{
		Profile:   PolicyProfileStrictAgent,
		Policy:    mustPolicy(t, security.RiskModerate, "/etc/**"),
		AuditSink: sink, Approver: newAutoApprovePort(), Clock: clk, Entropy: ent,
	})
	lexBind := mustBinding(t, security.CapabilityFileRead, "file", "read", "web-01", "/tmp/work.txt")
	canBind := mustBinding(t, security.CapabilityFileRead, "file", "read", "web-01", "/etc/passwd")

	for _, tc := range []struct {
		name  string
		cause error
	}{
		{"dial_failed", ports.ErrDialFailed},
		{"invalid_arg", ports.ErrInvalidArgument},
		{"symlink_rejected", ports.ErrSymlinkRejected},
	} {
		before := len(sink.snapshotEntries())
		ran := false
		req := mustNewRequest(t, GateRequestSpec[security.CapFileRead]{
			Binding: lexBind, Risk: security.RiskSafe,
			Canonicalize: func(context.Context) (CanonicalizeResult, error) {
				return CanonicalizeResult{}, tc.cause
			},
		})
		err := WithAuthorized(context.Background(), g, req, func(context.Context, Authorized[security.CapFileRead]) error {
			ran = true
			return nil
		})
		requireTrue(t, !ran, tc.name+" Round-1 探测失败必须 Fail-Closed 拒绝执行")
		requireErrIs(t, err, ErrCanonicalizeProbeFailed, tc.name+" 必须携带 ErrCanonicalizeProbeFailed")
		requireErrIs(t, err, tc.cause, tc.name+" 必须保留底层根因")
		requireTrue(t, !errors.Is(err, ErrAuthorizationDenied), tc.name+" 不得误混入 ErrAuthorizationDenied")
		requireTrue(t, !errors.Is(err, ErrApprovalInvalidated), tc.name+" Round-1 不得误报 ErrApprovalInvalidated")
		requireTrue(t, IsGateError(err), tc.name+" 必须命中 IsGateError")

		entries := sink.snapshotEntries()
		requireTrue(t, len(entries) == before+1, tc.name+" 必须落盘 1 条 Denied 审计")
		last := entries[len(entries)-1]
		requireTrue(t, last.Phase() == ports.AuditPhaseDenied && last.ErrorCode() == "round2_probe_failed", tc.name+" 审计阶段与错误码必须为 Denied/round2_probe_failed")
	}

	wrongCapBind := mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "web-01")
	driftReq := mustNewRequest(t, GateRequestSpec[security.CapFileRead]{
		Binding: lexBind, Risk: security.RiskSafe,
		Canonicalize: func(context.Context) (CanonicalizeResult, error) {
			return CanonicalizeResult{Binding: wrongCapBind}, nil
		},
	})
	driftErr := WithAuthorized(context.Background(), g, driftReq, noopRun[security.CapFileRead])
	requireErrIs(t, driftErr, ErrCanonicalizeProbeFailed, "能力漂移外层哨兵")
	requireErrIs(t, driftErr, ErrScopeEscalated, "能力漂移内层哨兵")

	probes := 0
	r2Req := mustNewRequest(t, GateRequestSpec[security.CapFileRead]{
		Binding: lexBind, Risk: security.RiskSafe,
		Canonicalize: func(context.Context) (CanonicalizeResult, error) {
			probes++
			if probes == 1 {
				return CanonicalizeResult{Binding: canBind, Paths: []string{"/etc/passwd"}}, nil
			}
			return CanonicalizeResult{}, ports.ErrDialFailed
		},
	})
	r2Err := WithAuthorized(context.Background(), g, r2Req, noopRun[security.CapFileRead])
	requireErrIs(t, r2Err, ErrApprovalInvalidated, "Round-2 复检探测失败必须维持 ErrApprovalInvalidated")
	requireErrIs(t, r2Err, ports.ErrDialFailed, "Round-2 复检必须保留根因")
	requireTrue(t, !errors.Is(r2Err, ErrCanonicalizeProbeFailed), "Round-2 复检不得混入 Round-1 哨兵")
}

func TestApprovalPromptRequest_PolicyVisibilityAndZeroDigestDrift(t *testing.T) {
	cases := []struct {
		name      string
		profile   PolicyProfileKind
		threshold security.RiskLevel
		reqRisk   security.RiskLevel
	}{
		{"strict_agent_moderate", PolicyProfileStrictAgent, security.RiskModerate, security.RiskModerate},
		{"strict_operator_dangerous", PolicyProfileStrictOperator, security.RiskDangerous, security.RiskDangerous},
	}
	for _, tc := range cases {
		clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(211)
		sink := newFakeAuditSink(t, "gate-vis-"+tc.name)
		var captured ports.ApprovalPromptRequest
		approver := &fakeApprover{
			canApprove: true, channel: ports.ApprovalChannelTTY,
			promptFn: func(_ context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
				captured = req
				return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionDenied, req.EnvelopeDigest(), ports.ApprovalChannelTTY, "")
			},
		}
		g := mustGate(t, GateConfig{
			Profile:   tc.profile,
			Policy:    mustPolicy(t, tc.threshold),
			AuditSink: sink, Approver: approver, Clock: clk, Entropy: ent,
		})
		req := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
			Binding: mustBinding(t, security.CapabilityExecute, "terminal_exec", "exec", "web-01"),
			Risk:    tc.reqRisk,
		})
		err := WithAuthorized(context.Background(), g, req, noopRun[security.CapExecute])
		requireErrIs(t, err, ErrApprovalRejected, tc.name)
		requireTrue(t, captured.IsValid(), tc.name+" ApprovalPromptRequest 须有效")
		requireTrue(t, captured.PolicyProfile() == tc.profile.String(), tc.name+" PolicyProfile 失配")
		requireTrue(t, captured.ApprovalThreshold() == tc.threshold, tc.name+" ApprovalThreshold 失配")
		envDig, dErr := captured.Envelope().Digest()
		requireNoErr(t, dErr, tc.name+" Envelope.Digest")
		requireTrue(t, envDig.Equal(captured.EnvelopeDigest()), tc.name+" ApprovalEnvelope.Digest 不得漂移")
	}

	ruleProd, err := security.NewNodeOverrideRule("prod-*", security.RiskSafe)
	requireNoErr(t, err, "NewNodeOverrideRule prod-*")
	ruleDev, err := security.NewNodeOverrideRule("dev-*", security.RiskDangerous)
	requireNoErr(t, err, "NewNodeOverrideRule dev-*")
	ov, err := security.NewNodeOverrides(ruleProd, ruleDev)
	requireNoErr(t, err, "NewNodeOverrides")
	polOv, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NodeOverrides:     algebraic.Some(ov),
	})
	requireNoErr(t, err, "NewGuardrailPolicy with overrides")
	var capturedOv ports.ApprovalPromptRequest
	ovApprover := &fakeApprover{
		canApprove: true, channel: ports.ApprovalChannelTTY,
		promptFn: func(_ context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			capturedOv = req
			return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionDenied, req.EnvelopeDigest(), ports.ApprovalChannelTTY, "")
		},
	}
	gOv := mustGate(t, GateConfig{
		Profile:   PolicyProfileStrictAgent,
		Policy:    polOv,
		AuditSink: newFakeAuditSink(t, "gate-vis-override"),
		Approver:  ovApprover,
		Clock:     newFakeClock(baseTestTime()),
		Entropy:   newFakeEntropy(219),
	})
	_ = WithAuthorized(context.Background(), gOv, mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding: mustBinding(t, security.CapabilityExecute, "terminal_exec", "exec", "prod-1"),
		Risk:    security.RiskSafe,
	}), noopRun[security.CapExecute])
	requireTrue(t, capturedOv.ApprovalThreshold() == security.RiskSafe, "prod-1 生效审批阈值应为 RiskSafe")
	batchBind, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityExecute,
		Tool:       "automation",
		Action:     "batch_exec",
		NodeIDs:    []string{"dev-1", "prod-1"},
	})
	requireNoErr(t, err, "NewOperationBinding batch")
	_ = WithAuthorized(context.Background(), gOv, mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding: batchBind,
		Risk:    security.RiskSafe,
	}), noopRun[security.CapExecute])
	requireTrue(t, capturedOv.ApprovalThreshold() == security.RiskSafe, "批量含 prod-1 生效审批阈值应折叠为 RiskSafe")
}
