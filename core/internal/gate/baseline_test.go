package gate

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate/internal/policyeval"
	"github.com/wentf9/xops-cli/core/ports"
)

func newBaselineTestGate(t *testing.T, profile PolicyProfileKind, pol GuardrailPolicy) *Gate {
	t.Helper()
	g, err := NewGate(GateConfig{
		Profile:   profile,
		Policy:    pol,
		AuditSink: newFakeAuditSink(t, "proc-baseline-"+profile.String()),
		Clock:     newFakeClock(baseTestTime()),
		Entropy:   newFakeEntropy(19),
	})
	if err != nil {
		t.Fatalf("NewGate(%s): %v", profile, err)
	}
	return g
}

func mustBaselineMutateReq(t *testing.T, nodeID string, nodeIDs []string, risk security.RiskLevel, approval algebraic.Option[ApprovalSubmission]) GateRequest[security.CapMutate] {
	t.Helper()
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityMutate,
		Tool:       "inventory",
		Action:     "test_mutate",
		NodeID:     nodeID,
		NodeIDs:    nodeIDs,
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	req, err := NewGateRequest[security.CapMutate](GateRequestSpec[security.CapMutate]{
		Binding:  binding,
		Risk:     risk,
		Approval: approval,
	})
	if err != nil {
		t.Fatalf("NewGateRequest: %v", err)
	}
	return req
}

func issueApprovedSubmission(t *testing.T, ctx context.Context, g *Gate, req GateRequest[security.CapMutate]) ApprovalSubmission {
	t.Helper()
	err := WithAuthorized[security.CapMutate](ctx, g, req, func(context.Context, Authorized[security.CapMutate]) error {
		return nil
	})
	ch, ok := errors.AsType[*ApprovalChallengeError](err)
	if !ok || ch == nil || !ch.IsValid() {
		t.Fatalf("期望 ApprovalChallengeError，实际=%v", err)
	}
	resp, err := ports.NewApprovalDecisionResponse(security.VerdictAllow, ch.EnvelopeDigest(), "approved")
	if err != nil {
		t.Fatalf("NewApprovalDecisionResponse: %v", err)
	}
	sub, err := NewApprovalSubmission(ApprovalSubmissionSpec{
		Envelope: algebraic.Some(ch.Envelope()),
		Response: resp,
	})
	if err != nil {
		t.Fatalf("NewApprovalSubmission: %v", err)
	}
	return sub
}

func buildBaselineTestPolicy(t *testing.T, baseThreshold security.RiskLevel) GuardrailPolicy {
	t.Helper()
	rDev, err := security.NewNodeOverrideRule("dev-*", security.RiskDangerous)
	if err != nil {
		t.Fatalf("NewNodeOverrideRule(dev-*): %v", err)
	}
	rProdAppr, err := security.NewNodeOverrideRuleWithFloor("prod-*", security.RiskSafe, security.DecisionKindNeedApproval)
	if err != nil {
		t.Fatalf("NewNodeOverrideRuleWithFloor(prod-*): %v", err)
	}
	rDeny, err := security.NewNodeOverrideRuleWithFloor("deny-*", security.RiskSafe, security.DecisionKindDeny)
	if err != nil {
		t.Fatalf("NewNodeOverrideRuleWithFloor(deny-*): %v", err)
	}
	ov, err := security.NewNodeOverrides(rDev, rProdAppr, rDeny)
	if err != nil {
		t.Fatalf("NewNodeOverrides: %v", err)
	}
	pol, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: baseThreshold,
		NoElicitFallback:  NoElicitFallbackChallenge,
		NodeOverrides:     algebraic.Some(ov),
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	return pol
}

// TestAuthorizedBaseline_ZeroValueAndRevocationFailClosed 验证 T-01：
// 零值基线、吊销/熔断后投影基线及非法/空节点 ID 均严格失败关闭。
func TestAuthorizedBaseline_ZeroValueAndRevocationFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertZeroAuthorizedBaselineFailClosed(t)
	assertRevokedAndInvalidIDBaselineFailClosed(t)
}

func assertZeroAuthorizedBaselineFailClosed(t *testing.T) {
	t.Helper()
	var zero AuthorizedBaseline
	if zero.IsValid() || !zero.IsZero() || zero.Profile() != PolicyProfileInvalid ||
		!zero.Policy().IsZero() || !zero.Binding().IsZero() || zero.Risk() != security.RiskUnknown ||
		zero.Decision() != security.DecisionKindDeny || zero.BaselineRank() != 0 {
		t.Fatalf("零值 AuthorizedBaseline 访问器未严格失败关闭: valid=%v rank=%d dec=%v", zero.IsValid(), zero.BaselineRank(), zero.Decision())
	}
	if dec := zero.EvalNode("dev-1"); dec.Kind() != security.DecisionKindDeny {
		t.Fatalf("零值基线 EvalNode 应失败关闭返回 Deny，实际=%v", dec.Kind())
	}
	if err := zero.CheckEffectNodes(); !errors.Is(err, ErrAuthorizationDenied) {
		t.Fatalf("零值基线 CheckEffectNodes() 应返回 ErrAuthorizationDenied，实际=%v", err)
	}
	if err := zero.CheckEffectNodes("dev-1"); !errors.Is(err, ErrAuthorizationDenied) {
		t.Fatalf("零值基线 CheckEffectNodes(dev-1) 应返回 ErrAuthorizationDenied，实际=%v", err)
	}
}

func assertRevokedAndInvalidIDBaselineFailClosed(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	pol := buildBaselineTestPolicy(t, security.RiskModerate)
	g := newBaselineTestGate(t, PolicyProfileStrictAgent, pol)
	req := mustBaselineMutateReq(t, "dev-1", nil, security.RiskModerate, algebraic.None[ApprovalSubmission]())
	var capturedBaseline, haltedBaseline AuthorizedBaseline
	var haltedDecision security.DecisionKind
	if err := WithAuthorized[security.CapMutate](ctx, g, req, func(_ context.Context, auth Authorized[security.CapMutate]) error {
		if auth.Decision() != security.DecisionKindAllow {
			t.Fatalf("放宽单节点 dev-1 期望 Decision=Allow，实际=%v", auth.Decision())
		}
		capturedBaseline = auth.Baseline()
		assertInvalidEffectIDsRejected(t, capturedBaseline)
		g.Halt("test_halt", nil)
		haltedBaseline = auth.Baseline()
		haltedDecision = auth.Decision()
		return nil
	}); err != nil {
		t.Fatalf("WithAuthorized: %v", err)
	}
	if haltedBaseline.IsValid() || haltedDecision != security.DecisionKindDeny {
		t.Fatalf("Gate 熔断吊销后 auth.Baseline()/Decision() 必须失败关闭: valid=%v dec=%v", haltedBaseline.IsValid(), haltedDecision)
	}
	if !capturedBaseline.IsValid() {
		t.Fatalf("退出前已投影的纯值 AuthorizedBaseline 应保持不可变快照有效")
	}
}

func assertInvalidEffectIDsRejected(t *testing.T, base AuthorizedBaseline) {
	t.Helper()
	if !base.IsValid() || base.BaselineRank() != 1 {
		t.Fatalf("活跃证明投影基线应有效且 BaselineRank=1，实际 valid=%v rank=%d", base.IsValid(), base.BaselineRank())
	}
	for _, badID := range []string{"", "bad node"} {
		if err := base.CheckEffectNodes(badID); !errors.Is(err, ErrAuthorizationDenied) || !errors.Is(err, ErrScopeEscalated) {
			t.Fatalf("非法节点 ID %q 期望 ErrAuthorizationDenied+ErrScopeEscalated，实际=%v", badID, err)
		}
	}
}

// TestAuthorizedBaseline_ConservationTheoremAndSingleSourceEval 验证 T-02：
// 门控基线守恒定理在 StrictAgent / StrictOperator / DirectOperator 下精确成立，且 policyeval 与 EvaluateBinding 单源一致。
func TestAuthorizedBaseline_ConservationTheoremAndSingleSourceEval(t *testing.T) {
	defer goleak.VerifyNone(t)
	pol := buildBaselineTestPolicy(t, security.RiskModerate)
	assertStrictSingleRelaxedBaselineConservation(t, pol)
	assertStrictBatchApprovedBaselineConservation(t, pol)
	assertDirectOperatorBaselineConservation(t, pol)
	assertFoldDecisionMatchesEvaluateBinding(t, pol)
}

func assertStrictSingleRelaxedBaselineConservation(t *testing.T, pol GuardrailPolicy) {
	t.Helper()
	ctx := context.Background()
	gStrict := newBaselineTestGate(t, PolicyProfileStrictAgent, pol)
	reqDev := mustBaselineMutateReq(t, "dev-1", nil, security.RiskModerate, algebraic.None[ApprovalSubmission]())
	if err := WithAuthorized[security.CapMutate](ctx, gStrict, reqDev, func(_ context.Context, auth Authorized[security.CapMutate]) error {
		base := auth.Baseline()
		if base.BaselineRank() != 1 {
			t.Fatalf("期望 BaselineRank=1，实际=%d", base.BaselineRank())
		}
		assertBaseEffectAllowed(t, base, nil, []string{"dev-1"}, []string{"dev-1", "dev-1"})
		for _, ids := range [][]string{{"dev-2"}, {"dev-1", "other-1"}, {"dev-1", "dev-2"}} {
			if err := base.CheckEffectNodes(ids...); !errors.Is(err, ErrScopeEscalated) {
				t.Fatalf("触及 %v 期望 ErrScopeEscalated，实际=%v", ids, err)
			}
		}
		if err := base.CheckEffectNodes("dev-1", "deny-1"); !errors.Is(err, ErrAuthorizationDenied) || !errors.Is(err, ErrScopeEscalated) {
			t.Fatalf("触及 deny-1 期望 ErrAuthorizationDenied+ErrScopeEscalated，实际=%v", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithAuthorized(strict single dev-1): %v", err)
	}
}

func assertBaseEffectAllowed(t *testing.T, base AuthorizedBaseline, sets ...[]string) {
	t.Helper()
	for _, ids := range sets {
		if err := base.CheckEffectNodes(ids...); err != nil {
			t.Fatalf("预期放行 %v，实际=%v", ids, err)
		}
	}
}

func assertStrictBatchApprovedBaselineConservation(t *testing.T, pol GuardrailPolicy) {
	t.Helper()
	ctx := context.Background()
	gStrictOp := newBaselineTestGate(t, PolicyProfileStrictOperator, pol)
	reqBatchOne := mustBaselineMutateReq(t, "", []string{"dev-1"}, security.RiskModerate, algebraic.None[ApprovalSubmission]())
	sub := issueApprovedSubmission(t, ctx, gStrictOp, reqBatchOne)
	reqBatchOneApproved := mustBaselineMutateReq(t, "", []string{"dev-1"}, security.RiskModerate, algebraic.Some(sub))
	if err := WithAuthorized[security.CapMutate](ctx, gStrictOp, reqBatchOneApproved, func(_ context.Context, auth Authorized[security.CapMutate]) error {
		base := auth.Baseline()
		if auth.Decision() != security.DecisionKindNeedApproval || base.BaselineRank() != 2 {
			t.Fatalf("获批批量绑定期望 Decision=NeedApproval & BaselineRank=2，实际 dec=%v rank=%d", auth.Decision(), base.BaselineRank())
		}
		if err := base.CheckEffectNodes("dev-1", "other-1", "prod-1"); err != nil {
			t.Fatalf("批量秩 2 <= 基线秩 2 应通过: %v", err)
		}
		if err := base.CheckEffectNodes("dev-1", "deny-1"); !errors.Is(err, ErrAuthorizationDenied) {
			t.Fatalf("批量审批仍须无条件拦截 Deny 节点，实际=%v", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithAuthorized(strict batch approved): %v", err)
	}
}

func assertDirectOperatorBaselineConservation(t *testing.T, pol GuardrailPolicy) {
	t.Helper()
	ctx := context.Background()
	gDirect := newBaselineTestGate(t, PolicyProfileDirectOperator, pol)
	reqDev := mustBaselineMutateReq(t, "dev-1", nil, security.RiskModerate, algebraic.None[ApprovalSubmission]())
	if err := WithAuthorized[security.CapMutate](ctx, gDirect, reqDev, func(_ context.Context, auth Authorized[security.CapMutate]) error {
		base := auth.Baseline()
		if err := base.CheckEffectNodes("dev-1", "prod-1", "other-1"); err != nil {
			t.Fatalf("DirectOperator 非 Deny 节点应放行: %v", err)
		}
		if err := base.CheckEffectNodes("dev-1", "deny-1"); !errors.Is(err, ErrAuthorizationDenied) || !errors.Is(err, ErrScopeEscalated) {
			t.Fatalf("DirectOperator 触及 Deny 节点必须阻断，实际=%v", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithAuthorized(direct): %v", err)
	}
}

func assertFoldDecisionMatchesEvaluateBinding(t *testing.T, pol GuardrailPolicy) {
	t.Helper()
	cases := []struct {
		name    string
		nodeID  string
		nodeIDs []string
	}{
		{"global", "", nil},
		{"single_relaxed", "dev-1", nil},
		{"batch_single_relaxed", "", []string{"dev-1"}},
		{"batch_with_deny", "dev-1", []string{"deny-1"}},
		{"batch_with_prod", "", []string{"dev-1", "prod-1"}},
	}
	for _, tc := range cases {
		b, err := security.NewOperationBinding(security.OperationBindingSpec{
			Capability: security.CapabilityMutate, Tool: "inventory", Action: "test", NodeID: tc.nodeID, NodeIDs: tc.nodeIDs,
		})
		if err != nil {
			t.Fatalf("NewOperationBinding(%s): %v", tc.name, err)
		}
		want := pol.NodeOverrides().EvaluateBinding(pol.ApprovalThreshold(), security.RiskModerate, b)
		got := policyeval.FoldDecision(
			policyeval.ProfileStrictAgent, pol.ApprovalThreshold(), pol.NodeOverrides(),
			b, security.RiskModerate, security.VerdictAllow, algebraic.None[security.GuardrailDecision](), false, false,
		)
		if got.Kind() != want.Kind() {
			t.Fatalf("%s: FoldDecision=%v 与 EvaluateBinding=%v 不一致", tc.name, got.Kind(), want.Kind())
		}
	}
}
