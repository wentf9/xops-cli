package assembly

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/ports"
)

func buildNativeMuxPolicyGate(t *testing.T, denyPattern string) (*gate.Gate, *sim.SimAuditCluster) {
	t.Helper()
	rule, err := security.NewNodeOverrideRuleWithFloor(denyPattern, security.RiskSafe, security.DecisionKindDeny)
	if err != nil {
		t.Fatalf("NewNodeOverrideRuleWithFloor: %v", err)
	}
	ov, err := security.NewNodeOverrides(rule)
	if err != nil {
		t.Fatalf("NewNodeOverrides: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackDeny,
		NodeOverrides:     algebraic.Some(ov),
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	clk := sim.NewSimClock(time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC))
	rng := sim.NewSeededRand(42)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	g, err := gate.NewGate(gate.GateConfig{
		Profile:   gate.PolicyProfileDirectOperator,
		Policy:    pol,
		Clock:     clk,
		Entropy:   rng.Fork(),
		AuditSink: sink,
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	return g, cluster
}

func makeAdHocTargetBindingForMuxTest(t *testing.T, slotID, rawHost string, port uint16) (plan.SealedConnectionPlan, plan.TargetPolicyBinding) {
	t.Helper()
	orig, err := option.ParseOriginalHost(rawHost)
	if err != nil {
		t.Fatalf("ParseOriginalHost: %v", err)
	}
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicyWithOriginalHost(option.OriginAdHoc, orig, port, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicyWithOriginalHost: %v", err)
	}
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hop, err := plan.NewHopSpecFromAuth(0, slotID, user, auth, pol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	cp, err := plan.SealConnectionPlan(hop)
	if err != nil {
		t.Fatalf("SealConnectionPlan: %v", err)
	}
	tb, err := plan.DeriveTargetPolicyBinding(slotID, cp)
	if err != nil {
		t.Fatalf("DeriveTargetPolicyBinding: %v", err)
	}
	return cp, tb
}

// TestNativeMuxAuthHub_TargetBindingEnforcesAdHocNodeOverrides 验证方案一原生 OpenSSH Mux 策略主体收口：
//  1. 携带非 22 端口/大写域名 AdHoc TargetBinding（槽位 adhoc-slot-2222，主机 PROD.EXAMPLE.COM）时，
//     WithAuthorizedSession 与 WithAuthorizedStdioFwd 均透传 TargetBinding.GateNodeIDs() 并被 prod.example.com=deny 拦截；
//  2. Some(zero TargetPolicyBinding) 或 NodeID 与 TargetBinding.SlotID() 错配严格 fail-closed 拒载；
//  3. 未命中拒绝规则的 AdHoc 目标顺利通过且审计记录携带完整 NodeIDs。
func TestNativeMuxAuthHub_TargetBindingEnforcesAdHocNodeOverrides(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	g, cluster := buildNativeMuxPolicyGate(t, "prod.example.com")
	hub := NewNativeMuxAuthHub(true)
	hub.BindGate(g)
	defer hub.Clear()

	denyPlan, denyTB := makeAdHocTargetBindingForMuxTest(t, "adhoc-slot-2222", "PROD.EXAMPLE.COM", 2222)
	denyHop, _ := denyPlan.Target()

	noopSess := func(context.Context) (execution.ExecutionOutcome, error) {
		out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), true)
		return out, nil
	}
	noopStdio := func(context.Context) error { return nil }

	// 1. AdHoc 非 22 端口/大写域名命中 prod.example.com=deny -> 必须拦截。
	if err := hub.WithAuthorizedSession(ctx, mux.NativeSessionRequest{
		NodeID:        denyTB.SlotID(),
		TargetBinding: algebraic.Some(denyTB),
		Endpoint:      algebraic.Some(denyHop.Endpoint()),
		PlanDigest:    algebraic.Some(denyPlan.PlanDigest()),
		Command:       "id",
	}, noopSess); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("NativeSessionRequest AdHoc 命中 deny 期望 ErrAuthorizationDenied，实际=%v", err)
	}

	if err := hub.WithAuthorizedStdioFwd(ctx, mux.NativeStdioFwdRequest{
		NodeID:        denyTB.SlotID(),
		TargetBinding: algebraic.Some(denyTB),
		Endpoint:      algebraic.Some(denyHop.Endpoint()),
		PlanDigest:    algebraic.Some(denyPlan.PlanDigest()),
		Host:          "10.0.0.9",
		Port:          8080,
	}, noopStdio); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("NativeStdioFwdRequest AdHoc 命中 deny 期望 ErrAuthorizationDenied，实际=%v", err)
	}

	// 2. 无效 TargetBinding 或 NodeID 错配 -> fail-closed 拒绝。
	var zeroTB plan.TargetPolicyBinding
	if err := hub.WithAuthorizedSession(ctx, mux.NativeSessionRequest{
		NodeID:        "adhoc-slot-2222",
		TargetBinding: algebraic.Some(zeroTB),
		Command:       "id",
	}, noopSess); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("Some(zero TargetPolicyBinding) 期望 ErrPermissionDenied，实际=%v", err)
	}
	if err := hub.WithAuthorizedStdioFwd(ctx, mux.NativeStdioFwdRequest{
		NodeID:        "forged-slot",
		TargetBinding: algebraic.Some(denyTB),
		Host:          "10.0.0.9",
		Port:          8080,
	}, noopStdio); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("NodeID 与 TargetBinding 错配期望 ErrPermissionDenied，实际=%v", err)
	}

	// 3. 非受限 AdHoc 目标放行且审计记录包含完整 NodeIDs。
	okPlan, okTB := makeAdHocTargetBindingForMuxTest(t, "adhoc-dev-2222", "DEV.EXAMPLE.COM", 2222)
	okHop, _ := okPlan.Target()
	if err := hub.WithAuthorizedSession(ctx, mux.NativeSessionRequest{
		NodeID:        okTB.SlotID(),
		TargetBinding: algebraic.Some(okTB),
		Endpoint:      algebraic.Some(okHop.Endpoint()),
		PlanDigest:    algebraic.Some(okPlan.PlanDigest()),
		Command:       "echo ok",
	}, noopSess); err != nil {
		t.Fatalf("放行 AdHoc NativeSessionRequest 意外失败: %v", err)
	}
	foundAudit := false
	for _, entry := range cluster.Entries() {
		b := entry.Binding()
		if b.Tool() == "mux_native" && b.NodeID() == "adhoc-dev-2222" && slices.Contains(b.NodeIDs(), "dev.example.com") {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("审计日志中未找到携带完整 NodeIDs(dev.example.com) 的 mux_native 绑定记录")
	}
}
