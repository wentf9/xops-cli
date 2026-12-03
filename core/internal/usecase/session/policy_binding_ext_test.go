package session_test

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
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustAdHocSessionPlan(t *testing.T, slotLabel, rawHost string, port uint16, withMux bool) plan.SealedConnectionPlan {
	t.Helper()
	orig, err := option.ParseOriginalHost(rawHost)
	if err != nil {
		t.Fatalf("ParseOriginalHost: %v", err)
	}
	cliLayer := option.UnsetOptionLayer()
	if withMux {
		cp, cErr := option.ParseControlPath("/tmp/xops-test-mux.sock")
		if cErr != nil {
			t.Fatalf("ParseControlPath: %v", cErr)
		}
		cliLayer = cliLayer.WithControlPolicy(option.UnsetControlPolicy().WithMaster(option.ControlMasterYes).WithPath(cp))
	}
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicyWithOriginalHost(option.OriginAdHoc, orig, port, cliLayer, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicyWithOriginalHost: %v", err)
	}
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hop, err := plan.NewHopSpecFromAuth(0, slotLabel, u, auth, pol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	pl, err := plan.SealConnectionPlan(hop)
	if err != nil {
		t.Fatalf("SealConnectionPlan: %v", err)
	}
	return pl
}

// TestSession_PolicyBinding_AdHocDenyAndMuxServeTargetBinding 验证方案一 session 单目标与 Mux 收口：
//  1. Exec、ProbeShell、StartForward、StartControlMaster 对非 22 端口/大写域名 AdHoc 均经 plan.BindPlanTarget 注入策略主体并命中 deny；
//  2. sessrt.BuildMuxServeOptions 自动派生并透传 TargetBinding（含完整 AdHoc PolicySubjects）。
func TestSession_PolicyBinding_AdHocDenyAndMuxServeTargetBinding(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rule, err := security.NewNodeOverrideRuleWithFloor("prod.example.com", security.RiskSafe, security.DecisionKindDeny)
	if err != nil {
		t.Fatalf("NewNodeOverrideRuleWithFloor: %v", err)
	}
	ov, _ := security.NewNodeOverrides(rule)
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackDeny,
		NodeOverrides:     algebraic.Some(ov),
	})
	clk := sim.NewSimClock(time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC))
	rng := sim.NewSeededRand(77)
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
	dialer := &spyDialer{}
	p, err := pool.NewPool(ctx, pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng.Fork()})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer func() { _ = p.Close() }()

	var zeroProbe ports.ShellProbeResult
	svc, err := ucsess.NewService(ucsess.ServiceConfig{
		Gate:       g,
		Pool:       p,
		Clock:      clk,
		ShellProbe: sim.NewSimShellProbe(zeroProbe),
		Forwarder:  sim.NewSimForwarder(),
		MuxSocket:  sim.NewSimMuxSocket(nil),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	adHocPlan := mustAdHocSessionPlan(t, "adhoc-slot-2222", "PROD.EXAMPLE.COM", 2222, true)
	cmdPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: execution.DefaultServerLaunchProfile(),
		Command: "echo hi",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan: %v", err)
	}

	// 1. Exec 命中 deny 且 0 拨号。
	if _, err := svc.Exec(ctx, ucsess.ExecRequest{
		Plan: adHocPlan, NodeID: "adhoc-slot-2222", Command: cmdPlan,
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("session.Exec AdHoc 必须命中 deny，实际=%v", err)
	}

	// 2. ProbeShell 命中 deny。
	if _, err := svc.ProbeShell(ctx, ucsess.ProbeShellRequest{
		Plan: adHocPlan, NodeID: "adhoc-slot-2222",
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("session.ProbeShell AdHoc 必须命中 deny，实际=%v", err)
	}

	// 3. StartForward 命中 deny。
	fwdSpec, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:0", "10.0.0.5:80")
	if _, err := svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: adHocPlan, NodeID: "adhoc-slot-2222", Spec: fwdSpec,
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("session.StartForward AdHoc 必须命中 deny，实际=%v", err)
	}

	// 4. StartControlMaster 命中 deny。
	if _, err := svc.StartControlMaster(ctx, ucsess.ControlMasterRequest{
		Plan: adHocPlan, NodeID: "adhoc-slot-2222",
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("session.StartControlMaster AdHoc 必须命中 deny，实际=%v", err)
	}
	if dialer.dialCount.Load() != 0 {
		t.Fatalf("全部命中 deny 后必须 0 拨号，实际=%d", dialer.dialCount.Load())
	}

	// 5. BuildMuxServeOptions 自动构造并透传包含 prod.example.com 的 TargetBinding。
	hop, _ := adHocPlan.Target()
	opts, _, err := sessrt.BuildMuxServeOptions(sessrt.MuxServeOptionsInput{
		Plan:       adHocPlan,
		TargetHop:  hop,
		NodeID:     "adhoc-slot-2222",
		EffPersist: hop.Transport().ControlPolicy().EffectivePersist(),
	})
	if err != nil {
		t.Fatalf("BuildMuxServeOptions: %v", err)
	}
	tb, ok := opts.TargetBinding().Get()
	if !ok || !tb.IsValid() || tb.SlotID() != "adhoc-slot-2222" || !slices.Contains(tb.PolicySubjects(), "prod.example.com") {
		t.Fatalf("MuxServeOptions.TargetBinding 未携带完整 AdHoc PolicySubjects: ok=%v tb=%+v", ok, tb)
	}
}
