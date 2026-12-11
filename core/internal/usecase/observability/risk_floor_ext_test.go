package observability_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/observability"
	"github.com/wentf9/xops-cli/core/ports"
)

func newObsRiskFloorRig(t *testing.T, thresh security.RiskLevel) *obsRig {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(202612055)
	bus, err := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 32})
	mustNoErr(t, err, "NewSystemBus")
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng)
	mustNoErr(t, err, "NewSinkFromEntropy")
	rfs := sim.NewSimRemoteFS(clk)
	dialer := &obsDialer{rfs: rfs}
	p, err := pool.NewPool(context.Background(), pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng, Bus: bus})
	mustNoErr(t, err, "NewPool")
	rules := make([]pathalg.ProtectedRule, 0)
	for _, pat := range gate.StrictDefaultProtectedPatterns() {
		r, rErr := pathalg.ParseProtectedRule(pat)
		mustNoErr(t, rErr, "ParseProtectedRule")
		rules = append(rules, r)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: thresh, ProtectedRules: rules,
	})
	mustNoErr(t, err, "NewGuardrailPolicy")
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng, SystemBus: bus,
		OnHalt: func(info gate.HaltInfo) { p.GateHalted(info.Cause()) },
	})
	mustNoErr(t, err, "NewGate")
	scoped := sim.NewSimScopedRootFS(clk)
	fwd := sim.NewSimForwarder()
	var zeroProbe ports.ShellProbeResult
	probe := sim.NewSimShellProbe(zeroProbe)
	svc, err := observability.NewService(observability.ServiceConfig{
		Gate: g, Pool: p, Clock: clk, Entropy: rng, ScopedFS: scoped, Forwarder: fwd, ShellProbe: probe, SystemBus: bus,
	})
	mustNoErr(t, err, "NewService")
	return &obsRig{
		clock: clk, rng: rng, bus: bus, auditClust: cluster, auditSink: sink,
		rfs: rfs, dialer: dialer, scopedFS: scoped, forwarder: fwd, probe: probe,
		pool: p, gate: g, svc: svc, plan: mustAdHocObsPlan(t, "node-obs-floor", "198.51.100.77", 22),
	}
}

func assertObsApprovalPromptRisk(t *testing.T, err error, approver *sim.SimApprovalPort, wantRisk security.RiskLevel, label string) {
	t.Helper()
	if !errors.Is(err, gate.ErrApprovalRejected) {
		t.Fatalf("%s 期望 gate.ErrApprovalRejected，实际=%v", label, err)
	}
	req := approver.LastRequest()
	if !req.IsValid() {
		t.Fatalf("%s 期望审批通道收到有效 ApprovalPromptRequest", label)
	}
	if req.Envelope().Risk() != wantRisk {
		t.Fatalf("%s 期望有效风险 %s，实际=%s", label, wantRisk, req.Envelope().Risk())
	}
}

func TestGUIAndGUISession_MonotonicRiskFloorBlocksSafeDowngrade(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	modRig := newObsRiskFloorRig(t, security.RiskModerate)
	defer modRig.close()
	denyAppr := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)

	_, err := modRig.svc.ExecuteGUI(ctx, observability.GUIExecRequest{
		Plan: modRig.plan,
		Spec: observability.GUIActionSpec{Action: observability.GUIActionClick, X: 10, Y: 20},
		Risk: algebraic.Some(security.RiskSafe),
	})
	if !errors.Is(err, gate.ErrApprovalRequired) || !errors.Is(err, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("ExecuteGUI(click)+RiskSafe 无通道必须失败关闭，实际=%v", err)
	}
	_, err = modRig.svc.ExecuteGUI(ctx, observability.GUIExecRequest{
		Plan:     modRig.plan,
		Spec:     observability.GUIActionSpec{Action: observability.GUIActionClick, X: 10, Y: 20},
		Risk:     algebraic.Some(security.RiskSafe),
		Approver: denyAppr,
	})
	assertObsApprovalPromptRisk(t, err, denyAppr, security.RiskModerate, "ExecuteGUI(click)+RiskSafe")

	_, err = modRig.svc.OpenGUISession(ctx, observability.OpenGUISessionRequest{
		Plan:     modRig.plan,
		Spec:     observability.GUISessionSpec{Kind: observability.GUISessionVNC, DisplayNum: 1},
		Risk:     algebraic.Some(security.RiskSafe),
		Approver: denyAppr,
	})
	assertObsApprovalPromptRisk(t, err, denyAppr, security.RiskModerate, "OpenGUISession(loopback)+RiskSafe")

	highRig := newObsRiskFloorRig(t, security.RiskDangerous)
	defer highRig.close()

	_, err = highRig.svc.ExecuteGUI(ctx, observability.GUIExecRequest{
		Plan:     highRig.plan,
		Spec:     observability.GUIActionSpec{Action: observability.GUIActionType, Text: "whoami"},
		Risk:     algebraic.Some(security.RiskSafe),
		Approver: denyAppr,
	})
	assertObsApprovalPromptRisk(t, err, denyAppr, security.RiskDangerous, "ExecuteGUI(type)+RiskSafe")

	_, err = highRig.svc.OpenGUISession(ctx, observability.OpenGUISessionRequest{
		Plan: highRig.plan,
		Spec: observability.GUISessionSpec{
			Kind: observability.GUISessionVNC, DisplayNum: 1,
			LocalBindHost: "0.0.0.0", AllowNonLoopbackBind: true,
		},
		Risk:     algebraic.Some(security.RiskSafe),
		Approver: denyAppr,
	})
	assertObsApprovalPromptRisk(t, err, denyAppr, security.RiskDangerous, "OpenGUISession(non-loopback)+RiskSafe")

	_, err = highRig.svc.ExecuteGUI(ctx, observability.GUIExecRequest{
		Plan:     highRig.plan,
		Spec:     observability.GUIActionSpec{Action: observability.GUIActionClick, X: 10, Y: 20},
		Risk:     algebraic.Some(security.RiskDangerous),
		Approver: denyAppr,
	})
	assertObsApprovalPromptRisk(t, err, denyAppr, security.RiskDangerous, "ExecuteGUI(click)+RiskDangerous")
}
