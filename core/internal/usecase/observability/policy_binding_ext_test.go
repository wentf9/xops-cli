package observability_test

import (
	"context"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/observability"
)

func mustAdHocObsPlan(t *testing.T, slotLabel, rawHost string, port uint16) plan.SealedConnectionPlan {
	t.Helper()
	orig, err := option.ParseOriginalHost(rawHost)
	mustNoErr(t, err, "ParseOriginalHost")
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicyWithOriginalHost(option.OriginAdHoc, orig, port, unset, unset, unset, unset)
	mustNoErr(t, err, "ResolveEffectivePolicyWithOriginalHost")
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hop, err := plan.NewHopSpecFromAuth(0, slotLabel, u, auth, pol)
	mustNoErr(t, err, "NewHopSpecFromAuth")
	pl, err := plan.SealConnectionPlan(hop)
	mustNoErr(t, err, "SealConnectionPlan")
	return pl
}

func newObsPolicyGate(t *testing.T, profile gate.PolicyProfileKind, denyPattern string) (*gate.Gate, *sim.SimAuditCluster, *sim.SimClock, *sim.SeededRand) {
	t.Helper()
	var ovOpt algebraic.Option[security.NodeOverrides]
	if denyPattern != "" {
		r, err := security.NewNodeOverrideRuleWithFloor(denyPattern, security.RiskSafe, security.DecisionKindDeny)
		mustNoErr(t, err, "NewNodeOverrideRuleWithFloor")
		ov, err := security.NewNodeOverrides(r)
		mustNoErr(t, err, "NewNodeOverrides")
		ovOpt = algebraic.Some(ov)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackChallenge,
		NodeOverrides:     ovOpt,
	})
	mustNoErr(t, err, "NewGuardrailPolicy")
	clk := sim.NewSimClock(time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC))
	rng := sim.NewSeededRand(55)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	mustNoErr(t, err, "NewSinkFromEntropy")
	t.Cleanup(func() { _ = sink.Close() })
	g, err := gate.NewGate(gate.GateConfig{
		Profile:   profile,
		Policy:    pol,
		Clock:     clk,
		Entropy:   rng.Fork(),
		AuditSink: sink,
	})
	mustNoErr(t, err, "NewGate")
	return g, cluster, clk, rng
}

// TestObservability_PolicyBinding_AllFiveOpsAndLogCanonicalizer 验证方案一 observability 全 5 操作收口：
//  1. StreamLogs / StreamMetrics / ListDockerContainers / ExecuteGUI / OpenGUISession 对非 22/大写 AdHoc 目标均命中 prod.example.com=deny；
//  2. strict_agent 下 StreamLogs 文件日志经 makeLogFileCanonicalizer Round-2 规范化后完整保留 AdHoc NodeIDs。
func TestObservability_PolicyBinding_AllFiveOpsAndLogCanonicalizer(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	g, _, clk, rng := newObsPolicyGate(t, gate.PolicyProfileDirectOperator, "prod.example.com")
	rfsDeny := sim.NewSimRemoteFS(clk)
	p, err := pool.NewPool(ctx, pool.PoolConfig{Dialer: &obsDialer{rfs: rfsDeny}, Clock: clk, Entropy: rng.Fork()})
	mustNoErr(t, err, "NewPool")
	defer func() { _ = p.Close() }()
	svc, err := observability.NewService(observability.ServiceConfig{
		Gate: g, Pool: p, Clock: clk, Entropy: rng.Fork(), Forwarder: sim.NewSimForwarder(),
	})
	mustNoErr(t, err, "NewService")

	prodPlan := mustAdHocObsPlan(t, "adhoc-prod-2222", "PROD.EXAMPLE.COM", 2222)
	logPath, _ := pathalg.ParseRemotePath("/tmp/app.log")
	fileTarget, _ := observability.NewFileLogTarget(logPath)

	if _, err := svc.StreamLogs(ctx, observability.LogStreamRequest{Plan: prodPlan, NodeID: "adhoc-prod-2222", Target: fileTarget}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("StreamLogs AdHoc 必须命中 deny，实际=%v", err)
	}
	if _, err := svc.StreamMetrics(ctx, observability.MetricsStreamRequest{Plan: prodPlan, NodeID: "adhoc-prod-2222", MaxSamples: 1}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("StreamMetrics AdHoc 必须命中 deny，实际=%v", err)
	}
	if _, err := svc.ListDockerContainers(ctx, observability.ListDockerContainersRequest{Plan: prodPlan, NodeID: "adhoc-prod-2222"}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("ListDockerContainers AdHoc 必须命中 deny，实际=%v", err)
	}
	if _, err := svc.ExecuteGUI(ctx, observability.GUIExecRequest{
		Plan: prodPlan, NodeID: "adhoc-prod-2222", Spec: observability.GUIActionSpec{Action: observability.GUIActionScreenshot},
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("ExecuteGUI AdHoc 必须命中 deny，实际=%v", err)
	}
	if _, err := svc.OpenGUISession(ctx, observability.OpenGUISessionRequest{
		Plan: prodPlan, NodeID: "adhoc-prod-2222", Spec: observability.GUISessionSpec{Kind: observability.GUISessionVNC, DisplayNum: 1},
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("OpenGUISession AdHoc 必须命中 deny，实际=%v", err)
	}

	// strict_agent 下 StreamLogs 文件日志经 makeLogFileCanonicalizer 规范化后审计仍携带 dev.example.com NodeIDs。
	gStrict, strictCluster, sClk, sRng := newObsPolicyGate(t, gate.PolicyProfileStrictAgent, "")
	rfs := sim.NewSimRemoteFS(sClk)
	tmpDir, _ := pathalg.ParseRemotePath("/tmp")
	mustNoErr(t, rfs.MkdirAll(ctx, tmpDir, 0o755), "MkdirAll /tmp")
	realLog, _ := pathalg.ParseRemotePath("/tmp/real.log")
	mustNoErr(t, rfs.PutSymlink(logPath, realLog.String()), "PutSymlink")
	sDialer := &obsDialer{
		rfs: rfs,
		onCmd: func(_ context.Context, _ execution.CommandPlan, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
			_, _ = io.WriteString(stdout, "line1\n")
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), true)
		},
	}
	sPool, err := pool.NewPool(ctx, pool.PoolConfig{Dialer: sDialer, Clock: sClk, Entropy: sRng.Fork()})
	mustNoErr(t, err, "NewPool(strict)")
	defer func() { _ = sPool.Close() }()
	sSvc, err := observability.NewService(observability.ServiceConfig{
		Gate: gStrict, Pool: sPool, Clock: sClk, Entropy: sRng.Fork(),
	})
	mustNoErr(t, err, "NewService(strict)")

	devPlan := mustAdHocObsPlan(t, "adhoc-dev-2222", "DEV.EXAMPLE.COM", 2222)
	_, err = sSvc.StreamLogs(ctx, observability.LogStreamRequest{Plan: devPlan, NodeID: "adhoc-dev-2222", Target: fileTarget})
	mustNoErr(t, err, "strict StreamLogs(dev AdHoc)")

	foundCanon := false
	for _, entry := range strictCluster.Entries() {
		b := entry.Binding()
		if b.Tool() == "observability" && b.Action() == "stream_logs" && slices.Contains(b.NodeIDs(), "dev.example.com") {
			foundCanon = true
			break
		}
	}
	if !foundCanon {
		t.Fatalf("makeLogFileCanonicalizer Round-2 规范化后的审计绑定必须保留 NodeIDs(dev.example.com)")
	}
}
