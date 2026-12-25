package toolutil_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestSynthesizeTargetNodeID_PersistedOriginsPreserveRealNodeID(t *testing.T) {
	ep, err := netaddr.ParseEndpoint("10.88.0.1:2222")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	user, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "10.88.0.1:2222", user, auth, pol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	connPlan, err := plan.NewSealedConnectionPlan(algebraic.NewNonEmpty(hop))
	if err != nil {
		t.Fatalf("NewSealedConnectionPlan: %v", err)
	}

	gotManaged, err := toolutil.SynthesizeTargetNodeID("prod-managed-2222", option.OriginManaged, connPlan)
	if err != nil || gotManaged.String() != "prod-managed-2222" {
		t.Fatalf("OriginManaged(port 2222) 应保留真实 NodeID: got=%q err=%v", gotManaged, err)
	}
	gotAdHoc, err := toolutil.SynthesizeTargetNodeID("10.88.0.1:2222", option.OriginAdHoc, connPlan)
	if err != nil || gotAdHoc.String() != "adhoc-10.88.0.1-2222" {
		t.Fatalf("OriginAdHoc(port 2222) 应合成规范 adhoc 标识: got=%q err=%v", gotAdHoc, err)
	}
}

func TestBuildTunnelTTLExpireGateRequest_NeverFallsBackToHostApprover(t *testing.T) {
	ep, err := netaddr.ParseEndpoint("10.88.0.2:22")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	user, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "prod-tunnel-01", user, auth, pol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	connPlan, err := plan.NewSealedConnectionPlan(algebraic.NewNonEmpty(hop))
	if err != nil {
		t.Fatalf("NewSealedConnectionPlan: %v", err)
	}
	targetBinding, err := plan.DeriveTargetPolicyBinding("prod-tunnel-01", connPlan)
	if err != nil {
		t.Fatalf("DeriveTargetPolicyBinding: %v", err)
	}
	req, err := toolutil.BuildTunnelTTLExpireGateRequest("forward", "tok-ttl-01", targetBinding, 60)
	if err != nil {
		t.Fatalf("BuildTunnelTTLExpireGateRequest: %v", err)
	}

	rng := sim.NewSeededRand(2026)
	clk := sim.NewSimClock(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	sink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng)
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	hostTTY := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	hostTTY.SetDecision(ports.ApprovalDecisionApproved)

	guardPol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskSafe,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile:   gate.PolicyProfileStrictAgent,
		Policy:    guardPol,
		AuditSink: sink,
		Approver:  hostTTY,
		Clock:     clk,
		Entropy:   rng,
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	ran := false
	err = gate.WithAuthorized(context.Background(), g, req, func(context.Context, gate.Authorized[security.CapTunnel]) error {
		ran = true
		return nil
	})
	if ran {
		t.Fatal("TTL 回收门控请求在需审批策略下绝不得放行")
	}
	if !errors.Is(err, gate.ErrApprovalRequired) || !errors.Is(err, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("期望 ErrApprovalRequired + ErrApprovalChannelUnavailable，实际=%v", err)
	}
	if hostTTY.PromptCount() != 0 {
		t.Fatalf("MCP 后台 TTL 回收请求绝不得回落宿主 TTY Approver: promptCount=%d", hostTTY.PromptCount())
	}
}

func TestEnforceMCPForwardPolicy_RejectsUnicodeLocalhostLookalike(t *testing.T) {
	spec, err := ports.NewForwardSpec(ports.ForwardLocal, "localho\u017ft:8080", "10.0.0.1:80")
	if err != nil {
		t.Fatalf("NewForwardSpec: %v", err)
	}
	noneDir := algebraic.None[pathalg.LocalDir]()
	if _, err := toolutil.EnforceMCPForwardPolicy(spec, false, noneDir, noneDir); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("EnforceMCPForwardPolicy(localho\\u017ft:8080) = %v, want ErrAuthorizationDenied", err)
	}
}
