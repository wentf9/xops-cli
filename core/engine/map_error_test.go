package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestMapEngineError_GroupedWrapSentinelAlgebra(t *testing.T) {
	single := mapEngineError(ports.ErrNotFound)
	if !errors.Is(single, ErrNotFound) || !errors.Is(single, ports.ErrNotFound) {
		t.Fatalf("single 映射丢失 errors.Is 链: %v", single)
	}
	if got := single.Error(); got != ErrNotFound.Error() || domi18n.CanonicalError(single) != got {
		t.Fatalf("single 折叠异常: got=%q want=%q", got, ErrNotFound.Error())
	}

	multiSame := mapEngineError(errors.Join(ports.ErrNotFound, ucinv.ErrAssetNotFound))
	if !errors.Is(multiSame, ErrNotFound) || !errors.Is(multiSame, ports.ErrNotFound) || !errors.Is(multiSame, ucinv.ErrAssetNotFound) {
		t.Fatalf("multiSame 映射丢失 errors.Is 链: %v", multiSame)
	}
	if got := multiSame.Error(); got != ErrNotFound.Error() || domi18n.CanonicalError(multiSame) != got {
		t.Fatalf("multiSame 同义多源未无损归并: got=%q want=%q", got, ErrNotFound.Error())
	}

	wrapped := domi18n.Wrap(ports.ErrNotFound, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "host"))
	mappedWrapped := mapEngineError(wrapped)
	wantWrapped := ErrNotFound.Error() + ": host is invalid"
	if got := mappedWrapped.Error(); got != wantWrapped || domi18n.CanonicalError(mappedWrapped) != got {
		t.Fatalf("cross-Wrap 折叠异常: got=%q want=%q", got, wantWrapped)
	}

	multiTarget := mapEngineError(errors.Join(ports.ErrNotFound, gate.ErrAuthorizationDenied))
	if !errors.Is(multiTarget, ErrAuthorizationDenied) || !errors.Is(multiTarget, ErrNotFound) {
		t.Fatalf("multiTarget 丢失公开哨兵: %v", multiTarget)
	}
	wantMulti := ErrAuthorizationDenied.Error() + ": " + ErrNotFound.Error()
	if got := multiTarget.Error(); got != wantMulti || domi18n.CanonicalError(multiTarget) != got {
		t.Fatalf("multiTarget 顺序或折叠异常: got=%q want=%q", got, wantMulti)
	}

	if again := mapEngineError(mappedWrapped); again.Error() != mappedWrapped.Error() {
		t.Fatalf("mapEngineError 非幂等: first=%q second=%q", mappedWrapped.Error(), again.Error())
	}

	assertApprovalErrorMappings(t)
}

func assertApprovalErrorMappings(t *testing.T) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261128)
	auditSink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	etcRule, err := pathalg.NewProtectedRule("/etc/**", "etc")
	if err != nil {
		t.Fatalf("NewProtectedRule: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		ProtectedRules:    []pathalg.ProtectedRule{etcRule},
		ProtectedPathRisk: algebraic.Some(security.RiskModerate),
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol,
		AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapMutate](),
		Tool:       "file", Action: "write", NodeID: "web-1",
		Parameters: map[string]string{"path": "/tmp/a.txt"},
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}

	unavailErr := runApprovalMappingProbe(t, g, binding, ports.DeniedApprovalPort())
	assertMappedApprovalSentinels(t, "通道不可用", unavailErr, ErrApprovalRequired, ports.ErrApprovalChannelUnavailable)
	if ac, ok := ExtractApprovalContext(unavailErr); !ok || !ac.IsValid() || ac.Risk() != security.RiskModerate ||
		ac.Capability() != security.CapabilityMutate || ac.Reason() != "operation risk meets or exceeds approval threshold" {
		t.Fatalf("ExtractApprovalContext 失配: ok=%v ac=(risk=%v cap=%v reason=%q)", ok, ac.Risk(), ac.Capability(), ac.Reason())
	}
	if zeroAC, ok := ExtractApprovalContext(nil); ok || zeroAC.IsValid() || !zeroAC.IsZero() {
		t.Fatalf("ExtractApprovalContext(nil) 必须失败关闭: ok=%v", ok)
	}

	cancelApprover := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	cancelApprover.SetDecision(ports.ApprovalDecisionCanceled)
	cancelErr := runApprovalMappingProbe(t, g, binding, cancelApprover)
	assertMappedApprovalSentinels(t, "取消审批", cancelErr, ErrApprovalCanceled, ErrApprovalRejected)

	assertMappedApprovalSentinels(t, "超时审批", mapEngineError(gate.ErrApprovalExpired), ErrApprovalExpired, ErrApprovalRejected)
}

func runApprovalMappingProbe(t *testing.T, g *gate.Gate, binding security.OperationBinding, approver ports.ApprovalPort) error {
	t.Helper()
	req, err := gate.NewGateRequest[security.CapMutate](gate.GateRequestSpec[security.CapMutate]{
		Binding: binding, Risk: security.RiskModerate, ScopeSummary: "write /tmp/a.txt",
		Approver: approver,
	})
	if err != nil {
		t.Fatalf("NewGateRequest: %v", err)
	}
	return mapEngineError(gate.WithAuthorized[security.CapMutate](context.Background(), g, req, func(context.Context, gate.Authorized[security.CapMutate]) error {
		return nil
	}))
}

func assertMappedApprovalSentinels(t *testing.T, label string, err, wantA, wantB error) {
	t.Helper()
	if !errors.Is(err, wantA) || !errors.Is(err, wantB) {
		t.Fatalf("%s映射失配: %v", label, err)
	}
	if err.Error() != domi18n.CanonicalError(err) {
		t.Fatalf("%s CanonicalError 失配: err=%q canonical=%q", label, err.Error(), domi18n.CanonicalError(err))
	}
}
