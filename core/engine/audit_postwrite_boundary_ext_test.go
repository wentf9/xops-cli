package engine_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestEngine_AuditPostWriteDynamicHaltBoundary 验证 engine.go:runOpStream 对 ports.ErrAuditPostWrite 的精确动态包装：
//  1. StrictAgent 模式下终态审计失败触发不可逆熔断，同时匹配 engine.ErrAuditPostWrite 与 engine.ErrEngineHalted；
//  2. DirectOperator 模式下终态审计失败不触发熔断，仅匹配 engine.ErrAuditPostWrite 而绝不误报 engine.ErrEngineHalted。
func TestEngine_AuditPostWriteDynamicHaltBoundary(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertAuditPostWriteByProfile(t, ctx, engine.PolicyProfileStrictAgent, true)
	assertAuditPostWriteByProfile(t, ctx, engine.PolicyProfileDirectOperator, false)
}

func assertAuditPostWriteByProfile(t *testing.T, ctx context.Context, profile engine.PolicyProfile, wantHalted bool) {
	t.Helper()
	rig := newLoopbackRigBase(t, false)
	emptyGraph, err := inventory.NewGraph(inventory.GraphSpec{})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	st, err := sim.NewSimInventoryStore(emptyGraph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	eng, err := engine.New(engine.Config{
		Profile: profile,
		Guardrail: engine.GuardrailConfig{
			ApprovalThreshold: security.RiskModerate,
			NoElicitFallback:  engine.NoElicitFallbackDeny,
		},
		Clock:          rig.clk,
		Entropy:        rig.rng.Fork(),
		AuditSink:      rig.auditSink,
		InventoryStore: st,
		ScopedFS:       rig.rootFS,
		OperatorReadFS: rig.readFS,
		Env:            rig.env,
		HomeDir:        algebraic.Some(rig.homeDir),
		KnownHostsDir:  algebraic.Some(rig.sshDir),
	})
	if err != nil {
		t.Fatalf("engine.New(%v): %v", profile, err)
	}
	defer func() { _ = eng.Close(context.Background()) }()

	rig.auditSink.failFinalized.Store(true)
	_, _, runErr := eng.ListNodes(ctx, engine.InventoryQueryRequest{Risk: algebraic.Some(security.RiskSafe)})
	if !errors.Is(runErr, engine.ErrAuditPostWrite) || !errors.Is(runErr, ports.ErrAuditPostWrite) {
		t.Fatalf("profile=%v 期望匹配 ErrAuditPostWrite，实际=%v", profile, runErr)
	}
	if eng.IsHalted() != wantHalted {
		t.Fatalf("profile=%v eng.IsHalted()=%v，期望 %v", profile, eng.IsHalted(), wantHalted)
	}
	if errors.Is(runErr, engine.ErrEngineHalted) != wantHalted {
		t.Fatalf("profile=%v errors.Is(ErrEngineHalted)=%v，期望 %v (err=%v)", profile, errors.Is(runErr, engine.ErrEngineHalted), wantHalted, runErr)
	}
}
