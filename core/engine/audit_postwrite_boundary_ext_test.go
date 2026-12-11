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
		Security: engine.SecurityConfig{
			Profile: profile,
			Guardrail: engine.GuardrailConfig{
				ApprovalThreshold: security.RiskModerate,
			},
			AuditSink: rig.auditSink,
		},
		Runtime: engine.RuntimeConfig{
			Clock:          rig.clk,
			Entropy:        rig.rng.Fork(),
			ScopedFS:       rig.rootFS,
			OperatorReadFS: rig.readFS,
			Env:            rig.env,
		},
		Storage: engine.StorageConfig{
			InventoryStore: st,
		},
		Network: engine.NetworkConfig{
			HomeDir:       algebraic.Some(rig.homeDir),
			KnownHostsDir: algebraic.Some(rig.sshDir),
		},
	})
	if err != nil {
		t.Fatalf("engine.New(%v): %v", profile, err)
	}
	defer func() { _ = eng.Close(context.Background()) }()

	rig.auditSink.failFinalized.Store(true)
	_, _, runErr := eng.Inventory().ListNodes(ctx, engine.InventoryQueryRequest{Risk: algebraic.Some(security.RiskSafe)})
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
