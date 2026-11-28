package engine_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestEngine_M2Fix_VaultUnlockModeAndBindOptionsFromPolicy(t *testing.T) {
	defer goleak.VerifyNone(t)
	if m, err := engine.ParseVaultUnlockMode("key_file"); err != nil || m != engine.VaultUnlockModeKeyFile {
		t.Fatalf("ParseVaultUnlockMode(key_file) = (%v, %v)", m, err)
	}
	if _, err := engine.ParseVaultUnlockMode("bad"); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("ParseVaultUnlockMode(bad) 期望 ErrInvalidRequest，实际=%v", err)
	}

	var zeroPol option.EffectivePolicy
	if _, err := engine.ForwardBindOptionsFromPolicy(zeroPol); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("ForwardBindOptionsFromPolicy(zero) 期望 ErrInvalidRequest，实际=%v", err)
	}
	ep, err := netaddr.ParseEndpoint("10.30.0.1:22")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	mask, err := option.NewStreamLocalBindMask(0o117)
	if err != nil {
		t.Fatalf("NewStreamLocalBindMask: %v", err)
	}
	layer := option.UnsetOptionLayer().
		WithGatewayPorts(option.GatewayPortsClientSpecified).
		WithStreamLocalBindUnlink(true).
		WithStreamLocalBindMask(mask)
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, layer, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	bindOpts, err := engine.ForwardBindOptionsFromPolicy(pol)
	if err != nil || !bindOpts.IsValid() || bindOpts.GatewayPorts() != option.GatewayPortsClientSpecified ||
		!bindOpts.StreamLocalBindUnlink().OrElse(false) {
		t.Fatalf("ForwardBindOptionsFromPolicy 结果异常: opts=%+v err=%v", bindOpts, err)
	}
}

func TestEngine_M2Fix_KeyFileControlExplicitStoreAndBatchOverride(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clk, rng, _, auditSink, scopedFS, invStore, dialer := mustM1T4SimBase(t, 20261209)
	kfVault := sim.NewUninitializedSimVault(rng.Fork())
	kfVault.SetUnlockMode(ports.VaultUnlockModeKeyFile)
	kfVault.SetNonInteractive(true)
	router, err := sim.NewSimVaultControlRouter(map[string]ports.VaultControlPort{"ci": kfVault})
	if err != nil {
		t.Fatalf("NewSimVaultControlRouter: %v", err)
	}
	eng, err := engine.New(engine.Config{
		Profile: engine.PolicyProfileDirectOperator, Guardrail: engine.DefaultGuardrailConfig(),
		Clock: clk, Entropy: rng.Fork(), AuditSink: auditSink, ScopedFS: scopedFS,
		InventoryStore: invStore, Dialer: dialer, Vault: kfVault, VaultControl: nil,
		VaultControlRouter: router, RequireExplicitVaultStore: true, KnownStores: []string{"ci"},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer func() { _ = eng.Close(ctx) }()

	if _, err := eng.VaultStatus(ctx, engine.VaultOpRequest{}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("RequireExplicitVaultStore=true 且未指定 Store 期望 ErrInvalidRequest，实际=%v", err)
	}
	if err := eng.VaultInitWithKeyFile(ctx, engine.VaultOpRequest{Store: "ci"}); err != nil {
		t.Fatalf("VaultInitWithKeyFile: %v", err)
	}
	if err := eng.VaultLock(ctx, engine.VaultOpRequest{Store: "ci"}); err != nil {
		t.Fatalf("VaultLock: %v", err)
	}
	if err := eng.VaultUnlockWithKeyFile(ctx, engine.VaultOpRequest{Store: "ci"}); err != nil {
		t.Fatalf("VaultUnlockWithKeyFile: %v", err)
	}

	var badProf execution.LaunchProfile
	cmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "echo ok",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan: %v", err)
	}
	if _, err := eng.BatchExec(ctx, engine.BatchExecRequest{
		Command:           cmd,
		ExecutionOverride: algebraic.Some(badProf),
	}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("BatchExec 无效 ExecutionOverride 期望 ErrInvalidRequest，实际=%v", err)
	}
}
