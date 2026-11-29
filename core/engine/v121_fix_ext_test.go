package engine_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestEngine_V121_MixedMultiStoreVaultAndInventoryDoctorE2E 端到端回归验证：
//  1. Engine.New 装配混合多库（VaultControlRouter 仅控 main_vault，KnownStores 含 main_vault 与 legacy_helper）时，
//     Engine.VaultDoctor 与 Engine.InventoryDoctor 均返回 Healthy=true 且 0 error findings；
//  2. 若资产图引用未在 KnownStores 也未在 VaultControlRouter 登记的 ghost_store，
//     Engine.VaultDoctor 与 Engine.InventoryDoctor 均确定性返回 Healthy=false 与 unknown_secret_store Error；
//  3. 非法 KnownStores 在 engine.New 阶段即严格失败关闭拒绝装配。
func TestEngine_V121_MixedMultiStoreVaultAndInventoryDoctorE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertMixedMultiStoreEngineDoctorsHealthy(t, ctx)
	assertMixedMultiStoreEngineDoctorsRejectGhostStore(t, ctx)
	assertEngineRejectsInvalidKnownStores(t)
}

func assertMixedMultiStoreEngineDoctorsHealthy(t *testing.T, ctx context.Context) {
	t.Helper()
	clk, rng, auditClust, auditSink, scopedFS, invStore, dialer := mustM1T4SimBase(t, 20261221)
	vault := sim.NewSimVault(rng.Fork())

	stMain, err := ports.NewVaultStatus(ports.VaultStatusSpec{
		State:       ports.VaultStateUnlocked,
		KnownStores: []string{"main_vault"},
	})
	if err != nil {
		t.Fatalf("NewVaultStatus(main_vault): %v", err)
	}
	router := &dynamicVaultRouter{
		stores: []string{"main_vault"},
		ctrls:  map[string]ports.VaultControlPort{"main_vault": &failingVaultControl{status: stMain}},
	}

	eng, err := engine.New(engine.Config{
		Profile: engine.PolicyProfileDirectOperator, Guardrail: engine.DefaultGuardrailConfig(),
		Clock: clk, Entropy: rng.Fork(), AuditSink: auditSink, Reconciler: auditClust,
		ScopedFS: scopedFS, HostTrust: sim.NewSimHostTrust(),
		Vault: vault, VaultControlRouter: router, InventoryStore: invStore,
		KnownStores: []string{"main_vault", "legacy_helper"}, Dialer: dialer,
	})
	if err != nil {
		t.Fatalf("engine.New(mixed): %v", err)
	}
	defer closeEngineChecked(t, eng)

	mustSeedStoreIdentity(t, ctx, eng, vault, "id-main", "main_vault")
	mustSeedStoreIdentity(t, ctx, eng, vault, "id-helper", "legacy_helper")

	vRep, err := eng.VaultDoctor(ctx, engine.VaultDoctorRequest{})
	if err != nil || !vRep.Healthy || countErrorFindings(vRep.Findings) != 0 {
		t.Fatalf("混合多库 VaultDoctor 期望 Healthy=true 且 0 error findings，实际 rep=%+v err=%v", vRep, err)
	}
	iRep, err := eng.InventoryDoctor(ctx, engine.InventoryDoctorRequest{CheckVaultSecrets: true})
	if err != nil || !iRep.Healthy || iRep.ErrorCount != 0 || countErrorFindings(iRep.Findings) != 0 {
		t.Fatalf("混合多库 InventoryDoctor 期望 Healthy=true 且 0 error findings，实际 rep=%+v err=%v", iRep, err)
	}
}

func assertMixedMultiStoreEngineDoctorsRejectGhostStore(t *testing.T, ctx context.Context) {
	t.Helper()
	clk, rng, auditClust, auditSink, scopedFS, _, dialer := mustM1T4SimBase(t, 20261222)
	vault := sim.NewSimVault(rng.Fork())

	rMain, _ := secret.NewRef("main_vault", "pw")
	rHelper, _ := secret.NewRef("legacy_helper", "totp")
	rGhost, _ := secret.NewRef("ghost_store", "pw")
	for _, ref := range []secret.Ref{rMain, rHelper, rGhost} {
		if err := secret.WithBytes([]byte("pw-val"), func(box *secret.SecretBox) error {
			return vault.PutAndVerify(ctx, ref, box)
		}); err != nil {
			t.Fatalf("PutAndVerify(%s): %v", ref, err)
		}
	}

	ep, _ := netaddr.ParseEndpoint("198.51.100.77:22")
	hid, _ := inventory.ParseHostID("h-ghost")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	identMain := mustBuildPasswordIdentity(t, "id-main", "main_vault", "pw")
	identHelper := mustBuildPasswordIdentity(t, "id-helper", "legacy_helper", "totp")
	identGhost := mustBuildPasswordIdentity(t, "id-ghost", "ghost_store", "pw")
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      []inventory.Host{host},
		Identities: []inventory.Identity{identMain, identHelper, identGhost},
	})
	if err != nil {
		t.Fatalf("NewGraph(ghost): %v", err)
	}
	invStore, err := sim.NewSimInventoryStore(g)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}

	stMain, _ := ports.NewVaultStatus(ports.VaultStatusSpec{State: ports.VaultStateUnlocked, KnownStores: []string{"main_vault"}})
	router := &dynamicVaultRouter{
		stores: []string{"main_vault"},
		ctrls:  map[string]ports.VaultControlPort{"main_vault": &failingVaultControl{status: stMain}},
	}
	eng, err := engine.New(engine.Config{
		Profile: engine.PolicyProfileDirectOperator, Guardrail: engine.DefaultGuardrailConfig(),
		Clock: clk, Entropy: rng.Fork(), AuditSink: auditSink, Reconciler: auditClust,
		ScopedFS: scopedFS, HostTrust: sim.NewSimHostTrust(),
		Vault: vault, VaultControlRouter: router, InventoryStore: invStore,
		KnownStores: []string{"main_vault", "legacy_helper"}, Dialer: dialer,
	})
	if err != nil {
		t.Fatalf("engine.New(ghost): %v", err)
	}
	defer closeEngineChecked(t, eng)

	vRep, err := eng.VaultDoctor(ctx, engine.VaultDoctorRequest{})
	if err != nil || vRep.Healthy {
		t.Fatalf("VaultDoctor 面对未登记 ghost_store 期望 Healthy=false: rep=%+v err=%v", vRep, err)
	}
	assertOnlyGhostUnknownStore(t, "VaultDoctor", vRep.Findings, rGhost.String())

	iRep, err := eng.InventoryDoctor(ctx, engine.InventoryDoctorRequest{CheckVaultSecrets: true})
	if err != nil || iRep.Healthy {
		t.Fatalf("InventoryDoctor 面对未登记 ghost_store 期望 Healthy=false: rep=%+v err=%v", iRep, err)
	}
	assertOnlyGhostUnknownStore(t, "InventoryDoctor", iRep.Findings, rGhost.String())
}

func assertEngineRejectsInvalidKnownStores(t *testing.T) {
	t.Helper()
	clk, rng, auditClust, auditSink, scopedFS, invStore, dialer := mustM1T4SimBase(t, 20261223)
	vault := sim.NewSimVault(rng.Fork())

	_, err := engine.New(engine.Config{
		Profile: engine.PolicyProfileDirectOperator, Guardrail: engine.DefaultGuardrailConfig(),
		Clock: clk, Entropy: rng.Fork(), AuditSink: auditSink, Reconciler: auditClust,
		ScopedFS: scopedFS, HostTrust: sim.NewSimHostTrust(),
		Vault: vault, InventoryStore: invStore,
		KnownStores: []string{"main_vault", "bad/store"}, Dialer: dialer,
	})
	if !errors.Is(err, engine.ErrInvalidConfig) {
		t.Fatalf("非法 KnownStores 装配 engine.New 期望 ErrInvalidConfig，实际=%v", err)
	}
}

func countErrorFindings(findings []engine.DoctorFinding) int {
	n := 0
	for _, f := range findings {
		if f.Severity == engine.DoctorSeverityError {
			n++
		}
	}
	return n
}

func assertOnlyGhostUnknownStore(t *testing.T, label string, findings []engine.DoctorFinding, wantSubject string) {
	t.Helper()
	var saw bool
	for _, f := range findings {
		if f.Code != "unknown_secret_store" {
			continue
		}
		if f.Severity != engine.DoctorSeverityError || f.Subject != wantSubject {
			t.Fatalf("%s unknown_secret_store 仅允许命中 %s，实际=%+v", label, wantSubject, f)
		}
		saw = true
	}
	if !saw {
		t.Fatalf("%s 未报告 %s 的 unknown_secret_store Error: findings=%+v", label, wantSubject, findings)
	}
}
