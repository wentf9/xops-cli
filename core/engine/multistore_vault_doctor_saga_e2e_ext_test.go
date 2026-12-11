package engine_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestEngine_MixedMultiStoreVaultAndInventoryDoctorE2E(t *testing.T) {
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
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  engine.DefaultGuardrailConfig(),
			AuditSink:  auditSink,
			Reconciler: auditClust,
		},
		Runtime: engine.RuntimeConfig{
			Clock:    clk,
			Entropy:  rng.Fork(),
			ScopedFS: scopedFS,
		},
		Vault: engine.VaultConfig{
			Vault:         vault,
			ControlRouter: router,
			KnownStores:   []string{"main_vault", "legacy_helper"},
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			HostTrust: sim.NewSimHostTrust(),
			Dialer:    dialer,
		},
	})
	if err != nil {
		t.Fatalf("engine.New(mixed): %v", err)
	}
	defer closeEngineChecked(t, eng)

	mustSeedStoreIdentity(t, ctx, eng, vault, "id-main", "main_vault")
	mustSeedStoreIdentity(t, ctx, eng, vault, "id-helper", "legacy_helper")

	vRep, err := eng.Vault().VaultDoctor(ctx, engine.VaultDoctorRequest{})
	if err != nil || !vRep.Healthy || countErrorFindings(vRep.Findings) != 0 {
		t.Fatalf("混合多库 VaultDoctor 期望 Healthy=true 且 0 error findings，实际 rep=%+v err=%v", vRep, err)
	}
	iRep, err := eng.Inventory().InventoryDoctor(ctx, engine.InventoryDoctorRequest{CheckVaultSecrets: true})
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
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  engine.DefaultGuardrailConfig(),
			AuditSink:  auditSink,
			Reconciler: auditClust,
		},
		Runtime: engine.RuntimeConfig{
			Clock:    clk,
			Entropy:  rng.Fork(),
			ScopedFS: scopedFS,
		},
		Vault: engine.VaultConfig{
			Vault:         vault,
			ControlRouter: router,
			KnownStores:   []string{"main_vault", "legacy_helper"},
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			HostTrust: sim.NewSimHostTrust(),
			Dialer:    dialer,
		},
	})
	if err != nil {
		t.Fatalf("engine.New(ghost): %v", err)
	}
	defer closeEngineChecked(t, eng)

	vRep, err := eng.Vault().VaultDoctor(ctx, engine.VaultDoctorRequest{})
	if err != nil || vRep.Healthy {
		t.Fatalf("VaultDoctor 面对未登记 ghost_store 期望 Healthy=false: rep=%+v err=%v", vRep, err)
	}
	assertOnlyGhostUnknownStore(t, "VaultDoctor", vRep.Findings, rGhost.String())

	iRep, err := eng.Inventory().InventoryDoctor(ctx, engine.InventoryDoctorRequest{CheckVaultSecrets: true})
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
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  engine.DefaultGuardrailConfig(),
			AuditSink:  auditSink,
			Reconciler: auditClust,
		},
		Runtime: engine.RuntimeConfig{
			Clock:    clk,
			Entropy:  rng.Fork(),
			ScopedFS: scopedFS,
		},
		Vault: engine.VaultConfig{
			Vault:       vault,
			KnownStores: []string{"main_vault", "bad/store"},
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			HostTrust: sim.NewSimHostTrust(),
			Dialer:    dialer,
		},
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

func TestEngine_ExplicitEmptyKnownStoresAndSagaE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertEngineExplicitEmptyKnownStoresFivePaths(t, ctx)
	assertEngineExecuteVaultSagaMixedAndRejectGhost(t, ctx)
}

func assertEngineExplicitEmptyKnownStoresFivePaths(t *testing.T, ctx context.Context) {
	t.Helper()
	clk, rng, auditClust, auditSink, scopedFS, _, dialer := mustM1T4SimBase(t, 20261224)
	vault := sim.NewSimVault(rng.Fork())
	rOld, _ := secret.NewRef("main_vault", "old-pw")
	mustPutEngineSecret(t, ctx, vault, rOld, "old-pw-val")

	ep, _ := netaddr.ParseEndpoint("198.51.100.78:22")
	hid, _ := inventory.ParseHostID("h-empty-auth")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	identOld := mustBuildPasswordIdentity(t, "id-old", "main_vault", "old-pw")
	gLegacy, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{identOld}, KnownStores: []string{"main_vault"},
	})
	if err != nil {
		t.Fatalf("NewGraph(legacy): %v", err)
	}
	invStore, err := sim.NewSimInventoryStore(gLegacy)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  engine.DefaultGuardrailConfig(),
			AuditSink:  auditSink,
			Reconciler: auditClust,
		},
		Runtime: engine.RuntimeConfig{
			Clock:    clk,
			Entropy:  rng.Fork(),
			ScopedFS: scopedFS,
		},
		Vault: engine.VaultConfig{
			Vault:       vault,
			KnownStores: []string{},
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			HostTrust: sim.NewSimHostTrust(),
			Dialer:    dialer,
		},
	})
	if err != nil {
		t.Fatalf("engine.New(empty_known): %v", err)
	}
	defer closeEngineChecked(t, eng)

	vRep, err := eng.Vault().VaultDoctor(ctx, engine.VaultDoctorRequest{SkipSecretProbe: true})
	if err != nil || vRep.Healthy {
		t.Fatalf("显式空 KnownStores 下 VaultDoctor 期望 Healthy=false: rep=%+v err=%v", vRep, err)
	}
	assertOnlyGhostUnknownStore(t, "VaultDoctor(empty)", vRep.Findings, rOld.String())

	iRep, err := eng.Inventory().InventoryDoctor(ctx, engine.InventoryDoctorRequest{CheckVaultSecrets: false})
	if err != nil || iRep.Healthy {
		t.Fatalf("显式空 KnownStores 下 InventoryDoctor 期望 Healthy=false: rep=%+v err=%v", iRep, err)
	}
	assertOnlyGhostUnknownStore(t, "InventoryDoctor(empty)", iRep.Findings, rOld.String())

	if _, err := eng.Inventory().CreateIdentity(ctx, engine.IdentityMutationRequest{
		Identity: mustBuildPasswordIdentity(t, "id-new-pw", "main_vault", "new-pw"),
	}); !errors.Is(err, inventory.ErrUnknownSecretStore) {
		t.Fatalf("显式空 KnownStores 下 CreateIdentity 期望 ErrUnknownSecretStore，实际=%v", err)
	}

	rRotNew, _ := secret.NewRef("main_vault", "rot-new")
	var rotRes engine.SagaResult
	err = secret.WithBytes([]byte("rot-new-val"), func(box *secret.SecretBox) error {
		var rErr error
		rotRes, rErr = eng.Vault().RotateSecret(ctx, engine.RotateSecretRequest{OldRef: rOld, NewRef: rRotNew}, box)
		return rErr
	})
	if !errors.Is(err, inventory.ErrUnknownSecretStore) || !rotRes.Compensated() {
		t.Fatalf("显式空 KnownStores 下 RotateSecret 期望 ErrUnknownSecretStore 且补偿: comp=%v err=%v", rotRes.Compensated(), err)
	}
	assertEngineSecretAbsent(t, ctx, vault, rRotNew)

	rSagaNew, _ := secret.NewRef("main_vault", "saga-new")
	sagaRes, err := eng.Vault().ExecuteVaultSagaFromBytes(ctx, engine.VaultSagaRequest{
		NewRef: rSagaNew,
		MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			ident := mustBuildPasswordIdentity(t, "id-saga-empty", newRef.Store(), newRef.Item())
			return inventory.NewGraph(inventory.GraphSpec{
				Hosts: snap.Graph().Hosts(), Identities: append(snap.Graph().Identities(), ident), Nodes: snap.Graph().Nodes(),
			})
		},
	}, []byte("saga-new-val"))
	if !errors.Is(err, inventory.ErrUnknownSecretStore) || !sagaRes.Compensated() {
		t.Fatalf("显式空 KnownStores 下 ExecuteVaultSaga 期望 ErrUnknownSecretStore 且补偿: comp=%v err=%v", sagaRes.Compensated(), err)
	}
	assertEngineSecretAbsent(t, ctx, vault, rSagaNew)

	assertEngineExplicitEmptyPlainGraphHealthy(t, ctx)
}

func assertEngineExplicitEmptyPlainGraphHealthy(t *testing.T, ctx context.Context) {
	t.Helper()
	clk, rng, auditClust, auditSink, scopedFS, invStore, dialer := mustM1T4SimBase(t, 20261225)
	vault := sim.NewSimVault(rng.Fork())
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  engine.DefaultGuardrailConfig(),
			AuditSink:  auditSink,
			Reconciler: auditClust,
		},
		Runtime: engine.RuntimeConfig{
			Clock:    clk,
			Entropy:  rng.Fork(),
			ScopedFS: scopedFS,
		},
		Vault: engine.VaultConfig{
			Vault:       vault,
			KnownStores: []string{},
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			HostTrust: sim.NewSimHostTrust(),
			Dialer:    dialer,
		},
	})
	if err != nil {
		t.Fatalf("engine.New(empty_plain): %v", err)
	}
	defer closeEngineChecked(t, eng)

	ep, _ := netaddr.ParseEndpoint("198.51.100.79:22")
	hid, _ := inventory.ParseHostID("h-plain")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	if _, err := eng.Inventory().CreateHost(ctx, engine.HostMutationRequest{Host: host}); err != nil {
		t.Fatalf("空权威源普通 CreateHost 应成功: %v", err)
	}
	uOps, _ := option.ParseUsername("ops")
	iid, _ := inventory.ParseIdentityID("id-agent-plain")
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: uOps, Auth: agentAuth})
	if _, err := eng.Inventory().CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: ident}); err != nil {
		t.Fatalf("空权威源无凭据 CreateIdentity(Agent) 应成功: %v", err)
	}
	vRep, err := eng.Vault().VaultDoctor(ctx, engine.VaultDoctorRequest{})
	if err != nil || !vRep.Healthy || countErrorFindings(vRep.Findings) != 0 {
		t.Fatalf("空权威源普通图 VaultDoctor 期望 Healthy=true: rep=%+v err=%v", vRep, err)
	}
	iRep, err := eng.Inventory().InventoryDoctor(ctx, engine.InventoryDoctorRequest{CheckVaultSecrets: true})
	if err != nil || !iRep.Healthy || iRep.ErrorCount != 0 {
		t.Fatalf("空权威源普通图 InventoryDoctor 期望 Healthy=true: rep=%+v err=%v", iRep, err)
	}
}

func assertEngineExecuteVaultSagaMixedAndRejectGhost(t *testing.T, ctx context.Context) {
	t.Helper()
	clk, rng, auditClust, auditSink, scopedFS, _, dialer := mustM1T4SimBase(t, 20261226)
	vault := sim.NewSimVault(rng.Fork())
	rMain, _ := secret.NewRef("main_vault", "seed-pw")
	mustPutEngineSecret(t, ctx, vault, rMain, "seed-pw-val")

	ep, _ := netaddr.ParseEndpoint("198.51.100.80:22")
	hid, _ := inventory.ParseHostID("h-mixed-saga")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	identMain := mustBuildPasswordIdentity(t, "id-main", "main_vault", "seed-pw")
	g0, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{identMain}, KnownStores: []string{"main_vault"},
	})
	if err != nil {
		t.Fatalf("NewGraph(g0): %v", err)
	}
	invStore, err := sim.NewSimInventoryStore(g0)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	stMain, _ := ports.NewVaultStatus(ports.VaultStatusSpec{State: ports.VaultStateUnlocked, KnownStores: []string{"main_vault"}})
	router := &dynamicVaultRouter{
		stores: []string{"main_vault"},
		ctrls:  map[string]ports.VaultControlPort{"main_vault": &failingVaultControl{status: stMain}},
	}
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  engine.DefaultGuardrailConfig(),
			AuditSink:  auditSink,
			Reconciler: auditClust,
		},
		Runtime: engine.RuntimeConfig{
			Clock:    clk,
			Entropy:  rng.Fork(),
			ScopedFS: scopedFS,
		},
		Vault: engine.VaultConfig{
			Vault:         vault,
			ControlRouter: router,
			KnownStores:   []string{"main_vault", "legacy_helper"},
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			HostTrust: sim.NewSimHostTrust(),
			Dialer:    dialer,
		},
	})
	if err != nil {
		t.Fatalf("engine.New(mixed_saga): %v", err)
	}
	defer closeEngineChecked(t, eng)

	rHelper, _ := secret.NewRef("legacy_helper", "item")
	resOK, err := eng.Vault().ExecuteVaultSagaFromBytes(ctx, engine.VaultSagaRequest{
		NewRef: rHelper,
		MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			ident := mustBuildPasswordIdentity(t, "id-helper", newRef.Store(), newRef.Item())
			return inventory.NewGraph(inventory.GraphSpec{
				Hosts: snap.Graph().Hosts(), Identities: append(snap.Graph().Identities(), ident),
				Nodes: snap.Graph().Nodes(), KnownStores: snap.Graph().KnownStores(),
			})
		},
	}, []byte("helper-item-val"))
	if err != nil || resOK.StateKind() != fsm.VaultSagaKindCompleted {
		t.Fatalf("混合多库 Engine.ExecuteVaultSagaFromBytes 期望成功: kind=%v err=%v", resOK.StateKind(), err)
	}
	snap, err := invStore.Load(ctx)
	if err != nil || !slices.Equal(snap.Graph().KnownStores(), []string{"legacy_helper", "main_vault"}) {
		t.Fatalf("落盘图 KnownStores 期望 [legacy_helper main_vault]，实际=%v err=%v", snap.Graph().KnownStores(), err)
	}

	rGhost, _ := secret.NewRef("ghost_store", "item")
	resGhost, err := eng.Vault().ExecuteVaultSagaFromBytes(ctx, engine.VaultSagaRequest{
		NewRef: rGhost,
		MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			ident := mustBuildPasswordIdentity(t, "id-ghost-saga", newRef.Store(), newRef.Item())
			return inventory.NewGraph(inventory.GraphSpec{
				Hosts: snap.Graph().Hosts(), Identities: append(snap.Graph().Identities(), ident), Nodes: snap.Graph().Nodes(),
			})
		},
	}, []byte("ghost-item-val"))
	if !errors.Is(err, inventory.ErrUnknownSecretStore) || !resGhost.Compensated() {
		t.Fatalf("未登记 ghost_store 期望 ErrUnknownSecretStore 且补偿: comp=%v err=%v", resGhost.Compensated(), err)
	}
	assertEngineSecretAbsent(t, ctx, vault, rGhost)
}

func mustPutEngineSecret(t *testing.T, ctx context.Context, vault ports.SecretVault, ref secret.Ref, val string) {
	t.Helper()
	if err := secret.WithBytes([]byte(val), func(box *secret.SecretBox) error {
		return vault.PutAndVerify(ctx, ref, box)
	}); err != nil {
		t.Fatalf("PutAndVerify(%s): %v", ref, err)
	}
}

func assertEngineSecretAbsent(t *testing.T, ctx context.Context, vault ports.SecretVault, ref secret.Ref) {
	t.Helper()
	if err := vault.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("凭据 %s 补偿后必须不存在，实际=%v", ref, err)
	}
}
