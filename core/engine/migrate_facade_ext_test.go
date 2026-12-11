package engine_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type spyEngineDefaultStoreSyncer struct {
	mu    sync.Mutex
	calls []string
	err   error
}

var _ engine.VaultDefaultStoreSyncer = (*spyEngineDefaultStoreSyncer)(nil)

func (s *spyEngineDefaultStoreSyncer) SyncVaultDefaultStore(_ context.Context, storeName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, storeName)
	return s.err
}

type engineMultiStoreVault struct {
	stores map[string]*sim.SimVault
}

//xops:syncclosure
//xops:borrowed
func (v *engineMultiStoreVault) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	b, ok := v.stores[ref.Store()]
	if !ok {
		return ports.ErrNotFound
	}
	return b.WithSecret(ctx, ref, func(box *secret.SecretBox) error { return fn(box) })
}

func (v *engineMultiStoreVault) PutAndVerify(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	b, ok := v.stores[ref.Store()]
	if !ok {
		return ports.ErrNotFound
	}
	return b.PutAndVerify(ctx, ref, box)
}

func (v *engineMultiStoreVault) Delete(ctx context.Context, ref secret.Ref) error {
	b, ok := v.stores[ref.Store()]
	if !ok {
		return ports.ErrNotFound
	}
	return b.Delete(ctx, ref)
}

func TestEngineFacade_MigrateSecretsWiringErrorsAndOpaqueConstructor(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var zeroEng engine.Engine
	if _, err := zeroEng.Vault().MigrateSecrets(ctx, engine.MigrateSecretsRequest{FromStore: "offline", ToStore: "os_keychain"}); !errors.Is(err, engine.ErrEngineNotInitialized) {
		t.Fatalf("零值 Engine 期望 ErrEngineNotInitialized，实际=%v", err)
	}

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261207)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	defer func() { _ = auditSink.Close() }()

	srcRef, _ := secret.NewRef("offline", "web-pw")
	ep, _ := netaddr.ParseEndpoint("198.51.100.12:22")
	hid, _ := inventory.ParseHostID("h-fac")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	user, _ := option.ParseUsername("ops")
	iid, _ := inventory.ParseIdentityID("id-fac")
	auth, _ := inventory.NewAuthPassword(srcRef)
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})
	nid, _ := inventory.ParseNodeID("n-fac")
	node, _ := inventory.NewNode(inventory.NodeSpec{ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Origin: inventory.NewOriginManaged()})
	g0, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident}, Nodes: []inventory.Node{node},
		KnownStores: []string{"offline", "os_keychain"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	invStore, _ := sim.NewSimInventoryStore(g0)

	vOffline := sim.NewSimVault(rng.Fork())
	vKeychain := sim.NewSimVault(rng.Fork())
	mv := &engineMultiStoreVault{stores: map[string]*sim.SimVault{"offline": vOffline, "os_keychain": vKeychain}}
	if err := secret.WithBytes([]byte("facade-secret-1"), func(box *secret.SecretBox) error {
		return mv.PutAndVerify(ctx, srcRef, box)
	}); err != nil {
		t.Fatalf("PutAndVerify: %v", err)
	}
	router, _ := sim.NewSimVaultControlRouter(map[string]ports.VaultControlPort{"offline": vOffline})
	syncer := &spyEngineDefaultStoreSyncer{}

	eng := newFacadeMigrateEngine(t, clk, rng, auditSink, auditClust, invStore, mv, router, syncer)
	defer func() { _ = eng.Close(ctx) }()

	assertEngineMigrateErrors(t, ctx, eng)
	assertEngineMigrateDryRunAndLive(t, ctx, eng, syncer)
	assertEngineMigrateOpaqueResultCtor(t)
}

func newFacadeMigrateEngine(
	t *testing.T,
	clk *sim.SimClock,
	rng *sim.SeededRand,
	auditSink *sim.SimAuditSink,
	auditClust *sim.SimAuditCluster,
	invStore *sim.SimInventoryStore,
	mv *engineMultiStoreVault,
	router *sim.SimVaultControlRouter,
	syncer *spyEngineDefaultStoreSyncer,
) *engine.Engine {
	t.Helper()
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
			ScopedFS: sim.NewSimScopedRootFS(clk),
		},
		Vault: engine.VaultConfig{
			Vault:              mv,
			ControlRouter:      router,
			DefaultStoreSyncer: syncer,
			KnownStores:        []string{"offline", "os_keychain"},
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			Dialer: sim.NewSimDialer(clk, rng.Fork()),
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	return eng
}

func assertEngineMigrateErrors(t *testing.T, ctx context.Context, eng *engine.Engine) {
	t.Helper()
	if _, err := eng.Vault().MigrateSecrets(ctx, engine.MigrateSecretsRequest{FromStore: "offline", ToStore: "offline"}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("same-store 期望 engine.ErrInvalidRequest，实际=%v", err)
	}
	staleRev, _ := engine.ParseRevision("rev-stale-77")
	if _, err := eng.Vault().MigrateSecrets(ctx, engine.MigrateSecretsRequest{
		FromStore: "offline", ToStore: "os_keychain", ExpectedRevision: algebraic.Some(staleRev),
	}); !errors.Is(err, engine.ErrRevisionConflict) {
		t.Fatalf("过期修订期望 engine.ErrRevisionConflict，实际=%v", err)
	}
}

func assertEngineMigrateDryRunAndLive(t *testing.T, ctx context.Context, eng *engine.Engine, syncer *spyEngineDefaultStoreSyncer) {
	t.Helper()
	dryRes, err := eng.Vault().MigrateSecrets(ctx, engine.MigrateSecretsRequest{
		FromStore: "offline", ToStore: "os_keychain", DryRun: true,
	})
	if err != nil || !dryRes.DryRun() || dryRes.SourceRefCount() != 1 || dryRes.Committed() {
		t.Fatalf("Engine DryRun 失配: dry=%v src=%d comm=%v err=%v", dryRes.DryRun(), dryRes.SourceRefCount(), dryRes.Committed(), err)
	}

	liveRes, err := eng.Vault().MigrateSecrets(ctx, engine.MigrateSecretsRequest{
		FromStore: "offline", ToStore: "os_keychain", DeleteSource: true, SetDefault: true,
	})
	if err != nil || !liveRes.IsValid() || !liveRes.Committed() || liveRes.MigratedCount() != 1 ||
		liveRes.SourceDeletedCount() != 1 || !liveRes.ConfigSynced() || liveRes.DefaultStore() != "os_keychain" {
		t.Fatalf("Engine MigrateSecrets 失配: valid=%v comm=%v mig=%d del=%d sync=%v def=%q err=%v",
			liveRes.IsValid(), liveRes.Committed(), liveRes.MigratedCount(), liveRes.SourceDeletedCount(), liveRes.ConfigSynced(), liveRes.DefaultStore(), err)
	}
	if !slices.Equal(syncer.calls, []string{"os_keychain"}) {
		t.Fatalf("VaultDefaultStoreSyncer 调用失配: %v", syncer.calls)
	}

	syncer.err = ports.ErrPermissionDenied
	if _, err := eng.Vault().MigrateSecrets(ctx, engine.MigrateSecretsRequest{
		FromStore: "offline", ToStore: "os_keychain", SetDefault: true,
	}); !errors.Is(err, engine.ErrOutcomeUnknown) {
		t.Fatalf("sync 失败期望 engine.ErrOutcomeUnknown，实际=%v", err)
	}
}

func assertEngineMigrateOpaqueResultCtor(t *testing.T) {
	t.Helper()
	built, err := engine.NewMigrateSecretsResult(engine.MigrateSecretsResultSpec{
		FromStore: "offline", ToStore: "os_keychain", DryRun: true,
	})
	if err != nil || !built.IsValid() || !built.DryRun() {
		t.Fatalf("engine.NewMigrateSecretsResult 失配: valid=%v err=%v", built.IsValid(), err)
	}
	if _, err := engine.NewMigrateSecretsResult(engine.MigrateSecretsResultSpec{FromStore: "offline", ToStore: "offline"}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("engine.NewMigrateSecretsResult 非法规格期望 engine.ErrInvalidRequest，实际=%v", err)
	}
}
