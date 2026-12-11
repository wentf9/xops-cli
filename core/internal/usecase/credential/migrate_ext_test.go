package credential_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/ports"
)

type routedTestVault struct {
	mu           sync.Mutex
	stores       map[string]*sim.SimVault
	putHook      func(ctx context.Context, ref secret.Ref) error
	withHook     func(ctx context.Context, ref secret.Ref, hit int) error
	deleteHook   func(ctx context.Context, ref secret.Ref, hit int) error
	withCounts   map[secret.Ref]int
	deleteCounts map[secret.Ref]int
	totalCalls   atomic.Int32
}

func newRoutedTestVault(stores map[string]*sim.SimVault) *routedTestVault {
	return &routedTestVault{
		stores:       stores,
		withCounts:   make(map[secret.Ref]int),
		deleteCounts: make(map[secret.Ref]int),
	}
}

func (r *routedTestVault) backend(store string) (*sim.SimVault, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.stores[store]
	if !ok {
		return nil, ports.ErrNotFound
	}
	return v, nil
}

//xops:syncclosure
//xops:borrowed
func (r *routedTestVault) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	r.totalCalls.Add(1)
	r.mu.Lock()
	r.withCounts[ref]++
	hit := r.withCounts[ref]
	hook := r.withHook
	r.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, ref, hit); err != nil {
			return err
		}
	}
	v, err := r.backend(ref.Store())
	if err != nil {
		return err
	}
	return v.WithSecret(ctx, ref, func(box *secret.SecretBox) error { return fn(box) })
}

func (r *routedTestVault) PutAndVerify(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	r.totalCalls.Add(1)
	r.mu.Lock()
	hook := r.putHook
	r.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, ref); err != nil {
			return err
		}
	}
	v, err := r.backend(ref.Store())
	if err != nil {
		return err
	}
	return v.PutAndVerify(ctx, ref, box)
}

func (r *routedTestVault) Delete(ctx context.Context, ref secret.Ref) error {
	r.totalCalls.Add(1)
	r.mu.Lock()
	r.deleteCounts[ref]++
	hit := r.deleteCounts[ref]
	hook := r.deleteHook
	r.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, ref, hit); err != nil {
			return err
		}
	}
	v, err := r.backend(ref.Store())
	if err != nil {
		return err
	}
	return v.Delete(ctx, ref)
}

type spyDefaultStoreSyncer struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (s *spyDefaultStoreSyncer) SyncVaultDefaultStore(_ context.Context, storeName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, storeName)
	return s.err
}

func (s *spyDefaultStoreSyncer) snapshotCalls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

type recordingPromptUI struct {
	base       *sim.SimInteractionPort
	mu         sync.Mutex
	allowAsks  []bool
	promptHits atomic.Int32
}

func (r *recordingPromptUI) CanInteract() bool { return r.base.CanInteract() }
func (r *recordingPromptUI) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	return r.base.Confirm(ctx, req)
}
func (r *recordingPromptUI) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	return r.base.PromptText(ctx, req)
}

//xops:syncclosure
//xops:borrowed
func (r *recordingPromptUI) PromptSecret(ctx context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	r.promptHits.Add(1)
	r.mu.Lock()
	r.allowAsks = append(r.allowAsks, req.AllowAskpass())
	r.mu.Unlock()
	return r.base.PromptSecret(ctx, req, func(box *secret.SecretBox) error { return fn(box) })
}

type migrateSixLocRefs struct {
	shared   secret.Ref
	keyPass  secret.Ref
	totp     secret.Ref
	rule     secret.Ref
	keepRule secret.Ref
}

func buildMigrateSixLocGraph(t *testing.T, refs migrateSixLocRefs, stores []string) inventory.Graph {
	t.Helper()
	ep, _ := netaddr.ParseEndpoint("198.51.100.55:22")
	hid, _ := inventory.ParseHostID("h-mig")
	host, err := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	user, _ := option.ParseUsername("deploy")
	idPassID, _ := inventory.ParseIdentityID("id-pass")
	authPass, _ := inventory.NewAuthPassword(refs.shared)
	idPass, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idPassID, User: user, Auth: authPass})

	kp, _ := inventory.ParseKeyPathSpec("~/.ssh/id_ed25519")
	cp, _ := inventory.ParseCertPathSpec("~/.ssh/id_ed25519-cert.pub")
	kb, _ := inventory.NewKeyPassphraseBinding(refs.keyPass, mustFP(t))
	authKey, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.Some(kb), []inventory.CertPathSpec{cp})
	rTOTP, _ := inventory.NewRuleTOTP(inventory.ChallengeRuleMeta{Name: "otp", PromptPattern: "OTP:"}, refs.totp)
	rSec, _ := inventory.NewRuleSecretRef(inventory.ChallengeRuleMeta{Name: "pin", PromptPattern: "PIN:"}, refs.rule)
	rKeep, _ := inventory.NewRuleSecretRef(inventory.ChallengeRuleMeta{Name: "keep", PromptPattern: "KEEP:"}, refs.keepRule)
	rulesNE, _ := algebraic.NonEmptyFromSlice([]inventory.ChallengeRule{rTOTP, rSec, rKeep})
	authKI, _ := inventory.NewAuthKeyboardInteractive(rulesNE)
	compNE, _ := algebraic.NonEmptyFromSlice([]inventory.AuthMethod{authKey, authKI})
	authComp, _ := inventory.NewAuthComposite(compNE)
	idCompID, _ := inventory.ParseIdentityID("id-comp")
	idComp, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idCompID, User: user, Auth: authComp})

	pid, _ := inventory.ParseProfileID("prof-mig")
	privPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	prof, err := inventory.NewProfile(inventory.ProfileSpec{
		ID: pid, IdentityRef: algebraic.Some(idPassID), Privilege: algebraic.Some(privPol),
		PrivilegePasswordRef: algebraic.Some(refs.shared),
	})
	if err != nil {
		t.Fatalf("NewProfile: %v", err)
	}
	nid1, _ := inventory.ParseNodeID("node-mig-1")
	n1, err := inventory.NewNode(inventory.NodeSpec{
		ID: nid1, HostRef: hid, Profiles: []inventory.ProfileID{pid},
		Privilege: algebraic.Some(privPol), PrivilegePasswordRef: algebraic.Some(refs.shared),
		Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode(1): %v", err)
	}
	nid2, _ := inventory.ParseNodeID("node-mig-2")
	n2, err := inventory.NewNode(inventory.NodeSpec{
		ID: nid2, HostRef: hid, IdentityRef: algebraic.Some(idCompID),
		Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode(2): %v", err)
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           []inventory.Host{host},
		Identities:      []inventory.Identity{idPass, idComp},
		Profiles:        []inventory.Profile{prof},
		DefaultIdentity: algebraic.Some(idPassID),
		Nodes:           []inventory.Node{n1, n2},
		KnownStores:     stores,
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}

type migrateHarness struct {
	clk        *sim.SimClock
	rng        *sim.SeededRand
	vOffline   *sim.SimVault
	vKeychain  *sim.SimVault
	vKeep      *sim.SimVault
	vault      *routedTestVault
	router     *sim.SimVaultControlRouter
	store      *sim.SimInventoryStore
	auditClust *sim.SimAuditCluster
	ui         *sim.SimInteractionPort
	gate       *gate.Gate
	pending    *stubPendingProvider
	syncer     *spyDefaultStoreSyncer
	svc        *credential.Service
}

func newMigrateHarness(t *testing.T, g inventory.Graph, profile gate.PolicyProfileKind) *migrateHarness {
	t.Helper()
	clk := sim.NewSimClock(time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC))
	rng := sim.NewSeededRand(20260701)
	vOffline := sim.NewSimVault(rng.Fork())
	vKeychain := sim.NewSimVault(rng.Fork())
	vKeep := sim.NewSimVault(rng.Fork())
	rv := newRoutedTestVault(map[string]*sim.SimVault{
		"offline":     vOffline,
		"os_keychain": vKeychain,
		"keep_store":  vKeep,
	})
	router, err := sim.NewSimVaultControlRouter(map[string]ports.VaultControlPort{
		"offline": vOffline,
	})
	if err != nil {
		t.Fatalf("NewSimVaultControlRouter: %v", err)
	}
	st, err := sim.NewSimInventoryStore(g)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	clust := sim.NewSimAuditCluster()
	sink, err := clust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	ui := sim.NewSimInteractionPort(true)
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	gGate, err := gate.NewGate(gate.GateConfig{
		Profile: profile, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	pending := &stubPendingProvider{}
	syncer := &spyDefaultStoreSyncer{}
	svc, err := credential.NewService(credential.ServiceConfig{
		Gate:                    gGate,
		Vault:                   rv,
		VaultControlRouter:      router,
		VaultDefaultStoreSyncer: syncer,
		KnownStores:             []string{"offline", "os_keychain", "keep_store"},
		Store:                   st,
		Interaction:             ui,
		Clock:                   clk,
		Entropy:                 rng.Fork(),
		PendingRefs:             pending,
	})
	if err != nil {
		t.Fatalf("credential.NewService: %v", err)
	}
	return &migrateHarness{clk, rng, vOffline, vKeychain, vKeep, rv, router, st, clust, ui, gGate, pending, syncer, svc}
}

func TestMigrateSecrets_ValidationKnownStoresAndOpaqueResult(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newMigrateHarness(t, inventory.EmptyGraph(), gate.PolicyProfileDirectOperator)
	assertMigrateRequestValidation(t, ctx, h)
	assertMigrateKnownStoreEnforcement(t, ctx, h)
	assertMigrateResultOpaqueContract(t)
}

func assertMigrateRequestValidation(t *testing.T, ctx context.Context, h *migrateHarness) {
	t.Helper()
	var zeroSvc credential.Service
	if _, err := zeroSvc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{FromStore: "offline", ToStore: "os_keychain"}); !errors.Is(err, credential.ErrServiceNotInitialized) {
		t.Fatalf("零值 Service 期望 ErrServiceNotInitialized，实际=%v", err)
	}
	noStoreSvc, _ := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, Clock: h.clk, Entropy: h.rng.Fork(),
	})
	if _, err := noStoreSvc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{FromStore: "offline", ToStore: "os_keychain"}); !errors.Is(err, credential.ErrStoreUnavailable) {
		t.Fatalf("nil Store 期望 ErrStoreUnavailable，实际=%v", err)
	}
	var zeroRev ports.Revision
	for name, req := range map[string]credential.MigrateSecretsRequest{
		"empty_from":   {ToStore: "os_keychain"},
		"empty_to":     {FromStore: "offline"},
		"bad_from":     {FromStore: "bad/store", ToStore: "os_keychain"},
		"bad_to":       {FromStore: "offline", ToStore: "CON"},
		"same_store":   {FromStore: "offline", ToStore: "offline"},
		"bad_exp_rev":  {FromStore: "offline", ToStore: "os_keychain", ExpectedRevision: algebraic.Some(zeroRev)},
		"bad_pend_ref": {FromStore: "offline", ToStore: "os_keychain", ExtraPending: []inventory.PendingSecretRef{{OwnerID: "x"}}},
	} {
		_, err := h.svc.MigrateSecrets(ctx, req)
		if !errors.Is(err, credential.ErrInvalidRequest) {
			t.Fatalf("%s: 期望 ErrInvalidRequest，实际=%v", name, err)
		}
		if name == "same_store" {
			if id, ok := domi18n.ErrorID(err); !ok || id != domi18n.KeyUCCredMigrateSameStore {
				t.Fatalf("same_store 期望 ErrorID=%s，实际 ok=%v id=%s", domi18n.KeyUCCredMigrateSameStore, ok, id)
			}
		}
	}
}

func assertMigrateKnownStoreEnforcement(t *testing.T, ctx context.Context, h *migrateHarness) {
	t.Helper()
	for _, req := range []credential.MigrateSecretsRequest{
		{FromStore: "typo_src", ToStore: "os_keychain"},
		{FromStore: "offline", ToStore: "typo_dst"},
	} {
		if _, err := h.svc.MigrateSecrets(ctx, req); !errors.Is(err, inventory.ErrUnknownSecretStore) {
			t.Fatalf("未知存储 %+v 期望 ErrUnknownSecretStore，实际=%v", req, err)
		}
	}
	if h.vault.totalCalls.Load() != 0 {
		t.Fatalf("未知存储拦截前不得触碰 SecretVault，实际 calls=%d", h.vault.totalCalls.Load())
	}
}

func assertMigrateResultOpaqueContract(t *testing.T) {
	t.Helper()
	var zeroRes credential.MigrateSecretsResult
	if zeroRes.IsValid() || !zeroRes.IsZero() || zeroRes.FromStore() != "" || zeroRes.Committed() || zeroRes.Items() != nil {
		t.Fatalf("零值 MigrateSecretsResult 必须失效返回零值")
	}
	srcRef := mustRef(t, "offline", "s1")
	dstRef := mustRef(t, "os_keychain", "t1")
	for _, spec := range []credential.MigrateSecretsResultSpec{
		{FromStore: "offline", ToStore: "offline"},
		{FromStore: "offline", ToStore: "os_keychain", SourceRefCount: -1},
		{FromStore: "offline", ToStore: "os_keychain", Items: []credential.MigratedSecretItem{{SourceRef: srcRef, TargetRef: algebraic.Some(mustRef(t, "wrong", "t1")), RefCount: 1}}},
	} {
		if _, err := credential.NewMigrateSecretsResult(spec); !errors.Is(err, credential.ErrInvalidRequest) {
			t.Fatalf("非法 ResultSpec 期望 ErrInvalidRequest，实际=%v", err)
		}
	}
	inItems := []credential.MigratedSecretItem{{SourceRef: srcRef, TargetRef: algebraic.Some(dstRef), RefCount: 2, Copied: true}}
	inRetained := []credential.RetainedSecret{{Ref: srcRef, References: []inventory.SecretReference{{Location: inventory.SecretLocPending, OwnerID: "l1", Ref: srcRef}}}}
	res, err := credential.NewMigrateSecretsResult(credential.MigrateSecretsResultSpec{
		FromStore: "offline", ToStore: "os_keychain", Items: inItems, SourceRetained: inRetained,
	})
	if err != nil || !res.IsValid() || res.IsZero() {
		t.Fatalf("NewMigrateSecretsResult: %v", err)
	}
	inItems[0].RefCount = 99
	inRetained[0].References[0].OwnerID = "mutated"
	if res.Items()[0].RefCount != 2 || res.SourceRetained()[0].References[0].OwnerID != "l1" {
		t.Fatalf("NewMigrateSecretsResult 必须防御性深拷贝切片")
	}
}

func TestMigrateSecrets_SixLocationsDryRunLiveCommitAndZeroPlaintext(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	refs := migrateSixLocRefs{
		shared:   mustRef(t, "offline", "shared-pw"),
		keyPass:  mustRef(t, "offline", "key-pass"),
		totp:     mustRef(t, "offline", "totp-seed"),
		rule:     mustRef(t, "offline", "rule-pin"),
		keepRule: mustRef(t, "keep_store", "stay-here"),
	}
	g0 := buildMigrateSixLocGraph(t, refs, []string{"offline", "os_keychain", "keep_store"})
	h := newMigrateHarness(t, g0, gate.PolicyProfileDirectOperator)
	plainSecrets := map[secret.Ref]string{
		refs.shared:   "SUPER-SECRET-SHARED-PW-001",
		refs.keyPass:  "SUPER-SECRET-KEY-PASS-002",
		refs.totp:     "SUPER-SECRET-TOTP-SEED-003",
		refs.rule:     "SUPER-SECRET-RULE-PIN-004",
		refs.keepRule: "SUPER-SECRET-KEEP-STORE-005",
	}
	for ref, val := range plainSecrets {
		mustPutSecret(t, h.vault, ref, val)
	}
	baseSnap, _ := h.store.Load(ctx)
	assertMigrateSixLocDryRun(t, ctx, h, refs.shared)
	assertMigrateSixLocLiveCommit(t, ctx, h, baseSnap.Revision(), refs, plainSecrets)
}

func assertMigrateSixLocDryRun(t *testing.T, ctx context.Context, h *migrateHarness, sharedRef secret.Ref) {
	t.Helper()
	if err := h.vOffline.Lock(ctx); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	h.vault.totalCalls.Store(0)
	dryRes, err := h.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{
		FromStore: "offline", ToStore: "os_keychain", DryRun: true, DeleteSource: true, SetDefault: true,
	})
	if err != nil || !dryRes.IsValid() || !dryRes.DryRun() || dryRes.Committed() ||
		dryRes.SourceRefCount() != 4 || dryRes.RewrittenRefCount() != 6 || dryRes.MigratedCount() != 0 {
		t.Fatalf("DryRun 结果失配: valid=%v dry=%v src=%d rw=%d mig=%d err=%v",
			dryRes.IsValid(), dryRes.DryRun(), dryRes.SourceRefCount(), dryRes.RewrittenRefCount(), dryRes.MigratedCount(), err)
	}
	if !h.vOffline.IsLocked() || h.vault.totalCalls.Load() != 0 {
		t.Fatalf("DryRun 不得解锁或访问 Vault: locked=%v calls=%d", h.vOffline.IsLocked(), h.vault.totalCalls.Load())
	}
	for _, it := range dryRes.Items() {
		if it.TargetRef.IsSome() || it.Copied || it.SourceDeleted {
			t.Fatalf("DryRun 条目不得含目标引用或变更标记: %+v", it)
		}
		if it.SourceRef.Equal(sharedRef) && it.RefCount != 3 {
			t.Fatalf("共享凭据 RefCount 期望 3，实际=%d", it.RefCount)
		}
	}
}

func assertMigrateSixLocLiveCommit(
	t *testing.T,
	ctx context.Context,
	h *migrateHarness,
	baseRev ports.Revision,
	refs migrateSixLocRefs,
	plainSecrets map[secret.Ref]string,
) {
	t.Helper()
	if err := h.svc.UnlockFromBytes(ctx, credential.VaultControlRequest{Store: "offline"}, []byte("sim-default-master")); err != nil {
		t.Fatalf("UnlockFromBytes: %v", err)
	}
	tid, _ := security.NewTraceIDFrom(h.rng)
	oid, _ := security.NewOperationIDFrom(h.rng)
	stream, _ := events.NewOperationStream(events.OperationStreamConfig{TraceID: tid, OperationID: oid, OperationBuffer: 16})

	liveRes, err := h.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{
		FromStore: "offline", ToStore: "os_keychain", OperationStream: stream,
	})
	if err != nil || !liveRes.IsValid() || !liveRes.Committed() || liveRes.DryRun() ||
		liveRes.SourceRefCount() != 4 || liveRes.MigratedCount() != 4 || liveRes.RewrittenRefCount() != 6 ||
		liveRes.SourceDeletedCount() != 0 || liveRes.ConfigSynced() {
		t.Fatalf("正式迁移结果失配: valid=%v committed=%v mig=%d rw=%d err=%v",
			liveRes.IsValid(), liveRes.Committed(), liveRes.MigratedCount(), liveRes.RewrittenRefCount(), err)
	}
	afterSnap, _ := h.store.Load(ctx)
	if afterSnap.Revision().Equal(baseRev) || len(afterSnap.Graph().FindStoreReferences("offline")) != 0 {
		t.Fatalf("正式迁移后应递增 Revision 且清空 offline 引用")
	}
	if kept := afterSnap.Graph().FindStoreReferences("keep_store"); len(kept) != 1 || !kept[0].Ref.Equal(refs.keepRule) {
		t.Fatalf("无关存储 keep_store 必须保持原样: %+v", kept)
	}
	assertMigratedItemsEqualAndZeroPlaintext(t, h.vault, liveRes.Items(), plainSecrets)
	assertMigrateStreamLifecycle(t, stream)
}

func assertMigratedItemsEqualAndZeroPlaintext(
	t *testing.T,
	v ports.SecretVault,
	items []credential.MigratedSecretItem,
	plainSecrets map[secret.Ref]string,
) {
	t.Helper()
	for _, it := range items {
		dstRef, ok := it.TargetRef.Get()
		if !ok || dstRef.Store() != "os_keychain" || !it.Copied || it.SourceDeleted {
			t.Fatalf("迁移条目状态失配: %+v", it)
		}
		wantVal := plainSecrets[it.SourceRef]
		mustAssertSecretEquals(t, v, dstRef, wantVal)
		mustAssertSecretEquals(t, v, it.SourceRef, wantVal)
	}
	rawJSON, err := jsonv2.Marshal(items, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal(Items): %v", err)
	}
	for _, secretVal := range plainSecrets {
		if strings.Contains(string(rawJSON), secretVal) {
			t.Fatalf("迁移结果严禁泄露明文: %s", string(rawJSON))
		}
	}
}

func assertMigrateStreamLifecycle(t *testing.T, stream *events.OperationStream) {
	t.Helper()
	var sawStart, sawDone bool
	for ev, err := range stream.All(context.Background()) {
		if err != nil {
			t.Fatalf("stream.All: %v", err)
		}
		switch ev.Kind() {
		case events.EventKindOperationStarted:
			sawStart = true
		case events.EventKindOperationCompleted:
			sawDone = true
		}
	}
	if !sawStart || !sawDone {
		t.Fatalf("OperationStream 缺少完整事件: start=%v done=%v", sawStart, sawDone)
	}
}

func TestMigrateSecrets_ZeroRefsFastPathAndSetDefault(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newMigrateHarness(t, inventory.EmptyGraph(), gate.PolicyProfileDirectOperator)
	if err := h.vOffline.Lock(ctx); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	baseSnap, _ := h.store.Load(ctx)

	res, err := h.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{
		FromStore:    "offline",
		ToStore:      "os_keychain",
		ExtraPending: []inventory.PendingSecretRef{{OwnerID: "lease:1", Ref: mustRef(t, "offline", "pend-1")}},
	})
	var zeroRev ports.Revision
	if err != nil || !res.IsValid() || res.Committed() || res.SourceRefCount() != 0 || !res.Revision().OrElse(zeroRev).Equal(baseSnap.Revision()) {
		t.Fatalf("0 引用快速路径失配: valid=%v committed=%v rev=%v err=%v", res.IsValid(), res.Committed(), res.Revision(), err)
	}
	if !h.vOffline.IsLocked() || h.vault.totalCalls.Load() != 0 {
		t.Fatalf("0 引用快速路径不得解锁或读写 Vault")
	}

	noSyncSvc, _ := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControlRouter: h.router,
		KnownStores: []string{"offline", "os_keychain"}, Store: h.store, Clock: h.clk, Entropy: h.rng.Fork(),
	})
	if _, err := noSyncSvc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{
		FromStore: "offline", ToStore: "os_keychain", SetDefault: true,
	}); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("缺少 DefaultStoreSyncer 期望 ErrUnsupported，实际=%v", err)
	}

	resSync, err := h.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{
		FromStore: "offline", ToStore: "os_keychain", SetDefault: true,
	})
	if err != nil || !resSync.ConfigSynced() || resSync.DefaultStore() != "os_keychain" {
		t.Fatalf("0 引用 SetDefault 成功失配: synced=%v def=%q err=%v", resSync.ConfigSynced(), resSync.DefaultStore(), err)
	}
	if calls := h.syncer.snapshotCalls(); !slices.Equal(calls, []string{"os_keychain"}) {
		t.Fatalf("SyncVaultDefaultStore 调用失配: %v", calls)
	}

	h.syncer.err = ports.ErrPermissionDenied
	resFail, err := h.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{
		FromStore: "offline", ToStore: "os_keychain", SetDefault: true,
	})
	if !errors.Is(err, credential.ErrVaultConfigSyncFailed) || !resFail.IsValid() || resFail.ConfigSynced() {
		t.Fatalf("0 引用 SetDefault 失败失配: valid=%v synced=%v err=%v", resFail.IsValid(), resFail.ConfigSynced(), err)
	}
	assertLastAuditOutcomeUnknown(t, h.auditClust)
}

func TestMigrateSecrets_ControlledUnlockPassphraseKeyFileNonInteractiveAndUninit(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	srcRef := mustRef(t, "offline", "p1")
	g := buildMigrateSixLocGraph(t, migrateSixLocRefs{
		shared:   srcRef,
		keyPass:  mustRef(t, "keep_store", "k"),
		totp:     mustRef(t, "keep_store", "t"),
		rule:     mustRef(t, "keep_store", "r"),
		keepRule: mustRef(t, "keep_store", "p"),
	}, []string{"offline", "os_keychain", "keep_store"})

	hKF := newMigrateHarness(t, g, gate.PolicyProfileDirectOperator)
	hKF.vOffline.SetUnlockMode(ports.VaultUnlockModeKeyFile)
	hKF.vOffline.SetNonInteractive(true)
	mustPutSecret(t, hKF.vault, srcRef, "kf-secret-val")
	if err := hKF.vOffline.Lock(ctx); err != nil {
		t.Fatalf("Lock(kf): %v", err)
	}
	headlessKFSvc, _ := credential.NewService(credential.ServiceConfig{
		Gate: hKF.gate, Vault: hKF.vault, VaultControlRouter: hKF.router,
		KnownStores: []string{"offline", "os_keychain", "keep_store"},
		Store:       hKF.store, Interaction: nil, Clock: hKF.clk, Entropy: hKF.rng.Fork(),
	})
	resKF, err := headlessKFSvc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{FromStore: "offline", ToStore: "os_keychain"})
	if err != nil || !resKF.Committed() || resKF.MigratedCount() != 1 {
		t.Fatalf("key_file 无头迁移失败: committed=%v mig=%d err=%v", resKF.Committed(), resKF.MigratedCount(), err)
	}
	dstKF, _ := resKF.Items()[0].TargetRef.Get()
	mustAssertSecretEquals(t, hKF.vault, dstKF, "kf-secret-val")

	hPP := newMigrateHarness(t, g, gate.PolicyProfileDirectOperator)
	mustPutSecret(t, hPP.vault, srcRef, "pp-secret-val")
	if err := hPP.vOffline.Lock(ctx); err != nil {
		t.Fatalf("Lock(pp): %v", err)
	}
	hPP.vOffline.SetNonInteractive(true)
	if _, err := hPP.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{FromStore: "offline", ToStore: "os_keychain"}); !errors.Is(err, credential.ErrInteractionUnavailable) {
		t.Fatalf("NonInteractive passphrase 期望 ErrInteractionUnavailable，实际=%v", err)
	}
	hPP.vOffline.SetNonInteractive(false)
	askUI := &askpassOnlyInteraction{base: hPP.ui}
	askSvc, _ := credential.NewService(credential.ServiceConfig{
		Gate: hPP.gate, Vault: hPP.vault, VaultControlRouter: hPP.router,
		KnownStores: []string{"offline", "os_keychain", "keep_store"},
		Store:       hPP.store, Interaction: askUI, Clock: hPP.clk, Entropy: hPP.rng.Fork(),
	})
	if _, err := askSvc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{
		FromStore: "offline",
		ToStore:   "os_keychain",
	}); !errors.Is(err, credential.ErrInteractionUnavailable) || askUI.promptHits.Load() != 0 {
		t.Fatalf("askpassOnly 期望 ErrInteractionUnavailable 且零弹窗: err=%v hits=%d", err, askUI.promptHits.Load())
	}

	recUI := &recordingPromptUI{base: sim.NewSimInteractionPort(true)}
	recUI.base.SetReplies("", []byte("wrong-passphrase"))
	ttySvc, _ := credential.NewService(credential.ServiceConfig{
		Gate: hPP.gate, Vault: hPP.vault, VaultControlRouter: hPP.router,
		KnownStores: []string{"offline", "os_keychain", "keep_store"},
		Store:       hPP.store, Interaction: recUI, Clock: hPP.clk, Entropy: hPP.rng.Fork(),
	})
	if _, err := ttySvc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{FromStore: "offline", ToStore: "os_keychain"}); !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("错误主口令期望 ErrAuthFailed，实际=%v", err)
	}
	recUI.base.SetReplies("", []byte("sim-default-master"))
	resPP, err := ttySvc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{FromStore: "offline", ToStore: "os_keychain"})
	if err != nil || !resPP.Committed() || resPP.MigratedCount() != 1 {
		t.Fatalf("交互式 passphrase 解锁迁移失败: committed=%v err=%v", resPP.Committed(), err)
	}
	for _, allow := range recUI.allowAsks {
		if allow {
			t.Fatal("自动解锁严禁开启 AllowAskpass")
		}
	}

	hUninit := newMigrateHarness(t, g, gate.PolicyProfileDirectOperator)
	mustPutSecret(t, hUninit.vault, srcRef, "uninit-test")
	vUninit := sim.NewUninitializedSimVault(hUninit.rng.Fork())
	rBoth, _ := sim.NewSimVaultControlRouter(map[string]ports.VaultControlPort{"offline": hUninit.vOffline, "os_keychain": vUninit})
	uninitSvc, _ := credential.NewService(credential.ServiceConfig{
		Gate: hUninit.gate, Vault: hUninit.vault, VaultControlRouter: rBoth,
		KnownStores: []string{"offline", "os_keychain", "keep_store"},
		Store:       hUninit.store, Interaction: hUninit.ui, Clock: hUninit.clk, Entropy: hUninit.rng.Fork(),
	})
	if _, err := uninitSvc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{FromStore: "offline", ToStore: "os_keychain"}); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("未初始化受管目标库期望 ports.ErrNotFound，实际=%v", err)
	}
	assertMigrateSingleVaultControlUnlock(t, ctx, srcRef)
}

func assertMigrateSingleVaultControlUnlock(t *testing.T, ctx context.Context, _ secret.Ref) {
	t.Helper()
	simSrc := mustRef(t, "sim-aes256gcm", "single-ctrl-1")
	g := buildMigrateSixLocGraph(t, migrateSixLocRefs{
		shared:   simSrc,
		keyPass:  mustRef(t, "keep_store", "k"),
		totp:     mustRef(t, "keep_store", "t"),
		rule:     mustRef(t, "keep_store", "r"),
		keepRule: mustRef(t, "keep_store", "p"),
	}, []string{"sim-aes256gcm", "os_keychain", "keep_store"})
	h := newMigrateHarness(t, g, gate.PolicyProfileDirectOperator)
	vSingle := sim.NewSimVault(h.rng.Fork())
	vSingle.SetUnlockMode(ports.VaultUnlockModeKeyFile)
	rv := newRoutedTestVault(map[string]*sim.SimVault{
		"sim-aes256gcm": vSingle, "os_keychain": h.vKeychain, "keep_store": h.vKeep,
	})
	mustPutSecret(t, rv, simSrc, "single-ctrl-secret")
	if err := vSingle.Lock(ctx); err != nil {
		t.Fatalf("Lock(single): %v", err)
	}
	singleSvc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: rv, VaultControl: vSingle,
		KnownStores: []string{"sim-aes256gcm", "os_keychain", "keep_store"},
		Store:       h.store, Interaction: nil, Clock: h.clk, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService(single): %v", err)
	}
	res, err := singleSvc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{FromStore: "sim-aes256gcm", ToStore: "os_keychain"})
	if err != nil || !res.Committed() || res.MigratedCount() != 1 {
		t.Fatalf("单库 VaultControl 解锁迁移失败: comm=%v mig=%d err=%v", res.Committed(), res.MigratedCount(), err)
	}
	dst, _ := res.Items()[0].TargetRef.Get()
	mustAssertSecretEquals(t, rv, dst, "single-ctrl-secret")
}

func TestMigrateSecrets_CopyReadbackAndCASCompensation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	r1, r2 := mustRef(t, "offline", "item-1"), mustRef(t, "offline", "item-2")
	g := buildMigrateSixLocGraph(t, migrateSixLocRefs{
		shared:   r1,
		keyPass:  r2,
		totp:     mustRef(t, "keep_store", "t"),
		rule:     mustRef(t, "keep_store", "r"),
		keepRule: mustRef(t, "keep_store", "p"),
	}, []string{"offline", "os_keychain", "keep_store"})

	assertMigrateSourceMissingCompensates(t, ctx, g, r1)
	assertMigrateReadbackMismatchCompensates(t, ctx, g, r1, r2)
	assertMigrateWriteUnknownNoBlindDelete(t, ctx, g, r1, r2)
	assertMigrateCASConflictAndCompFail(t, ctx, g, r1, r2)
}

func assertMigrateSourceMissingCompensates(t *testing.T, ctx context.Context, g inventory.Graph, r1 secret.Ref) {
	t.Helper()
	hMiss := newMigrateHarness(t, g, gate.PolicyProfileDirectOperator)
	mustPutSecret(t, hMiss.vault, r1, "only-first-exists")
	resMiss, err := hMiss.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{FromStore: "offline", ToStore: "os_keychain"})
	if !errors.Is(err, credential.ErrSagaRolledBack) || !errors.Is(err, ports.ErrSecretNotFound) || !resMiss.Compensated() || resMiss.Committed() {
		t.Fatalf("源缺失补偿失配: comp=%v committed=%v err=%v", resMiss.Compensated(), resMiss.Committed(), err)
	}
	firstDst, _ := resMiss.Items()[0].TargetRef.Get()
	assertSecretAbsent(t, hMiss.vault, firstDst)
}

func assertMigrateReadbackMismatchCompensates(t *testing.T, ctx context.Context, g inventory.Graph, r1, r2 secret.Ref) {
	t.Helper()
	hRB := newMigrateHarness(t, g, gate.PolicyProfileDirectOperator)
	mustPutSecret(t, hRB.vault, r1, "v1")
	mustPutSecret(t, hRB.vault, r2, "v2")
	var staged []secret.Ref
	hRB.vault.putHook = func(_ context.Context, ref secret.Ref) error {
		staged = append(staged, ref)
		return nil
	}
	hRB.vault.withHook = func(_ context.Context, ref secret.Ref, _ int) error {
		if ref.Store() == "os_keychain" && len(staged) == 2 && ref.Equal(staged[1]) {
			return ports.ErrSecretVerifyFailed
		}
		return nil
	}
	resRB, err := hRB.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{FromStore: "offline", ToStore: "os_keychain"})
	if !errors.Is(err, credential.ErrSagaRolledBack) || !errors.Is(err, ports.ErrSecretVerifyFailed) || !resRB.Compensated() {
		t.Fatalf("回读失配补偿失配: comp=%v err=%v", resRB.Compensated(), err)
	}
	hRB.vault.withHook = nil
	for _, sRef := range staged {
		assertSecretAbsent(t, hRB.vault, sRef)
	}

	hUnsup := newMigrateHarness(t, g, gate.PolicyProfileDirectOperator)
	mustPutSecret(t, hUnsup.vault, r1, "v1")
	mustPutSecret(t, hUnsup.vault, r2, "v2")
	var unsupFirst secret.Ref
	var unsupPuts int
	hUnsup.vault.putHook = func(_ context.Context, ref secret.Ref) error {
		unsupPuts++
		if unsupPuts == 1 {
			unsupFirst = ref
			return nil
		}
		return ports.ErrUnsupported
	}
	resUnsup, err := hUnsup.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{FromStore: "offline", ToStore: "os_keychain"})
	if !errors.Is(err, credential.ErrSagaRolledBack) || !errors.Is(err, ports.ErrUnsupported) || !resUnsup.Compensated() {
		t.Fatalf("ErrUnsupported 补偿失配: comp=%v err=%v", resUnsup.Compensated(), err)
	}
	assertSecretAbsent(t, hUnsup.vault, unsupFirst)
}

func assertMigrateWriteUnknownNoBlindDelete(t *testing.T, ctx context.Context, g inventory.Graph, r1, r2 secret.Ref) {
	t.Helper()
	hUnk := newMigrateHarness(t, g, gate.PolicyProfileDirectOperator)
	mustPutSecret(t, hUnk.vault, r1, "v1")
	mustPutSecret(t, hUnk.vault, r2, "v2")
	var unkFirst secret.Ref
	var puts int
	hUnk.vault.putHook = func(_ context.Context, ref secret.Ref) error {
		puts++
		if puts == 1 {
			unkFirst = ref
			return nil
		}
		return io.ErrUnexpectedEOF
	}
	resUnk, err := hUnk.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{FromStore: "offline", ToStore: "os_keychain"})
	if !errors.Is(err, credential.ErrSagaUncertain) || !resUnk.DoNotRetry() || resUnk.Compensated() {
		t.Fatalf("写入未知故障期望 ErrSagaUncertain & DoNotRetry: doNotRetry=%v comp=%v err=%v", resUnk.DoNotRetry(), resUnk.Compensated(), err)
	}
	mustAssertSecretEquals(t, hUnk.vault, unkFirst, "v1")
	assertLastAuditOutcomeUnknown(t, hUnk.auditClust)
}

func assertMigrateCASConflictAndCompFail(t *testing.T, ctx context.Context, g inventory.Graph, r1, r2 secret.Ref) {
	t.Helper()
	hCAS := newMigrateHarness(t, g, gate.PolicyProfileDirectOperator)
	mustPutSecret(t, hCAS.vault, r1, "v1")
	mustPutSecret(t, hCAS.vault, r2, "v2")
	baseSnap, _ := hCAS.store.Load(ctx)
	staleRev, _ := ports.ParseRevision("rev-stale-999")
	if _, err := hCAS.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{
		FromStore: "offline", ToStore: "os_keychain", ExpectedRevision: algebraic.Some(staleRev),
	}); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("前置过期 ExpectedRevision 期望 ErrRevisionConflict，实际=%v", err)
	}
	var casStaged []secret.Ref
	hCAS.vault.putHook = func(pCtx context.Context, ref secret.Ref) error {
		casStaged = append(casStaged, ref)
		if len(casStaged) == 2 {
			_, _ = hCAS.store.CommitCAS(pCtx, baseSnap.Revision(), baseSnap.Graph())
		}
		return nil
	}
	resCAS, err := hCAS.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{FromStore: "offline", ToStore: "os_keychain"})
	if !errors.Is(err, credential.ErrSagaRolledBack) || !errors.Is(err, ports.ErrRevisionConflict) || !resCAS.Compensated() {
		t.Fatalf("CAS 冲突补偿失配: comp=%v err=%v", resCAS.Compensated(), err)
	}
	for _, sRef := range casStaged {
		assertSecretAbsent(t, hCAS.vault, sRef)
	}

	hCompFail := newMigrateHarness(t, g, gate.PolicyProfileDirectOperator)
	mustPutSecret(t, hCompFail.vault, r1, "v1")
	hCompFail.vault.deleteHook = func(_ context.Context, _ secret.Ref, _ int) error {
		return io.ErrUnexpectedEOF
	}
	resCF, err := hCompFail.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{FromStore: "offline", ToStore: "os_keychain"})
	if !errors.Is(err, credential.ErrSagaUncertain) || !resCF.DoNotRetry() || resCF.Compensated() {
		t.Fatalf("补偿失败期望 ErrSagaUncertain & DoNotRetry: doNotRetry=%v comp=%v err=%v", resCF.DoNotRetry(), resCF.Compensated(), err)
	}
	assertLastAuditOutcomeUnknown(t, hCompFail.auditClust)
}

func TestMigrateSecrets_INVF3AppliedNotDurableAndOutcomeUnknown(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	r1 := mustRef(t, "offline", "invf3-1")
	g := buildMigrateSixLocGraph(t, migrateSixLocRefs{
		shared:   r1,
		keyPass:  mustRef(t, "keep_store", "k"),
		totp:     mustRef(t, "keep_store", "t"),
		rule:     mustRef(t, "keep_store", "r"),
		keepRule: mustRef(t, "keep_store", "p"),
	}, []string{"offline", "os_keychain", "keep_store"})

	hAND := newMigrateHarness(t, g, gate.PolicyProfileDirectOperator)
	mustPutSecret(t, hAND.vault, r1, "invf3-secret")
	revNext, _ := ports.ParseRevision("rev-and-1")
	durAND, _ := ports.NewDurabilityAppliedNotDurable(algebraic.Some(revNext), "fsync failed")
	hAND.store.InjectNextDurability(durAND)

	resAND, err := hAND.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{
		FromStore: "offline", ToStore: "os_keychain", DeleteSource: true, SetDefault: true,
	})
	if !errors.Is(err, credential.ErrUncertainDurability) || !resAND.IsValid() ||
		!resAND.UncertainDurability() || !resAND.DoNotRetry() || resAND.Committed() || resAND.ConfigSynced() {
		t.Fatalf("Applied && !Durable 失配: unc=%v dnr=%v comm=%v sync=%v err=%v",
			resAND.UncertainDurability(), resAND.DoNotRetry(), resAND.Committed(), resAND.ConfigSynced(), err)
	}
	dstAND, _ := resAND.Items()[0].TargetRef.Get()
	mustAssertSecretEquals(t, hAND.vault, dstAND, "invf3-secret")
	mustAssertSecretEquals(t, hAND.vault, r1, "invf3-secret")
	if len(hAND.syncer.snapshotCalls()) != 0 {
		t.Fatalf("Applied && !Durable 严禁同步 default_store: %v", hAND.syncer.snapshotCalls())
	}
	assertLastAuditOutcomeUnknown(t, hAND.auditClust)

	hUnk := newMigrateHarness(t, g, gate.PolicyProfileDirectOperator)
	mustPutSecret(t, hUnk.vault, r1, "invf3-unk")
	durUnk, _ := ports.NewDurabilityOutcomeUnknown("commit io timeout")
	hUnk.store.InjectNextDurability(durUnk)

	resUnk, err := hUnk.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{
		FromStore: "offline", ToStore: "os_keychain", DeleteSource: true, SetDefault: true,
	})
	if !errors.Is(err, credential.ErrSagaUncertain) || !resUnk.IsValid() ||
		!resUnk.DoNotRetry() || resUnk.Committed() || resUnk.ConfigSynced() {
		t.Fatalf("DurabilityOutcomeUnknown 失配: dnr=%v comm=%v sync=%v err=%v",
			resUnk.DoNotRetry(), resUnk.Committed(), resUnk.ConfigSynced(), err)
	}
	dstUnk, _ := resUnk.Items()[0].TargetRef.Get()
	mustAssertSecretEquals(t, hUnk.vault, dstUnk, "invf3-unk")
	mustAssertSecretEquals(t, hUnk.vault, r1, "invf3-unk")
	if len(hUnk.syncer.snapshotCalls()) != 0 {
		t.Fatalf("DurabilityOutcomeUnknown 严禁同步 default_store: %v", hUnk.syncer.snapshotCalls())
	}
	assertLastAuditOutcomeUnknown(t, hUnk.auditClust)
}

func TestMigrateSecrets_DeleteSourcePendingRetentionAndPostCommitFailures(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	r1, r2 := mustRef(t, "offline", "del-1"), mustRef(t, "offline", "pin-2")
	g := buildMigrateSixLocGraph(t, migrateSixLocRefs{
		shared:   r1,
		keyPass:  r2,
		totp:     mustRef(t, "keep_store", "t"),
		rule:     mustRef(t, "keep_store", "r"),
		keepRule: mustRef(t, "keep_store", "p"),
	}, []string{"offline", "os_keychain", "keep_store"})

	h := newMigrateHarness(t, g, gate.PolicyProfileDirectOperator)
	mustPutSecret(t, h.vault, r1, "val-del-1")
	mustPutSecret(t, h.vault, r2, "val-pin-2")
	h.pending.Set(inventory.PendingSecretRef{OwnerID: "pending_enroll:lease-9", Ref: r2})

	res, err := h.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{
		FromStore: "offline", ToStore: "os_keychain", DeleteSource: true, SetDefault: true,
	})
	if err != nil || !res.Committed() || res.SourceDeletedCount() != 1 || len(res.SourceRetained()) != 1 ||
		!res.SourceRetained()[0].Ref.Equal(r2) || !res.ConfigSynced() || res.DefaultStore() != "os_keychain" {
		t.Fatalf("DeleteSource+Pending+SetDefault 失配: comm=%v del=%d ret=%+v sync=%v def=%q err=%v",
			res.Committed(), res.SourceDeletedCount(), res.SourceRetained(), res.ConfigSynced(), res.DefaultStore(), err)
	}
	assertSecretAbsent(t, h.vault, r1)
	mustAssertSecretEquals(t, h.vault, r2, "val-pin-2")

	hPost := newMigrateHarness(t, g, gate.PolicyProfileDirectOperator)
	mustPutSecret(t, hPost.vault, r1, "v1")
	mustPutSecret(t, hPost.vault, r2, "v2")
	hPost.vault.deleteHook = func(_ context.Context, ref secret.Ref, _ int) error {
		if ref.Equal(r2) {
			return io.ErrUnexpectedEOF
		}
		return nil
	}
	hPost.syncer.err = ports.ErrPermissionDenied
	resPost, err := hPost.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{
		FromStore: "offline", ToStore: "os_keychain", DeleteSource: true, SetDefault: true,
	})
	if !errors.Is(err, credential.ErrVaultConfigSyncFailed) || !errors.Is(err, io.ErrUnexpectedEOF) ||
		!resPost.Committed() || resPost.SourceDeletedCount() != 1 || resPost.ConfigSynced() || !resPost.DoNotRetry() {
		t.Fatalf("后置双失败失配: comm=%v del=%d sync=%v dnr=%v err=%v",
			resPost.Committed(), resPost.SourceDeletedCount(), resPost.ConfigSynced(), resPost.DoNotRetry(), err)
	}
	assertLastAuditOutcomeUnknown(t, hPost.auditClust)
}

func TestMigrateSecrets_MonotoneRiskFloorAndStrictGate(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newMigrateHarness(t, inventory.EmptyGraph(), gate.PolicyProfileStrictOperator)

	if dry, err := h.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{
		FromStore: "offline", ToStore: "os_keychain", DryRun: true,
	}); err != nil || !dry.DryRun() {
		t.Fatalf("StrictOperator 下 DryRun 应放行: err=%v", err)
	}
	if _, err := h.svc.MigrateSecrets(ctx, credential.MigrateSecretsRequest{
		FromStore: "offline", ToStore: "os_keychain", Risk: algebraic.Some(security.RiskSafe),
	}); !errors.Is(err, gate.ErrApprovalRequired) {
		t.Fatalf("StrictOperator 正式迁移降级 RiskSafe 期望 ErrApprovalRequired，实际=%v", err)
	}
}
