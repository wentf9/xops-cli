package credential_test

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/ports"
)

type fakeEnrollRow struct {
	nodeName string
	addr     string
	user     string
	password string
}

type fakeEnrollImporter struct {
	format      string
	rows        []fakeEnrollRow
	lastSecrets []ports.PasswordEnrollSecret
	syncSource  string
}

func (f *fakeEnrollImporter) Format() string { return f.format }
func (f *fakeEnrollImporter) Import(context.Context, string, io.Reader) (inventory.ImportBundle, error) {
	return algebraic.Zero[inventory.ImportBundle](), errors.New("unexpected plain Import")
}
func (f *fakeEnrollImporter) ImportFile(context.Context, pathalg.LocalSourcePath, ports.FileImportOptions) (inventory.ImportBundle, error) {
	return algebraic.Zero[inventory.ImportBundle](), errors.New("unexpected plain ImportFile")
}
func (f *fakeEnrollImporter) ImportWithOptions(context.Context, string, io.Reader, ports.TabularImportOptions) (inventory.ImportBundle, error) {
	return algebraic.Zero[inventory.ImportBundle](), errors.New("unexpected plain ImportWithOptions")
}
func (f *fakeEnrollImporter) ImportFileWithOptions(context.Context, pathalg.LocalSourcePath, ports.FileImportOptions, ports.TabularImportOptions) (inventory.ImportBundle, error) {
	return algebraic.Zero[inventory.ImportBundle](), errors.New("unexpected plain ImportFileWithOptions")
}
func (f *fakeEnrollImporter) ImportFileWithPasswordEnroll(context.Context, pathalg.LocalSourcePath, ports.FileImportOptions, ports.TabularImportOptions) (ports.PasswordEnrollmentPayload, error) {
	return ports.PasswordEnrollmentPayload{}, errors.New("unexpected file enroll")
}
func (f *fakeEnrollImporter) ImportWithPasswordEnroll(_ context.Context, sourceName string, _ io.Reader, _ ports.TabularImportOptions) (ports.PasswordEnrollmentPayload, error) {
	var hosts []inventory.Host
	var idents []inventory.Identity
	var nodes []inventory.Node
	var secrets []ports.PasswordEnrollSecret
	effSrc := f.syncSource
	if effSrc == "" {
		effSrc = sourceName
	}
	for i, row := range f.rows {
		nid, _ := inventory.ParseNodeID(row.nodeName)
		hid, _ := inventory.ParseHostID("host-" + row.nodeName)
		iid, _ := inventory.ParseIdentityID("ident-" + row.nodeName)
		ep, _ := netaddr.ParseEndpoint(row.addr + ":22")
		user, _ := option.ParseUsername(row.user)
		var ss algebraic.Option[inventory.SyncSource]
		if effSrc != "" {
			if s, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
				Format: f.format, SourceKey: effSrc, ExternalID: row.nodeName,
			}); err == nil {
				ss = algebraic.Some(s)
			}
		}
		h, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep, SyncSource: ss})
		pRef, _ := secret.NewRef("xops-enroll-tmp", "p-"+string(rune('1'+i)))
		auth, _ := inventory.NewAuthPassword(pRef)
		id, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth, SyncSource: ss})
		n, _ := inventory.NewNode(inventory.NodeSpec{
			ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid),
			Options: option.UnsetOptionLayer(), Origin: inventory.NewOriginManaged(), SyncSource: ss,
		})
		hosts = append(hosts, h)
		idents = append(idents, id)
		nodes = append(nodes, n)
		secrets = append(secrets, ports.PasswordEnrollSecret{
			IdentityID:     iid,
			PlaceholderRef: pRef,
			Raw:            []byte(row.password),
		})
	}
	bundle, err := inventory.NewImportBundle(inventory.ImportBundleSpec{
		SourceFormat: f.format, Hosts: hosts, Identities: idents, Nodes: nodes,
	})
	if err != nil {
		return ports.PasswordEnrollmentPayload{}, err
	}
	f.lastSecrets = secrets
	return ports.PasswordEnrollmentPayload{Bundle: bundle, Secrets: secrets}, nil
}

type hookInventoryStore struct {
	base      *sim.SimInventoryStore
	commitFn  func(ctx context.Context, expected ports.Revision, next inventory.Graph) (ports.DurabilityOutcome, error)
	loadCount int
	mu        sync.Mutex
}

func (s *hookInventoryStore) Load(ctx context.Context) (ports.InventorySnapshot, error) {
	s.mu.Lock()
	s.loadCount++
	s.mu.Unlock()
	return s.base.Load(ctx)
}

func (s *hookInventoryStore) CommitCAS(ctx context.Context, expected ports.Revision, next inventory.Graph) (ports.DurabilityOutcome, error) {
	if s.commitFn != nil {
		return s.commitFn(ctx, expected, next)
	}
	return s.base.CommitCAS(ctx, expected, next)
}

type enrollTestEnv struct {
	*migrateHarness
	hookStore *hookInventoryStore
	svc       *credential.Service
}

func newEnrollTestEnv(t *testing.T, g inventory.Graph, profile gate.PolicyProfileKind) *enrollTestEnv {
	t.Helper()
	h := newMigrateHarness(t, g, profile)
	hs := &hookInventoryStore{base: h.store}
	svc, err := credential.NewService(credential.ServiceConfig{
		Gate:                    h.gate,
		Vault:                   h.vault,
		VaultControlRouter:      h.router,
		VaultDefaultStoreSyncer: h.syncer,
		KnownStores:             []string{"offline", "os_keychain", "keep_store"},
		DefaultVaultStore:       "offline",
		Store:                   hs,
		Interaction:             h.ui,
		Clock:                   h.clk,
		Entropy:                 h.rng.Fork(),
		PendingRefs:             h.pending,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &enrollTestEnv{migrateHarness: h, hookStore: hs, svc: svc}
}

func makeEnrollHooks(imp ports.FormatImporter, strict bool) credential.EnrollImportHooks {
	return credential.EnrollImportHooks{
		StrictAgentOrMCP:  strict,
		Importers:         map[string]ports.FormatImporter{imp.Format(): imp},
		ErrImportConflict: errors.New("import conflict"),
	}
}

func baseEnrollReq(format, target string, syncMode inventory.ImportSyncMode) credential.EnrollBatchRequest {
	sc, _ := inventory.NewSyncScope(format, "fleet."+format)
	return credential.EnrollBatchRequest{
		Format:        format,
		SourceName:    "fleet." + format,
		Reader:        newEmptyReader(),
		SymlinkPolicy: pathalg.SymlinkReject,
		SyncMode:      syncMode,
		SyncScope:     algebraic.Some(sc),
		TargetStore:   target,
	}
}

type emptyReader struct{}

func newEmptyReader() io.Reader              { return emptyReader{} }
func (emptyReader) Read([]byte) (int, error) { return 0, io.EOF }

func TestEnrollImportBatch_ValidationAndStrictDeny(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	env := newEnrollTestEnv(t, inventory.EmptyGraph(), gate.PolicyProfileDirectOperator)
	imp := &fakeEnrollImporter{format: "csv", rows: []fakeEnrollRow{{"w1", "192.0.2.1", "ops", "pw1"}}}

	if _, err := env.svc.EnrollImportBatch(ctx, makeEnrollHooks(imp, true), baseEnrollReq("csv", "offline", inventory.ImportSyncAddOnly)); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("StrictAgentOrMCP must fail with ErrAuthorizationDenied, got %v", err)
	}
	sshHooks := makeEnrollHooks(&fakeEnrollImporter{format: "openssh"}, false)
	if _, err := env.svc.EnrollImportBatch(ctx, sshHooks, baseEnrollReq("openssh", "offline", inventory.ImportSyncAddOnly)); !errors.Is(err, credential.ErrInvalidRequest) {
		t.Fatalf("openssh format must fail, got %v", err)
	}
	for _, storeName := range []string{"none", "unknown_store"} {
		req := baseEnrollReq("csv", storeName, inventory.ImportSyncAddOnly)
		_, err := env.svc.EnrollImportBatch(ctx, makeEnrollHooks(imp, false), req)
		if err == nil {
			t.Fatalf("store %q must be rejected", storeName)
		}
	}
}

func TestEnrollImportBatch_PlanDryRunAndLiveApply(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	env := newEnrollTestEnv(t, inventory.EmptyGraph(), gate.PolicyProfileDirectOperator)
	imp := &fakeEnrollImporter{format: "csv", rows: []fakeEnrollRow{
		{"web-1", "192.0.2.1", "ops", "pw-one"},
		{"web-2", "192.0.2.2", "ops", "pw-two"},
	}}
	if err := env.vOffline.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	env.ui.SetReplies("sim-text", []byte("sim-default-master"))

	planReq := baseEnrollReq("csv", "offline", inventory.ImportSyncAddOnly)
	planReq.PlanOnly = true
	planRes, err := env.svc.EnrollImportBatch(ctx, makeEnrollHooks(imp, false), planReq)
	if err != nil {
		t.Fatalf("plan failed: %v", err)
	}
	if !planRes.PlanOnly() || planRes.Applied() || planRes.PasswordsToEnroll() != 2 || planRes.TargetStore() != "offline" {
		t.Fatalf("unexpected plan result: %+v", planRes)
	}
	if env.vault.totalCalls.Load() != 0 || !env.vOffline.IsLocked() {
		t.Fatalf("plan must perform zero vault calls and keep store locked (calls=%d locked=%v)", env.vault.totalCalls.Load(), env.vOffline.IsLocked())
	}
	assertSecretsZeroed(t, imp.lastSecrets)

	dryReq := baseEnrollReq("csv", "offline", inventory.ImportSyncAddOnly)
	dryReq.DryRun = true
	dryRes, err := env.svc.EnrollImportBatch(ctx, makeEnrollHooks(imp, false), dryReq)
	if err != nil || !dryRes.DryRun() || dryRes.Applied() || env.vault.totalCalls.Load() != 0 {
		t.Fatalf("dry-run failed: res=%+v err=%v calls=%d", dryRes, err, env.vault.totalCalls.Load())
	}

	liveRes, err := env.svc.EnrollImportBatch(ctx, makeEnrollHooks(imp, false), baseEnrollReq("csv", "offline", inventory.ImportSyncUpsert))
	if err != nil {
		t.Fatalf("live enroll failed: %v", err)
	}
	if !liveRes.Applied() || liveRes.EnrolledPasswords() != 2 || liveRes.ReusedPasswords() != 0 {
		t.Fatalf("unexpected live result: %+v", liveRes)
	}
	assertSecretsZeroed(t, imp.lastSecrets)

	snap, _ := env.hookStore.Load(ctx)
	refs := collectPasswordRefs(snap.Graph())
	if len(refs) != 2 || refs[0].Equal(refs[1]) {
		t.Fatalf("expected 2 distinct enrolled password refs, got %v", refs)
	}
	for _, r := range refs {
		if r.Store() != "offline" {
			t.Fatalf("unexpected store %s (placeholder leaked?)", r.Store())
		}
	}

	// Re-import unchanged under --sync: zero vault writes, reused=2, applied=false.
	assertEnrollSyncReuseAndRotate(t, ctx, env, imp, refs)
}

func assertEnrollSyncReuseAndRotate(t *testing.T, ctx context.Context, env *enrollTestEnv, imp *fakeEnrollImporter, refs []secret.Ref) {
	t.Helper()
	callsBefore := env.vault.totalCalls.Load()
	reuseRes, err := env.svc.EnrollImportBatch(ctx, makeEnrollHooks(imp, false), baseEnrollReq("csv", "offline", inventory.ImportSyncUpsert))
	if err != nil {
		t.Fatalf("sync reuse failed: %v", err)
	}
	if reuseRes.Applied() || reuseRes.EnrolledPasswords() != 0 || reuseRes.ReusedPasswords() != 2 {
		t.Fatalf("unexpected reuse result: %+v", reuseRes)
	}
	if env.vault.totalCalls.Load()-callsBefore != 2 {
		t.Fatalf("sync reuse should only read-compare 2 existing secrets, delta=%d", env.vault.totalCalls.Load()-callsBefore)
	}

	// Rotate web-1 password while keeping web-2 unchanged; web-1 old ref is GC'd.
	rotImp := &fakeEnrollImporter{format: "csv", rows: []fakeEnrollRow{
		{"web-1", "192.0.2.1", "ops", "pw-one-rotated"},
		{"web-2", "192.0.2.2", "ops", "pw-two"},
	}}
	rotRes, err := env.svc.EnrollImportBatch(ctx, makeEnrollHooks(rotImp, false), baseEnrollReq("csv", "offline", inventory.ImportSyncUpsert))
	if err != nil {
		t.Fatalf("sync rotate failed: %v", err)
	}
	if !rotRes.Applied() || rotRes.EnrolledPasswords() != 1 || rotRes.ReusedPasswords() != 1 || rotRes.OldSecretsDeleted() != 1 {
		t.Fatalf("unexpected rotate result: %+v", rotRes)
	}
	if !errors.Is(env.vOffline.WithSecret(ctx, refs[0], func(*secret.SecretBox) error { return nil }), ports.ErrSecretNotFound) {
		snapAfter, _ := env.hookStore.Load(ctx)
		stillUsed := false
		for _, r := range collectPasswordRefs(snapAfter.Graph()) {
			if r.Equal(refs[0]) {
				stillUsed = true
			}
		}
		if !stillUsed {
			t.Fatalf("replaced old ref %s was not deleted", refs[0])
		}
	}
}

func TestEnrollImportBatch_CompensationAndUncertainDurability(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// 1) Mid-batch write failure (permission denied / read-only) compensates prior writes.
	envWrite := newEnrollTestEnv(t, inventory.EmptyGraph(), gate.PolicyProfileDirectOperator)
	putCalls := 0
	var seenPuts []secret.Ref
	envWrite.vault.putHook = func(_ context.Context, ref secret.Ref) error {
		putCalls++
		if putCalls == 2 {
			return ports.ErrPermissionDenied
		}
		seenPuts = append(seenPuts, ref)
		return nil
	}
	imp2 := &fakeEnrollImporter{format: "csv", rows: []fakeEnrollRow{
		{"w1", "192.0.2.1", "ops", "pw1"},
		{"w2", "192.0.2.2", "ops", "pw2"},
	}}
	resWrite, err := envWrite.svc.EnrollImportBatch(ctx, makeEnrollHooks(imp2, false), baseEnrollReq("csv", "offline", inventory.ImportSyncAddOnly))
	if !errors.Is(err, credential.ErrSagaRolledBack) || !resWrite.Compensated() || resWrite.Applied() {
		t.Fatalf("mid-batch write failure must roll back & compensate: res=%+v err=%v", resWrite, err)
	}
	if len(seenPuts) != 1 || envWrite.vault.deleteCounts[seenPuts[0]] != 1 {
		t.Fatalf("expected 1st written ref compensated, seen=%v deletes=%v", seenPuts, envWrite.vault.deleteCounts)
	}

	// 2) Readback mismatch compensates written refs including currentDst.
	envRB := newEnrollTestEnv(t, inventory.EmptyGraph(), gate.PolicyProfileDirectOperator)
	var rbRefs []secret.Ref
	envRB.vault.putHook = func(_ context.Context, ref secret.Ref) error {
		rbRefs = append(rbRefs, ref)
		return nil
	}
	envRB.vault.withHook = func(context.Context, secret.Ref, int) error {
		return ports.ErrSecretVerifyFailed
	}
	imp1 := &fakeEnrollImporter{format: "csv", rows: []fakeEnrollRow{{"w1", "192.0.2.1", "ops", "pw1"}}}
	resRB, err := envRB.svc.EnrollImportBatch(ctx, makeEnrollHooks(imp1, false), baseEnrollReq("csv", "offline", inventory.ImportSyncAddOnly))
	if !errors.Is(err, credential.ErrSagaRolledBack) || !resRB.Compensated() || len(rbRefs) != 1 || envRB.vault.deleteCounts[rbRefs[0]] != 1 {
		t.Fatalf("readback failure must compensate current ref: res=%+v err=%v deletes=%v", resRB, err, envRB.vault.deleteCounts)
	}

	// 3) CAS RevisionConflict compensates all written refs.
	envCAS := newEnrollTestEnv(t, inventory.EmptyGraph(), gate.PolicyProfileDirectOperator)
	var casRefs []secret.Ref
	envCAS.vault.putHook = func(_ context.Context, ref secret.Ref) error {
		casRefs = append(casRefs, ref)
		return nil
	}
	envCAS.hookStore.commitFn = func(context.Context, ports.Revision, inventory.Graph) (ports.DurabilityOutcome, error) {
		return algebraic.Zero[ports.DurabilityOutcome](), ports.ErrRevisionConflict
	}
	resCAS, err := envCAS.svc.EnrollImportBatch(ctx, makeEnrollHooks(imp2, false), baseEnrollReq("csv", "offline", inventory.ImportSyncAddOnly))
	if !errors.Is(err, credential.ErrSagaRolledBack) || !resCAS.Compensated() || len(casRefs) != 2 ||
		envCAS.vault.deleteCounts[casRefs[0]] != 1 || envCAS.vault.deleteCounts[casRefs[1]] != 1 {
		t.Fatalf("CAS conflict must compensate all written refs: res=%+v err=%v deletes=%v", resCAS, err, envCAS.vault.deleteCounts)
	}

	// 4) Uncertain durability preserves written refs and sets DoNotRetry=true.
	envUnc := newEnrollTestEnv(t, inventory.EmptyGraph(), gate.PolicyProfileDirectOperator)
	var uncRefs []secret.Ref
	envUnc.vault.putHook = func(_ context.Context, ref secret.Ref) error {
		uncRefs = append(uncRefs, ref)
		return nil
	}
	rev2, _ := ports.ParseRevision("rev-uncertain")
	envUnc.hookStore.commitFn = func(context.Context, ports.Revision, inventory.Graph) (ports.DurabilityOutcome, error) {
		out, oErr := ports.NewDurabilityAppliedNotDurable(algebraic.Some(rev2), "fsync failed")
		if oErr != nil {
			return algebraic.Zero[ports.DurabilityOutcome](), oErr
		}
		return out, errors.New("fsync failed")
	}
	resUnc, err := envUnc.svc.EnrollImportBatch(ctx, makeEnrollHooks(imp1, false), baseEnrollReq("csv", "offline", inventory.ImportSyncAddOnly))
	if !errors.Is(err, credential.ErrUncertainDurability) || !resUnc.UncertainDurability() || !resUnc.DoNotRetry() || resUnc.Compensated() {
		t.Fatalf("uncertain durability contract violated: res=%+v err=%v", resUnc, err)
	}
	if len(uncRefs) != 1 || envUnc.vault.deleteCounts[uncRefs[0]] != 0 {
		t.Fatalf("uncertain durability MUST NOT delete written refs: deletes=%v", envUnc.vault.deleteCounts)
	}

	// 5) Context canceled during PutAndVerify fails closed as uncertain (DoNotRetry=true),
	//    while canceling between item 1 completing and item 2 starting compensates item 1.
	envCtxDur := newEnrollTestEnv(t, inventory.EmptyGraph(), gate.PolicyProfileDirectOperator)
	cCtxDur, cancelDur := context.WithCancel(ctx)
	envCtxDur.vault.putHook = func(_ context.Context, _ secret.Ref) error {
		cancelDur()
		return nil
	}
	resCtxDur, err := envCtxDur.svc.EnrollImportBatch(cCtxDur, makeEnrollHooks(imp2, false), baseEnrollReq("csv", "offline", inventory.ImportSyncAddOnly))
	if !errors.Is(err, credential.ErrSagaUncertain) || !resCtxDur.DoNotRetry() || resCtxDur.Compensated() {
		t.Fatalf("ctx cancel during PutAndVerify must fail closed as uncertain: res=%+v err=%v", resCtxDur, err)
	}

	envCtx := newEnrollTestEnv(t, inventory.EmptyGraph(), gate.PolicyProfileDirectOperator)
	cCtx, cancel := context.WithCancel(ctx)
	var ctxRefs []secret.Ref
	ctxCancelVault := &afterFirstPutCancelVault{base: envCtx.vault, cancel: cancel, onPut: func(ref secret.Ref) {
		ctxRefs = append(ctxRefs, ref)
	}}
	ctxSvc, err := credential.NewService(credential.ServiceConfig{
		Gate: envCtx.gate, Vault: ctxCancelVault, VaultControlRouter: envCtx.router,
		VaultDefaultStoreSyncer: envCtx.syncer, KnownStores: []string{"offline"},
		DefaultVaultStore: "offline", Store: envCtx.hookStore, Interaction: envCtx.ui,
		Clock: envCtx.clk, Entropy: envCtx.rng.Fork(), PendingRefs: envCtx.pending,
	})
	if err != nil {
		t.Fatal(err)
	}
	resCtx, err := ctxSvc.EnrollImportBatch(cCtx, makeEnrollHooks(imp2, false), baseEnrollReq("csv", "offline", inventory.ImportSyncAddOnly))
	if !errors.Is(err, credential.ErrSagaRolledBack) || !resCtx.Compensated() || len(ctxRefs) != 1 || envCtx.vault.deleteCounts[ctxRefs[0]] != 1 {
		t.Fatalf("ctx cancel between items must compensate prior write: res=%+v err=%v deletes=%v", resCtx, err, envCtx.vault.deleteCounts)
	}
}

type afterFirstPutCancelVault struct {
	base   ports.SecretVault
	cancel context.CancelFunc
	onPut  func(secret.Ref)
	puts   int
}

//xops:syncclosure
//xops:borrowed
func (v *afterFirstPutCancelVault) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	err := v.base.WithSecret(ctx, ref, func(box *secret.SecretBox) error { return fn(box) })
	if err == nil && v.puts == 1 {
		v.cancel()
	}
	return err
}

func (v *afterFirstPutCancelVault) PutAndVerify(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	if err := v.base.PutAndVerify(ctx, ref, box); err != nil {
		return err
	}
	v.puts++
	if v.onPut != nil {
		v.onPut(ref)
	}
	return nil
}

func (v *afterFirstPutCancelVault) Delete(ctx context.Context, ref secret.Ref) error {
	return v.base.Delete(ctx, ref)
}

func TestEnrollImportBatch_RetainsSharedOldSecretOnSyncRotate(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	sharedRef, _ := secret.NewRef("offline", "shared-old")
	ep, _ := netaddr.ParseEndpoint("192.0.2.1:22")
	hid, _ := inventory.ParseHostID("host-w1")
	iid1, _ := inventory.ParseIdentityID("ident-w1")
	iid2, _ := inventory.ParseIdentityID("ident-other")
	nid1, _ := inventory.ParseNodeID("w1")
	user, _ := option.ParseUsername("ops")
	ss, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "csv", SourceKey: "fleet.csv", ExternalID: "w1"})
	auth, _ := inventory.NewAuthPassword(sharedRef)
	h1, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep, SyncSource: algebraic.Some(ss)})
	id1, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid1, User: user, Auth: auth, SyncSource: algebraic.Some(ss)})
	id2, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid2, User: user, Auth: auth})
	n1, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid1, HostRef: hid, IdentityRef: algebraic.Some(iid1),
		Options: option.UnsetOptionLayer(), Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(ss),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h1}, Identities: []inventory.Identity{id1, id2}, Nodes: []inventory.Node{n1},
		KnownStores: []string{"offline"},
	})
	if err != nil {
		t.Fatal(err)
	}
	env := newEnrollTestEnv(t, g, gate.PolicyProfileDirectOperator)
	if err := secret.WithBytes([]byte("old-pw"), func(b *secret.SecretBox) error {
		return env.vOffline.PutAndVerify(ctx, sharedRef, b)
	}); err != nil {
		t.Fatal(err)
	}
	imp := &fakeEnrollImporter{format: "csv", rows: []fakeEnrollRow{{"w1", "192.0.2.1", "ops", "new-pw"}}}
	res, err := env.svc.EnrollImportBatch(ctx, makeEnrollHooks(imp, false), baseEnrollReq("csv", "offline", inventory.ImportSyncUpsert))
	if err != nil {
		t.Fatalf("rotate failed: %v report=%+v", err, res.Report())
	}
	if !res.Applied() || res.EnrolledPasswords() != 1 || res.OldSecretsDeleted() != 0 || len(res.OldSecretsRetained()) != 1 {
		t.Fatalf("shared old ref must be retained, not deleted: %+v", res)
	}
	if env.vault.deleteCounts[sharedRef] != 0 {
		t.Fatalf("shared old ref must never be deleted: %v", env.vault.deleteCounts)
	}
}

func collectPasswordRefs(g inventory.Graph) []secret.Ref {
	var out []secret.Ref
	for _, id := range g.Identities() {
		if pw, ok := id.Auth().(*inventory.AuthPassword); ok {
			if r, has := pw.PasswordRef().Get(); has {
				out = append(out, r)
			}
		}
	}
	slices.SortFunc(out, func(a, b secret.Ref) int {
		if a.String() < b.String() {
			return -1
		}
		if a.String() > b.String() {
			return 1
		}
		return 0
	})
	return out
}

func assertSecretsZeroed(t *testing.T, secs []ports.PasswordEnrollSecret) {
	t.Helper()
	for i, s := range secs {
		for _, b := range s.Raw {
			if b != 0 {
				t.Fatalf("secret[%d].Raw was not cleared after EnrollImportBatch", i)
			}
		}
	}
}

func TestEnrollImportBatch_StrictOperatorNodeOverridesAndApprovalBinding(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	baseEnv := newEnrollTestEnv(t, inventory.EmptyGraph(), gate.PolicyProfileStrictOperator)
	rAppr, _ := security.NewNodeOverrideRuleWithFloor("prod-appr*", security.RiskSafe, security.DecisionKindNeedApproval)
	rDeny, _ := security.NewNodeOverrideRuleWithFloor("prod-deny*", security.RiskSafe, security.DecisionKindDeny)
	ov, err := security.NewNodeOverrides(rAppr, rDeny)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NodeOverrides:     algebraic.Some(ov),
	})
	if err != nil {
		t.Fatal(err)
	}
	sink, err := baseEnv.auditClust.NewSinkFromEntropy(baseEnv.rng.Fork())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	strictGate, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictOperator, Policy: pol, AuditSink: sink,
		Clock: baseEnv.clk, Entropy: baseEnv.rng.Fork(),
	})
	if err != nil {
		t.Fatal(err)
	}
	strictSvc, err := credential.NewService(credential.ServiceConfig{
		Gate: strictGate, Vault: baseEnv.vault, VaultControlRouter: baseEnv.router,
		VaultDefaultStoreSyncer: baseEnv.syncer, KnownStores: []string{"offline", "os_keychain"},
		DefaultVaultStore: "offline", Store: baseEnv.hookStore, Interaction: baseEnv.ui,
		Clock: baseEnv.clk, Entropy: baseEnv.rng.Fork(), PendingRefs: baseEnv.pending,
	})
	if err != nil {
		t.Fatal(err)
	}

	const pwPlain = "TopSecret!Override99"
	denyImp := &fakeEnrollImporter{format: "csv", rows: []fakeEnrollRow{{"prod-deny-1", "192.0.2.50", "ops", pwPlain}}}
	if _, err := strictSvc.EnrollImportBatch(ctx, makeEnrollHooks(denyImp, false), baseEnrollReq("csv", "offline", inventory.ImportSyncAddOnly)); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("prod-deny-1 must fail with ErrAuthorizationDenied, got %v", err)
	}
	assertSecretsZeroed(t, denyImp.lastSecrets)

	apprImp := &fakeEnrollImporter{format: "csv", rows: []fakeEnrollRow{{"prod-appr-1", "192.0.2.51", "ops", pwPlain}}}
	reqNoAppr := baseEnrollReq("csv", "offline", inventory.ImportSyncAddOnly)
	if _, err := strictSvc.EnrollImportBatch(ctx, makeEnrollHooks(apprImp, false), reqNoAppr); !errors.Is(err, gate.ErrApprovalRequired) {
		t.Fatalf("prod-appr-1 without approver must fail with ErrApprovalRequired, got %v", err)
	}
	assertSecretsZeroed(t, apprImp.lastSecrets)

	tamper := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	tamper.SetDecision(ports.ApprovalDecisionApproved)
	tamper.SetTamperDigest(true)
	reqTamper := baseEnrollReq("csv", "offline", inventory.ImportSyncAddOnly)
	reqTamper.Approver = tamper
	if _, err := strictSvc.EnrollImportBatch(ctx, makeEnrollHooks(apprImp, false), reqTamper); !errors.Is(err, gate.ErrApprovalMismatch) {
		t.Fatalf("tampered approval must fail with ErrApprovalMismatch, got %v", err)
	}
	assertSecretsZeroed(t, apprImp.lastSecrets)
	if baseEnv.vault.totalCalls.Load() != 0 {
		t.Fatalf("denied/mismatched runs must make zero vault calls, got %d", baseEnv.vault.totalCalls.Load())
	}

	okAppr := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	okAppr.SetDecision(ports.ApprovalDecisionApproved)
	reqOK := baseEnrollReq("csv", "offline", inventory.ImportSyncAddOnly)
	reqOK.Approver = okAppr
	reqOK.ColumnMap = map[string]string{"密码": "password"}
	resOK, err := strictSvc.EnrollImportBatch(ctx, makeEnrollHooks(apprImp, false), reqOK)
	if err != nil || !resOK.Applied() || resOK.EnrolledPasswords() != 1 {
		t.Fatalf("prod-appr-1 with valid approver failed: res=%+v err=%v", resOK, err)
	}
	assertSecretsZeroed(t, apprImp.lastSecrets)
	assertAuditFreeOfPlaintextAndBound(t, baseEnv.auditClust.Entries(), pwPlain, "prod-appr-1", "offline")
}

func assertAuditFreeOfPlaintextAndBound(t *testing.T, entries []ports.AuditEntry, pwPlain, wantNode, wantStore string) {
	t.Helper()
	foundBound := false
	for _, e := range entries {
		b := e.Binding()
		if strings.Contains(b.Action(), pwPlain) || strings.Contains(e.Reason(), pwPlain) ||
			strings.Contains(e.Summary(), pwPlain) || strings.Contains(e.Command(), pwPlain) {
			t.Fatal("audit entry leaked plaintext password")
		}
		params := b.Parameters()
		for k, v := range params {
			if strings.Contains(k, pwPlain) || strings.Contains(v, pwPlain) {
				t.Fatal("audit parameter leaked plaintext password")
			}
		}
		nodeMatch := b.NodeID() == wantNode || slices.Contains(b.NodeIDs(), wantNode)
		if nodeMatch && params["target_store"] == wantStore && params["sync_source"] == "fleet.csv" &&
			params["symlink_policy"] == "reject" && params["column_map"] != "" {
			foundBound = true
		}
	}
	if !foundBound {
		t.Fatalf("expected audit entry bound to node %q, store %q, and full import params", wantNode, wantStore)
	}
}

func TestEnrollImportBatch_CrossStoreTargetDoesNotReuseOldStore(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	env := newEnrollTestEnv(t, inventory.EmptyGraph(), gate.PolicyProfileDirectOperator)
	imp := &fakeEnrollImporter{format: "csv", rows: []fakeEnrollRow{{"w1", "192.0.2.1", "ops", "same-pw"}}}

	res1, err := env.svc.EnrollImportBatch(ctx, makeEnrollHooks(imp, false), baseEnrollReq("csv", "offline", inventory.ImportSyncUpsert))
	if err != nil || !res1.Applied() || res1.EnrolledPasswords() != 1 {
		t.Fatalf("initial enroll failed: res=%+v err=%v", res1, err)
	}
	snap1, _ := env.hookStore.Load(ctx)
	oldRefs := collectPasswordRefs(snap1.Graph())
	if len(oldRefs) != 1 || oldRefs[0].Store() != "offline" {
		t.Fatalf("expected initial ref in offline, got %v", oldRefs)
	}

	res2, err := env.svc.EnrollImportBatch(ctx, makeEnrollHooks(imp, false), baseEnrollReq("csv", "os_keychain", inventory.ImportSyncUpsert))
	if err != nil {
		t.Fatalf("cross-store sync enroll failed: %v", err)
	}
	if !res2.Applied() || res2.EnrolledPasswords() != 1 || res2.ReusedPasswords() != 0 || res2.OldSecretsDeleted() != 1 {
		t.Fatalf("cross-store sync must enroll in new store & delete old ref, not reuse: %+v", res2)
	}
	snap2, _ := env.hookStore.Load(ctx)
	newRefs := collectPasswordRefs(snap2.Graph())
	if len(newRefs) != 1 || newRefs[0].Store() != "os_keychain" {
		t.Fatalf("expected migrated ref in os_keychain, got %v", newRefs)
	}
	if err := env.vOffline.WithSecret(ctx, oldRefs[0], func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("old ref in offline must be GC'd, got %v", err)
	}
	if err := env.vKeychain.WithSecret(ctx, newRefs[0], func(b *secret.SecretBox) error {
		return secret.WithBytes([]byte("same-pw"), func(exp *secret.SecretBox) error {
			if !b.Equal(exp) {
				return errors.New("mismatch")
			}
			return nil
		})
	}); err != nil {
		t.Fatalf("new ref in os_keychain verification failed: %v", err)
	}
}

func TestEnrollImportBatch_RenamedSyncedIdentityReuseAndRotate(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	oldRef, _ := secret.NewRef("offline", "old-custom")
	ep, _ := netaddr.ParseEndpoint("192.0.2.1:22")
	hid, _ := inventory.ParseHostID("host-w1")
	customIID, _ := inventory.ParseIdentityID("custom-w1")
	nid, _ := inventory.ParseNodeID("w1")
	user, _ := option.ParseUsername("ops")
	ss, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "csv", SourceKey: "fleet.csv", ExternalID: "w1"})
	auth, _ := inventory.NewAuthPassword(oldRef)
	h1, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep, SyncSource: algebraic.Some(ss)})
	id1, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: customIID, User: user, Auth: auth, SyncSource: algebraic.Some(ss)})
	n1, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(customIID),
		Options: option.UnsetOptionLayer(), Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(ss),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h1}, Identities: []inventory.Identity{id1}, Nodes: []inventory.Node{n1},
		KnownStores: []string{"offline"},
	})
	if err != nil {
		t.Fatal(err)
	}
	env := newEnrollTestEnv(t, g, gate.PolicyProfileDirectOperator)
	if err := secret.WithBytes([]byte("pw-same"), func(b *secret.SecretBox) error {
		return env.vOffline.PutAndVerify(ctx, oldRef, b)
	}); err != nil {
		t.Fatal(err)
	}

	// Same password hits renamed custom-w1 via SyncSource and reuses oldRef.
	sameImp := &fakeEnrollImporter{format: "csv", rows: []fakeEnrollRow{{"w1", "192.0.2.1", "ops", "pw-same"}}}
	reuseRes, err := env.svc.EnrollImportBatch(ctx, makeEnrollHooks(sameImp, false), baseEnrollReq("csv", "offline", inventory.ImportSyncUpsert))
	if err != nil || reuseRes.Applied() || reuseRes.EnrolledPasswords() != 0 || reuseRes.ReusedPasswords() != 1 {
		t.Fatalf("renamed synced identity reuse failed: res=%+v err=%v", reuseRes, err)
	}

	// Changed password rotates custom-w1 and GCs oldRef without placeholder leak.
	rotImp := &fakeEnrollImporter{format: "csv", rows: []fakeEnrollRow{{"w1", "192.0.2.1", "ops", "pw-rotated"}}}
	rotRes, err := env.svc.EnrollImportBatch(ctx, makeEnrollHooks(rotImp, false), baseEnrollReq("csv", "offline", inventory.ImportSyncUpsert))
	if err != nil || !rotRes.Applied() || rotRes.EnrolledPasswords() != 1 || rotRes.OldSecretsDeleted() != 1 {
		t.Fatalf("renamed synced identity rotate failed: res=%+v err=%v", rotRes, err)
	}
	if err := env.vOffline.WithSecret(ctx, oldRef, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("renamed identity oldRef must be GC'd, got %v", err)
	}
	snapAfter, _ := env.hookStore.Load(ctx)
	if len(snapAfter.Graph().Identities()) != 1 || snapAfter.Graph().Identities()[0].ID() != customIID {
		t.Fatalf("renamed identity ID must be preserved: %+v", snapAfter.Graph().Identities())
	}
}
