package cmdasset_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type slice4Stub struct {
	*p4ProfileStub
	graph             inventory.Graph
	sagaCalls         int
	createIdentCalls  int
	updateIdentCalls  int
	bundleCalls       int
	verifyNewErr      error
	probeErr          error
	lastSagaNewRef    secret.Ref
	lastPinnedRefs    []secret.Ref
	lastPendingSawRef secret.Ref
}

func (s *slice4Stub) GetInventorySnapshot(_ context.Context, _ engine.InventoryQueryRequest) (snap engine.InventorySnapshot, err error) {
	return snap, engine.ErrNotFound
}

func (s *slice4Stub) GetIdentity(_ context.Context, id inventory.IdentityID, _ engine.InventoryQueryRequest) (it inventory.Identity, rev engine.Revision, err error) {
	rev, _ = engine.ParseRevision("rev-s4")
	if s.graph.IsValid() {
		for _, item := range s.graph.Identities() {
			if item.ID().Equal(id) {
				return item, rev, nil
			}
		}
		return it, rev, engine.ErrNotFound
	}
	return s.p4ProfileStub.GetIdentity(context.Background(), id, engine.InventoryQueryRequest{})
}

func (s *slice4Stub) CreateIdentity(_ context.Context, req engine.IdentityMutationRequest) (res engine.MutationResult, err error) {
	s.createIdentCalls++
	s.lastIdentMut = req
	return res, nil
}

func (s *slice4Stub) UpdateIdentity(_ context.Context, req engine.IdentityMutationRequest) (res engine.MutationResult, err error) {
	s.updateIdentCalls++
	s.lastIdentMut = req
	return res, nil
}

func (s *slice4Stub) UpsertManagedNodeBundle(_ context.Context, req engine.UpsertManagedNodeBundleRequest) (res engine.MutationResult, err error) {
	s.bundleCalls++
	s.bundleCalled = true
	s.lastBundleReq = req
	return res, nil
}

func (s *slice4Stub) LookupNode(_ context.Context, raw string, _ engine.InventoryQueryRequest) (res inventory.Node, rev engine.Revision, err error) {
	if !s.graph.IsValid() {
		return res, rev, nil
	}
	for _, n := range s.graph.Nodes() {
		if n.ID().String() == raw || slices.ContainsFunc(n.Aliases(), func(a inventory.Alias) bool { return a.String() == raw }) {
			rev, _ = engine.ParseRevision("rev-s4")
			return n, rev, nil
		}
	}
	return res, rev, engine.ErrNotFound
}

//xops:syncclosure
//xops:borrowed
func (s *slice4Stub) WithPendingEnrollment(
	_ context.Context,
	req engine.PendingEnrollmentRequest,
	fn func(ctx context.Context, lease *engine.PendingEnrollmentLease) error,
) (res engine.PendingEnrollmentResult, err error) {
	s.pendingCalled = true
	s.lastPendingReq = req
	s.lastPinnedRefs = slices.Clone(req.PinnedRefs)
	if id, ok := req.Identity.Get(); ok {
		if pw, ok := id.Auth().(*inventory.AuthPassword); ok {
			if ref, hasRef := pw.PasswordRef().Get(); hasRef {
				s.lastPendingSawRef = ref
			}
		}
	}
	if fn != nil {
		return res, s.probeErr
	}
	return res, s.pendingErr
}

func (s *slice4Stub) ExecuteVaultSagaInteractive(ctx context.Context, req engine.InteractiveVaultSagaRequest) (res engine.SagaResult, err error) {
	s.sagaCalls++
	s.lastVaultSaga = req
	newRef := req.Saga.NewRef
	if !newRef.IsValid() {
		store := req.Saga.TargetStore
		if store == "" {
			store = "offline"
		}
		var rErr error
		newRef, rErr = secret.NewRef(store, "gen-pw")
		if rErr != nil {
			return res, rErr
		}
	}
	s.lastSagaNewRef = newRef
	if req.Saga.VerifyNewRef != nil {
		if vErr := req.Saga.VerifyNewRef(ctx, newRef); vErr != nil {
			s.verifyNewErr = vErr
			return res, vErr
		}
	}
	return res, nil
}

func newSlice4Runtime(t *testing.T, stub *slice4Stub, loc domi18n.Locale, stdinTTY bool) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var out, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &out,
		Stderr:          &errBuf,
		ShutdownTimeout: time.Second,
		Catalog:         cat,
		Localizer:       cat.For(loc),
		Hooks: clikit.SubEntryHooks{
			StdinIsTTY: func() bool { return stdinTTY },
		},
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return assetHandle(stub), nil
		},
	}
	return rt, &out, &errBuf
}

func newSlice4Stub(g inventory.Graph) *slice4Stub {
	return &slice4Stub{
		p4ProfileStub: &p4ProfileStub{p3AssetStub: &p3AssetStub{}},
		graph:         g,
	}
}

func buildSlice4CLIGraph(t *testing.T) inventory.Graph {
	t.Helper()
	hid, _ := inventory.ParseHostID("h-1")
	ep1, _ := netaddr.ParseEndpoint("10.0.0.1:22")
	h1, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep1})
	uOps, _ := option.ParseUsername("ops")
	agAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	oldRef, _ := secret.ParseRef("offline/old-pw")
	pwAuth, _ := inventory.NewAuthPassword(oldRef)
	idAgID, _ := inventory.ParseIdentityID("id-agent")
	idPWID, _ := inventory.ParseIdentityID("id-pw")
	idAg, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idAgID, User: uOps, Auth: agAuth})
	idPW, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idPWID, User: uOps, Auth: pwAuth})
	nid, _ := inventory.ParseNodeID("n-pw")
	nAlias, _ := inventory.ParseAlias("web-alias")
	node, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(idPWID), Aliases: []inventory.Alias{nAlias}, Origin: inventory.NewOriginManaged(),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h1}, Identities: []inventory.Identity{idAg, idPW}, Nodes: []inventory.Node{node}, KnownStores: []string{"offline"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}

func TestSlice4_HostsIdentityPasswordEnrollRoutingAndConflicts(t *testing.T) {
	defer goleak.VerifyNone(t)
	g := buildSlice4CLIGraph(t)

	// 1. TTY interactive enroll on hosts identity add.
	s1 := newSlice4Stub(g)
	rt1, _, err1 := newSlice4Runtime(t, s1, domi18n.LocaleEn, true)
	if code := cmdasset.RunHosts(context.Background(), rt1, []string{"identity", "add", "id-new-pw", "--user", "deploy", "--auth-kind", "password", "--store", "offline"}); code != clikit.ExitOK {
		t.Fatalf("TTY identity add password failed: code=%d err=%q", code, err1.String())
	}
	if s1.sagaCalls != 1 || s1.createIdentCalls != 0 || s1.lastVaultSaga.Saga.TargetStore != "offline" || s1.lastVaultSaga.Saga.ResolveOldRefs != nil {
		t.Fatalf("expected interactive saga without CreateIdentity/ResolveOldRefs: saga=%d create=%d req=%+v", s1.sagaCalls, s1.createIdentCalls, s1.lastVaultSaga.Saga)
	}

	// 2. Duplicate identity fails before prompting.
	sDup := newSlice4Stub(g)
	rtDup, _, _ := newSlice4Runtime(t, sDup, domi18n.LocaleEn, true)
	if code := cmdasset.RunHosts(context.Background(), rtDup, []string{"identity", "add", "id-agent", "--user", "ops", "--auth-kind", "password"}); code != clikit.ExitGeneral || sDup.sagaCalls != 0 {
		t.Fatalf("duplicate identity must fail before saga prompt: code=%d sagaCalls=%d", code, sDup.sagaCalls)
	}

	// 3. --prompt-only on TTY creates AuthPasswordPrompt without prompt or hint.
	sPO := newSlice4Stub(g)
	rtPO, _, errPO := newSlice4Runtime(t, sPO, domi18n.LocaleEn, true)
	if code := cmdasset.RunHosts(context.Background(), rtPO, []string{"identity", "add", "id-po", "--user", "ops", "--auth-kind", "password", "--prompt-only"}); code != clikit.ExitOK {
		t.Fatalf("--prompt-only failed: code=%d err=%q", code, errPO.String())
	}
	if sPO.sagaCalls != 0 || sPO.createIdentCalls != 1 || errPO.Len() != 0 {
		t.Fatalf("--prompt-only must skip saga and stderr hint: saga=%d create=%d err=%q", sPO.sagaCalls, sPO.createIdentCalls, errPO.String())
	}
	if pw, ok := sPO.lastIdentMut.Identity.Auth().(*inventory.AuthPassword); !ok || pw.PasswordRef().IsSome() {
		t.Fatalf("expected AuthPasswordPrompt, got %T %+v", sPO.lastIdentMut.Identity.Auth(), pw)
	}

	// 4. Non-TTY non-JSON emits hint and falls back to AuthPasswordPrompt.
	sNT := newSlice4Stub(g)
	rtNT, _, errNT := newSlice4Runtime(t, sNT, domi18n.LocaleZh, false)
	if code := cmdasset.RunHosts(context.Background(), rtNT, []string{"identity", "add", "id-nt", "--user", "ops", "--auth-kind", "password"}); code != clikit.ExitOK {
		t.Fatalf("non-TTY identity add failed: code=%d err=%q", code, errNT.String())
	}
	if sNT.sagaCalls != 0 || !strings.Contains(errNT.String(), "password_prompt") {
		t.Fatalf("expected fallback + stderr hint, got saga=%d err=%q", sNT.sagaCalls, errNT.String())
	}

	// 5. Explicit --enroll on non-TTY / --json routes to ExecuteVaultSagaInteractive.
	sEnr := newSlice4Stub(g)
	rtEnr, _, errEnr := newSlice4Runtime(t, sEnr, domi18n.LocaleEn, false)
	enrArgs := []string{"identity", "add", "id-enr", "--user", "ops", "--auth-kind", "password", "--enroll", "--json"}
	if code := cmdasset.RunHosts(context.Background(), rtEnr, enrArgs); code != clikit.ExitOK || sEnr.sagaCalls != 1 {
		t.Fatalf("--enroll must force interactive saga: code=%d saga=%d err=%q", code, sEnr.sagaCalls, errEnr.String())
	}

	// 6. --json without --enroll/--store stays AuthPasswordPrompt (stub returns zero Revision;
	// clean empty stderr is asserted end-to-end in cmd/xops/password_ux_slice4_test.go).
	sJ := newSlice4Stub(g)
	rtJ, _, errJ := newSlice4Runtime(t, sJ, domi18n.LocaleEn, true)
	jsonArgs := []string{"identity", "add", "id-j", "--user", "ops", "--auth-kind", "password", "--json"}
	_ = cmdasset.RunHosts(context.Background(), rtJ, jsonArgs)
	if sJ.sagaCalls != 0 || sJ.createIdentCalls != 1 || strings.Contains(errJ.String(), "password_prompt") {
		t.Fatalf("--json fallback mismatch: saga=%d create=%d err=%q", sJ.sagaCalls, sJ.createIdentCalls, errJ.String())
	}

	assertIdentityUpdateAndConflicts(t, g)
}

func assertIdentityUpdateAndConflicts(t *testing.T, g inventory.Graph) {
	t.Helper()
	// 7. identity update --enroll infers password and wires ResolveOldRefs.
	sUpd := newSlice4Stub(g)
	rtUpd, _, errUpd := newSlice4Runtime(t, sUpd, domi18n.LocaleEn, false)
	if code := cmdasset.RunHosts(context.Background(), rtUpd, []string{"identity", "update", "id-pw", "--enroll", "--store", "offline"}); code != clikit.ExitOK {
		t.Fatalf("identity update --enroll failed: code=%d err=%q", code, errUpd.String())
	}
	if sUpd.sagaCalls != 1 || sUpd.lastVaultSaga.Saga.ResolveOldRefs == nil {
		t.Fatalf("identity update must invoke saga with ResolveOldRefs: saga=%d", sUpd.sagaCalls)
	}

	// 8. identity update --prompt-only infers password and skips saga.
	sUPO := newSlice4Stub(g)
	rtUPO, _, errUPO := newSlice4Runtime(t, sUPO, domi18n.LocaleEn, true)
	if code := cmdasset.RunHosts(context.Background(), rtUPO, []string{"identity", "update", "id-agent", "--prompt-only"}); code != clikit.ExitOK || sUPO.sagaCalls != 0 || sUPO.updateIdentCalls != 1 {
		t.Fatalf("identity update --prompt-only failed: code=%d saga=%d upd=%d err=%q", code, sUPO.sagaCalls, sUPO.updateIdentCalls, errUPO.String())
	}

	// 9. Missing identity update fails before prompting even when --user is provided.
	sMiss := newSlice4Stub(g)
	rtMiss, _, _ := newSlice4Runtime(t, sMiss, domi18n.LocaleEn, true)
	if code := cmdasset.RunHosts(context.Background(), rtMiss, []string{"identity", "update", "ghost-id", "--auth-kind", "password"}); code != clikit.ExitGeneral || sMiss.sagaCalls != 0 {
		t.Fatalf("missing identity update must fail before saga: code=%d saga=%d", code, sMiss.sagaCalls)
	}
	sMissUser := newSlice4Stub(g)
	rtMissUser, _, _ := newSlice4Runtime(t, sMissUser, domi18n.LocaleEn, true)
	missUserArgs := []string{"identity", "update", "ghost-id", "--user", "ops", "--auth-kind", "password", "--enroll"}
	if code := cmdasset.RunHosts(context.Background(), rtMissUser, missUserArgs); code != clikit.ExitGeneral || sMissUser.sagaCalls != 0 {
		t.Fatalf("missing identity update with --user must fail before saga: code=%d saga=%d", code, sMissUser.sagaCalls)
	}

	// 10. Conflict matrix, cross-auth-family rejection & non-password rejection.
	for _, bad := range [][]string{
		{"identity", "add", "x", "--user", "ops", "--auth-kind", "password", "--password-ref", "offline/a", "--prompt-only"},
		{"identity", "add", "x", "--user", "ops", "--auth-kind", "password", "--password-ref", "offline/a", "--store", "offline"},
		{"identity", "add", "x", "--user", "ops", "--auth-kind", "password", "--password-ref", "offline/a", "--enroll"},
		{"identity", "add", "x", "--user", "ops", "--auth-kind", "password", "--prompt-only", "--store", "offline"},
		{"identity", "add", "x", "--user", "ops", "--auth-kind", "password", "--prompt-only", "--enroll"},
		{"identity", "add", "x", "--user", "ops", "--auth-kind", "agent", "--prompt-only"},
		{"identity", "add", "x", "--user", "ops", "--auth-kind", "agent", "--enroll"},
		{"identity", "add", "x", "--user", "ops", "--store", "offline"},
		{"identity", "update", "id-pw", "--auth-kind", "agent", "--enroll"},
		{"identity", "update", "id-pw", "--enroll", "--sync-node-ids"},
		{"identity", "update", "id-pw", "--key-path", "/tmp/k", "--enroll"},
		{"identity", "update", "id-pw", "--password-ref", "offline/a", "--key-path", "/tmp/k"},
		{"identity", "update", "id-pw", "--enroll", "--agent-spec", "env"},
		{"identity", "update", "id-pw", "--key-path", "/tmp/k", "--agent-spec", "env"},
	} {
		rtBad, _, _ := newSlice4Runtime(t, newSlice4Stub(g), domi18n.LocaleEn, true)
		if code := cmdasset.RunHosts(context.Background(), rtBad, bad); code != clikit.ExitUsage {
			t.Fatalf("expected ExitUsage for %v, got %d", bad, code)
		}
	}
}

func TestSlice4_HostsAddAndNodeInlineRoutingAndVerify(t *testing.T) {
	defer goleak.VerifyNone(t)
	g := buildSlice4CLIGraph(t)

	// 1. hosts add on TTY invokes saga (stub returns zero SagaResult, so RenderSagaResult formats fallback).
	sQA := newSlice4Stub(g)
	rtQA, outQA, errQA := newSlice4Runtime(t, sQA, domi18n.LocaleEn, true)
	if code := cmdasset.RunHosts(context.Background(), rtQA, []string{"add", "web-new", "deploy@192.0.2.50", "--auth-kind", "password", "--store", "offline"}); code != clikit.ExitOK {
		t.Fatalf("hosts add password TTY failed: code=%d err=%q", code, errQA.String())
	}
	if sQA.sagaCalls != 1 || sQA.bundleCalls != 0 || !strings.Contains(outQA.String(), "enroll password") {
		t.Fatalf("hosts add expected saga: saga=%d bundle=%d out=%q", sQA.sagaCalls, sQA.bundleCalls, outQA.String())
	}

	// 2. --verify passes PinnedRefs==nil, fails closed when probe did not complete, and propagates probe errors.
	sV := newSlice4Stub(g)
	rtV, _, _ := newSlice4Runtime(t, sV, domi18n.LocaleEn, true)
	verArgs := []string{"add", "web-ver", "deploy@192.0.2.51", "--auth-kind", "password", "--enroll", "--verify", "--json"}
	if code := cmdasset.RunHosts(context.Background(), rtV, verArgs); code != clikit.ExitGeneral || sV.verifyNewErr == nil {
		t.Fatalf("unprobed verify hook must fail closed: code=%d verifyErr=%v", code, sV.verifyNewErr)
	}
	if !sV.pendingCalled || len(sV.lastPinnedRefs) != 0 || !sV.lastPendingSawRef.Equal(sV.lastSagaNewRef) {
		t.Fatalf("verify hook mismatch: called=%v pins=%v saw=%s want=%s", sV.pendingCalled, sV.lastPinnedRefs, sV.lastPendingSawRef, sV.lastSagaNewRef)
	}
	sVFail := newSlice4Stub(g)
	sVFail.probeErr = errors.New("ssh auth failed")
	rtVF, _, _ := newSlice4Runtime(t, sVFail, domi18n.LocaleEn, true)
	vfArgs := []string{"add", "web-vf", "deploy@192.0.2.52", "--auth-kind", "password", "--enroll", "--verify"}
	if code := cmdasset.RunHosts(context.Background(), rtVF, vfArgs); code != clikit.ExitGeneral || sVFail.verifyNewErr == nil {
		t.Fatalf("probe failure must abort saga: code=%d verifyErr=%v", code, sVFail.verifyNewErr)
	}

	// 3. hosts add non-TTY emits hint and uses bundle with AuthPasswordPrompt.
	sQANT := newSlice4Stub(g)
	rtQANT, _, errQANT := newSlice4Runtime(t, sQANT, domi18n.LocaleEn, false)
	if code := cmdasset.RunHosts(context.Background(), rtQANT, []string{"add", "web-nt", "deploy@192.0.2.53", "--auth-kind", "password"}); code != clikit.ExitOK {
		t.Fatalf("hosts add non-TTY failed: code=%d err=%q", code, errQANT.String())
	}
	if sQANT.sagaCalls != 0 || sQANT.bundleCalls != 1 || !strings.Contains(errQANT.String(), "password_prompt") {
		t.Fatalf("hosts add non-TTY mismatch: saga=%d bundle=%d err=%q", sQANT.sagaCalls, sQANT.bundleCalls, errQANT.String())
	}

	// 4. hosts node add/update inline mode invokes saga.
	sNA := newSlice4Stub(g)
	rtNA, _, errNA := newSlice4Runtime(t, sNA, domi18n.LocaleEn, true)
	naArgs := []string{"node", "add", "n-new-pw", "--address", "10.0.0.88:22", "--user", "ops", "--auth-kind", "password", "--store", "offline"}
	if code := cmdasset.RunHosts(context.Background(), rtNA, naArgs); code != clikit.ExitOK || sNA.sagaCalls != 1 {
		t.Fatalf("node add inline password failed: code=%d saga=%d err=%q", code, sNA.sagaCalls, errNA.String())
	}
	sNU := newSlice4Stub(g)
	rtNU, _, errNU := newSlice4Runtime(t, sNU, domi18n.LocaleEn, true)
	nuArgs := []string{"node", "update", "web-alias", "--address", "10.0.0.99:22", "--user", "ops", "--auth-kind", "password"}
	if code := cmdasset.RunHosts(context.Background(), rtNU, nuArgs); code != clikit.ExitOK || sNU.sagaCalls != 1 || sNU.lastVaultSaga.Saga.ResolveOldRefs == nil {
		t.Fatalf("node update inline password failed: code=%d saga=%d err=%q", code, sNU.sagaCalls, errNU.String())
	}
	if sNU.lastVaultSaga.Saga.NodeID != "n-pw" {
		t.Fatalf("node update by alias must bind canonical NodeID n-pw, got %q", sNU.lastVaultSaga.Saga.NodeID)
	}

	// 5. Conflict matrix.
	for _, bad := range [][]string{
		{"node", "update", "n-pw", "--address", "10.0.0.9:22", "--user", "ops", "--auth-kind", "password", "--new-id", "n-pw2", "--enroll"},
		{"node", "update", "n-pw", "--address", "10.0.0.9:22", "--user", "ops", "--auth-kind", "password", "--sync-id", "--store", "offline"},
		{"node", "update", "n-pw", "--address", "10.0.0.9:22", "--user", "ops", "--auth-kind", "password", "--cascade-refs", "--enroll"},
		{"add", "web-bad", "192.0.2.60", "--identity", "id-agent", "--enroll"},
		{"add", "web-bad", "deploy@192.0.2.60", "--enroll"},
		{"node", "add", "n-bad", "--address", "192.0.2.60:22", "--user", "ops", "--auth-kind", "agent", "--prompt-only"},
	} {
		rtBad, _, _ := newSlice4Runtime(t, newSlice4Stub(g), domi18n.LocaleEn, true)
		if code := cmdasset.RunHosts(context.Background(), rtBad, bad); code != clikit.ExitUsage {
			t.Fatalf("expected ExitUsage for %v, got %d", bad, code)
		}
	}
}

func TestSlice4_CredsEnrollPasswordFlagsAliasAndHelpWidth(t *testing.T) {
	defer goleak.VerifyNone(t)
	g := buildSlice4CLIGraph(t)

	// 1. --node by alias resolves canonical ID and wires NodeID.
	sAlias := newSlice4Stub(g)
	rtAlias, _, errAlias := newSlice4Runtime(t, sAlias, domi18n.LocaleEn, false)
	if code := cmdasset.RunVault(context.Background(), rtAlias, []string{"enroll-password", "--node", "web-alias", "--store", "offline", "--replace"}); code != clikit.ExitOK {
		t.Fatalf("--node alias failed: code=%d err=%q", code, errAlias.String())
	}
	if sAlias.lastVaultSaga.Saga.NodeID != "n-pw" || sAlias.lastVaultSaga.Saga.ResolveOldRefs == nil {
		t.Fatalf("--node alias mismatch: node=%q resolveOld=%v", sAlias.lastVaultSaga.Saga.NodeID, sAlias.lastVaultSaga.Saga.ResolveOldRefs != nil)
	}

	// 2. --id without --replace keeps ResolveOldRefs == nil; --id/--node mutual exclusion.
	sID := newSlice4Stub(g)
	rtID, _, errID := newSlice4Runtime(t, sID, domi18n.LocaleEn, false)
	idArgs := []string{"enroll-password", "--id", "id-agent", "--store", "offline"}
	if code := cmdasset.RunVault(context.Background(), rtID, idArgs); code != clikit.ExitOK || sID.lastVaultSaga.Saga.ResolveOldRefs != nil {
		t.Fatalf("--id without --replace must keep ResolveOldRefs == nil: code=%d err=%q", code, errID.String())
	}
	for _, bad := range [][]string{
		{"enroll-password", "--store", "offline"},
		{"enroll-password", "--id", "a", "--node", "b", "--store", "offline"},
	} {
		rtBad, _, _ := newSlice4Runtime(t, newSlice4Stub(g), domi18n.LocaleEn, false)
		if code := cmdasset.RunVault(context.Background(), rtBad, bad); code != clikit.ExitUsage {
			t.Fatalf("expected ExitUsage for %v, got %d", bad, code)
		}
	}

	// 3. Help width <= 96 and cross-guidance check.
	for _, loc := range []domi18n.Locale{domi18n.LocaleZh, domi18n.LocaleEn} {
		for _, tc := range []struct {
			fn   func(context.Context, *clikit.Runtime, []string) int
			args []string
		}{
			{cmdasset.RunHosts, []string{"add", "--help"}},
			{cmdasset.RunHosts, []string{"node", "add", "--help"}},
			{cmdasset.RunHosts, []string{"identity", "--help"}},
			{cmdasset.RunVault, []string{"enroll-password", "--help"}},
		} {
			rtH, outH, _ := newSlice4Runtime(t, newSlice4Stub(g), loc, false)
			if code := tc.fn(context.Background(), rtH, tc.args); code != clikit.ExitOK {
				t.Fatalf("help(%s) %v failed: code=%d", loc, tc.args, code)
			}
			for _, line := range strings.Split(outH.String(), "\n") {
				if w := termkit.VisibleWidth(line); w > 96 {
					t.Fatalf("help(%s) %v line width=%d > 96: %q", loc, tc.args, w, line)
				}
			}
		}
	}
}
