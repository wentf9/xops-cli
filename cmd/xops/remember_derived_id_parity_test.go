package main

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"io"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type captureBundleCLIRunner struct {
	lastReq engine.UpsertManagedNodeBundleRequest
	calls   int
}

func (c *captureBundleCLIRunner) UpsertManagedNodeBundle(
	_ context.Context,
	req engine.UpsertManagedNodeBundleRequest,
) (res engine.MutationResult, err error) {
	c.calls++
	c.lastReq = req
	return res, nil
}

func TestRememberDerivedIDParity_LongNodeID125And128AcrossDomainImporterCLIAndTUI(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	csvImp, err := store.NewCSVImporter(store.CSVImporterSpec{})
	if err != nil {
		t.Fatalf("NewCSVImporter: %v", err)
	}

	for _, longID := range []string{
		"n-" + strings.Repeat("a", 123),
		"n-" + strings.Repeat("b", 126),
	} {
		wantHost := inventory.FormatBoundedDerivedID("host-", longID)
		wantCLIIdent := inventory.FormatBoundedDerivedID("id-", longID)
		wantImpIdent := inventory.FormatBoundedDerivedID("ident-", longID)
		assertDerivedIDValid(t, longID, wantHost, wantCLIIdent, wantImpIdent)

		assertCSVLongNodeIDDerived(t, csvImp, longID, wantHost, wantImpIdent)

		for _, argv := range [][]string{
			{"add", longID, "ops@192.0.2.10:22"},
			{"node", "add", "--id", longID, "--address", "192.0.2.10:22", "--user", "ops"},
		} {
			assertCLILongNodeIDDerived(t, cat, argv, wantHost, wantCLIIdent)
		}
	}

	tuiBuild := parseRepoGoFile(t, "internal", "entry", "tui", "internal", "tuiform", "node_form_build.go")
	tuiBundleMerge := parseRepoGoFile(t, "internal", "entry", "tui", "internal", "tuiform", "bundle_create_bind_merge.go")
	tuiMerge := parseRepoGoFile(t, "internal", "entry", "tui", "internal", "tuiform", "node_form_merge.go")
	if !fileCallsQualifiedSymbol(tuiBuild, "inventory", "FormatBoundedDerivedID") {
		t.Fatal("tuiform/node_form_build.go 未委托 inventory.FormatBoundedDerivedID")
	}
	if !fileCallsQualifiedSymbol(tuiBundleMerge, "inventory", "AllocateBoundedDerivedID") {
		t.Fatal("tuiform/bundle_create_bind_merge.go 未委托 inventory.AllocateBoundedDerivedID")
	}
	if !fileRefsQualifiedSymbol(tuiMerge, "engine", "SharedRefPolicyForkDedicated") {
		t.Fatal("tuiform/node_form_merge.go 未显式引用 engine.SharedRefPolicyForkDedicated")
	}
}

func assertCSVLongNodeIDDerived(t *testing.T, csvImp *store.CSVImporter, longID, wantHost, wantImpIdent string) {
	t.Helper()
	csvBody := "name,host,port,user\n" + longID + ",192.0.2.10,22,ops\n"
	bundle, err := csvImp.Import(context.Background(), "parity.csv", strings.NewReader(csvBody))
	if err != nil {
		t.Fatalf("CSVImporter(%dB) 失败: %v", len(longID), err)
	}
	if len(bundle.Hosts()) != 1 || bundle.Hosts()[0].ID().String() != wantHost ||
		len(bundle.Identities()) != 1 || bundle.Identities()[0].ID().String() != wantImpIdent {
		t.Fatalf("CSVImporter(%dB) 派生 ID 失配: host=%s(want %s) ident=%s(want %s)",
			len(longID), bundle.Hosts()[0].ID(), wantHost, bundle.Identities()[0].ID(), wantImpIdent)
	}
}

func assertCLILongNodeIDDerived(t *testing.T, cat *i18n.Catalog, argv []string, wantHost, wantCLIIdent string) {
	t.Helper()
	stub := &captureBundleCLIRunner{}
	var outBuf, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdout:  &outBuf,
		Stderr:  &errBuf,
		Catalog: cat,
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{Inventory: stub}, nil
		},
	}
	if code := cmdasset.RunHosts(context.Background(), rt, argv); code != clikit.ExitOK {
		t.Fatalf("RunHosts(%v) exit=%d stderr=%q", argv[:2], code, errBuf.String())
	}
	identEnt, hasIdent := stub.lastReq.Identity.Get()
	if stub.calls != 1 || stub.lastReq.Host.ID().String() != wantHost ||
		!hasIdent || identEnt.ID().String() != wantCLIIdent ||
		stub.lastReq.SharedRefPolicy != engine.SharedRefPolicyReject {
		t.Fatalf("RunHosts(%v) 请求异常: calls=%d host=%s ident=%s policy=%v",
			argv[:2], stub.calls, stub.lastReq.Host.ID(), identEnt.ID(), stub.lastReq.SharedRefPolicy)
	}
}

func assertDerivedIDValid(t *testing.T, nodeID, wantHost, wantCLIIdent, wantImpIdent string) {
	t.Helper()
	if _, err := inventory.ParseNodeID(nodeID); err != nil {
		t.Fatalf("ParseNodeID(%dB): %v", len(nodeID), err)
	}
	if _, err := inventory.ParseHostID(wantHost); err != nil {
		t.Fatalf("ParseHostID(%q): %v", wantHost, err)
	}
	if _, err := inventory.ParseIdentityID(wantCLIIdent); err != nil {
		t.Fatalf("ParseIdentityID(%q): %v", wantCLIIdent, err)
	}
	if _, err := inventory.ParseIdentityID(wantImpIdent); err != nil {
		t.Fatalf("ParseIdentityID(%q): %v", wantImpIdent, err)
	}
}

func TestRememberDerivedIDParity_SharedRefPolicyRejectVsForkDedicated(t *testing.T) {
	defer goleak.VerifyNone(t)

	setupInitializedRootEnv(t)
	ctx := context.Background()
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI): %v", err)
	}
	defer func() {
		if cErr := rt.Close(ctx); cErr != nil {
			t.Errorf("rt.Close: %v", cErr)
		}
	}()

	longNID, _ := inventory.ParseNodeID("n-" + strings.Repeat("z", 126))
	sibNID, _ := inventory.ParseNodeID("sib-node")
	sharedHID, _ := inventory.ParseHostID("host-shared")
	sharedIID, _ := inventory.ParseIdentityID("id-shared")
	ep1, _ := netaddr.ParseEndpoint("192.0.2.10:22")
	ep2, _ := netaddr.ParseEndpoint("192.0.2.99:2222")
	user1, _ := option.ParseUsername("ops")
	user2, _ := option.ParseUsername("admin")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	host1, _ := inventory.NewHost(inventory.HostSpec{ID: sharedHID, Endpoint: ep1})
	ident1, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: sharedIID, User: user1, Auth: auth})
	nodeLong, _ := inventory.NewNode(inventory.NodeSpec{ID: longNID, HostRef: sharedHID, IdentityRef: algebraic.Some(sharedIID), Origin: inventory.NewOriginManaged()})
	nodeSib, _ := inventory.NewNode(inventory.NodeSpec{ID: sibNID, HostRef: sharedHID, IdentityRef: algebraic.Some(sharedIID), Origin: inventory.NewOriginManaged()})

	if _, err := rt.engine.Inventory().UpsertManagedNodeBundle(ctx, engine.UpsertManagedNodeBundleRequest{
		Host: host1, Identity: algebraic.Some(ident1), Node: nodeLong, SharedRefPolicy: engine.SharedRefPolicyReject,
	}); err != nil {
		t.Fatalf("seed longNode: %v", err)
	}
	if _, err := rt.engine.Inventory().CreateNode(ctx, engine.NodeMutationRequest{Node: nodeSib}); err != nil {
		t.Fatalf("seed sibNode: %v", err)
	}

	hostEdited, _ := inventory.NewHost(inventory.HostSpec{ID: sharedHID, Endpoint: ep2})
	identEdited, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: sharedIID, User: user2, Auth: auth})

	if _, err := rt.engine.Inventory().UpsertManagedNodeBundle(ctx, engine.UpsertManagedNodeBundleRequest{
		Host: hostEdited, Identity: algebraic.Some(identEdited), Node: nodeLong,
		SharedRefPolicy: engine.SharedRefPolicyReject,
	}); !errors.Is(err, engine.ErrStillReferenced) {
		t.Fatalf("SharedRefPolicyReject 期望 ErrStillReferenced，实际=%v", err)
	}

	if _, err := rt.engine.Inventory().UpsertManagedNodeBundle(ctx, engine.UpsertManagedNodeBundleRequest{
		Host: hostEdited, Identity: algebraic.Some(identEdited), Node: nodeLong,
		SharedRefPolicy: engine.SharedRefPolicyForkDedicated,
	}); err != nil {
		t.Fatalf("SharedRefPolicyForkDedicated(128B) 失败: %v", err)
	}

	snap, err := rt.engine.Inventory().GetInventorySnapshot(ctx, engine.InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("GetInventorySnapshot: %v", err)
	}
	assertForkDedicatedGraphState(t, snap.Graph(), longNID, sibNID, sharedHID, sharedIID, ep1)
}

func assertForkDedicatedGraphState(
	t *testing.T,
	g inventory.Graph,
	longNID, sibNID inventory.NodeID,
	sharedHID inventory.HostID,
	sharedIID inventory.IdentityID,
	origEP netaddr.Endpoint,
) {
	t.Helper()
	gotLong, ok := findGraphNodeByID(g, longNID)
	if !ok || gotLong.HostRef().Equal(sharedHID) {
		t.Fatalf("分叉后 128B 节点 HostRef 应指向新专属主机: ok=%v hostRef=%s", ok, gotLong.HostRef())
	}
	gotLongIdent, hasLongIdent := gotLong.IdentityRef().Get()
	if !hasLongIdent || gotLongIdent.Equal(sharedIID) {
		t.Fatalf("分叉后 128B 节点 IdentityRef 应指向新专属身份: has=%v identRef=%s", hasLongIdent, gotLongIdent)
	}
	gotSib, ok := findGraphNodeByID(g, sibNID)
	if !ok || !gotSib.HostRef().Equal(sharedHID) {
		t.Fatalf("兄弟节点 HostRef 被污染: ok=%v hostRef=%s", ok, gotSib.HostRef())
	}
	sibHost, ok := g.LookupHost(sharedHID.String())
	if !ok || !sibHost.Endpoint().Equal(origEP) {
		t.Fatalf("兄弟节点共享主机端点被意外改写: ok=%v ep=%v", ok, sibHost.Endpoint())
	}
}

func findGraphNodeByID(g inventory.Graph, id inventory.NodeID) (inventory.Node, bool) {
	nodes := g.Nodes()
	if idx := slices.IndexFunc(nodes, func(n inventory.Node) bool { return n.ID().Equal(id) }); idx >= 0 {
		return nodes[idx], true
	}
	var zero inventory.Node
	return zero, false
}

func fileRefsQualifiedSymbol(file *ast.File, pkgIdent, sym string) bool {
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		if found {
			return false
		}
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == pkgIdent && sel.Sel.Name == sym {
			found = true
			return false
		}
		return true
	})
	return found
}
