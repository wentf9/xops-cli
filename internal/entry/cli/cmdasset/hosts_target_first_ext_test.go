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
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type targetFirstStub struct {
	*renameManageStub
	lastDirectNodeReq engine.NodeMutationRequest
	snapErr           error
	listHostsErr      error
	listHostsCalls    int
	selErr            error
}

func (s *targetFirstStub) GetHost(_ context.Context, id inventory.HostID, _ engine.InventoryQueryRequest) (h inventory.Host, rev engine.Revision, err error) {
	rev, _ = engine.ParseRevision("rev-h")
	if got, ok := s.graph.LookupHost(id.String()); ok {
		return got, rev, nil
	}
	return h, rev, engine.ErrNotFound
}

func (s *targetFirstStub) GetIdentity(_ context.Context, id inventory.IdentityID, _ engine.InventoryQueryRequest) (it inventory.Identity, rev engine.Revision, err error) {
	rev, _ = engine.ParseRevision("rev-i")
	for _, cand := range s.graph.Identities() {
		if cand.ID().Equal(id) {
			return cand, rev, nil
		}
	}
	return it, rev, engine.ErrNotFound
}

func (s *targetFirstStub) UpdateNode(_ context.Context, req engine.NodeMutationRequest) (engine.MutationResult, error) {
	s.lastDirectNodeReq = req
	return s.p3AssetStub.UpdateNode(context.Background(), req)
}

func (s *targetFirstStub) GetInventorySnapshot(_ context.Context, _ engine.InventoryQueryRequest) (snap engine.InventorySnapshot, err error) {
	if s.snapErr != nil {
		return snap, s.snapErr
	}
	return snap, nil
}

func (s *targetFirstStub) ListHosts(_ context.Context, _ engine.InventoryQueryRequest) (out []inventory.Host, rev engine.Revision, err error) {
	s.listHostsCalls++
	if s.listHostsErr != nil {
		return nil, rev, s.listHostsErr
	}
	rev, _ = engine.ParseRevision("rev-h")
	return s.graph.Hosts(), rev, nil
}

func (s *targetFirstStub) ResolveAssetRef(_ context.Context, kind engine.AssetKind, raw string, _ engine.InventoryQueryRequest) (res engine.ResolvedAsset, rev engine.Revision, err error) {
	return res, rev, nil
}

func (s *targetFirstStub) ResolveSelection(_ context.Context, _ engine.SelectionRequest) (res engine.SelectionResult, err error) {
	if s.selErr != nil {
		return res, s.selErr
	}
	return res, nil
}

func newTargetFirstFixture(t *testing.T, shareHost bool) (*clikit.Runtime, *targetFirstStub, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	hID, _ := inventory.ParseHostID("host-n1")
	hAl, _ := inventory.ParseAlias("h-alias")
	hTag, _ := inventory.ParseTag("host-prod")
	ep, _ := netaddr.ParseEndpoint("10.0.0.1:22")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep, Aliases: []inventory.Alias{hAl}, Tags: []inventory.Tag{hTag}})
	idID, _ := inventory.ParseIdentityID("id-n1")
	user, _ := option.ParseUsername("root")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idID, User: user, Auth: auth})
	n1ID, _ := inventory.ParseNodeID("n1")
	n1Al, _ := inventory.ParseAlias("n1-alias")
	n1, _ := inventory.NewNode(inventory.NodeSpec{
		ID: n1ID, HostRef: hID, IdentityRef: algebraic.Some(idID), Aliases: []inventory.Alias{n1Al}, Origin: inventory.NewOriginManaged(),
	})
	nodes := []inventory.Node{n1}
	if shareHost {
		n2ID, _ := inventory.ParseNodeID("n2")
		n2, _ := inventory.NewNode(inventory.NodeSpec{ID: n2ID, HostRef: hID, IdentityRef: algebraic.Some(idID), Origin: inventory.NewOriginManaged()})
		nodes = append(nodes, n2)
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident}, Nodes: nodes,
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	base := &renameManageStub{p3AssetStub: &p3AssetStub{nodes: nodes}, graph: g}
	stub := &targetFirstStub{renameManageStub: base}
	cat, _ := i18n.LoadCatalog()
	var out, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf,
		ShutdownTimeout: time.Second, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn),
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return assetHandle(stub.renameManageStub), nil
		},
	}
	return rt, stub, &out, &errBuf
}

func TestHostsCLI_TargetBeforeEntityAliasAndHostAliasPaths(t *testing.T) {
	defer goleak.VerifyNone(t)

	rt, stub, _, errBuf := newTargetFirstFixture(t, false)
	rt.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return assetHandle(stub), nil
	}
	rtMgr, mgrStub, _, errMgr := newTargetFirstFixture(t, false)
	assertUpdateHostAndNodeAliasPreservation(t, rtMgr, mgrStub.renameManageStub, errMgr)
	assertHostAliasResolutionAcrossEnrollSyncRenameAndInline(t, rtMgr, mgrStub, errMgr)

	rtShared, _, _, errShared := newTargetFirstFixture(t, true)
	if code := cmdasset.RunHosts(context.Background(), rtShared, []string{
		"node", "update", "--id", "n1", "--host", "h-alias", "--address", "10.0.0.9:22", "--user", "root",
	}); code != clikit.ExitUsage {
		t.Fatalf("内联显式 --host <shared-host-alias> 必须先归一并命中共享冲突返回 ExitUsage，实际=%d stderr=%s", code, errShared.String())
	}

	for _, bad := range [][]string{
		{"host", "add", "--id", "h2", "--address", "10.0.0.2:22", "--aliases", ""},
		{"host", "add", "--id", "h2", "--address", "10.0.0.2:22", "--aliases", ","},
		{"host", "add", "--id", "h2", "--address", "10.0.0.2:22", "--tags", "prod,,web"},
		{"node", "add", "--id", "n9", "--host", "h1", "--identity", "i1", "--aliases", "a,,b"},
		{"probe", "--tags", ""},
		{"probe", "--tags", ","},
		{"probe", "--all", "--exclude-tags", ","},
		{"probe", "--nodes", "web1,,web2"},
	} {
		errBuf.Reset()
		if code := cmdasset.RunHosts(context.Background(), rt, bad); code != clikit.ExitUsage {
			t.Fatalf("hosts %v 应返回 ExitUsage，实际=%d stderr=%s", bad, code, errBuf.String())
		}
	}
	_ = stub
}

func assertUpdateHostAndNodeAliasPreservation(t *testing.T, rt *clikit.Runtime, stub *renameManageStub, errBuf *bytes.Buffer) {
	t.Helper()
	if code := cmdasset.RunHosts(context.Background(), rt, []string{
		"host", "update", "--id", "h-alias", "--address", "10.0.0.2:22", "--aliases", "host-n1,h-alias,other",
	}); code != clikit.ExitOK {
		t.Fatalf("host update 通过别名更新并保留别名失败: code=%d stderr=%s", code, errBuf.String())
	}
	if stub.lastHostReq.Host.ID().String() != "host-n1" {
		t.Fatalf("host update 规范 ID 失配: got=%s", stub.lastHostReq.Host.ID())
	}
	gotHostAliases := aliasStrings(stub.lastHostReq.Host.Aliases())
	if !slices.Equal(gotHostAliases, []string{"h-alias", "other"}) {
		t.Fatalf("host update 应过滤规范 ID 并保留原别名 [h-alias other]，实际=%v", gotHostAliases)
	}

	if code := cmdasset.RunHosts(context.Background(), rt, []string{
		"node", "update", "--id", "n1-alias", "--host", "h-alias", "--identity", "id-n1", "--aliases", "n1-alias,other",
	}); code != clikit.ExitOK {
		t.Fatalf("node update 直接路径通过别名更新并保留别名失败: code=%d stderr=%s", code, errBuf.String())
	}
	if len(stub.updatedNodes) == 0 {
		t.Fatal("未触发 UpdateNode")
	}
	upd := stub.updatedNodes[len(stub.updatedNodes)-1].Node
	if upd.ID().String() != "n1" || upd.HostRef().String() != "host-n1" {
		t.Fatalf("node update 规范 ID/HostRef 失配: id=%s host=%s", upd.ID(), upd.HostRef())
	}
	if got := aliasStrings(upd.Aliases()); !slices.Equal(got, []string{"n1-alias", "other"}) {
		t.Fatalf("node update 直接路径应保留 [n1-alias other]，实际=%v", got)
	}

	if code := cmdasset.RunHosts(context.Background(), rt, []string{
		"node", "update", "--id", "n1-alias", "--address", "10.0.0.3:22", "--user", "ops", "--aliases", "n1-alias,other",
	}); code != clikit.ExitOK {
		t.Fatalf("node update 内联路径通过别名更新并保留别名失败: code=%d stderr=%s", code, errBuf.String())
	}
	if stub.lastBundleReq.Node.ID().String() != "n1" || stub.lastBundleReq.Host.ID().String() != "host-n1" {
		t.Fatalf("node update 内联路径规范 ID/HostID 失配: node=%s host=%s", stub.lastBundleReq.Node.ID(), stub.lastBundleReq.Host.ID())
	}
	if got := aliasStrings(stub.lastBundleReq.Node.Aliases()); !slices.Equal(got, []string{"n1-alias", "other"}) {
		t.Fatalf("node update 内联路径应保留 [n1-alias other]，实际=%v", got)
	}
}

func assertHostAliasResolutionAcrossEnrollSyncRenameAndInline(t *testing.T, rt *clikit.Runtime, stub *targetFirstStub, errBuf *bytes.Buffer) {
	t.Helper()
	mgrWithGet := &manageGetStub{renameManageStub: stub.renameManageStub}
	rt.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return assetHandle(mgrWithGet), nil
	}

	if code := cmdasset.RunHosts(context.Background(), rt, []string{
		"node", "add", "--verify", "--id", "n-verify", "--host", "h-alias", "--identity", "id-n1",
	}); code != clikit.ExitOK {
		t.Fatalf("node add --verify --host <alias> 失败: code=%d stderr=%s", code, errBuf.String())
	}
	if !stub.pendingCalled || stub.lastPendingReq.Node.HostRef().String() != "host-n1" {
		t.Fatalf("node add --verify 未先将 --host 别名解析为 host-n1: called=%v hostRef=%s", stub.pendingCalled, stub.lastPendingReq.Node.HostRef())
	}

	if code := cmdasset.RunHosts(context.Background(), rt, []string{
		"node", "update", "--id", "n1-alias", "--sync-id", "--host", "h-alias", "--identity", "id-n1", "--aliases", "n1-alias,extra",
	}); code != clikit.ExitOK {
		t.Fatalf("node update --sync-id --host <alias> 失败: code=%d stderr=%s", code, errBuf.String())
	}
	if stub.lastBundleReq.Node.HostRef().String() != "host-n1" || stub.lastBundleReq.Host.ID().String() != "host-n1" {
		t.Fatalf("node update --sync-id 未先将 --host 别名解析为 host-n1: req=%+v", stub.lastBundleReq)
	}

	if code := cmdasset.RunHosts(context.Background(), rt, []string{
		"node", "update", "--id", "n1-alias", "--new-id", "n1-v2", "--host", "h-alias", "--identity", "id-n1",
	}); code != clikit.ExitOK {
		t.Fatalf("node update --new-id --host <alias> 失败: code=%d stderr=%s", code, errBuf.String())
	}
	if renameFrom, ok := stub.lastBundleReq.RenameFrom.Get(); !ok || renameFrom.String() != "n1" ||
		stub.lastBundleReq.Node.ID().String() != "n1-v2" ||
		stub.lastBundleReq.Node.HostRef().String() != "host-n1" {
		t.Fatalf("node update --new-id --host <alias> 失配: req=%+v", stub.lastBundleReq)
	}

	if code := cmdasset.RunHosts(context.Background(), rt, []string{
		"node", "update", "--id", "n1", "--host", "h-alias", "--address", "10.0.0.8:22", "--user", "ops",
	}); code != clikit.ExitOK {
		t.Fatalf("node update 内联显式 --host <exclusive-alias> 失败: code=%d stderr=%s", code, errBuf.String())
	}
	if stub.lastBundleReq.Host.ID().String() != "host-n1" || stub.lastBundleReq.Node.HostRef().String() != "host-n1" {
		t.Fatalf("update-node 内联显式 --host 别名未归约为 host-n1: host=%s nodeHostRef=%s", stub.lastBundleReq.Host.ID(), stub.lastBundleReq.Node.HostRef())
	}
}

type manageGetStub struct {
	*renameManageStub
}

func (s *manageGetStub) GetHost(_ context.Context, id inventory.HostID, _ engine.InventoryQueryRequest) (h inventory.Host, rev engine.Revision, err error) {
	rev, _ = engine.ParseRevision("rev-h")
	if got, ok := s.graph.LookupHost(id.String()); ok {
		return got, rev, nil
	}
	return h, rev, engine.ErrNotFound
}

func (s *manageGetStub) GetIdentity(_ context.Context, id inventory.IdentityID, _ engine.InventoryQueryRequest) (it inventory.Identity, rev engine.Revision, err error) {
	rev, _ = engine.ParseRevision("rev-i")
	for _, cand := range s.graph.Identities() {
		if cand.ID().Equal(id) {
			return cand, rev, nil
		}
	}
	return it, rev, engine.ErrNotFound
}

func aliasStrings(aliases []inventory.Alias) []string {
	out := make([]string, 0, len(aliases))
	for _, a := range aliases {
		out = append(out, a.String())
	}
	return out
}

func TestHostsList_NodesTagFailClosedAndProbeHardening(t *testing.T) {
	defer goleak.VerifyNone(t)

	rtSnapErr, stubSnapErr, _, _ := newTargetFirstFixture(t, false)
	stubSnapErr.snapErr = engine.ErrEngineHalted
	rtSnapErr.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return assetHandle(stubSnapErr), nil
	}
	if code := cmdasset.RunHosts(context.Background(), rtSnapErr, []string{"list", "--kind", "nodes", "--tag", "prod"}); code != clikit.ExitGeneral {
		t.Fatalf("GetInventorySnapshot 失败应返回 ExitGeneral，实际=%d", code)
	}

	rtHostErr, stubHostErr, _, _ := newTargetFirstFixture(t, false)
	stubHostErr.listHostsErr = errors.New("boom")
	rtHostErr.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return assetHandle(stubHostErr), nil
	}
	if code := cmdasset.RunHosts(context.Background(), rtHostErr, []string{"list", "--kind", "nodes", "--tag", "prod"}); code != clikit.ExitGeneral || stubHostErr.listHostsCalls != 1 {
		t.Fatalf("ListHosts 失败必须传播 ExitGeneral（零吞错）: code=%d calls=%d", code, stubHostErr.listHostsCalls)
	}

	for _, args := range [][]string{
		{"probe", "--exclude-nodes", "web1"},
		{"probe", "--exclude-tags", "prod"},
		{"probe", "--exclude-nodes", "web1", "--exclude-tags", "prod"},
	} {
		engineCalled := false
		rtParse, _, _, _ := newTargetFirstFixture(t, false)
		rtParse.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			engineCalled = true
			return clikit.EngineHandle{}, errors.New("should not start engine")
		}
		if code := cmdasset.RunHosts(context.Background(), rtParse, args); code != clikit.ExitUsage || engineCalled {
			t.Fatalf("hosts %v 应在解析阶段返回 ExitUsage 且零启动引擎: code=%d called=%v", args, code, engineCalled)
		}
	}

	for _, tc := range []struct {
		name     string
		selErr   error
		wantCode int
	}{
		{"invalid_request", engine.ErrInvalidRequest, clikit.ExitUsage},
		{"usage_err", clikit.ErrUsage, clikit.ExitUsage},
		{"engine_halted", engine.ErrEngineHalted, clikit.ExitGeneral},
		{"context_canceled", context.Canceled, clikit.ExitGeneral},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rtP, stP, _, _ := newTargetFirstFixture(t, false)
			stP.selErr = tc.selErr
			rtP.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
				return assetHandle(stP), nil
			}
			if code := cmdasset.RunHosts(context.Background(), rtP, []string{"probe", "--all"}); code != tc.wantCode {
				t.Fatalf("ResolveSelection(%v) 期望退出码 %d，实际=%d", tc.selErr, tc.wantCode, code)
			}
		})
	}
}
