package cmdasset_test

import (
	"bytes"
	"context"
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

type renameManageStub struct {
	*p3AssetStub
	lookupNodeHit string
	lookupHostHit string
	lastRenameReq engine.RenameNodeRequest
	lastHostReq   engine.HostMutationRequest
	lastIdentReq  engine.IdentityMutationRequest
	graph         inventory.Graph
}

func (s *renameManageStub) ListNodes(_ context.Context, _ engine.InventoryQueryRequest) ([]inventory.Node, engine.Revision, error) {
	rev, _ := engine.ParseRevision("rev-snap")
	return s.graph.Nodes(), rev, nil
}

func (s *renameManageStub) LookupHost(_ context.Context, idOrAlias string, _ engine.InventoryQueryRequest) (inventory.Host, engine.Revision, error) {
	s.lookupHostHit = idOrAlias
	rev, _ := engine.ParseRevision("rev-h")
	h, _ := s.graph.LookupHost(idOrAlias)
	return h, rev, nil
}

func (s *renameManageStub) LookupNode(_ context.Context, idOrAlias string, _ engine.InventoryQueryRequest) (z inventory.Node, rev engine.Revision, err error) {
	s.lookupNodeHit = idOrAlias
	rev, _ = engine.ParseRevision("rev-n")
	for _, n := range s.graph.Nodes() {
		if n.ID().String() == idOrAlias {
			return n, rev, nil
		}
		for _, a := range n.Aliases() {
			if a.String() == idOrAlias {
				return n, rev, nil
			}
		}
	}
	return z, rev, engine.ErrNotFound
}

func (s *renameManageStub) UpdateHost(_ context.Context, req engine.HostMutationRequest) (engine.MutationResult, error) {
	s.lastHostReq = req
	return s.p3AssetStub.UpdateHost(context.Background(), req)
}

func (s *renameManageStub) UpdateIdentity(_ context.Context, req engine.IdentityMutationRequest) (engine.MutationResult, error) {
	s.lastIdentReq = req
	return s.p3AssetStub.UpdateIdentity(context.Background(), req)
}

func (s *renameManageStub) RenameNode(_ context.Context, req engine.RenameNodeRequest) (z engine.RenameNodeResult, err error) {
	s.lastRenameReq = req
	return z, nil
}

// TestHostsCLI_AliasGetSyncFlagsAndSharedInlineProtection 验证：
//  1. hosts get <node-alias> 与 hosts get --kind host <host-alias> 调用 LookupNode / LookupHost；
//  2. hosts update-host --sync-node-ids 与 hosts update-identity --sync-node-ids 透传标志；
//  3. hosts update-node 内联模式保护共享 Host 不被静默覆盖，以及 add-node 拒绝 --new-id / --sync-id。
func TestHostsCLI_AliasGetSyncFlagsAndSharedInlineProtection(t *testing.T) {
	defer goleak.VerifyNone(t)

	hID, _ := inventory.ParseHostID("host-n1")
	hAl, _ := inventory.ParseAlias("h-alias")
	ep, _ := netaddr.ParseEndpoint("10.0.0.1:22")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep, Aliases: []inventory.Alias{hAl}})
	idID, _ := inventory.ParseIdentityID("id-n1")
	user, _ := option.ParseUsername("root")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idID, User: user, Auth: auth})
	n1ID, _ := inventory.ParseNodeID("n1")
	n1Al, _ := inventory.ParseAlias("n1-alias")
	n2ID, _ := inventory.ParseNodeID("n2")
	n1, _ := inventory.NewNode(inventory.NodeSpec{ID: n1ID, HostRef: hID, IdentityRef: algebraic.Some(idID), Aliases: []inventory.Alias{n1Al}, Origin: inventory.NewOriginManaged()})
	n2, _ := inventory.NewNode(inventory.NodeSpec{ID: n2ID, HostRef: hID, IdentityRef: algebraic.Some(idID), Origin: inventory.NewOriginManaged()})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident}, Nodes: []inventory.Node{n1, n2},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	stub := &renameManageStub{p3AssetStub: &p3AssetStub{}, graph: g}
	cat, _ := i18n.LoadCatalog()
	var out, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf,
		ShutdownTimeout: time.Second, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn),
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{Runner: stub}, nil
		},
	}

	// 0. hosts rename-node 透传参数。
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"rename-node", "--keep-alias", "--cascade-refs=false", "--strict-policy-drift", "n1", "n1-renamed"}); code != clikit.ExitOK || stub.lastRenameReq.OldID.String() != "n1" || stub.lastRenameReq.NewID.String() != "n1-renamed" || !stub.lastRenameReq.KeepOldIDAsAlias || stub.lastRenameReq.CascadeReferences || !stub.lastRenameReq.StrictPolicyDrift {
		t.Fatalf("hosts rename-node 透传失配: code=%d req=%+v err=%s", code, stub.lastRenameReq, errBuf.String())
	}

	// 1. hosts get 支持节点与主机别名。
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"get", "n1-alias"}); code != clikit.ExitOK || stub.lookupNodeHit != "n1-alias" {
		t.Fatalf("hosts get n1-alias: code=%d hit=%q err=%s", code, stub.lookupNodeHit, errBuf.String())
	}
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"get", "--kind", "host", "h-alias"}); code != clikit.ExitOK || stub.lookupHostHit != "h-alias" {
		t.Fatalf("hosts get --kind host h-alias: code=%d hit=%q err=%s", code, stub.lookupHostHit, errBuf.String())
	}

	// 2. hosts update-host / update-identity 透传 --sync-node-ids。
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"update-host", "--id", "host-n1", "--address", "10.0.0.2:22", "--sync-node-ids"}); code != clikit.ExitOK || !stub.lastHostReq.SyncDerivedNodeIDs {
		t.Fatalf("update-host --sync-node-ids: code=%d sync=%v err=%s", code, stub.lastHostReq.SyncDerivedNodeIDs, errBuf.String())
	}
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"update-identity", "--id", "id-n1", "--user", "ops", "--sync-node-ids"}); code != clikit.ExitOK || !stub.lastIdentReq.SyncDerivedNodeIDs {
		t.Fatalf("update-identity --sync-node-ids: code=%d sync=%v err=%s", code, stub.lastIdentReq.SyncDerivedNodeIDs, errBuf.String())
	}

	assertHostsUpdateNodeAndRememberGuards(t, rt, stub, &out, &errBuf)
}

func assertHostsUpdateNodeAndRememberGuards(t *testing.T, rt *clikit.Runtime, stub *renameManageStub, out, errBuf *bytes.Buffer) {
	t.Helper()
	// 3. hosts update-node 内联更新共享 host-n1 必须 fail-closed 拦截（无论隐式推导还是显式 --host）。
	errBuf.Reset()
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"update-node", "--id", "n1", "--address", "10.0.0.9:22", "--user", "root"}); code == clikit.ExitOK {
		t.Fatalf("内联覆盖共享 host-n1 必须 fail-closed，实际成功: out=%s", out.String())
	}
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"update-node", "--id", "n1", "--host", "host-n1", "--address", "10.0.0.9:22", "--user", "root"}); code == clikit.ExitOK {
		t.Fatalf("显式 --host 覆盖共享 host-n1 必须 fail-closed，实际成功: out=%s", out.String())
	}
	// 内联通过节点别名 n1-alias 更新（不传 --host/--identity）必须重绑定至原节点 host-n1 并命中共享保护，而非合成孤儿 host-n1-alias！
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"update-node", "--id", "n1-alias", "--address", "10.0.0.9:22", "--user", "root"}); code == clikit.ExitOK {
		t.Fatalf("通过别名 n1-alias 内联更新应重绑定至共享 host-n1 并 fail-closed，实际成功: out=%s", out.String())
	}

	// 3b. hosts rename-node 支持节点别名解析并归一化为规范 OldID；hosts update-node --sync-id 非内联模式走 Bundle 同步。
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"rename-node", "n1-alias", "n1-by-alias"}); code != clikit.ExitOK || stub.lastRenameReq.OldID.String() != "n1" || stub.lastRenameReq.NewID.String() != "n1-by-alias" {
		t.Fatalf("hosts rename-node <alias> 应解析为规范 OldID=n1: code=%d req=%+v err=%s", code, stub.lastRenameReq, errBuf.String())
	}
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"update-node", "--id", "n1", "--host", "host-n1", "--identity", "id-n1", "--sync-id"}); code != clikit.ExitOK || !stub.lastBundleReq.SyncDerivedID || stub.lastBundleReq.PruneOrphanedEntities {
		t.Fatalf("update-node --sync-id 非内联模式应路由至 UpsertManagedNodeBundle(SyncDerivedID=true, PruneOrphanedEntities=false): code=%d req=%+v err=%s", code, stub.lastBundleReq, errBuf.String())
	}

	// 3c. 验证空 --alias="" 必须失败关闭。
	if _, remErr := clikit.FinalizeRememberFlags(clikit.RememberFlags{Enabled: true, AliasSet: true, AliasRaw: ""}); remErr == nil {
		t.Fatal("--remember --alias=\"\" 必须失败关闭")
	}
	if _, remErr := clikit.FinalizeRememberFlags(clikit.RememberFlags{Enabled: false, AliasSet: true, AliasRaw: ""}); remErr == nil {
		t.Fatal("--alias=\"\"（无 --remember）必须失败关闭")
	}

	// 4. add-node 拒绝 --new-id / --sync-id；update-node 拒绝 --new-id + --sync-id 互斥。
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"add-node", "--id", "n3", "--new-id", "n4", "--host", "host-n1", "--identity", "id-n1"}); code != clikit.ExitUsage {
		t.Fatalf("add-node --new-id 期望 ExitUsage，实际=%d", code)
	}
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"update-node", "--id", "n1", "--new-id", "n9", "--sync-id", "--host", "host-n1", "--identity", "id-n1"}); code != clikit.ExitUsage {
		t.Fatalf("update-node --new-id + --sync-id 期望 ExitUsage，实际=%d", code)
	}
}
