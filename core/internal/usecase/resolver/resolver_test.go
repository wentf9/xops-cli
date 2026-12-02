package resolver_test

import (
	"context"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
)

func buildTestGraph(t *testing.T) inventory.Graph {
	t.Helper()
	tagDB, _ := inventory.ParseTag("db")
	tagWeb, _ := inventory.ParseTag("web")
	hAl, _ := inventory.ParseAlias("vip-10")
	nAl, _ := inventory.ParseAlias("web-alias")

	h1ID, _ := inventory.ParseHostID("h-shared")
	ep1, _ := netaddr.ParseEndpoint("10.0.0.1:22")
	h1, _ := inventory.NewHost(inventory.HostSpec{ID: h1ID, Endpoint: ep1, Aliases: []inventory.Alias{hAl}, Tags: []inventory.Tag{tagDB}})

	h2ID, _ := inventory.ParseHostID("h-web")
	ep2, _ := netaddr.ParseEndpoint("10.0.0.2:22")
	h2, _ := inventory.NewHost(inventory.HostSpec{ID: h2ID, Endpoint: ep2})

	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idRoot, _ := inventory.ParseIdentityID("id-root")
	uRoot, _ := option.ParseUsername("root")
	identRoot, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idRoot, User: uRoot, Auth: auth})

	idOps, _ := inventory.ParseIdentityID("id-ops")
	uOps, _ := option.ParseUsername("ops")
	identOps, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idOps, User: uOps, Auth: auth})

	n1ID, _ := inventory.ParseNodeID("db-root")
	n1, _ := inventory.NewNode(inventory.NodeSpec{ID: n1ID, HostRef: h1ID, IdentityRef: algebraic.Some(idRoot), Origin: inventory.NewOriginManaged()})
	n2ID, _ := inventory.ParseNodeID("db-ops")
	n2, _ := inventory.NewNode(inventory.NodeSpec{ID: n2ID, HostRef: h1ID, IdentityRef: algebraic.Some(idOps), Origin: inventory.NewOriginManaged()})
	n3ID, _ := inventory.ParseNodeID("web-1")
	n3, _ := inventory.NewNode(inventory.NodeSpec{ID: n3ID, HostRef: h2ID, IdentityRef: algebraic.Some(idOps), Aliases: []inventory.Alias{nAl}, Tags: []inventory.Tag{tagWeb}, Origin: inventory.NewOriginManaged()})

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h1, h2}, Identities: []inventory.Identity{identRoot, identOps}, Nodes: []inventory.Node{n1, n2, n3},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}

func makeStubPlan(t *testing.T, nodeLabel, userRaw, epRaw string, origin option.OriginKind) plan.SealedConnectionPlan {
	t.Helper()
	ep, _ := netaddr.ParseEndpoint(epRaw)
	u, _ := option.ParseUsername(userRaw)
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(origin, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, nodeLabel, u, auth, pol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	cp, err := plan.NewSealedConnectionPlan(algebraic.NewNonEmpty(hop))
	if err != nil {
		t.Fatalf("NewSealedConnectionPlan: %v", err)
	}
	return cp
}

func TestResolveAssetRef_StrictNamespaceIsolation(t *testing.T) {
	g := buildTestGraph(t)
	// Node 别名命中 Node 命名空间，但 Host 别名绝不越界命中 Node。
	gotNode, err := resolver.ResolveAssetRef(g, resolver.AssetKindNode, "web-alias")
	if err != nil || gotNode.CanonicalID() != "web-1" {
		t.Fatalf("ResolveAssetRef(node, web-alias): got=%+v err=%v", gotNode, err)
	}
	if _, err := resolver.ResolveAssetRef(g, resolver.AssetKindNode, "vip-10"); !errors.Is(err, resolver.ErrAssetNotFound) {
		t.Fatalf("Host 别名不得命中 AssetKindNode，实际=%v", err)
	}
	gotHost, err := resolver.ResolveAssetRef(g, resolver.AssetKindHost, "vip-10")
	if err != nil || gotHost.CanonicalID() != "h-shared" {
		t.Fatalf("ResolveAssetRef(host, vip-10): got=%+v err=%v", gotHost, err)
	}
}

func TestResolveSelection_HostTags_MultiNodeIPExclude_Glob_PlaybookOverride_MultiUserAdHoc(t *testing.T) {
	g := buildTestGraph(t)
	ctx := context.Background()
	stubResolve := func(_ context.Context, spec string, _ option.OptionLayer, _, _ bool) (resolver.ResolvedTargetSummary, error) {
		switch spec {
		case "db-root":
			return resolver.ResolvedTargetSummary{NodeLabel: "db-root", OriginKind: option.OriginManaged, Plan: makeStubPlan(t, "db-root", "root", "10.0.0.1:22", option.OriginManaged)}, nil
		case "db-ops":
			return resolver.ResolvedTargetSummary{NodeLabel: "db-ops", OriginKind: option.OriginManaged, Plan: makeStubPlan(t, "db-ops", "ops", "10.0.0.1:22", option.OriginManaged)}, nil
		case "web-1", "web-alias":
			return resolver.ResolvedTargetSummary{NodeLabel: "web-1", OriginKind: option.OriginManaged, Plan: makeStubPlan(t, "web-1", "ops", "10.0.0.2:22", option.OriginManaged)}, nil
		case "alice@10.9.0.1:2222":
			return resolver.ResolvedTargetSummary{NodeLabel: "10.9.0.1:2222", OriginKind: option.OriginAdHoc, Plan: makeStubPlan(t, "10.9.0.1:2222", "alice", "10.9.0.1:2222", option.OriginAdHoc)}, nil
		case "bob@10.9.0.1:2222":
			return resolver.ResolvedTargetSummary{NodeLabel: "10.9.0.1:2222", OriginKind: option.OriginAdHoc, Plan: makeStubPlan(t, "10.9.0.1:2222", "bob", "10.9.0.1:2222", option.OriginAdHoc)}, nil
		default:
			return resolver.ResolvedTargetSummary{}, resolver.ErrInvalidTarget
		}
	}

	// 1. Host.Tags("db") 纳入标签选择，且 --exclude-nodes 10.0.0.1 一次排除共享 10.0.0.1 的全部两个用户节点（零 ErrAmbiguousTarget）。
	tagDB, _ := inventory.ParseTag("db")
	res1, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		Tags: []inventory.Tag{tagDB}, Targets: []string{"web-alias"}, ExcludeNodes: []string{"10.0.0.1", "nonexistent-typo"},
	}, stubResolve)
	if err != nil || len(res1.Items()) != 1 || res1.Items()[0].NodeID.String() != "web-1" || len(res1.Warnings()) != 1 {
		t.Fatalf("多节点 IP 排除 + Host.Tags + 未命中告警异常: items=%+v warns=%+v err=%v", res1.Items(), res1.Warnings(), err)
	}

	// 2. 通配符排除 db-* 与同端点多用户 AdHoc 防碰撞。
	res2, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		All: true, Targets: []string{"alice@10.9.0.1:2222", "bob@10.9.0.1:2222"}, ExcludeNodes: []string{"db-*"},
	}, stubResolve)
	if err != nil || len(res2.Items()) != 3 {
		t.Fatalf("通配符排除 + 多用户 AdHoc 防碰撞期望 3 目标，实际=%d err=%v", len(res2.Items()), err)
	}

	// 3. Playbook CLI --target 覆写包含选择器，但 Playbook 内置 ExcludeTags(web) 恒强制生效。
	tagWeb, _ := inventory.ParseTag("web")
	pbSel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Tags: []inventory.Tag{tagDB}, ExcludeTags: []inventory.Tag{tagWeb}})
	if _, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		Targets: []string{"web-alias"}, PlaybookSelector: algebraic.Some(pbSel),
	}, stubResolve); !errors.Is(err, resolver.ErrNoTargets) {
		t.Fatalf("Playbook ExcludeTags 必须压倒 CLI --target，期望 ErrNoTargets，实际=%v", err)
	}
}
