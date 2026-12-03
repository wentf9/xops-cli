package resolver_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
)

type adr021Fixture struct {
	graph       inventory.Graph
	tagNode     inventory.Tag
	tagProfBase inventory.Tag
	tagProfCorp inventory.Tag
	tagHostTier inventory.Tag
	profDeploy  inventory.ProfileID
	nodeProf    inventory.Node
}

func buildADR021Fixture(t *testing.T) adr021Fixture {
	t.Helper()
	tagNode, _ := inventory.ParseTag("role-app")
	tagProfBase, _ := inventory.ParseTag("base-net")
	tagProfCorp, _ := inventory.ParseTag("corp-prod")
	tagHostTier, _ := inventory.ParseTag("tier-a")
	hAlias, _ := inventory.ParseAlias("shared-vip")

	hSharedID, _ := inventory.ParseHostID("h-shared")
	epShared, _ := netaddr.ParseEndpoint("10.20.0.1:22")
	hShared, err := inventory.NewHost(inventory.HostSpec{
		ID: hSharedID, Endpoint: epShared, Aliases: []inventory.Alias{hAlias}, Tags: []inventory.Tag{tagHostTier},
	})
	if err != nil {
		t.Fatalf("NewHost(h-shared): %v", err)
	}
	hPortID, _ := inventory.ParseHostID("h-port")
	epPort, _ := netaddr.ParseEndpoint("10.20.0.2:2222")
	hPort, err := inventory.NewHost(inventory.HostSpec{ID: hPortID, Endpoint: epPort})
	if err != nil {
		t.Fatalf("NewHost(h-port): %v", err)
	}

	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idRoot, identRoot := mustIdentity(t, "id-root", "root", auth)
	idDeploy, identDeploy := mustIdentity(t, "id-deploy", "deploy", auth)
	idFallback, identFallback := mustIdentity(t, "id-fallback", "fallback", auth)

	profBaseID, _ := inventory.ParseProfileID("prof-base")
	profBase, err := inventory.NewProfile(inventory.ProfileSpec{ID: profBaseID, Tags: []inventory.Tag{tagProfBase}})
	if err != nil {
		t.Fatalf("NewProfile(prof-base): %v", err)
	}
	profDeployID, _ := inventory.ParseProfileID("prof-deploy")
	profDeploy, err := inventory.NewProfile(inventory.ProfileSpec{
		ID: profDeployID, IdentityRef: algebraic.Some(idDeploy), Tags: []inventory.Tag{tagProfCorp},
	})
	if err != nil {
		t.Fatalf("NewProfile(prof-deploy): %v", err)
	}

	nExplicit := mustManagedNode(t, inventory.NodeSpec{
		ID: mustNodeID(t, "node-explicit"), HostRef: hSharedID, IdentityRef: algebraic.Some(idRoot),
		Origin: inventory.NewOriginManaged(),
	})
	nProf := mustManagedNode(t, inventory.NodeSpec{
		ID: mustNodeID(t, "node-prof"), HostRef: hSharedID,
		Profiles: []inventory.ProfileID{profBaseID, profDeployID},
		Tags:     []inventory.Tag{tagNode},
		Origin:   inventory.NewOriginManaged(),
	})
	nDefault := mustManagedNode(t, inventory.NodeSpec{
		ID: mustNodeID(t, "node-default"), HostRef: hSharedID,
		Profiles: []inventory.ProfileID{profBaseID},
		Origin:   inventory.NewOriginManaged(),
	})
	nPortDefault := mustManagedNode(t, inventory.NodeSpec{
		ID: mustNodeID(t, "node-port-default"), HostRef: hPortID,
		Origin: inventory.NewOriginManaged(),
	})

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           []inventory.Host{hShared, hPort},
		Identities:      []inventory.Identity{identRoot, identDeploy, identFallback},
		Profiles:        []inventory.Profile{profBase, profDeploy},
		DefaultIdentity: algebraic.Some(idFallback),
		Nodes:           []inventory.Node{nExplicit, nProf, nDefault, nPortDefault},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return adr021Fixture{
		graph: g, tagNode: tagNode, tagProfBase: tagProfBase, tagProfCorp: tagProfCorp,
		tagHostTier: tagHostTier, profDeploy: profDeployID, nodeProf: nProf,
	}
}

func mustIdentity(t *testing.T, idRaw, userRaw string, auth inventory.AuthMethod) (inventory.IdentityID, inventory.Identity) {
	t.Helper()
	id, err := inventory.ParseIdentityID(idRaw)
	if err != nil {
		t.Fatalf("ParseIdentityID(%q): %v", idRaw, err)
	}
	u, err := option.ParseUsername(userRaw)
	if err != nil {
		t.Fatalf("ParseUsername(%q): %v", userRaw, err)
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: id, User: u, Auth: auth})
	if err != nil {
		t.Fatalf("NewIdentity(%q): %v", idRaw, err)
	}
	return id, ident
}

func mustNodeID(t *testing.T, raw string) inventory.NodeID {
	t.Helper()
	id, err := inventory.ParseNodeID(raw)
	if err != nil {
		t.Fatalf("ParseNodeID(%q): %v", raw, err)
	}
	return id
}

func mustManagedNode(t *testing.T, spec inventory.NodeSpec) inventory.Node {
	t.Helper()
	n, err := inventory.NewNode(spec)
	if err != nil {
		t.Fatalf("NewNode(%s): %v", spec.ID, err)
	}
	return n
}

func makeADR021ResolveStub(t *testing.T, seenAllowAdHoc *[]bool) resolver.TargetResolveFunc {
	t.Helper()
	return func(_ context.Context, spec string, _ option.OptionLayer, _, allowAdHocRules bool) (resolver.ResolvedTargetSummary, error) {
		if seenAllowAdHoc != nil {
			*seenAllowAdHoc = append(*seenAllowAdHoc, allowAdHocRules)
		}
		switch spec {
		case "node-explicit":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "node-explicit", OriginKind: option.OriginManaged,
				Plan: makeStubPlan(t, "node-explicit", "root", "10.20.0.1:22", option.OriginManaged),
			}, nil
		case "node-prof":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "node-prof", OriginKind: option.OriginManaged,
				Plan: makeStubPlan(t, "node-prof", "deploy", "10.20.0.1:22", option.OriginManaged),
			}, nil
		case "node-default":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "node-default", OriginKind: option.OriginManaged,
				Plan: makeStubPlan(t, "node-default", "fallback", "10.20.0.1:22", option.OriginManaged),
			}, nil
		case "node-port-default":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "node-port-default", OriginKind: option.OriginManaged,
				Plan: makeStubPlan(t, "node-port-default", "fallback", "10.20.0.2:2222", option.OriginManaged),
			}, nil
		default:
			return resolver.ResolvedTargetSummary{}, resolver.ErrInvalidTarget
		}
	}
}

func selectedIDs(res resolver.SelectionResult) []string {
	items := res.Items()
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.NodeID.String()
	}
	return out
}

// TestExcludeUserHost_InheritedIdentityFromProfileAndDefault 验证 R-B6 修复：
// --exclude user@host 与 user@glob 对从 Profile 与从 Graph.DefaultIdentity 继承身份的托管节点 100% 生效。
func TestExcludeUserHost_InheritedIdentityFromProfileAndDefault(t *testing.T) {
	ctx := context.Background()
	fx := buildADR021Fixture(t)
	stub := makeADR021ResolveStub(t, nil)

	cases := []struct {
		name         string
		exclude      []string
		wantIDs      []string
		wantWarnings int
	}{
		{
			name:    "profile_inherited_user_at_ip",
			exclude: []string{"deploy@10.20.0.1"},
			wantIDs: []string{"node-default", "node-explicit", "node-port-default"},
		},
		{
			name:    "default_identity_user_at_ip",
			exclude: []string{"fallback@10.20.0.1"},
			wantIDs: []string{"node-explicit", "node-port-default", "node-prof"},
		},
		{
			name:    "default_identity_user_at_host_alias",
			exclude: []string{"fallback@shared-vip"},
			wantIDs: []string{"node-explicit", "node-port-default", "node-prof"},
		},
		{
			name:    "profile_inherited_user_at_node_id",
			exclude: []string{"deploy@node-prof"},
			wantIDs: []string{"node-default", "node-explicit", "node-port-default"},
		},
		{
			name:    "default_identity_user_at_host_port_match",
			exclude: []string{"fallback@10.20.0.2:2222"},
			wantIDs: []string{"node-default", "node-explicit", "node-prof"},
		},
		{
			name:         "default_identity_user_at_host_port_mismatch",
			exclude:      []string{"fallback@10.20.0.2:22"},
			wantIDs:      []string{"node-default", "node-explicit", "node-port-default", "node-prof"},
			wantWarnings: 1,
		},
		{
			name:    "profile_inherited_user_glob_ip",
			exclude: []string{"deploy@10.20.0.*"},
			wantIDs: []string{"node-default", "node-explicit", "node-port-default"},
		},
		{
			name:    "default_identity_user_glob_node",
			exclude: []string{"fallback@node-*"},
			wantIDs: []string{"node-explicit", "node-prof"},
		},
		{
			name:    "plain_glob_does_not_match_username",
			exclude: []string{"deploy*"},
			wantIDs: []string{"node-default", "node-explicit", "node-port-default", "node-prof"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := resolver.ResolveSelection(ctx, fx.graph, resolver.SelectionRequest{
				All: true, ExcludeNodes: tc.exclude,
			}, stub)
			if err != nil {
				t.Fatalf("ResolveSelection(%v) 失败: %v", tc.exclude, err)
			}
			if got := selectedIDs(res); !slices.Equal(got, tc.wantIDs) {
				t.Fatalf("剩余节点不符: got=%v want=%v", got, tc.wantIDs)
			}
			if len(res.Warnings()) != tc.wantWarnings {
				t.Fatalf("告警数量不符: got=%+v wantCount=%d", res.Warnings(), tc.wantWarnings)
			}
		})
	}
}

// TestProfileTags_SelectionFilterAndExclusion 验证 Profile.Tags 完整参与有效标签聚合、筛选与排除。
func TestProfileTags_SelectionFilterAndExclusion(t *testing.T) {
	ctx := context.Background()
	fx := buildADR021Fixture(t)
	stub := makeADR021ResolveStub(t, nil)

	assertEffectiveAndFilteredTags(t, fx)

	// 1. 按 Profile.Tags 选择托管节点并透出完整聚合标签。
	resSel, err := resolver.ResolveSelection(ctx, fx.graph, resolver.SelectionRequest{
		Tags: []inventory.Tag{fx.tagProfCorp},
	}, stub)
	if err != nil || !slices.Equal(selectedIDs(resSel), []string{"node-prof"}) {
		t.Fatalf("按 Profile.Tags 选择失败: items=%+v err=%v", resSel.Items(), err)
	}
	if len(resSel.Items()[0].Summary.Tags) != 4 {
		t.Fatalf("选中摘要应携带 4 项聚合有效标签，实际=%v", resSel.Items()[0].Summary.Tags)
	}

	// 2. --all + ExcludeTags(Profile.Tags) 排除继承该模板标签的节点。
	resExAll, err := resolver.ResolveSelection(ctx, fx.graph, resolver.SelectionRequest{
		All: true, ExcludeTags: []inventory.Tag{fx.tagProfCorp},
	}, stub)
	if err != nil || !slices.Equal(selectedIDs(resExAll), []string{"node-default", "node-explicit", "node-port-default"}) {
		t.Fatalf("All + ExcludeTags(Profile.Tags) 失配: items=%v err=%v", selectedIDs(resExAll), err)
	}

	// 3. 显式 Targets + ExcludeTags(Profile.Tags) 与 PlaybookSelector.ExcludeTags 均强制排除。
	if _, err := resolver.ResolveSelection(ctx, fx.graph, resolver.SelectionRequest{
		Targets: []string{"node-prof"}, ExcludeTags: []inventory.Tag{fx.tagProfCorp},
	}, stub); !errors.Is(err, resolver.ErrNoTargets) {
		t.Fatalf("Targets + ExcludeTags(Profile.Tags) 期望 ErrNoTargets，实际=%v", err)
	}
	pbSel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{
		All: true, ExcludeTags: []inventory.Tag{fx.tagProfBase},
	})
	if _, err := resolver.ResolveSelection(ctx, fx.graph, resolver.SelectionRequest{
		Targets: []string{"node-prof", "node-default"}, PlaybookSelector: algebraic.Some(pbSel),
	}, stub); !errors.Is(err, resolver.ErrNoTargets) {
		t.Fatalf("PlaybookSelector.ExcludeTags(Profile.Tags) 期望 ErrNoTargets，实际=%v", err)
	}

	assertResolvedTargetProfileTagsAndAdHocProfile(t, fx)
}

func assertEffectiveAndFilteredTags(t *testing.T, fx adr021Fixture) {
	t.Helper()
	effTags := resolver.EffectiveNodeTags(fx.graph, fx.nodeProf)
	gotTagNames := make([]string, len(effTags))
	for i, tg := range effTags {
		gotTagNames[i] = tg.String()
	}
	wantTagNames := []string{"base-net", "corp-prod", "role-app", "tier-a"}
	if !slices.Equal(gotTagNames, wantTagNames) {
		t.Fatalf("EffectiveNodeTags 应聚合 Node∪Profiles∪Host 标签: got=%v want=%v", gotTagNames, wantTagNames)
	}
	byNodeTag := resolver.FilterNodesByTags(fx.graph, []inventory.Tag{fx.tagProfCorp})
	if len(byNodeTag) != 1 || byNodeTag[0].ID().String() != "node-prof" {
		t.Fatalf("FilterNodesByTags(Profile.Tags) 失配: got=%+v", byNodeTag)
	}
	byProfTag := resolver.FilterProfilesByTags(fx.graph, []inventory.Tag{fx.tagProfCorp})
	if len(byProfTag) != 1 || byProfTag[0].ID().String() != "prof-deploy" {
		t.Fatalf("FilterProfilesByTags 失配: got=%+v", byProfTag)
	}
	if allProfs := resolver.FilterProfilesByTags(fx.graph, nil); len(allProfs) != 2 {
		t.Fatalf("FilterProfilesByTags(nil) 应返回全部模板，实际=%d", len(allProfs))
	}
}

func assertResolvedTargetProfileTagsAndAdHocProfile(t *testing.T, fx adr021Fixture) {
	t.Helper()
	ep, _ := netaddr.ParseEndpoint("10.20.0.9:22")
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	adHocOrig, err := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	if err != nil {
		t.Fatalf("NewOriginAdHoc: %v", err)
	}
	cp := makeStubPlan(t, "10.20.0.9", "ops", "10.20.0.9:22", option.OriginAdHoc)
	rt := resolver.NewResolvedTarget(resolver.ResolvedTargetSpec{
		NodeID: "10.20.0.9", Origin: adHocOrig,
		Tags: []inventory.Tag{fx.tagNode}, ProfileTags: []inventory.Tag{fx.tagProfCorp}, HostTags: []inventory.Tag{fx.tagHostTier},
		MatchedAdHocProfile: algebraic.Some(fx.profDeploy), Policy: pol, Plan: cp,
	})
	if !rt.IsValid() || len(rt.EffectiveTags()) != 3 || len(rt.ProfileTags()) != 1 {
		t.Fatalf("ResolvedTarget ProfileTags/EffectiveTags 异常: valid=%v eff=%v prof=%v", rt.IsValid(), rt.EffectiveTags(), rt.ProfileTags())
	}
	if pid, ok := rt.MatchedAdHocProfile().Get(); !ok || !pid.Equal(fx.profDeploy) {
		t.Fatalf("MatchedAdHocProfile 失配: pid=%v ok=%v", pid, ok)
	}
	if rt.MatchedAdHocProfileProvidesIdentity() {
		t.Fatal("未置位 MatchedAdHocProfileProvidesIdentity 时必须返回 false")
	}
	rtProv := resolver.NewResolvedTarget(resolver.ResolvedTargetSpec{
		NodeID: "10.20.0.9", Origin: adHocOrig,
		MatchedAdHocProfile: algebraic.Some(fx.profDeploy), MatchedAdHocProfileProvidesIdentity: true,
		Policy: pol, Plan: cp,
	})
	if !rtProv.IsValid() || !rtProv.MatchedAdHocProfileProvidesIdentity() {
		t.Fatalf("合法命中含身份模板的 ResolvedTarget 须有效且 MatchedAdHocProfileProvidesIdentity()==true: valid=%v", rtProv.IsValid())
	}
	var zeroRT resolver.ResolvedTarget
	if zeroRT.MatchedAdHocProfileProvidesIdentity() {
		t.Fatal("零值 ResolvedTarget.MatchedAdHocProfileProvidesIdentity 必须返回 false")
	}
	badProvidesWithoutProf := resolver.NewResolvedTarget(resolver.ResolvedTargetSpec{
		NodeID: "10.20.0.9", Origin: adHocOrig,
		MatchedAdHocProfileProvidesIdentity: true, Policy: pol, Plan: cp,
	})
	if badProvidesWithoutProf.IsValid() || badProvidesWithoutProf.MatchedAdHocProfileProvidesIdentity() {
		t.Fatal("未命中 MatchedAdHocProfile 时置位 MatchedAdHocProfileProvidesIdentity 必须 fail-closed 返回零值 ResolvedTarget")
	}
	var zeroProfID inventory.ProfileID
	badRT := resolver.NewResolvedTarget(resolver.ResolvedTargetSpec{
		NodeID: "10.20.0.9", Origin: adHocOrig,
		MatchedAdHocProfile: algebraic.Some(zeroProfID), Policy: pol, Plan: cp,
	})
	if badRT.IsValid() {
		t.Fatal("无效 MatchedAdHocProfile 必须失败关闭返回零值 ResolvedTarget")
	}
}
