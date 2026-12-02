package inventory

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

func mustTestHost(t *testing.T, id, epRaw string, tags ...string) Host {
	t.Helper()
	hid, _ := ParseHostID(id)
	ep, err := netaddr.ParseEndpoint(epRaw)
	if err != nil {
		t.Fatalf("ParseEndpoint(%q): %v", epRaw, err)
	}
	ts := make([]Tag, len(tags))
	for i, s := range tags {
		ts[i], _ = ParseTag(s)
	}
	h, err := NewHost(HostSpec{ID: hid, Endpoint: ep, Tags: ts})
	if err != nil {
		t.Fatalf("NewHost(%q): %v", id, err)
	}
	return h
}

func mustTestIdent(t *testing.T, id, userRaw string) Identity {
	t.Helper()
	iid, _ := ParseIdentityID(id)
	u, _ := option.ParseUsername(userRaw)
	ag, _ := NewAuthAgent(algebraic.None[AgentSpec]())
	ident, err := NewIdentity(IdentitySpec{ID: iid, User: u, Auth: ag})
	if err != nil {
		t.Fatalf("NewIdentity(%q): %v", id, err)
	}
	return ident
}

func TestNodeProfilesValidationAndGraphComposition(t *testing.T) {
	assertNodeProfileLimitAndOrder(t)
	hWeb := mustTestHost(t, "h-web", "10.20.1.10:22", "host-tag", "shared")
	idNode := mustTestIdent(t, "id-node", "nodeu")
	idP1 := mustTestIdent(t, "id-p1", "p1u")
	idP2 := mustTestIdent(t, "id-p2", "p2u")
	idDef := mustTestIdent(t, "id-def", "defu")
	bastion := makeTestNode(t, "bastion", "h-web", "id-def", []string{"gw"}, "", algebraic.None[secret.Ref]())

	pid1, _ := ParseProfileID("p1")
	pid2, _ := ParseProfileID("p2")
	pidNoIdent, _ := ParseProfileID("p-noid")
	pjBastion, _ := option.ParseProxyJump("gw")
	pcCmd, err := option.ParseProxyCommand("ssh -W %h:%p gateway.example.com")
	if err != nil {
		t.Fatalf("ParseProxyCommand: %v", err)
	}
	lp1, err := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeDisabled)
	if err != nil {
		t.Fatalf("POSIXLaunchProfile(bash): %v", err)
	}
	lp2, err := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeDisabled)
	if err != nil {
		t.Fatalf("POSIXLaunchProfile(sh): %v", err)
	}
	tagP1, _ := ParseTag("p1-tag")
	tagP2, _ := ParseTag("p2-tag")
	tagShared, _ := ParseTag("shared")
	tagNode, _ := ParseTag("node-tag")

	prof1, err := NewProfile(ProfileSpec{
		ID: pid1, IdentityRef: algebraic.Some(idP1.ID()), Proxy: pjBastion,
		Options:   option.UnsetOptionLayer().WithForwardAgent(true).WithConnectTimeout(algebraic.FromStdDuration(10 * time.Second)),
		Execution: algebraic.Some(lp1), Tags: []Tag{tagP1, tagShared},
	})
	if err != nil {
		t.Fatalf("NewProfile(p1): %v", err)
	}
	prof2, err := NewProfile(ProfileSpec{
		ID: pid2, IdentityRef: algebraic.Some(idP2.ID()), Proxy: pcCmd,
		Options:   option.UnsetOptionLayer().WithForwardAgent(false).WithServerAliveCountMax(5),
		Execution: algebraic.Some(lp2), Tags: []Tag{tagP2},
	})
	if err != nil {
		t.Fatalf("NewProfile(p2): %v", err)
	}
	profNoIdent, err := NewProfile(ProfileSpec{ID: pidNoIdent, Proxy: pcCmd})
	if err != nil {
		t.Fatalf("NewProfile(p-noid): %v", err)
	}

	nDirect, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "n-direct"), HostRef: hWeb.ID(), IdentityRef: algebraic.Some(idNode.ID()),
		Profiles: []ProfileID{pid1, pid2}, Options: option.UnsetOptionLayer().WithForwardAgent(false),
		Tags: []Tag{tagNode}, Origin: NewOriginManaged(),
	})
	nFromProf, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "n-prof"), HostRef: hWeb.ID(), Profiles: []ProfileID{pidNoIdent, pid1, pid2},
		Proxy: option.NewProxyJumpDisabled(), Origin: NewOriginManaged(),
	})
	nFromDef, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "n-def"), HostRef: hWeb.ID(), Profiles: []ProfileID{pidNoIdent},
		Proxy: option.NewProxyDisabled(), Origin: NewOriginManaged(),
	})

	g, err := NewGraph(GraphSpec{
		Hosts: []Host{hWeb}, Identities: []Identity{idNode, idP1, idP2, idDef},
		Profiles: []Profile{prof1, prof2, profNoIdent}, DefaultIdentity: algebraic.Some(idDef.ID()),
		Nodes: []Node{bastion, nDirect, nFromProf, nFromDef},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	assertCompositionIdentProxyOptionsExecTags(t, g, nDirect, nFromProf, nFromDef, idNode.ID(), idP1.ID(), idDef.ID(), pcCmd, lp1)
	assertGraphStaticIdentityAndProfileRejects(t, hWeb, idDef, profNoIdent)
}

func assertNodeProfileLimitAndOrder(t *testing.T) {
	t.Helper()
	nid, _ := ParseNodeID("n-ord")
	hid, _ := ParseHostID("h1")
	pA, _ := ParseProfileID("z-first")
	pB, _ := ParseProfileID("a-second")
	n, err := NewNode(NodeSpec{ID: nid, HostRef: hid, Profiles: []ProfileID{pA, pB}, Origin: NewOriginManaged()})
	if err != nil {
		t.Fatalf("NewNode(Profiles): %v", err)
	}
	got := n.Profiles()
	if len(got) != 2 || !got[0].Equal(pA) || !got[1].Equal(pB) {
		t.Fatalf("Node.Profiles 必须保持声明序左高右低: got=%v", got)
	}
	if _, err := NewNode(NodeSpec{ID: nid, HostRef: hid, Profiles: []ProfileID{pA, pA}, Origin: NewOriginManaged()}); !errors.Is(err, ErrInvalidNode) {
		t.Fatalf("重复 ProfileID 期望 ErrInvalidNode，实际=%v", err)
	}
	var zeroPID ProfileID
	if _, err := NewNode(NodeSpec{ID: nid, HostRef: hid, Profiles: []ProfileID{zeroPID}, Origin: NewOriginManaged()}); !errors.Is(err, ErrInvalidNode) {
		t.Fatalf("零值 ProfileID 期望 ErrInvalidNode，实际=%v", err)
	}
	tooMany := make([]ProfileID, MaxNodeProfiles+1)
	for i := range tooMany {
		tooMany[i], _ = ParseProfileID(fmt.Sprintf("p-%02d", i))
	}
	if _, err := NewNode(NodeSpec{ID: nid, HostRef: hid, Profiles: tooMany, Origin: NewOriginManaged()}); !errors.Is(err, ErrInvalidNode) {
		t.Fatalf("超过 MaxNodeProfiles(8) 期望 ErrInvalidNode，实际=%v", err)
	}
}

func assertCompositionIdentProxyOptionsExecTags(
	t *testing.T, g Graph, nDirect, nFromProf, nFromDef Node,
	idNode, idP1, idDef IdentityID, pcCmd option.ProxyRoute, lp1 execution.LaunchProfile,
) {
	t.Helper()
	if eff, ok := g.EffectiveNodeIdentity(nDirect); !ok || !eff.Equal(idNode) {
		t.Fatalf("Node.IdentityRef 应高于 Profile: got=(%v, %v)", eff, ok)
	}
	if eff, ok := g.EffectiveNodeIdentity(nFromProf); !ok || !eff.Equal(idP1) {
		t.Fatalf("首个带 IdentityRef 的 Profile 应胜出: got=(%v, %v)", eff, ok)
	}
	if eff, ok := g.EffectiveNodeIdentity(nFromDef); !ok || !eff.Equal(idDef) {
		t.Fatalf("应回落 Graph.DefaultIdentity: got=(%v, %v)", eff, ok)
	}
	// ProxyDisabled 全屏蔽 vs ProxyJumpDisabled 仅清跳板保留下层 ProxyCommand。
	if !option.EqualProxyRoute(g.EffectiveNodeProxy(nFromDef), option.NewProxyDisabled()) {
		t.Fatalf("ProxyDisabled 必须屏蔽下层 ProxyCommand: got=%#v", g.EffectiveNodeProxy(nFromDef))
	}
	if !option.EqualProxyRoute(g.EffectiveNodeProxy(nFromProf), pcCmd) {
		t.Fatalf("ProxyJumpDisabled 应清除下层 ProxyJump 并保留 ProxyCommand: got=%#v", g.EffectiveNodeProxy(nFromProf))
	}
	// EffectiveNodeProfileOptions 不含 Node 层，EffectiveNodeOptions 含 Node > Profiles。
	profOpts := g.EffectiveNodeProfileOptions(nDirect)
	allOpts := g.EffectiveNodeOptions(nDirect)
	if !profOpts.ForwardAgent().OrElse(false) || allOpts.ForwardAgent().OrElse(true) || profOpts.ServerAliveCountMax().OrElse(0) != 5 {
		t.Fatalf("选项层折叠语义异常: profFA=%v allFA=%v countMax=%v", profOpts.ForwardAgent(), allOpts.ForwardAgent(), profOpts.ServerAliveCountMax())
	}
	if execLP, ok := g.EffectiveNodeExecution(nDirect).Get(); !ok || !execLP.Equal(lp1) {
		t.Fatalf("EffectiveNodeExecution 应取首个声明的 Profile: ok=%v", ok)
	}
	tags := g.EffectiveNodeTags(nDirect)
	if len(tags) != 5 || tags[0].String() != "host-tag" || tags[4].String() != "shared" {
		t.Fatalf("EffectiveNodeTags 并集排序去重异常: %v", tags)
	}
}

func assertGraphStaticIdentityAndProfileRejects(t *testing.T, hWeb Host, idDef Identity, profNoIdent Profile) {
	t.Helper()
	nNoIdent, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "n-orphan"), HostRef: hWeb.ID(), Profiles: []ProfileID{profNoIdent.ID()}, Origin: NewOriginManaged()})
	if _, err := NewGraph(GraphSpec{Hosts: []Host{hWeb}, Identities: []Identity{idDef}, Profiles: []Profile{profNoIdent}, Nodes: []Node{nNoIdent}}); !errors.Is(err, ErrMissingAssetRef) {
		t.Fatalf("节点无静态有效身份期望 ErrMissingAssetRef，实际=%v", err)
	}
	ghostProf, _ := ParseProfileID("ghost-prof")
	nMissingProf, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "n-mp"), HostRef: hWeb.ID(), IdentityRef: algebraic.Some(idDef.ID()), Profiles: []ProfileID{ghostProf}, Origin: NewOriginManaged()})
	if _, err := NewGraph(GraphSpec{Hosts: []Host{hWeb}, Identities: []Identity{idDef}, Nodes: []Node{nMissingProf}}); !errors.Is(err, ErrMissingAssetRef) {
		t.Fatalf("节点引用缺失 Profile 期望 ErrMissingAssetRef，实际=%v", err)
	}
}

func TestEffectiveNodePrivilegeAtomicPairRM1(t *testing.T) {
	h := mustTestHost(t, "h1", "10.0.0.1:22")
	id := mustTestIdent(t, "i1", "ops")
	polNone, _ := NewPrivilegePolicy(PrivilegePolicySpec{Method: PrivilegePolicyNone})
	polSudo, _ := NewPrivilegePolicy(PrivilegePolicySpec{Method: PrivilegePolicySudo})
	polSu, _ := NewPrivilegePolicy(PrivilegePolicySpec{Method: PrivilegePolicySu})
	refNode := mustSecretRef(t, "offline", "node-pw")
	refP1 := mustSecretRef(t, "offline", "p1-pw")
	refP2 := mustSecretRef(t, "offline", "p2-pw")

	pUnset, _ := NewProfile(ProfileSpec{ID: mustProfileIDTest(t, "p-unset")})
	pNone, _ := NewProfile(ProfileSpec{ID: mustProfileIDTest(t, "p-none"), Privilege: algebraic.Some(polNone)})
	pSudoNoRef, _ := NewProfile(ProfileSpec{ID: mustProfileIDTest(t, "p-sudo-noref"), Privilege: algebraic.Some(polSudo)})
	pSudoRef, _ := NewProfile(ProfileSpec{ID: mustProfileIDTest(t, "p-sudo-ref"), Privilege: algebraic.Some(polSudo), PrivilegePasswordRef: algebraic.Some(refP1)})
	pSuRef, _ := NewProfile(ProfileSpec{ID: mustProfileIDTest(t, "p-su-ref"), Privilege: algebraic.Some(polSu), PrivilegePasswordRef: algebraic.Some(refP2)})

	g, err := NewGraph(GraphSpec{
		Hosts: []Host{h}, Identities: []Identity{id},
		Profiles: []Profile{pUnset, pNone, pSudoNoRef, pSudoRef, pSuRef},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	assertPrivilegeCase := func(name string, node Node, wantPriv algebraic.Option[PrivilegePolicy], wantRef algebraic.Option[secret.Ref]) {
		t.Helper()
		gotPriv, gotRef := g.EffectiveNodePrivilege(node)
		if !equalOptionFunc(gotPriv, wantPriv, PrivilegePolicy.Equal) || !equalOptionFunc(gotRef, wantRef, secret.Ref.Equal) {
			t.Fatalf("%s: got=(%v, %v) want=(%v, %v)", name, gotPriv, gotRef, wantPriv, wantRef)
		}
	}
	mkNode := func(priv algebraic.Option[PrivilegePolicy], ref algebraic.Option[secret.Ref], profs ...Profile) Node {
		pids := make([]ProfileID, len(profs))
		for i, p := range profs {
			pids[i] = p.ID()
		}
		n, err := NewNode(NodeSpec{ID: mustNodeIDTest(t, "n1"), HostRef: h.ID(), IdentityRef: algebraic.Some(id.ID()), Profiles: pids, Privilege: priv, PrivilegePasswordRef: ref, Origin: NewOriginManaged()})
		if err != nil {
			t.Fatalf("NewNode: %v", err)
		}
		return n
	}
	// 1. Node 声明 sudo 无 Ref，不得拼接下层 Profile Ref。
	assertPrivilegeCase("node_wins_no_splice", mkNode(algebraic.Some(polSudo), algebraic.None[secret.Ref](), pSuRef), algebraic.Some(polSudo), algebraic.None[secret.Ref]())
	// 2. p1(sudo, None) + p2(su, pw2) -> (sudo, None)，不得跨层拼接 pw2。
	assertPrivilegeCase("profile_atomic_no_splice", mkNode(algebraic.None[PrivilegePolicy](), algebraic.None[secret.Ref](), pSudoNoRef, pSuRef), algebraic.Some(polSudo), algebraic.None[secret.Ref]())
	// 3. Node(None, nodePw) + p1(none, None) -> 强制清零 nodePw。
	assertPrivilegeCase("node_ref_cleared_by_profile_none", mkNode(algebraic.None[PrivilegePolicy](), algebraic.Some(refNode), pNone), algebraic.Some(polNone), algebraic.None[secret.Ref]())
	// 4. Node(none, nodePw) -> 强制清零 nodePw。
	assertPrivilegeCase("node_none_clears_own_ref", mkNode(algebraic.Some(polNone), algebraic.Some(refNode), pSudoRef), algebraic.Some(polNone), algebraic.None[secret.Ref]())
	// 5. Node(None, nodePw) + p1(sudo, p1Pw) -> Node 级 Ref 优先于胜出 Profile 的 Ref。
	assertPrivilegeCase("node_ref_overrides_winning_profile_ref", mkNode(algebraic.None[PrivilegePolicy](), algebraic.Some(refNode), pSudoRef), algebraic.Some(polSudo), algebraic.Some(refNode))
	// 6. Node(None, None) + pUnset + p2(su, pw2) -> (su, pw2)。
	assertPrivilegeCase("skip_unset_profile_to_second", mkNode(algebraic.None[PrivilegePolicy](), algebraic.None[secret.Ref](), pUnset, pSuRef), algebraic.Some(polSu), algebraic.Some(refP2))
}

func TestProfileVirtualDAGSixSecretsAndAssetGuards(t *testing.T) {
	h := mustTestHost(t, "h1", "10.0.0.1:22")
	id := mustTestIdent(t, "i1", "ops")
	nB1 := makeTestNode(t, "b1", "h1", "i1", []string{"gw1"}, "", algebraic.None[secret.Ref]())
	nB2 := makeTestNode(t, "b2", "h1", "i1", nil, "gw1", algebraic.None[secret.Ref]())

	// 1. 孤立 Profile 引用缺失跳板必须被拦截。
	pjGhost, _ := option.ParseProxyJump("ghost")
	pGhost, _ := NewProfile(ProfileSpec{ID: mustProfileIDTest(t, "p-ghost"), Proxy: pjGhost})
	if _, err := ValidateProxyDAG([]Node{nB1}, []Profile{pGhost}, DefaultMaxJumpDepth); !errors.Is(err, ErrMissingProxyHop) {
		t.Fatalf("孤立 Profile 缺失跳板期望 ErrMissingProxyHop，实际=%v", err)
	}
	// 2. 孤立 Profile 跳板链深度超限必须在提交期被拦截（R-M1）。
	pjB2, _ := option.ParseProxyJump("b2")
	pDeep, _ := NewProfile(ProfileSpec{ID: mustProfileIDTest(t, "p-deep"), Proxy: pjB2})
	if _, err := ValidateProxyDAG([]Node{nB1, nB2}, []Profile{pDeep}, 1); !errors.Is(err, ErrProxyJumpDepthExceeded) {
		t.Fatalf("孤立 Profile 超深链路期望 ErrProxyJumpDepthExceeded，实际=%v", err)
	}
	// 3. 节点继承 Profile 代理构成环路必须被拦截，合法链路可经 ResolveJumpDAG 解析。
	alGW1, _ := ParseAlias("gw1")
	nLoop, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "b1"), HostRef: h.ID(), IdentityRef: algebraic.Some(id.ID()), Aliases: []Alias{alGW1}, Profiles: []ProfileID{pDeep.ID()}, Origin: NewOriginManaged()})
	if _, err := ValidateProxyDAG([]Node{nLoop, nB2}, []Profile{pDeep}, DefaultMaxJumpDepth); !errors.Is(err, ErrProxyJumpCycle) {
		t.Fatalf("经 Profile 继承代理形成环路期望 ErrProxyJumpCycle，实际=%v", err)
	}
	nApp, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "app"), HostRef: h.ID(), Profiles: []ProfileID{pDeep.ID()}, Origin: NewOriginManaged()})
	startKey, _ := NewTargetKey(NamespaceManaged, "app")
	chain, err := ResolveJumpDAG([]Node{nB1, nB2, nApp}, []Profile{pDeep}, startKey, DefaultMaxJumpDepth)
	if err != nil || len(chain) != 3 || chain[0].Name() != "b1" || chain[1].Name() != "b2" || chain[2].Name() != "app" {
		t.Fatalf("继承 Profile 代理的 ResolveJumpDAG 异常: err=%v chain=%v", err, chain)
	}
	assertSixLocationSecretsAndDeleteGuards(t, h, id, nB1, nB2, nApp, pjB2)
}

func assertSixLocationSecretsAndDeleteGuards(t *testing.T, h Host, id Identity, nB1, nB2, nApp Node, pjB2 option.ProxyRoute) {
	t.Helper()
	polSudo, _ := NewPrivilegePolicy(PrivilegePolicySpec{Method: PrivilegePolicySudo})
	profRef := mustSecretRef(t, "vault-prof", "sudo-prof")
	pFull, _ := NewProfile(ProfileSpec{
		ID: mustProfileIDTest(t, "p-deep"), IdentityRef: algebraic.Some(id.ID()), Proxy: pjB2,
		Privilege: algebraic.Some(polSudo), PrivilegePasswordRef: algebraic.Some(profRef),
	})
	g, err := NewGraph(GraphSpec{
		Hosts: []Host{h}, Identities: []Identity{id}, Profiles: []Profile{pFull},
		DefaultIdentity: algebraic.Some(id.ID()), Nodes: []Node{nB1, nB2, nApp},
		KnownStores: []string{"vault-prof"},
	})
	if err != nil {
		t.Fatalf("NewGraph(6-loc): %v", err)
	}
	// 第 6 凭据位置：SecretLocProfilePrivilege + ProfilePrivSecretRefs。
	if refs := g.FindSecretReferences(profRef); len(refs) != 1 || refs[0].Location != SecretLocProfilePrivilege || refs[0].OwnerID != "p-deep" {
		t.Fatalf("FindSecretReferences(profile) 异常: %+v", refs)
	}
	if ok, _ := g.CanGCSecret(profRef); ok {
		t.Fatal("Profile 持有的提权凭据严禁 GC")
	}
	if got := ProfilePrivSecretRefs(pFull); len(got) != 1 || !got[0].Equal(profRef) {
		t.Fatalf("ProfilePrivSecretRefs 异常: %v", got)
	}
	// Identity 反向引用包含 Node + Profile + DefaultIdentity。
	idRefs := g.FindIdentityReferences(id.ID())
	if ok, _ := g.CanDeleteIdentity(id.ID()); ok || len(idRefs) != 4 {
		t.Fatalf("FindIdentityReferences 期望 4 处(2 Node + 1 Profile + 1 DefaultIdentity)，实际=%+v", idRefs)
	}
	// Node 反向引用包含 Profile.Proxy。
	if ok, nRefs := g.CanDeleteNode(nB2.ID()); ok || len(nRefs) != 1 || nRefs[0].Location != AssetRefProfileProxyJump || !nRefs[0].FromProfile.Equal(pFull.ID()) {
		t.Fatalf("FindNodeReferences(b2) 期望命中 Profile.Proxy，实际 ok=%v refs=%+v", ok, nRefs)
	}
	// Profile 反向引用包含 Node.Profiles 与外部 AdHocRuleSet；零值 AdHocRuleSet 失败关闭。
	rule, _ := NewAdHocRule(AdHocRuleSpec{Name: "r-prod", Domains: []string{"prod.internal"}, Profile: pFull.ID()})
	rs, _ := NewAdHocRuleSet([]AdHocRule{rule})
	if ok, pRefs := g.CanDeleteProfile(pFull.ID(), rs); ok || len(pRefs) != 2 {
		t.Fatalf("CanDeleteProfile 期望 2 处引用(Node+AdHocRule)，实际 ok=%v refs=%+v", ok, pRefs)
	}
	var zeroRS AdHocRuleSet
	if ok, _ := g.CanDeleteProfile(pFull.ID(), zeroRS); ok {
		t.Fatal("传入零值 AdHocRuleSet 时 CanDeleteProfile 必须失败关闭")
	}
	// SyncSource JSON 往返于实体。
	ss, _ := NewSyncSource(SyncSourceSpec{Format: "openssh", SourceKey: "/cfg", ExternalID: "h1", OriginFile: "/cfg.d/1.conf"})
	hSynced, _ := NewHost(HostSpec{ID: h.ID(), Endpoint: h.Endpoint(), SyncSource: algebraic.Some(ss)})
	raw, _ := jsonv2.Marshal(hSynced, jsonv2.Deterministic(true))
	var decHost Host
	if err := jsonv2.Unmarshal(raw, &decHost); err != nil || !decHost.Equal(hSynced) {
		t.Fatalf("带 SyncSource 的 Host JSON 往返失败: err=%v raw=%s", err, raw)
	}
}

func mustProfileIDTest(t *testing.T, s string) ProfileID {
	t.Helper()
	id, err := ParseProfileID(s)
	if err != nil {
		t.Fatalf("ParseProfileID(%q): %v", s, err)
	}
	return id
}
