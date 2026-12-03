package inventory_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

func mustParseProfileID(t *testing.T, raw string) inventory.ProfileID {
	t.Helper()
	id, err := inventory.ParseProfileID(raw)
	if err != nil {
		t.Fatalf("ParseProfileID(%q): %v", raw, err)
	}
	return id
}

func mustNewProfile(t *testing.T, spec inventory.ProfileSpec) inventory.Profile {
	t.Helper()
	p, err := inventory.NewProfile(spec)
	if err != nil {
		t.Fatalf("NewProfile(%s): %v", spec.ID, err)
	}
	return p
}

func mustCreateProfile(t *testing.T, svc *ucinv.Service, p inventory.Profile) {
	t.Helper()
	if _, err := svc.CreateProfile(context.Background(), ucinv.ProfileMutationRequest{Profile: p}); err != nil {
		t.Fatalf("CreateProfile(%s): %v", p.ID(), err)
	}
}

func mustParseIPPrefix(t *testing.T, raw string) netaddr.IPPrefix {
	t.Helper()
	pfx, err := netaddr.ParseIPPrefix(raw)
	if err != nil {
		t.Fatalf("ParseIPPrefix(%q): %v", raw, err)
	}
	return pfx
}

func mustNewAdHocRuleSet(t *testing.T, rules ...inventory.AdHocRuleSpec) inventory.AdHocRuleSet {
	t.Helper()
	built := make([]inventory.AdHocRule, len(rules))
	for i, sp := range rules {
		r, err := inventory.NewAdHocRule(sp)
		if err != nil {
			t.Fatalf("NewAdHocRule(%q): %v", sp.Name, err)
		}
		built[i] = r
	}
	rs, err := inventory.NewAdHocRuleSet(built)
	if err != nil {
		t.Fatalf("NewAdHocRuleSet: %v", err)
	}
	return rs
}

func mustParseTag(t *testing.T, raw string) inventory.Tag {
	t.Helper()
	tag, err := inventory.ParseTag(raw)
	if err != nil {
		t.Fatalf("ParseTag(%q): %v", raw, err)
	}
	return tag
}

// TestADR021_ManagedFourSlotProfilesAndOverlay 验证 ADR-021 R-B2/R-B7/R-M1：
//  1. 4 槽位策略求解顺序：CLI > Node.Options > Profiles[0..k-1].Options > Global > Default；
//  2. EffectiveNodeIdentity / EffectiveNodeProxy（ProxyDisabled vs ProxyJumpDisabled）/ EffectiveNodeExecution / ProfileTags 并集；
//  3. R-M1 成对原子提权规则：首个声明 Privilege 的层原子决定 (Privilege, Ref)，PrivilegePolicyNone 强制清零 Ref；
//  4. ResolveStagedTarget 叠加无显式 IdentityRef 的暂存节点时正确透传 Profiles 与 Graph.DefaultIdentity。
func TestADR021_ManagedFourSlotProfilesAndOverlay(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	refProf1 := mustTestRef(t, "prof1-sudo")
	refProf2 := mustTestRef(t, "prof2-sudo")
	putTestSecret(t, h.vault, refProf1, "p1-sudo")
	putTestSecret(t, h.vault, refProf2, "p2-sudo")

	idDef := mustIdentWithAuth(t, "id-def", "defuser", mustAgentAuth(t))
	idProf := mustIdentWithAuth(t, "id-prof", "profuser", mustAgentAuth(t))
	mustCreateIdentity(t, h.svc, idDef)
	mustCreateIdentity(t, h.svc, idProf)
	if _, err := h.svc.SetDefaultIdentity(ctx, ucinv.SetDefaultIdentityRequest{IdentityID: algebraic.Some(idDef.ID())}); err != nil {
		t.Fatalf("SetDefaultIdentity: %v", err)
	}

	hBast := mustHostWithAliases(t, "h-bast", "10.10.0.1", 22)
	hApp := mustHostWithAliases(t, "h-app", "10.10.0.2", 22)
	mustCreateHost(t, h.svc, hBast)
	mustCreateHost(t, h.svc, hApp)
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "bastion"), HostRef: hBast.ID(), Origin: inventory.NewOriginManaged(),
	}))

	cshExec := mustLaunchProfile(t, execution.DialectCsh, execution.InterpreterCsh)
	fishExec := mustLaunchProfile(t, execution.DialectFish, execution.InterpreterFish)
	sudoPol := mustPrivPolicy(t, inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	nonePriv := mustPrivPolicy(t, inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})

	pLeft := mustNewProfile(t, inventory.ProfileSpec{
		ID:        mustParseProfileID(t, "p-left"),
		Proxy:     mustProxyJump(t, "bastion"),
		Options:   option.UnsetOptionLayer().WithServerAliveInterval(algebraic.FromStdDuration(15 * time.Second)).WithConnectTimeout(algebraic.FromStdDuration(8 * time.Second)),
		Execution: algebraic.Some(cshExec),
		Privilege: algebraic.Some(sudoPol),
		Tags:      []inventory.Tag{mustParseTag(t, "team-a")},
	})
	pRight := mustNewProfile(t, inventory.ProfileSpec{
		ID:                   mustParseProfileID(t, "p-right"),
		IdentityRef:          algebraic.Some(idProf.ID()),
		Options:              option.UnsetOptionLayer().WithServerAliveInterval(algebraic.FromStdDuration(45 * time.Second)).WithServerAliveCountMax(5),
		Execution:            algebraic.Some(fishExec),
		Privilege:            algebraic.Some(sudoPol),
		PrivilegePasswordRef: algebraic.Some(refProf2),
		Tags:                 []inventory.Tag{mustParseTag(t, "corp")},
	})
	pNonePriv := mustNewProfile(t, inventory.ProfileSpec{
		ID:        mustParseProfileID(t, "p-none-priv"),
		Privilege: algebraic.Some(nonePriv),
	})
	for _, p := range []inventory.Profile{pLeft, pRight, pNonePriv} {
		mustCreateProfile(t, h.svc, p)
	}

	svcGlob, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: h.store, Gate: h.gate, Env: mustLocalEnv(t, nil),
		GlobalOptions: option.UnsetOptionLayer().WithConnectTimeout(algebraic.FromStdDuration(30 * time.Second)),
	})
	if err != nil {
		t.Fatalf("NewService(glob): %v", err)
	}
	assertFourSlotCompositionAndRM1(t, ctx, h.svc, svcGlob, hApp.ID(), pLeft.ID(), pRight.ID(), pNonePriv.ID(), cshExec, refProf1)
}

func assertFourSlotCompositionAndRM1(
	t *testing.T,
	ctx context.Context,
	mutSvc, resSvc *ucinv.Service,
	appHostID inventory.HostID,
	pLeft, pRight, pNonePriv inventory.ProfileID,
	cshExec execution.LaunchProfile,
	refProf1 secret.Ref,
) {
	t.Helper()
	// 节点未显式设 IdentityRef -> 按 Profiles[0](无) -> Profiles[1](id-prof) 继承；
	// R-M1：pLeft 声明 Privilege 但无 Ref，绝不从 pRight 拼接 refProf2！
	nApp := mustNewNode(t, inventory.NodeSpec{
		ID:       mustParseNodeID(t, "app-prof"),
		HostRef:  appHostID,
		Profiles: []inventory.ProfileID{pLeft, pRight},
		Options:  option.UnsetOptionLayer().WithConnectTimeout(algebraic.FromStdDuration(5 * time.Second)),
		Tags:     []inventory.Tag{mustParseTag(t, "web")},
		Origin:   inventory.NewOriginManaged(),
	})
	mustCreateNode(t, mutSvc, nApp)

	rt, err := resSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target:     "app-prof",
		CLIOptions: option.UnsetOptionLayer().WithForwardAgent(true),
	})
	if err != nil {
		t.Fatalf("ResolveTarget(app-prof): %v", err)
	}
	leaf, _ := rt.Plan().Target()
	if rt.Plan().Len() != 2 || leaf.Username().String() != "profuser" {
		t.Fatalf("Profile Proxy/Identity 继承失配: hops=%d user=%s", rt.Plan().Len(), leaf.Username())
	}
	// 4 槽优先级：CLI(ForwardAgent) > Node(ConnectTimeout=5s) > pLeft(ServerAlive=15s) > pRight(ServerAliveCountMax=5) > Global(ConnectTimeout=30s)
	tr := leaf.Transport()
	ct, hasCT := tr.ConnectTimeout().Get()
	if !tr.ForwardAgent() || !hasCT || ct.Std() != 5*time.Second || tr.ServerAliveInterval().Std() != 15*time.Second || tr.ServerAliveCountMax() != 5 {
		t.Fatalf("4 槽策略优先级失配: fa=%v ct=(%v,%v) sai=%v sacm=%d", tr.ForwardAgent(), ct, hasCT, tr.ServerAliveInterval(), tr.ServerAliveCountMax())
	}
	if execOpt, ok := rt.NodeExecution().Get(); !ok || !execOpt.Equal(cshExec) {
		t.Fatalf("Profile Execution 继承失配: got=(%+v,%v)", execOpt, ok)
	}
	if !rt.Privilege().IsSome() || rt.PrivilegePasswordRef().IsSome() {
		t.Fatalf("R-M1 违背：pLeft 未设 Ref 不得从 pRight 借用 refProf2: priv=%v ref=%v", rt.Privilege(), rt.PrivilegePasswordRef())
	}
	var tagStrs []string
	for _, tg := range rt.EffectiveTags() {
		tagStrs = append(tagStrs, tg.String())
	}
	if !slices.Equal(tagStrs, []string{"corp", "team-a", "web"}) {
		t.Fatalf("EffectiveTags 期望 [corp team-a web]，实际=%v", tagStrs)
	}

	// Node 设 ProxyDisabled 屏蔽 Profile.Proxy；pNonePriv 清除节点侧 PrivilegePasswordRef；ResolveStagedTarget 透传 DefaultIdentity。
	nDirect := mustNewNode(t, inventory.NodeSpec{
		ID:                   mustParseNodeID(t, "app-direct"),
		HostRef:              appHostID,
		Profiles:             []inventory.ProfileID{pNonePriv, pLeft},
		Proxy:                option.NewProxyDisabled(),
		PrivilegePasswordRef: algebraic.Some(refProf1),
		Origin:               inventory.NewOriginManaged(),
	})
	rtStaged, err := resSvc.ResolveStagedTarget(ctx, ucinv.ResolveStagedTargetRequest{Node: nDirect})
	if err != nil {
		t.Fatalf("ResolveStagedTarget(app-direct): %v", err)
	}
	leafStaged, _ := rtStaged.Plan().Target()
	if rtStaged.Plan().Len() != 1 || leafStaged.Username().String() != "defuser" {
		t.Fatalf("暂存节点 ProxyDisabled 与 DefaultIdentity 兜底失配: hops=%d user=%s", rtStaged.Plan().Len(), leafStaged.Username())
	}
	if rtStaged.PrivilegePasswordRef().IsSome() {
		t.Fatalf("PrivilegePolicyNone 必须清零节点侧 PrivilegePasswordRef: %v", rtStaged.PrivilegePasswordRef())
	}
}

// TestADR021_ManagedCredentialScopeDNSOverrideHoisted 验证 R-B3 托管节点凭据作用域 DNS 覆写优先防线：
//   - DNS 主机托管节点 + HasDNSOverride=true（即使无任何 CLI 覆写、主机名完全相等）必须立即剥离 Vault 认证与提权密码；
//   - DNS 主机托管节点 + HasDNSOverride=false 保留凭据；
//   - 字面 IP 托管节点 + HasDNSOverride=true 保留凭据（IP 不受 DNS 劫持影响）。
func TestADR021_ManagedCredentialScopeDNSOverrideHoisted(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	refPass := mustTestRef(t, "dns-ov-pass")
	refPriv := mustTestRef(t, "dns-ov-sudo")
	authPass, _ := inventory.NewAuthPassword(refPass)
	sudoPol := mustPrivPolicy(t, inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})

	hDNS := mustHostWithAliases(t, "h-dns", "app.corp.internal", 22)
	hIP := mustHostWithAliases(t, "h-ip", "10.20.0.10", 22)
	idVault := mustIdentWithAuth(t, "id-vault", "deploy", authPass)
	mustCreateHost(t, h.svc, hDNS)
	mustCreateHost(t, h.svc, hIP)
	mustCreateIdentity(t, h.svc, idVault)
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "dns-node"), HostRef: hDNS.ID(), IdentityRef: algebraic.Some(idVault.ID()),
		Privilege: algebraic.Some(sudoPol), PrivilegePasswordRef: algebraic.Some(refPriv), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "ip-node"), HostRef: hIP.ID(), IdentityRef: algebraic.Some(idVault.ID()),
		Privilege: algebraic.Some(sudoPol), PrivilegePasswordRef: algebraic.Some(refPriv), Origin: inventory.NewOriginManaged(),
	}))

	// 1. HasDNSOverride=false：DNS 节点保留 Vault 凭据与提权密码。
	rtNormal, err := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "dns-node"})
	if err != nil {
		t.Fatalf("ResolveTarget(dns-node normal): %v", err)
	}
	leafNorm, _ := rtNormal.Plan().Target()
	assertPasswordRefEqual(t, "dns_no_override", leafNorm.Auth(), refPass)
	if !rtNormal.PrivilegePasswordRef().IsSome() {
		t.Fatal("HasDNSOverride=false 时 DNS 节点应保留 PrivilegePasswordRef")
	}

	// 2. HasDNSOverride=true：DNS 节点立即剥离 Vault 凭据与提权密码；IP 节点完整保留！
	svcDNSOv, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: h.store, Gate: h.gate, Env: mustLocalEnv(t, nil), HasDNSOverride: true,
	})
	if err != nil {
		t.Fatalf("NewService(HasDNSOverride): %v", err)
	}
	rtDNSStripped, err := svcDNSOv.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "dns-node"})
	if err != nil {
		t.Fatalf("ResolveTarget(dns-node override): %v", err)
	}
	leafDNS, _ := rtDNSStripped.Plan().Target()
	assertNoVaultPasswordRef(t, "dns_override_strip", leafDNS.Auth(), refPass)
	if rtDNSStripped.Privilege().IsSome() || rtDNSStripped.PrivilegePasswordRef().IsSome() {
		t.Fatalf("HasDNSOverride=true 下 DNS 托管节点必须剥离提权策略与密码")
	}

	rtIPKept, err := svcDNSOv.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "ip-node"})
	if err != nil {
		t.Fatalf("ResolveTarget(ip-node override): %v", err)
	}
	leafIP, _ := rtIPKept.Plan().Target()
	assertPasswordRefEqual(t, "ip_override_kept", leafIP.Auth(), refPass)
	if !rtIPKept.PrivilegePasswordRef().IsSome() {
		t.Fatal("HasDNSOverride=true 下字面 IP 托管节点应保留 PrivilegePasswordRef")
	}
}

// TestADR021_AdHocRulesMatchingINVE2AndDepthGuard 验证 ADR-021 R-B3 全量不变量：
//  1. 服务与请求双正向放行（AllowAdHocRules）；任一为 false 均不命中规则；
//  2. CIDR 最长前缀与域名最长后缀确定性命中、TierAdHocRule/MatchAdHocRule 追踪与 MatchedAdHocProfile 透出；
//  3. Profile 缺失 fail-closed 返回 ErrMissingAssetRef + KeyUCInvAdHocProfileMissing；
//  4. Profile 无 IdentityRef 时绝不回落 Graph.DefaultIdentity；
//  5. INV-E2：-o HostName 跳过规则；-l / user@ / -p / :port / DNS+HasDNSOverride 均剥离 Vault 认证与提权密码；IP+HasDNSOverride 保留；
//  6. 中间跳 depth > 0 绝不触发 AdHocRules。
func TestADR021_AdHocRulesMatchingINVE2AndDepthGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	refPass := mustTestRef(t, "adhoc-vault-pw")
	refPriv := mustTestRef(t, "adhoc-vault-sudo")
	authPass, _ := inventory.NewAuthPassword(refPass)
	sudoPol := mustPrivPolicy(t, inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})

	idDef := mustIdentWithAuth(t, "id-def", "def-forbidden", authPass)
	idCorp := mustIdentWithAuth(t, "id-corp", "corpops", authPass)
	mustCreateIdentity(t, h.svc, idDef)
	mustCreateIdentity(t, h.svc, idCorp)
	if _, err := h.svc.SetDefaultIdentity(ctx, ucinv.SetDefaultIdentityRequest{IdentityID: algebraic.Some(idDef.ID())}); err != nil {
		t.Fatalf("SetDefaultIdentity: %v", err)
	}
	hBast := mustHostWithAliases(t, "h-adhoc-bast", "10.0.0.254", 22)
	mustCreateHost(t, h.svc, hBast)
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "corp-bastion"), HostRef: hBast.ID(), Origin: inventory.NewOriginManaged(),
	}))

	pBroad := mustNewProfile(t, inventory.ProfileSpec{
		ID:      mustParseProfileID(t, "p-broad"),
		Options: option.UnsetOptionLayer().WithServerAliveCountMax(6),
		Tags:    []inventory.Tag{mustParseTag(t, "broad")},
	})
	pNarrow := mustNewProfile(t, inventory.ProfileSpec{
		ID:                   mustParseProfileID(t, "p-narrow"),
		IdentityRef:          algebraic.Some(idCorp.ID()),
		Proxy:                mustProxyJump(t, "corp-bastion"),
		Options:              option.UnsetOptionLayer().WithServerAliveInterval(algebraic.FromStdDuration(25 * time.Second)),
		Privilege:            algebraic.Some(sudoPol),
		PrivilegePasswordRef: algebraic.Some(refPriv),
		Tags:                 []inventory.Tag{mustParseTag(t, "narrow")},
	})
	mustCreateProfile(t, h.svc, pBroad)
	mustCreateProfile(t, h.svc, pNarrow)

	rules := mustNewAdHocRuleSet(t,
		inventory.AdHocRuleSpec{Name: "r-broad", CIDRs: []netaddr.IPPrefix{mustParseIPPrefix(t, "10.20.0.0/16")}, Domains: []string{"prod.internal"}, Profile: pBroad.ID()},
		inventory.AdHocRuleSpec{Name: "r-narrow", CIDRs: []netaddr.IPPrefix{mustParseIPPrefix(t, "10.20.1.0/24")}, Domains: []string{"db.prod.internal"}, Profile: pNarrow.ID()},
		inventory.AdHocRuleSpec{Name: "r-missing", CIDRs: []netaddr.IPPrefix{mustParseIPPrefix(t, "10.99.0.0/24")}, Profile: mustParseProfileID(t, "p-ghost")},
	)

	svcClosed, _ := ucinv.NewService(ucinv.ServiceConfig{Store: h.store, Env: mustLocalEnv(t, nil), AllowAdHocRules: false, AdHocRules: rules})
	svcOpen, _ := ucinv.NewService(ucinv.ServiceConfig{Store: h.store, Env: mustLocalEnv(t, nil), AllowAdHocRules: true, AdHocRules: rules})
	svcDNSOv, _ := ucinv.NewService(ucinv.ServiceConfig{Store: h.store, Env: mustLocalEnv(t, nil), AllowAdHocRules: true, AdHocRules: rules, HasDNSOverride: true})

	assertAdHocRuleOptInAndMatching(t, ctx, svcClosed, svcOpen, pBroad.ID(), pNarrow.ID(), refPass)
	assertAdHocRuleINVE2AndDepthZero(t, ctx, svcOpen, svcDNSOv, refPass)
}

func assertAdHocRuleOptInAndMatching(
	t *testing.T,
	ctx context.Context,
	svcClosed, svcOpen *ucinv.Service,
	pBroadID, pNarrowID inventory.ProfileID,
	refPass secret.Ref,
) {
	t.Helper()
	// 1. 服务关闭或请求未开启 AllowAdHocRules 均不命中规则。
	for _, rt := range []ucinv.ResolvedTarget{
		mustResolveOK(t, svcClosed, ucinv.ResolveTargetRequest{Target: "10.20.1.5", AllowAdHocRules: true}),
		mustResolveOK(t, svcOpen, ucinv.ResolveTargetRequest{Target: "10.20.1.5", AllowAdHocRules: false}),
	} {
		if rt.MatchedAdHocProfile().IsSome() || rt.MatchedAdHocProfileProvidesIdentity() || rt.Plan().Len() != 1 {
			t.Fatalf("未双正向放行时绝不可命中 AdHocRule: prof=%v prov=%v hops=%d", rt.MatchedAdHocProfile(), rt.MatchedAdHocProfileProvidesIdentity(), rt.Plan().Len())
		}
	}

	// 2. CIDR 最长前缀命中 p-narrow（合成 User/Proxy/Options/Priv/Tags + Trace TierAdHocRule + ProvidesIdentity=true）。
	rtNarrow := mustResolveOK(t, svcOpen, ucinv.ResolveTargetRequest{Target: "10.20.1.5", AllowAdHocRules: true})
	if mp, ok := rtNarrow.MatchedAdHocProfile().Get(); !ok || !mp.Equal(pNarrowID) || !rtNarrow.MatchedAdHocProfileProvidesIdentity() {
		t.Fatalf("期望 MatchedAdHocProfile=p-narrow 且 ProvidesIdentity=true，实际=(%v,%v,%v)", mp, ok, rtNarrow.MatchedAdHocProfileProvidesIdentity())
	}
	leafN, _ := rtNarrow.Plan().Target()
	if rtNarrow.Plan().Len() != 2 || leafN.Username().String() != "corpops" || leafN.Transport().ServerAliveInterval().Std() != 25*time.Second {
		t.Fatalf("p-narrow 合成失配: hops=%d user=%s sai=%v", rtNarrow.Plan().Len(), leafN.Username(), leafN.Transport().ServerAliveInterval())
	}
	assertPasswordRefEqual(t, "adhoc_narrow_vault", leafN.Auth(), refPass)
	if !rtNarrow.PrivilegePasswordRef().IsSome() {
		t.Fatal("p-narrow 合法命中应保留 PrivilegePasswordRef")
	}
	if !hasTraceStep(rtNarrow.Trace(), domdns.TierAdHocRule, domdns.MatchAdHocRule) {
		t.Fatalf("缺少 TierAdHocRule/MatchAdHocRule 追踪步: %+v", rtNarrow.Trace().Steps())
	}

	// 3. p-broad 无 IdentityRef，绝不可回落 Graph.DefaultIdentity（必须使用 localops、无 Vault 密码且 ProvidesIdentity=false）。
	rtBroad := mustResolveOK(t, svcOpen, ucinv.ResolveTargetRequest{Target: "10.20.2.9", AllowAdHocRules: true})
	if mp, ok := rtBroad.MatchedAdHocProfile().Get(); !ok || !mp.Equal(pBroadID) || rtBroad.MatchedAdHocProfileProvidesIdentity() {
		t.Fatalf("期望 MatchedAdHocProfile=p-broad 且 ProvidesIdentity=false，实际=(%v,%v,%v)", mp, ok, rtBroad.MatchedAdHocProfileProvidesIdentity())
	}
	leafB, _ := rtBroad.Plan().Target()
	if leafB.Username().String() != "localops" {
		t.Fatalf("AdHocRule Profile 未设 IdentityRef 严禁回落 Graph.DefaultIdentity: got=%s want=localops", leafB.Username())
	}
	assertNoVaultPasswordRef(t, "adhoc_no_default_identity_fallback", leafB.Auth(), refPass)

	// 4. 规则关联缺失 Profile -> fail-closed 返回 ErrMissingAssetRef + KeyUCInvAdHocProfileMissing。
	_, missErr := svcOpen.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "10.99.0.5", AllowAdHocRules: true})
	if id, ok := domi18n.ErrorID(missErr); !errors.Is(missErr, inventory.ErrMissingAssetRef) || !ok || id != domi18n.KeyUCInvAdHocProfileMissing {
		t.Fatalf("缺失 Profile 期望 ErrMissingAssetRef + KeyUCInvAdHocProfileMissing，实际 err=%v id=(%s,%v)", missErr, id, ok)
	}
}

func assertAdHocRuleINVE2AndDepthZero(t *testing.T, ctx context.Context, svcOpen, svcDNSOv *ucinv.Service, refPass secret.Ref) {
	t.Helper()
	// 1. -o HostName 覆写跳过 AdHocRule。
	evilHN, _ := option.ParseHostNameSpec("10.88.88.88")
	rtHN := mustResolveOK(t, svcOpen, ucinv.ResolveTargetRequest{
		Target: "10.20.1.5", AllowAdHocRules: true, CLIOptions: option.UnsetOptionLayer().WithHostName(evilHN),
	})
	if rtHN.MatchedAdHocProfile().IsSome() || rtHN.PrivilegePasswordRef().IsSome() {
		t.Fatalf("-o HostName 存在时不得触发 AdHocRule: prof=%v priv=%v", rtHN.MatchedAdHocProfile(), rtHN.PrivilegePasswordRef())
	}

	// 2. -l / user@ / -p / :port 偏离绑定作用域 -> INV-E2 剥离 Vault 认证与提权密码。
	otherU, _ := option.ParseUsername("attacker")
	for _, tc := range []struct {
		name string
		req  ucinv.ResolveTargetRequest
	}{
		{"inline_user", ucinv.ResolveTargetRequest{Target: "attacker@10.20.1.5", AllowAdHocRules: true}},
		{"cli_user", ucinv.ResolveTargetRequest{Target: "10.20.1.5", AllowAdHocRules: true, CLIOptions: option.UnsetOptionLayer().WithUser(otherU)}},
		{"inline_port", ucinv.ResolveTargetRequest{Target: "10.20.1.5:2222", AllowAdHocRules: true}},
		{"cli_port", ucinv.ResolveTargetRequest{Target: "10.20.1.5", AllowAdHocRules: true, CLIOptions: option.UnsetOptionLayer().WithPort(2222)}},
	} {
		rt := mustResolveOK(t, svcOpen, tc.req)
		leaf, _ := rt.Plan().Target()
		assertNoVaultPasswordRef(t, tc.name, leaf.Auth(), refPass)
		if rt.Privilege().IsSome() || rt.PrivilegePasswordRef().IsSome() || rt.MatchedAdHocProfile().IsSome() || rt.MatchedAdHocProfileProvidesIdentity() {
			t.Fatalf("%s: INV-E2 必须剥离提权策略、提权密码并清零 MatchedAdHocProfile/ProvidesIdentity: priv=%v ref=%v prof=%v prov=%v",
				tc.name, rt.Privilege(), rt.PrivilegePasswordRef(), rt.MatchedAdHocProfile(), rt.MatchedAdHocProfileProvidesIdentity())
		}
	}

	// 3. DNS 域名规则 + HasDNSOverride=true 剥离 Vault 凭据并清零 MatchedAdHocProfile/ProvidesIdentity；IP 规则 + HasDNSOverride=true 保留！
	rtDNS := mustResolveOK(t, svcDNSOv, ucinv.ResolveTargetRequest{Target: "db01.db.prod.internal", AllowAdHocRules: true})
	leafDNS, _ := rtDNS.Plan().Target()
	assertNoVaultPasswordRef(t, "adhoc_dns_override_strip", leafDNS.Auth(), refPass)
	if rtDNS.Privilege().IsSome() || rtDNS.PrivilegePasswordRef().IsSome() || rtDNS.MatchedAdHocProfile().IsSome() || rtDNS.MatchedAdHocProfileProvidesIdentity() {
		t.Fatal("HasDNSOverride=true 下 DNS AdHocRule 必须剥离提权凭据并清零 MatchedAdHocProfile/ProvidesIdentity")
	}
	rtIP := mustResolveOK(t, svcDNSOv, ucinv.ResolveTargetRequest{Target: "10.20.1.5", AllowAdHocRules: true})
	leafIP, _ := rtIP.Plan().Target()
	assertPasswordRefEqual(t, "adhoc_ip_override_kept", leafIP.Auth(), refPass)
	if !rtIP.MatchedAdHocProfile().IsSome() || !rtIP.MatchedAdHocProfileProvidesIdentity() {
		t.Fatal("HasDNSOverride=true 下字面 IP AdHocRule 应保留 MatchedAdHocProfile 与 ProvidesIdentity")
	}

	// 4. depth > 0 中间跳（-J 10.20.1.5）绝不触发 AdHocRules（不套用 p-narrow 的 corp-bastion 跳板与 corpops 用户）。
	rtJump, err := svcOpen.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target:          "ops@198.51.100.88",
		AllowAdHocRules: true,
		CLIOptions:      option.UnsetOptionLayer().WithProxyRoute(mustProxyJump(t, "10.20.1.5")),
	})
	if err != nil {
		t.Fatalf("ResolveTarget(-J 10.20.1.5): %v", err)
	}
	if rtJump.Plan().Len() != 2 {
		t.Fatalf("中间跳 depth>0 绝不可触发 AdHocRule 展开 corp-bastion，期望 2 跳，实际=%d", rtJump.Plan().Len())
	}
	hop0, _ := rtJump.Plan().HopAt(0)
	if hop0.Username().String() == "corpops" {
		t.Fatalf("中间跳 depth>0 绝不可套用 AdHocRule Profile 身份")
	}
	assertNoVaultPasswordRef(t, "jump_no_adhoc_rule", hop0.Auth(), refPass)
}

func mustResolveOK(t *testing.T, svc *ucinv.Service, req ucinv.ResolveTargetRequest) ucinv.ResolvedTarget {
	t.Helper()
	rt, err := svc.ResolveTarget(context.Background(), req)
	if err != nil {
		t.Fatalf("ResolveTarget(%q): %v", req.Target, err)
	}
	return rt
}

func hasTraceStep(tr domdns.ResolutionTrace, tier domdns.ResolutionTier, kind domdns.MatchKind) bool {
	for _, s := range tr.Steps() {
		if s.Tier() == tier && s.MatchKind() == kind {
			return true
		}
	}
	return false
}

// TestADR021_R_B10_MatchedAdHocProfileProvidesIdentityMatrix 验证 R-B10 全部 6 类场景矩阵（S1–S6）：
//   - S1：未命中 AdHocRule -> MatchedAdHocProfile=None, ProvidesIdentity=false；
//   - S2：命中含 IdentityRef 的模板且无认证覆写 -> MatchedAdHocProfile=Some, ProvidesIdentity=true；
//   - S3：命中无 IdentityRef 的模板（无 DefaultIdentity） -> MatchedAdHocProfile=Some, ProvidesIdentity=false；
//   - S4：命中无 IdentityRef 的模板（存在 DefaultIdentity） -> MatchedAdHocProfile=Some, ProvidesIdentity=false；
//   - S5：命中含 IdentityRef 的模板但被 INV-E2 剥离（如 -l / :port） -> MatchedAdHocProfile=None, ProvidesIdentity=false；
//   - S6：命中含 IdentityRef 的模板但被 CLI -i / -o IdentityFile=none / ExplicitAuth 覆写认证 -> MatchedAdHocProfile=Some, ProvidesIdentity=false。
func TestADR021_R_B10_MatchedAdHocProfileProvidesIdentityMatrix(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	refPass := mustTestRef(t, "rb10-vault-pw")
	authPass, _ := inventory.NewAuthPassword(refPass)
	idProf := mustIdentWithAuth(t, "id-rb10-prof", "profuser", authPass)
	idDef := mustIdentWithAuth(t, "id-rb10-def", "defuser", mustAgentAuth(t))
	mustCreateIdentity(t, h.svc, idProf)
	mustCreateIdentity(t, h.svc, idDef)

	pWithIdent := mustNewProfile(t, inventory.ProfileSpec{
		ID:          mustParseProfileID(t, "p-rb10-ident"),
		IdentityRef: algebraic.Some(idProf.ID()),
	})
	pNoIdent := mustNewProfile(t, inventory.ProfileSpec{
		ID:      mustParseProfileID(t, "p-rb10-noident"),
		Options: option.UnsetOptionLayer().WithServerAliveCountMax(5),
	})
	mustCreateProfile(t, h.svc, pWithIdent)
	mustCreateProfile(t, h.svc, pNoIdent)

	rules := mustNewAdHocRuleSet(t,
		inventory.AdHocRuleSpec{Name: "r-ident", CIDRs: []netaddr.IPPrefix{mustParseIPPrefix(t, "10.91.1.0/24")}, Profile: pWithIdent.ID()},
		inventory.AdHocRuleSpec{Name: "r-noident", CIDRs: []netaddr.IPPrefix{mustParseIPPrefix(t, "10.91.2.0/24")}, Profile: pNoIdent.ID()},
	)
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: h.store, Env: mustLocalEnv(t, nil), AllowAdHocRules: true, AdHocRules: rules,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// S3：无 DefaultIdentity 时命中 pNoIdent。
	assertProvidesIdentityState(t, "S3_no_ident_no_default",
		mustResolveOK(t, svc, ucinv.ResolveTargetRequest{Target: "10.91.2.5", AllowAdHocRules: true}),
		algebraic.Some(pNoIdent.ID()), false)

	// 设置 Graph.DefaultIdentity 后继续验证 S1/S2/S4/S5/S6。
	if _, err := h.svc.SetDefaultIdentity(ctx, ucinv.SetDefaultIdentityRequest{IdentityID: algebraic.Some(idDef.ID())}); err != nil {
		t.Fatalf("SetDefaultIdentity: %v", err)
	}
	assertProvidesIdentityMatrixWithDefault(t, svc, pWithIdent.ID(), pNoIdent.ID())
}

func assertProvidesIdentityMatrixWithDefault(t *testing.T, svc *ucinv.Service, pWithIdentID, pNoIdentID inventory.ProfileID) {
	t.Helper()
	keyEntry, err := option.ParsePathEntry("~/.ssh/custom_rb10")
	if err != nil {
		t.Fatalf("ParsePathEntry: %v", err)
	}
	keyList, err := option.NewPathList(keyEntry)
	if err != nil {
		t.Fatalf("NewPathList: %v", err)
	}
	cliCustomKey := option.UnsetOptionLayer().WithIdentityFiles(keyList)
	cliIdentNone := option.UnsetOptionLayer().WithIdentityFiles(option.DisabledPathList())

	cases := []struct {
		name         string
		req          ucinv.ResolveTargetRequest
		wantProf     algebraic.Option[inventory.ProfileID]
		wantProvides bool
	}{
		{"S1_no_match", ucinv.ResolveTargetRequest{Target: "10.91.9.5", AllowAdHocRules: true}, algebraic.None[inventory.ProfileID](), false},
		{"S2_match_with_ident", ucinv.ResolveTargetRequest{Target: "10.91.1.5", AllowAdHocRules: true}, algebraic.Some(pWithIdentID), true},
		{"S4_no_ident_with_default", ucinv.ResolveTargetRequest{Target: "10.91.2.5", AllowAdHocRules: true}, algebraic.Some(pNoIdentID), false},
		{"S5_inve2_stripped_user", ucinv.ResolveTargetRequest{Target: "other@10.91.1.5", AllowAdHocRules: true}, algebraic.None[inventory.ProfileID](), false},
		{"S5_inve2_stripped_port", ucinv.ResolveTargetRequest{Target: "10.91.1.5:2222", AllowAdHocRules: true}, algebraic.None[inventory.ProfileID](), false},
		{"S6a_cli_identity_file_override", ucinv.ResolveTargetRequest{Target: "10.91.1.5", AllowAdHocRules: true, CLIOptions: cliCustomKey}, algebraic.Some(pWithIdentID), false},
		{"S6b_cli_identity_file_none", ucinv.ResolveTargetRequest{Target: "10.91.1.5", AllowAdHocRules: true, CLIOptions: cliIdentNone}, algebraic.Some(pWithIdentID), false},
		{"S6c_explicit_auth_override", ucinv.ResolveTargetRequest{Target: "10.91.1.5", AllowAdHocRules: true, ExplicitAuth: mustAgentAuth(t)}, algebraic.Some(pWithIdentID), false},
	}
	for _, tc := range cases {
		assertProvidesIdentityState(t, tc.name, mustResolveOK(t, svc, tc.req), tc.wantProf, tc.wantProvides)
	}
}

func assertProvidesIdentityState(
	t *testing.T,
	label string,
	rt ucinv.ResolvedTarget,
	wantProf algebraic.Option[inventory.ProfileID],
	wantProvides bool,
) {
	t.Helper()
	gotP, gotHas := rt.MatchedAdHocProfile().Get()
	wantP, wantHas := wantProf.Get()
	if gotHas != wantHas || (gotHas && !gotP.Equal(wantP)) {
		t.Fatalf("%s: MatchedAdHocProfile=(%v,%v), want=(%v,%v)", label, gotP, gotHas, wantP, wantHas)
	}
	if rt.MatchedAdHocProfileProvidesIdentity() != wantProvides {
		t.Fatalf("%s: MatchedAdHocProfileProvidesIdentity=%v, want=%v", label, rt.MatchedAdHocProfileProvidesIdentity(), wantProvides)
	}
}
