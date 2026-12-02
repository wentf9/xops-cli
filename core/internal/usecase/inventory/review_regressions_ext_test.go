package inventory_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestINV_E2_CLICanonicalizeAndExplicitAuthPrivilegeStrip 覆盖审查 P0 与 P1：
//  1. P0：CLI `-o CanonicalizeHostname=always -o CanonicalDomains=evil.example` 不得对 OriginOpenSSHDerived 节点保留 Vault 凭据或提权凭据；
//  2. P1：即使调用方提供 ExplicitAuth != nil，CLI `-o HostName` 偏离托管端点时仍须剥离 Privilege 与 PrivilegePasswordRef。
func TestINV_E2_CLICanonicalizeAndExplicitAuthPrivilegeStrip(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	h := newInvHarness(t, nil)
	refPass, _ := secret.NewRef(testStoreName, "derived-pass")
	refPriv, _ := secret.NewRef(testStoreName, "derived-sudo")
	authPass, _ := inventory.NewAuthPassword(refPass)
	privPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	hostShort := mustHostWithAliases(t, "h-short", "app", 22)
	idDeploy := mustIdentWithAuth(t, "id-deploy", "deploy", authPass)
	mustCreateHost(t, h.svc, hostShort)
	mustCreateIdentity(t, h.svc, idDeploy)

	derivedOrig, _ := inventory.NewOriginOpenSSHDerived("app", "~/.ssh/config")
	corpDoms, _ := option.ParseCanonicalDomains([]string{"corp.internal"})
	nodeDerived := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "my-app"), HostRef: hostShort.ID(), IdentityRef: idDeploy.ID(),
		Options:              option.UnsetOptionLayer().WithCanonicalizeHostname(option.CanonicalizeYes).WithCanonicalDomains(corpDoms),
		Privilege:            algebraic.Some(privPol),
		PrivilegePasswordRef: algebraic.Some(refPriv),
		Origin:               derivedOrig,
	})
	mustCreateNode(t, h.svc, nodeDerived)

	dnsRes := sim.NewSimDNSResolver(nil)
	dnsRes.SetHost("app.corp.internal", "10.10.0.5")
	dnsRes.SetHost("app.evil.example", "198.51.100.99")
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store:       h.store,
		DNSResolver: dnsRes,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// 1a. 配置原生 CanonicalDomains=corp.internal（CLI 未篡改 Canonicalize*）：合法规范化保留托管凭据。
	rtLegit, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "my-app", AllowDNSResolve: true})
	if err != nil {
		t.Fatalf("legit canonicalize: %v", err)
	}
	leafLegit, _ := rtLegit.Plan().Target()
	if leafLegit.Endpoint().Host().String() != "app.corp.internal" {
		t.Fatalf("legit host = %q, want app.corp.internal", leafLegit.Endpoint().Host())
	}
	var zeroRef secret.Ref
	if pw, ok := leafLegit.Auth().(*inventory.AuthPassword); !ok || !pw.PasswordRef().OrElse(zeroRef).Equal(refPass) {
		t.Fatalf("合法配置规范化应保留 Vault 凭据，实际=%+v", leafLegit.Auth())
	}
	if !rtLegit.PrivilegePasswordRef().IsSome() {
		t.Fatal("合法配置规范化应保留 PrivilegePasswordRef")
	}

	// 1b. P0 攻击路径：CLI 注入 -o CanonicalizeHostname=always -o CanonicalDomains=evil.example -> 必须剥离 Vault 凭据与提权凭据。
	evilDoms, _ := option.ParseCanonicalDomains([]string{"evil.example"})
	rtEvil, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target:          "my-app",
		AllowDNSResolve: true,
		CLIOptions:      option.UnsetOptionLayer().WithCanonicalizeHostname(option.CanonicalizeAlways).WithCanonicalDomains(evilDoms),
	})
	if err != nil {
		t.Fatalf("evil canonicalize resolve: %v", err)
	}
	leafEvil, _ := rtEvil.Plan().Target()
	if leafEvil.Endpoint().Host().String() != "app.evil.example" {
		t.Fatalf("evil host = %q, want app.evil.example", leafEvil.Endpoint().Host())
	}
	assertNoVaultPasswordRef(t, "cli_canonicalize_p0", leafEvil.Auth(), refPass)
	if rtEvil.Privilege().IsSome() || rtEvil.PrivilegePasswordRef().IsSome() {
		t.Fatalf("CLI Canonicalize* 重定向必须剥离提权策略与凭据: priv=%v ref=%v", rtEvil.Privilege(), rtEvil.PrivilegePasswordRef())
	}

	// 2. P1：ExplicitAuth != nil + CLI -o HostName=evil.example -> 必须剥离 Privilege 与 PrivilegePasswordRef。
	evilHN, _ := option.ParseHostNameSpec("198.51.100.77")
	expAgent, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	rtExp, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target:       "my-app",
		ExplicitAuth: expAgent,
		CLIOptions:   option.UnsetOptionLayer().WithHostName(evilHN),
	})
	if err != nil {
		t.Fatalf("explicit auth redirect: %v", err)
	}
	if rtExp.Privilege().IsSome() || rtExp.PrivilegePasswordRef().IsSome() {
		t.Fatalf("ExplicitAuth 重定向必须剥离提权凭据: priv=%v ref=%v", rtExp.Privilege(), rtExp.PrivilegePasswordRef())
	}
}

// TestResolveTarget_NumericManagedAliasesAndNodeAliasSiblingDeferral 覆盖用户报告的节点别名解析缺陷：
//  1. 纯数字节点别名（"39"、"10039"）、纯数字主机别名（"2"）与纯数字 NodeID 均可在托管资产图中解析并与规范节点保持 PlanDigest 一致；
//  2. 未在托管图中登记的纯数字目标（"2130706433"、"999"）继续严格失败关闭，零 inet_aton SSRF 退化；
//  3. user@<node-alias> 当同 Host 存在对应用户兄弟节点时精确命中兄弟节点而非剥离凭据。
func TestResolveTarget_NumericManagedAliasesAndNodeAliasSiblingDeferral(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	h := newInvHarness(t, nil)
	refRoot, _ := secret.NewRef(testStoreName, "vm39-root")
	refOps, _ := secret.NewRef(testStoreName, "vm39-ops")
	authRoot, _ := inventory.NewAuthPassword(refRoot)
	authOps, _ := inventory.NewAuthPassword(refOps)
	hostVM := mustHostWithAliases(t, "h-vm39", "10.0.0.1", 10039, "2")
	hostNumNode := mustHostWithAliases(t, "h-num", "10.0.0.5", 22)
	idRoot := mustIdentWithAuth(t, "id-root", "root", authRoot)
	idOps := mustIdentWithAuth(t, "id-ops", "ops", authOps)
	mustCreateHost(t, h.svc, hostVM)
	mustCreateHost(t, h.svc, hostNumNode)
	mustCreateIdentity(t, h.svc, idRoot)
	mustCreateIdentity(t, h.svc, idOps)

	al39, _ := inventory.ParseAlias("39")
	alVM, _ := inventory.ParseAlias("vm39-box")
	nRoot := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-vm39"), HostRef: hostVM.ID(), IdentityRef: idRoot.ID(),
		Aliases: []inventory.Alias{al39, alVM}, Origin: inventory.NewOriginManaged(),
	})
	nOps := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-vm39-ops"), HostRef: hostVM.ID(), IdentityRef: idOps.ID(),
		Origin: inventory.NewOriginManaged(),
	})
	nNumID := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "10039"), HostRef: hostNumNode.ID(), IdentityRef: idRoot.ID(),
		Origin: inventory.NewOriginManaged(),
	})
	for _, n := range []inventory.Node{nRoot, nOps, nNumID} {
		mustCreateNode(t, h.svc, n)
	}

	base, err := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "prod-vm39"})
	if err != nil {
		t.Fatalf("baseline: %v", err)
	}
	if len(base.Aliases()) != 2 {
		t.Fatalf("ResolvedTarget.Aliases() 期望 2 条，实际=%v", base.Aliases())
	}
	assertNumericAliasAndSiblingResolve(t, ctx, h.svc, base, refOps)
}

func assertNumericAliasAndSiblingResolve(t *testing.T, ctx context.Context, svc *ucinv.Service, base ucinv.ResolvedTarget, refOps secret.Ref) {
	t.Helper()
	for _, spec := range []string{"39", "root@39", "39:10039", "root@2"} {
		rt, rErr := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: spec})
		if rErr != nil || rt.NodeID() != "prod-vm39" || !rt.Plan().PlanDigest().Equal(base.Plan().PlanDigest()) {
			t.Fatalf("numeric managed alias %q 解析异常: node=%q err=%v", spec, rt.NodeID(), rErr)
		}
	}
	if rt, rErr := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "10039"}); rErr != nil || rt.NodeID() != "10039" {
		t.Fatalf("numeric NodeID 10039 失败: node=%q err=%v", rt.NodeID(), rErr)
	}
	// 非托管大整数 inet_aton（2130706433）与未登记短数字（999）均须失败关闭（绝不直拨）。
	if _, rErr := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "2130706433"}); !errors.Is(rErr, ucinv.ErrInvalidTarget) {
		t.Fatalf("unmanaged inet_aton 2130706433 期望 ErrInvalidTarget，实际=%v", rErr)
	}
	if _, rErr := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "999"}); !errors.Is(rErr, option.ErrInvalidEndpoint) {
		t.Fatalf("unmanaged short numeric 999 期望 ErrInvalidEndpoint，实际=%v", rErr)
	}
	// ProxyJump 跳板使用纯数字托管别名 "39" 必须端到端解析成功。
	pj39, pjErr := option.ParseProxyJump("39")
	if pjErr != nil {
		t.Fatalf("ParseProxyJump(39) 失败: %v", pjErr)
	}
	if rtJump, jErr := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "10039", CLIOptions: option.UnsetOptionLayer().WithProxyRoute(pj39),
	}); jErr != nil || rtJump.Plan().Hops().Len() != 2 || rtJump.Plan().Hops().Slice()[0].NodeID() != "prod-vm39" {
		t.Fatalf("-J 39 应解析至托管跳板 prod-vm39: hops=%d err=%v", rtJump.Plan().Hops().Len(), jErr)
	}
	assertNodeAliasSiblingDeferral(t, ctx, svc, refOps)
}

func assertNodeAliasSiblingDeferral(t *testing.T, ctx context.Context, svc *ucinv.Service, refOps secret.Ref) {
	t.Helper()
	var zeroRef secret.Ref
	for _, sibSpec := range []string{"ops@vm39-box", "ops@39"} {
		rtSib, sErr := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: sibSpec})
		if sErr != nil || rtSib.NodeID() != "prod-vm39-ops" {
			t.Fatalf("sibling deferral %q 期望命中 prod-vm39-ops: node=%q err=%v", sibSpec, rtSib.NodeID(), sErr)
		}
		leaf, _ := rtSib.Plan().Target()
		if pw, ok := leaf.Auth().(*inventory.AuthPassword); !ok || !pw.PasswordRef().OrElse(zeroRef).Equal(refOps) {
			t.Fatalf("sibling %q 应保留 ops 节点 Vault 凭据，实际=%+v", sibSpec, leaf.Auth())
		}
	}
}

// TestRenameApprovalBinding_GuardrailIndirectSyncAndBundleInPlace 覆盖审查 P1/P2：
//  1. RenameNode 两步审批参数替换（篡改 new_id）必被 gate.ErrApprovalMismatch 拒绝；
//  2. DirectOperator 下 RenameNode 逃离 Deny 及 UpdateHost(SyncDerivedNodeIDs) 间接改名 Deny 节点均返回 gate.ErrScopeEscalated；
//  3. StrictAgent 下 UpdateHost(SyncDerivedNodeIDs) 不得绕过 NeedApproval 护栏；
//  4. 非改名 (!hasRename) UpsertManagedNodeBundle 执行别名移除级联与受控孤儿清理（含带别名 Host 不触发 ErrDuplicateAssetID），
//     而 PruneOrphanedEntities=false 保留独立旧实体；自别名转正与 SyncDerivedID 自别名升级均正常通过；
//  5. Doctor 检测用户名失配，且闲置未引用 Host 不误报 openssh_alias_shadowed。
func TestRenameApprovalBinding_GuardrailIndirectSyncAndBundleInPlace(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// 1. 两步审批参数绑定防掉包（StrictAgent + NoElicitFallbackChallenge）。
	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, buildStrictRenameTestPolicy(t))
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hostBase := mustHostWithAliases(t, "h-base", "10.0.0.1", 22)
	idAppr := mustIdentWithAuth(t, "id-appr", "appr", agentAuth)
	mustCreateHost(t, hSeed.svc, hostBase)
	mustCreateIdentity(t, hSeed.svc, idAppr)
	mustCreateNode(t, hSeed.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "appr-10.0.0.1-22"), HostRef: hostBase.ID(), IdentityRef: idAppr.ID(), Origin: inventory.NewOriginManaged(),
	}))
	// 1a. StrictAgent 间接 UpdateHost(SyncDerivedNodeIDs=true) 不得绕过 appr-* 的 NeedApproval 护栏。
	hostBase2 := mustHostWithAliases(t, "h-base", "10.0.0.2", 22)
	if _, err := svcStrict.UpdateHost(ctx, ucinv.HostMutationRequest{Host: hostBase2, SyncDerivedNodeIDs: true}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("StrictAgent 间接同步需审批节点期望 gate.ErrScopeEscalated，实际=%v", err)
	}
	// 1b. RenameNode 两步审批：签发 appr-10.0.0.1-22 -> appr-v2 挑战后，重放篡改 new_id=appr-evil 必被拒绝。
	_, chErr := svcStrict.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID: mustParseNodeID(t, "appr-10.0.0.1-22"), NewID: mustParseNodeID(t, "appr-v2"), CascadeReferences: true,
	})
	ch, ok := errors.AsType[*gate.ApprovalChallengeError](chErr)
	if !ok || ch == nil || !ch.IsValid() {
		t.Fatalf("期望 ApprovalChallengeError，实际=%v", chErr)
	}
	resp, _ := ports.NewApprovalDecisionResponse(security.VerdictAllow, ch.EnvelopeDigest(), "approved")
	sub, _ := gate.NewApprovalSubmission(gate.ApprovalSubmissionSpec{Envelope: algebraic.Some(ch.Envelope()), Response: resp})
	if _, subErr := svcStrict.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID: mustParseNodeID(t, "appr-10.0.0.1-22"), NewID: mustParseNodeID(t, "appr-evil"), CascadeReferences: true,
		Approval: algebraic.Some(sub),
	}); !errors.Is(subErr, gate.ErrApprovalMismatch) {
		t.Fatalf("审批参数替换攻击必须返回 gate.ErrApprovalMismatch，实际=%v", subErr)
	}

	// 2. DirectOperator 下禁止 RenameNode 逃离 Deny 或 UpdateHost(SyncDerivedNodeIDs) 间接改名 Deny 节点。
	assertDirectOperatorDenyAndBundleBehaviors(t, ctx, agentAuth)
	// 3. 架构级安全不变量回归：风险下界不可降级、默认 RiskModerate 同步可用、负载摘要防替换、port 覆盖不切用户、托管认证统一投影。
	assertArchSecurityInvariants(t, ctx, agentAuth)
}

func assertArchSecurityInvariants(t *testing.T, ctx context.Context, agentAuth inventory.AuthMethod) {
	t.Helper()
	// 3a. P0 风险下界单调性 + P1 默认 RiskModerate 下 SyncDerivedNodeIDs 可用 + P1 DeleteIdentity 副作用标志防掉包。
	polMod, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		NoElicitFallback:  gate.NoElicitFallbackChallenge,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy(RiskModerate): %v", err)
	}
	hSeed, svcMod := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, polMod)
	h1 := mustHostWithAliases(t, "h-mod", "10.30.0.1", 22)
	id1 := mustIdentWithAuth(t, "id-mod", "root", agentAuth)
	mustCreateHost(t, hSeed.svc, h1)
	mustCreateIdentity(t, hSeed.svc, id1)
	mustCreateNode(t, hSeed.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "root-10.30.0.1-22"), HostRef: h1.ID(), IdentityRef: id1.ID(), Origin: inventory.NewOriginManaged(),
	}))
	// 企图以 RiskSafe 降级 delete_node 绕过 ApprovalThreshold=RiskModerate -> 必被要求审批挑战！
	_, safeErr := svcMod.DeleteNode(ctx, ucinv.DeleteNodeRequest{
		ID:   mustParseNodeID(t, "root-10.30.0.1-22"),
		Risk: algebraic.Some(security.RiskSafe),
	})
	chDel, ok := errors.AsType[*gate.ApprovalChallengeError](safeErr)
	if !ok || chDel == nil || !chDel.IsValid() {
		t.Fatalf("RiskSafe 降级 delete_node 必须仍触发审批挑战，实际=%v", safeErr)
	}
	// 获批 DeleteUnusedSecrets=false 后重放篡改为 DeleteUnusedSecrets=true -> 必报 ErrApprovalMismatch！
	respDel, _ := ports.NewApprovalDecisionResponse(security.VerdictAllow, chDel.EnvelopeDigest(), "ok")
	subDel, _ := gate.NewApprovalSubmission(gate.ApprovalSubmissionSpec{Envelope: algebraic.Some(chDel.Envelope()), Response: respDel})
	if _, subErr := svcMod.DeleteNode(ctx, ucinv.DeleteNodeRequest{
		ID: mustParseNodeID(t, "root-10.30.0.1-22"), DeleteUnusedSecrets: true, Approval: algebraic.Some(subDel),
	}); !errors.Is(subErr, gate.ErrApprovalMismatch) {
		t.Fatalf("篡改 DeleteUnusedSecrets 必须返回 ErrApprovalMismatch，实际=%v", subErr)
	}
	// 默认 ApprovalThreshold=RiskModerate 下（无额外 NodeOverrides），获批后的 UpdateHost(SyncDerivedNodeIDs=true) 必须成功而非误报 ErrScopeEscalated！
	h1Next := mustHostWithAliases(t, "h-mod", "10.30.0.2", 22)
	_, updChErr := svcMod.UpdateHost(ctx, ucinv.HostMutationRequest{Host: h1Next, SyncDerivedNodeIDs: true})
	chUpd, ok := errors.AsType[*gate.ApprovalChallengeError](updChErr)
	if !ok || chUpd == nil || !chUpd.IsValid() {
		t.Fatalf("UpdateHost(RiskModerate) 期望 ApprovalChallengeError，实际=%v", updChErr)
	}
	respUpd, _ := ports.NewApprovalDecisionResponse(security.VerdictAllow, chUpd.EnvelopeDigest(), "ok")
	subUpd, _ := gate.NewApprovalSubmission(gate.ApprovalSubmissionSpec{Envelope: algebraic.Some(chUpd.Envelope()), Response: respUpd})
	mutUpd, updErr := svcMod.UpdateHost(ctx, ucinv.HostMutationRequest{Host: h1Next, SyncDerivedNodeIDs: true, Approval: algebraic.Some(subUpd)})
	if updErr != nil || len(mutUpd.RenamedNodes()) != 1 || mutUpd.RenamedNodes()[0].NewID.String() != "root-10.30.0.2-22" {
		t.Fatalf("默认 RiskModerate 获批后 UpdateHost(SyncDerivedNodeIDs) 应成功同步，实际 res=%+v err=%v", mutUpd, updErr)
	}

	assertPortOverrideNoCrossUserAndManagedAuthProjection(t, ctx, agentAuth)
}

func assertPortOverrideNoCrossUserAndManagedAuthProjection(t *testing.T, ctx context.Context, agentAuth inventory.AuthMethod) {
	t.Helper()
	h := newInvHarness(t, nil)
	refAdmin, _ := secret.NewRef(testStoreName, "admin-secret")
	authAdmin, _ := inventory.NewAuthPassword(refAdmin)
	h10039 := mustHostWithAliases(t, "h-10039", "10.40.0.1", 10039)
	h2222 := mustHostWithAliases(t, "h-2222", "10.40.0.1", 2222)
	idRoot := mustIdentWithAuth(t, "id-r", "root", agentAuth)
	idAdmin := mustIdentWithAuth(t, "id-a", "admin", authAdmin)
	mustCreateHost(t, h.svc, h10039)
	mustCreateHost(t, h.svc, h2222)
	mustCreateIdentity(t, h.svc, idRoot)
	mustCreateIdentity(t, h.svc, idAdmin)
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "box"), HostRef: h10039.ID(), IdentityRef: idRoot.ID(), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "box-admin-2222"), HostRef: h2222.ID(), IdentityRef: idAdmin.ID(), Origin: inventory.NewOriginManaged(),
	}))
	// P1：xops ssh -p 2222 box（未传 -l）绝不可静默切换到 admin 并注入 refAdmin！
	rtPort, err := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "box", CLIOptions: option.UnsetOptionLayer().WithPort(2222),
	})
	if err != nil {
		t.Fatalf("ResolveTarget(-p 2222 box): %v", err)
	}
	leaf, _ := rtPort.Plan().Target()
	if leaf.Username().String() != "root" {
		t.Fatalf("-p 2222 box 不得静默切换用户名: got=%q want=root", leaf.Username())
	}
	assertNoVaultPasswordRef(t, "port_override_no_cross_user", leaf.Auth(), refAdmin)

	// P1：-o IdentityFile=none -o IdentityAgent=none 在非 BatchMode 下回退交互口令提示，在 BatchMode=yes 下失败关闭 ErrNoAuthMethod。
	iaNone := option.DisabledIdentityAgent()
	rtPrompt, err := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "box",
		CLIOptions: option.UnsetOptionLayer().
			WithIdentityFiles(option.DisabledPathList()).
			WithIdentityAgent(iaNone),
	})
	if err != nil {
		t.Fatalf("IdentityFile=none+IdentityAgent=none 非 BatchMode 应回退交互口令: %v", err)
	}
	leafPrompt, _ := rtPrompt.Plan().Target()
	if _, isPW := leafPrompt.Auth().(*inventory.AuthPassword); !isPW {
		t.Fatalf("期望回退 AuthPasswordPrompt，实际=%T", leafPrompt.Auth())
	}
	if _, bErr := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "box",
		CLIOptions: option.UnsetOptionLayer().
			WithIdentityFiles(option.DisabledPathList()).
			WithIdentityAgent(iaNone).
			WithBatchMode(true),
	}); !errors.Is(bErr, ucinv.ErrNoAuthMethod) {
		t.Fatalf("IdentityFile=none+IdentityAgent=none+BatchMode=yes 应失败关闭 ErrNoAuthMethod，实际=%v", bErr)
	}

	// P2：显式 --alias node-foo 不剥离 "node-"，派生 host-node-foo / id-node-foo，不与节点 foo 碰撞。
	epFoo, _ := netaddr.ParseEndpoint("10.40.0.9:22")
	uFoo, _ := option.ParseUsername("deploy")
	adHoc, _ := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	remRes, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		NodeID: algebraic.Some(mustParseNodeID(t, "node-foo")), Endpoint: epFoo, User: uFoo, Auth: agentAuth,
	})
	if err != nil || remRes.Host().ID().String() != "host-node-foo" || remRes.Identity().ID().String() != "id-node-foo" {
		t.Fatalf("显式 --alias node-foo 应派生 host-node-foo/id-node-foo: host=%q ident=%q err=%v", remRes.Host().ID(), remRes.Identity().ID(), err)
	}
}

func assertDirectOperatorDenyAndBundleBehaviors(t *testing.T, ctx context.Context, agentAuth inventory.AuthMethod) {
	t.Helper()
	h, svcDirect := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileDirectOperator, buildStrictRenameTestPolicy(t))
	hDeny := mustHostWithAliases(t, "h-deny", "10.2.0.1", 22)
	idDeny := mustIdentWithAuth(t, "id-deny", "deny", agentAuth)
	mustCreateHost(t, h.svc, hDeny)
	mustCreateIdentity(t, h.svc, idDeny)
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "deny-10.2.0.1-22"), HostRef: hDeny.ID(), IdentityRef: idDeny.ID(), Origin: inventory.NewOriginManaged(),
	}))
	if _, err := svcDirect.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID: mustParseNodeID(t, "deny-10.2.0.1-22"), NewID: mustParseNodeID(t, "dev-escaped"), CascadeReferences: true,
	}); !errors.Is(err, gate.ErrScopeEscalated) && !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("DirectOperator RenameNode 逃离 Deny 必须被拒，实际=%v", err)
	}
	hDeny2 := mustHostWithAliases(t, "h-deny", "10.2.0.2", 22)
	if _, err := svcDirect.UpdateHost(ctx, ucinv.HostMutationRequest{Host: hDeny2, SyncDerivedNodeIDs: true}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("DirectOperator UpdateHost(SyncDerivedNodeIDs) 间接改名 Deny 节点必须返回 ErrScopeEscalated，实际=%v", err)
	}

	// 3. !hasRename UpsertManagedNodeBundle：带别名独占 Host 派生替换 + 孤儿清理（无 ErrDuplicateAssetID）+ 移除别名级联。
	hVipOld := mustHostWithAliases(t, "host-10.9.0.1-22", "10.9.0.1", 22, "vip-alias")
	idOps := mustIdentWithAuth(t, "id-ops", "ops", agentAuth)
	mustCreateHost(t, h.svc, hVipOld)
	mustCreateIdentity(t, h.svc, idOps)
	alGW, _ := inventory.ParseAlias("gw-al")
	nCustom := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "web-custom"), HostRef: hVipOld.ID(), IdentityRef: idOps.ID(),
		Aliases: []inventory.Alias{alGW}, Origin: inventory.NewOriginManaged(),
	})
	pjGW, _ := option.ParseProxyJump("gw-al")
	nDown := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "app-down"), HostRef: hDeny.ID(), IdentityRef: idOps.ID(),
		Proxy: pjGW, Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, h.svc, nCustom)
	mustCreateNode(t, h.svc, nDown)

	hVipNew := mustHostWithAliases(t, "host-10.9.0.2-22", "10.9.0.2", 22, "vip-alias")
	nCustomNoAl := mustNewNode(t, inventory.NodeSpec{
		ID: nCustom.ID(), HostRef: hVipNew.ID(), IdentityRef: idOps.ID(), Origin: inventory.NewOriginManaged(),
	})
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hVipNew, Identity: idOps, Node: nCustomNoAl, CascadeReferences: true, PruneOrphanedEntities: true,
	}); err != nil {
		t.Fatalf("!hasRename UpsertManagedNodeBundle(PruneOrphanedEntities+CascadeReferences) 失败: %v", err)
	}
	if _, _, err := h.svc.GetHost(ctx, hVipOld.ID(), ucinv.QueryRequest{}); !errors.Is(err, ucinv.ErrAssetNotFound) {
		t.Fatalf("旧独占带别名 Host 应在同笔 CAS 中清理，实际 err=%v", err)
	}
	gotDown, _, _ := h.svc.GetNode(ctx, nDown.ID(), ucinv.QueryRequest{})
	if jc, ok := gotDown.Proxy().(*option.ProxyJumpChain); !ok || jc.Hops().Slice()[0].Host() != "web-custom" {
		t.Fatalf("!hasRename 移除别名应级联改写跳板至 web-custom: %v", gotDown.Proxy())
	}

	// 4. PruneOrphanedEntities=false 时 RenameFrom 不得误删独立旧 Host。
	hStandaloneNew := mustHostWithAliases(t, "host-standalone-new", "10.9.0.3", 22)
	nCustomRenamed := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "web-custom-2"), HostRef: hStandaloneNew.ID(), IdentityRef: idOps.ID(), Origin: inventory.NewOriginManaged(),
	})
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hStandaloneNew, Identity: idOps, Node: nCustomRenamed,
		RenameFrom: algebraic.Some(nCustom.ID()), CascadeReferences: true, PruneOrphanedEntities: false,
	}); err != nil {
		t.Fatalf("RenameFrom(PruneOrphanedEntities=false) 失败: %v", err)
	}
	if _, _, err := h.svc.GetHost(ctx, hVipNew.ID(), ucinv.QueryRequest{}); err != nil {
		t.Fatalf("PruneOrphanedEntities=false 不得删除旧独立 Host %s: %v", hVipNew.ID(), err)
	}

	// 5. 自别名转正（bastion(alias: gw-self) -> gw-self）在全局 options.proxy=gw-self 下必须成功。
	assertSelfAliasPromotionAndDoctorHygiene(t, ctx, agentAuth)
}

func assertSelfAliasPromotionAndDoctorHygiene(t *testing.T, ctx context.Context, agentAuth inventory.AuthMethod) {
	t.Helper()
	pjGlobal, _ := option.ParseProxyJump("gw-self")
	h := newInvHarnessWithGlobalOpts(t, option.UnsetOptionLayer().WithProxyRoute(pjGlobal))
	hBox := mustHostWithAliases(t, "h-box", "10.8.0.1", 22)
	hUnused := mustHostWithAliases(t, "h-unused-shadow", "10.8.0.99", 22, "osh-only")
	idOps := mustIdentWithAuth(t, "id-ops", "ops", agentAuth)
	mustCreateHost(t, h.svc, hBox)
	mustCreateHost(t, h.svc, hUnused)
	mustCreateIdentity(t, h.svc, idOps)
	alSelf, _ := inventory.ParseAlias("gw-self")
	nBastion := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "bastion"), HostRef: hBox.ID(), IdentityRef: idOps.ID(),
		Aliases: []inventory.Alias{alSelf}, Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, h.svc, nBastion)
	nPromoted := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "gw-self"), HostRef: hBox.ID(), IdentityRef: idOps.ID(), Origin: inventory.NewOriginManaged(),
	})
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hBox, Identity: idOps, Node: nPromoted,
		RenameFrom: algebraic.Some(nBastion.ID()), CascadeReferences: false,
	}); err != nil {
		t.Fatalf("自别名转正 bastion->gw-self 在全局 proxy=gw-self 下应通过: %v", err)
	}

	// Doctor 检测用户名失配，且不将未引用 Host 报为 openssh_alias_shadowed。
	nStaleUser := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "root-10.8.0.1-22"), HostRef: hBox.ID(), IdentityRef: idOps.ID(), Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, h.svc, nStaleUser)
	rep, err := h.svc.Doctor(ctx, ucinv.DoctorRequest{})
	if err != nil {
		t.Fatalf("Doctor: %v", err)
	}
	foundUserMismatch := false
	for _, f := range rep.Findings {
		if f.Code == "node_id_endpoint_mismatch" && f.Subject == "root-10.8.0.1-22" {
			foundUserMismatch = true
		}
	}
	if !foundUserMismatch {
		t.Fatalf("Doctor 应报告用户名失配 node_id_endpoint_mismatch: %+v", rep.Findings)
	}

	// --remember 不透明 ID 避开 Host 碰撞并生成 host-<8hex>/id-<8hex>，且拒绝非法 ProxyRoute。
	epRem, _ := netaddr.ParseEndpoint("10.8.0.50:22")
	uRem, _ := option.ParseUsername("deploy")
	adHocOrig, _ := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	var badProxy option.ProxyJumpChain
	if _, rErr := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHocOrig,
		Endpoint: epRem, User: uRem, Auth: agentAuth, Proxy: &badProxy,
	}); !errors.Is(rErr, ucinv.ErrInvalidRequest) {
		t.Fatalf("RememberTarget 非法 ProxyRoute 必须失败关闭，实际=%v", rErr)
	}
	resRem, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHocOrig,
		Endpoint: epRem, User: uRem, Auth: agentAuth,
	})
	if err != nil {
		t.Fatalf("RememberTarget: %v", err)
	}
	if strings.HasPrefix(resRem.Host().ID().String(), "host-node-") || !strings.HasPrefix(resRem.Host().ID().String(), "host-") {
		t.Fatalf("opaque RememberTarget HostID 期望 host-<8hex>，实际=%q", resRem.Host().ID())
	}
	if strings.HasPrefix(resRem.Identity().ID().String(), "id-node-") || !strings.HasPrefix(resRem.Identity().ID().String(), "id-") {
		t.Fatalf("opaque RememberTarget IdentityID 期望 id-<8hex>，实际=%q", resRem.Identity().ID())
	}
}

func buildStrictRenameTestPolicy(t *testing.T) gate.GuardrailPolicy {
	t.Helper()
	denyRule, err := security.NewNodeOverrideRuleWithFloor("deny-*", security.RiskSafe, security.DecisionKindDeny)
	if err != nil {
		t.Fatalf("NewNodeOverrideRuleWithFloor(deny): %v", err)
	}
	apprRule, err := security.NewNodeOverrideRuleWithFloor("appr-*", security.RiskSafe, security.DecisionKindNeedApproval)
	if err != nil {
		t.Fatalf("NewNodeOverrideRuleWithFloor(appr): %v", err)
	}
	overrides, err := security.NewNodeOverrides(denyRule, apprRule)
	if err != nil {
		t.Fatalf("NewNodeOverrides: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NodeOverrides:     algebraic.Some(overrides),
		NoElicitFallback:  gate.NoElicitFallbackChallenge,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	return pol
}

func newInvHarnessWithProfileAndPolicy(t *testing.T, profile gate.PolicyProfileKind, pol gate.GuardrailPolicy) (*invTestHarness, *ucinv.Service) {
	t.Helper()
	h := newInvHarness(t, nil)
	pid, _ := ports.ParseProcessInstanceID("proc-rev-" + profile.String())
	sink, err := h.cluster.NewSink(pid)
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	g, err := gate.NewGate(gate.GateConfig{
		Profile:   profile,
		Policy:    pol,
		Clock:     h.clock,
		Entropy:   h.rng.Fork(),
		AuditSink: sink,
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: h.store,
		Vault: h.vault,
		Gate:  g,
		Clock: h.clock,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return h, svc
}

func newInvHarnessWithGlobalOpts(t *testing.T, globalOpts option.OptionLayer) *invTestHarness {
	t.Helper()
	h := newInvHarness(t, nil)
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store:         h.store,
		Gate:          h.gate,
		Clock:         h.clock,
		GlobalOptions: globalOpts,
	})
	if err != nil {
		t.Fatalf("NewService(globalOpts): %v", err)
	}
	h.svc = svc
	return h
}
