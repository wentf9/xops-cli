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
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestINV_E2_ExplicitAuthPrivilegeStrip(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	h := newInvHarness(t, nil)
	refPass, _ := secret.NewRef(testStoreName, "derived-pass")
	refPriv, _ := secret.NewRef(testStoreName, "derived-sudo")
	authPass, _ := inventory.NewAuthPassword(refPass)
	privPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	hostShort := mustHostWithAliases(t, "h-short", "app.corp.internal", 22)
	idDeploy := mustIdentWithAuth(t, "id-deploy", "deploy", authPass)
	mustCreateHost(t, h.svc, hostShort)
	mustCreateIdentity(t, h.svc, idDeploy)

	nodeM := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "my-app"), HostRef: hostShort.ID(), IdentityRef: algebraic.Some(idDeploy.ID()),
		Privilege:            algebraic.Some(privPol),
		PrivilegePasswordRef: algebraic.Some(refPriv),
		Origin:               inventory.NewOriginManaged(),
	})
	mustCreateNode(t, h.svc, nodeM)

	evilHN, _ := option.ParseHostNameSpec("198.51.100.77")
	expAgent, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	rtExp, err := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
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
		ID: mustParseNodeID(t, "prod-vm39"), HostRef: hostVM.ID(), IdentityRef: algebraic.Some(idRoot.ID()),
		Aliases: []inventory.Alias{al39, alVM}, Origin: inventory.NewOriginManaged(),
	})
	nOps := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-vm39-ops"), HostRef: hostVM.ID(), IdentityRef: algebraic.Some(idOps.ID()),
		Origin: inventory.NewOriginManaged(),
	})
	nNumID := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "10039"), HostRef: hostNumNode.ID(), IdentityRef: algebraic.Some(idRoot.ID()),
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
	if _, rErr := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "2130706433"}); !errors.Is(rErr, ucinv.ErrInvalidTarget) {
		t.Fatalf("unmanaged inet_aton 2130706433 期望 ErrInvalidTarget，实际=%v", rErr)
	}
	if _, rErr := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "999"}); !errors.Is(rErr, option.ErrInvalidEndpoint) {
		t.Fatalf("unmanaged short numeric 999 期望 ErrInvalidEndpoint，实际=%v", rErr)
	}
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

func TestRenameApprovalBinding_GuardrailIndirectSyncAndBundleInPlace(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, buildStrictRenameTestPolicy(t))
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hostBase := mustHostWithAliases(t, "h-base", "10.0.0.1", 22)
	idAppr := mustIdentWithAuth(t, "id-appr", "appr", agentAuth)
	mustCreateHost(t, hSeed.svc, hostBase)
	mustCreateIdentity(t, hSeed.svc, idAppr)
	mustCreateNode(t, hSeed.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "appr-10.0.0.1-22"), HostRef: hostBase.ID(), IdentityRef: algebraic.Some(idAppr.ID()), Origin: inventory.NewOriginManaged(),
	}))
	hostBase2 := mustHostWithAliases(t, "h-base", "10.0.0.2", 22)
	if _, err := svcStrict.UpdateHost(ctx, ucinv.HostMutationRequest{Host: hostBase2, SyncDerivedNodeIDs: true}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("StrictAgent 间接同步需审批节点期望 gate.ErrScopeEscalated，实际=%v", err)
	}
	_, chErr := svcStrict.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID: mustParseNodeID(t, "appr-10.0.0.1-22"), NewID: mustParseNodeID(t, "appr-v2"), CascadeReferences: true,
	})
	requireInvApprovalUnavailable(t, "RenameNode(no approver)", chErr)
	denyAppr := newInvApprover(ports.ApprovalDecisionDenied)
	if _, err := svcStrict.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID: mustParseNodeID(t, "appr-10.0.0.1-22"), NewID: mustParseNodeID(t, "appr-v2"), CascadeReferences: true, Approver: denyAppr,
	}); !errors.Is(err, gate.ErrApprovalRejected) {
		t.Fatalf("期望 ErrApprovalRejected(appr-v2)，实际=%v", err)
	}
	bindV2 := denyAppr.LastRequest().Envelope().Binding()
	if _, err := svcStrict.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID: mustParseNodeID(t, "appr-10.0.0.1-22"), NewID: mustParseNodeID(t, "appr-evil"), CascadeReferences: true, Approver: denyAppr,
	}); !errors.Is(err, gate.ErrApprovalRejected) {
		t.Fatalf("期望 ErrApprovalRejected(appr-evil)，实际=%v", err)
	}
	if bindV2.Equal(denyAppr.LastRequest().Envelope().Binding()) {
		t.Fatalf("RenameNode 目标新 ID 变更必须导致 OperationBinding 变化")
	}
	tamperAppr := newInvApprover(ports.ApprovalDecisionApproved)
	tamperAppr.SetTamperDigest(true)
	if _, subErr := svcStrict.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID: mustParseNodeID(t, "appr-10.0.0.1-22"), NewID: mustParseNodeID(t, "appr-evil"), CascadeReferences: true,
		Approver: tamperAppr,
	}); !errors.Is(subErr, gate.ErrApprovalMismatch) {
		t.Fatalf("审批摘要篡改攻击必须返回 gate.ErrApprovalMismatch，实际=%v", subErr)
	}

	assertDirectOperatorDenyAndBundleBehaviors(t, ctx, agentAuth)
	assertArchSecurityInvariants(t, ctx, agentAuth)
}

func assertArchSecurityInvariants(t *testing.T, ctx context.Context, agentAuth inventory.AuthMethod) {
	t.Helper()
	polMod, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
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
		ID: mustParseNodeID(t, "root-10.30.0.1-22"), HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: inventory.NewOriginManaged(),
	}))
	denyMod := newInvApprover(ports.ApprovalDecisionDenied)
	_, safeErr := svcMod.DeleteNode(ctx, ucinv.DeleteNodeRequest{
		ID:       mustParseNodeID(t, "root-10.30.0.1-22"),
		Risk:     algebraic.Some(security.RiskSafe),
		Approver: denyMod,
	})
	if !errors.Is(safeErr, gate.ErrApprovalRejected) || denyMod.LastRequest().Envelope().Risk() != security.RiskModerate {
		t.Fatalf("RiskSafe 降级 delete_node 必须仍触发 RiskModerate 审批，实际 err=%v risk=%v", safeErr, denyMod.LastRequest().Envelope().Risk())
	}
	bindDelFalse := denyMod.LastRequest().Envelope().Binding()
	if _, subErr := svcMod.DeleteNode(ctx, ucinv.DeleteNodeRequest{
		ID: mustParseNodeID(t, "root-10.30.0.1-22"), DeleteUnusedSecrets: true, Approver: denyMod,
	}); !errors.Is(subErr, gate.ErrApprovalRejected) {
		t.Fatalf("DeleteNode(DeleteUnusedSecrets=true) 期望 ErrApprovalRejected，实际=%v", subErr)
	}
	if bindDelFalse.Equal(denyMod.LastRequest().Envelope().Binding()) {
		t.Fatalf("篡改 DeleteUnusedSecrets 必须改变 OperationBinding")
	}
	h1Next := mustHostWithAliases(t, "h-mod", "10.30.0.2", 22)
	_, updChErr := svcMod.UpdateHost(ctx, ucinv.HostMutationRequest{Host: h1Next, SyncDerivedNodeIDs: true})
	requireInvApprovalUnavailable(t, "UpdateHost(RiskModerate)", updChErr)
	mutUpd, updErr := svcMod.UpdateHost(ctx, ucinv.HostMutationRequest{Host: h1Next, SyncDerivedNodeIDs: true, Approver: newInvApprover(ports.ApprovalDecisionApproved)})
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
		ID: mustParseNodeID(t, "box"), HostRef: h10039.ID(), IdentityRef: algebraic.Some(idRoot.ID()), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "box-admin-2222"), HostRef: h2222.ID(), IdentityRef: algebraic.Some(idAdmin.ID()), Origin: inventory.NewOriginManaged(),
	}))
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
		ID: mustParseNodeID(t, "deny-10.2.0.1-22"), HostRef: hDeny.ID(), IdentityRef: algebraic.Some(idDeny.ID()), Origin: inventory.NewOriginManaged(),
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

	hVipOld := mustHostWithAliases(t, "host-10.9.0.1-22", "10.9.0.1", 22, "vip-alias")
	idOps := mustIdentWithAuth(t, "id-ops", "ops", agentAuth)
	mustCreateHost(t, h.svc, hVipOld)
	mustCreateIdentity(t, h.svc, idOps)
	alGW, _ := inventory.ParseAlias("gw-al")
	nCustom := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "web-custom"), HostRef: hVipOld.ID(), IdentityRef: algebraic.Some(idOps.ID()),
		Aliases: []inventory.Alias{alGW}, Origin: inventory.NewOriginManaged(),
	})
	pjGW, _ := option.ParseProxyJump("gw-al")
	nDown := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "app-down"), HostRef: hDeny.ID(), IdentityRef: algebraic.Some(idOps.ID()),
		Proxy: pjGW, Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, h.svc, nCustom)
	mustCreateNode(t, h.svc, nDown)

	hVipNew := mustHostWithAliases(t, "host-10.9.0.2-22", "10.9.0.2", 22, "vip-alias")
	nCustomNoAl := mustNewNode(t, inventory.NodeSpec{
		ID: nCustom.ID(), HostRef: hVipNew.ID(), IdentityRef: algebraic.Some(idOps.ID()), Origin: inventory.NewOriginManaged(),
	})
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hVipNew, Identity: algebraic.Some(idOps), Node: nCustomNoAl, CascadeReferences: true, PruneOrphanedEntities: true,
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

	hStandaloneNew := mustHostWithAliases(t, "host-standalone-new", "10.9.0.3", 22)
	nCustomRenamed := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "web-custom-2"), HostRef: hStandaloneNew.ID(), IdentityRef: algebraic.Some(idOps.ID()), Origin: inventory.NewOriginManaged(),
	})
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hStandaloneNew, Identity: algebraic.Some(idOps), Node: nCustomRenamed,
		RenameFrom: algebraic.Some(nCustom.ID()), CascadeReferences: true, PruneOrphanedEntities: false,
	}); err != nil {
		t.Fatalf("RenameFrom(PruneOrphanedEntities=false) 失败: %v", err)
	}
	if _, _, err := h.svc.GetHost(ctx, hVipNew.ID(), ucinv.QueryRequest{}); err != nil {
		t.Fatalf("PruneOrphanedEntities=false 不得删除旧独立 Host %s: %v", hVipNew.ID(), err)
	}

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
		ID: mustParseNodeID(t, "bastion"), HostRef: hBox.ID(), IdentityRef: algebraic.Some(idOps.ID()),
		Aliases: []inventory.Alias{alSelf}, Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, h.svc, nBastion)
	nPromoted := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "gw-self"), HostRef: hBox.ID(), IdentityRef: algebraic.Some(idOps.ID()), Origin: inventory.NewOriginManaged(),
	})
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hBox, Identity: algebraic.Some(idOps), Node: nPromoted,
		RenameFrom: algebraic.Some(nBastion.ID()), CascadeReferences: false,
	}); err != nil {
		t.Fatalf("自别名转正 bastion->gw-self 在全局 proxy=gw-self 下应通过: %v", err)
	}

	nStaleUser := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "root-10.8.0.1-22"), HostRef: hBox.ID(), IdentityRef: algebraic.Some(idOps.ID()), Origin: inventory.NewOriginManaged(),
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
