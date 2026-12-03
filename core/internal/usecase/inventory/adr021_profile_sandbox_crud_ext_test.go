package inventory_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestADR021_ForMCPSandboxIsolationAndSharedPendingState 验证 R-B4 MCP 物理沙箱隔离：
//  1. ForMCPSandbox() 共享 pending 状态（WithPendingEnrollment 跨视图互见且阻断删除/重命名）；
//  2. 强制锁死 allowAdHocRules=false 与空解析规则，即使请求传 AllowAdHocRules=true 亦不命中；
//  3. 剥离全部 FileFormatImporter（StripFileFormatImporter + ports.ImportFromFile 返 ErrUnsupported），
//     沙箱下 PlanImport/ApplyImport 禁止 FilePath/FollowIncludes（KeyUCInvImportFileForbidden）与 Prune（KeyUCInvSyncPruneForbidden）；
//  4. 保留 guardAdHocRules：拒绝删除、创建、更新、Upsert 被 adhoc_rules 引用的 Profile，且拒绝篡改其绑定的 Identity。
func TestADR021_ForMCPSandboxIsolationAndSharedPendingState(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	fileImp := sim.NewSimFileFormatImporter("openssh")
	rootPath, _ := pathalg.ParseLocalSourcePath("/home/ops/.ssh/config")
	_ = fileImp.PutFile(rootPath, []byte("box1,10.0.1.1,22,ops\n"))

	// 验证窄包装器物理剥离 FileFormatImporter 能力（0 匿名类型断言）。
	stripped := invresolve.StripFileFormatImporter(fileImp)
	fileOpts, _ := ports.NewFileImportOptions(ports.FileImportOptionsSpec{FollowIncludes: false})
	if _, err := ports.ImportFromFile(ctx, stripped, rootPath, fileOpts); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("StripFileFormatImporter 经 ports.ImportFromFile 期望 ports.ErrUnsupported，实际=%v", err)
	}

	idRule := mustIdentWithAuth(t, "id-rule", "ops", mustAgentAuth(t))
	pRule := mustNewProfile(t, inventory.ProfileSpec{
		ID:          mustParseProfileID(t, "p-adhoc-protected"),
		IdentityRef: algebraic.Some(idRule.ID()),
	})
	pGhostID := mustParseProfileID(t, "p-adhoc-dangling")
	rules := mustNewAdHocRuleSet(t,
		inventory.AdHocRuleSpec{Name: "r-prot", CIDRs: []netaddr.IPPrefix{mustParseIPPrefix(t, "10.77.0.0/24")}, Profile: pRule.ID()},
		inventory.AdHocRuleSpec{Name: "r-ghost", CIDRs: []netaddr.IPPrefix{mustParseIPPrefix(t, "10.78.0.0/24")}, Profile: pGhostID},
	)
	mustCreateIdentity(t, h.svc, idRule)
	mustCreateProfile(t, h.svc, pRule)

	hostSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Env: mustLocalEnv(t, nil), Store: h.store, Gate: h.gate, Vault: h.vault, VaultControl: h.vault,
		Clock: h.clock, Entropy: h.rng.Fork(), KnownStores: []string{testStoreName},
		Importers: []ports.FormatImporter{fileImp}, AllowAdHocRules: true, AdHocRules: rules,
	})
	if err != nil {
		t.Fatalf("NewService(host): %v", err)
	}
	mcpSvc := hostSvc.ForMCPSandbox()
	if mcpSvc == hostSvc {
		t.Fatal("ForMCPSandbox 必须返回独立沙箱视图实例")
	}

	assertMCPSandboxAdHocAndImportLocks(t, ctx, hostSvc, mcpSvc, rootPath)
	assertMCPSandboxSharedPendingAndProfileGuards(t, ctx, hostSvc, mcpSvc, pRule, pGhostID, idRule)
}

func assertMCPSandboxAdHocAndImportLocks(t *testing.T, ctx context.Context, hostSvc, mcpSvc *ucinv.Service, rootPath pathalg.LocalSourcePath) {
	t.Helper()
	// 1. hostSvc 命中 AdHocRule；mcpSvc 即使请求 AllowAdHocRules=true 亦物理锁定不命中。
	rtHost := mustResolveOK(t, hostSvc, ucinv.ResolveTargetRequest{Target: "10.77.0.5", AllowAdHocRules: true})
	if !rtHost.MatchedAdHocProfile().IsSome() {
		t.Fatal("hostSvc 应正常命中 AdHocRule")
	}
	rtMCP := mustResolveOK(t, mcpSvc, ucinv.ResolveTargetRequest{Target: "10.77.0.5", AllowAdHocRules: true})
	if rtMCP.MatchedAdHocProfile().IsSome() {
		t.Fatal("ForMCPSandbox 绝不可命中 AdHocRule")
	}

	// 2. MCP 沙箱禁止 FilePath / FollowIncludes 与 ImportSyncPrune。
	if _, err := mcpSvc.PlanImport(ctx, ucinv.ImportSourceRequest{Format: "openssh", FilePath: algebraic.Some(rootPath)}); !isErrWithKey(err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvImportFileForbidden) {
		t.Fatalf("MCP PlanImport(FilePath) 期望 KeyUCInvImportFileForbidden，实际=%v", err)
	}
	if _, err := mcpSvc.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{Format: "openssh", Reader: strings.NewReader("a,10.0.0.1,22,ops\n"), FollowIncludes: true},
	}); !isErrWithKey(err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvImportFileForbidden) {
		t.Fatalf("MCP ApplyImport(FollowIncludes) 期望 KeyUCInvImportFileForbidden，实际=%v", err)
	}
	if _, err := mcpSvc.PlanImport(ctx, ucinv.ImportSourceRequest{
		Format: "openssh", Reader: strings.NewReader("a,10.0.0.1,22,ops\n"), SymlinkPolicy: pathalg.SymlinkFollowOperatorSource,
	}); !isErrWithKey(err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvImportFileForbidden) {
		t.Fatalf("MCP PlanImport(SymlinkFollowOperatorSource) 期望 KeyUCInvImportFileForbidden，实际=%v", err)
	}
	scope, _ := inventory.NewSyncScope("openssh", "stream-src")
	if _, err := mcpSvc.PlanImport(ctx, ucinv.ImportSourceRequest{
		Format: "openssh", Reader: strings.NewReader("a,10.0.0.1,22,ops\n"),
		SyncMode: inventory.ImportSyncPrune, SyncScope: algebraic.Some(scope),
	}); !isErrWithKey(err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvSyncPruneForbidden) {
		t.Fatalf("MCP PlanImport(Prune) 期望 KeyUCInvSyncPruneForbidden，实际=%v", err)
	}
}

func assertMCPSandboxSharedPendingAndProfileGuards(
	t *testing.T,
	ctx context.Context,
	hostSvc, mcpSvc *ucinv.Service,
	pRule inventory.Profile,
	pGhostID inventory.ProfileID,
	idRule inventory.Identity,
) {
	t.Helper()
	// 1. 共享 pending 状态：在 hostSvc 上开启暂存租约后，mcpSvc 实时可见其 ActivePendingSecretRefs 且受活跃节点冲突拦截。
	hPend := mustHostWithAliases(t, "h-pend-mcp", "10.77.1.1", 22)
	mustCreateHost(t, hostSvc, hPend)
	pendRef := mustTestRef(t, "mcp-shared-pin")
	nPend := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "pend-shared-node"), HostRef: hPend.ID(), IdentityRef: algebraic.Some(idRule.ID()), Origin: inventory.NewOriginManaged(),
	})
	_, _ = hostSvc.WithPendingEnrollment(ctx, ucinv.PendingEnrollmentRequest{
		Node: nPend, PinnedRefs: []secret.Ref{pendRef},
	}, func(sc context.Context, lease *ucinv.PendingEnrollmentLease) error {
		if pins := mcpSvc.ActivePendingSecretRefs(); len(pins) != 1 || !pins[0].Ref.Equal(pendRef) {
			t.Fatalf("ForMCPSandbox 必须与主 Service 共享 ActivePendingSecretRefs: got=%+v", pins)
		}
		if _, cErr := mcpSvc.CreateNode(sc, ucinv.NodeMutationRequest{Node: nPend}); !errors.Is(cErr, ucinv.ErrInvalidRequest) {
			t.Fatalf("ForMCPSandbox 必须受主 Service 活跃首连节点保护拦截: err=%v", cErr)
		}
		return lease.Cancel(sc, "done")
	})

	// 2. guardAdHocRules 跨界防投毒：MCP 拒删、拒改、拒抢注被 adhoc_rules 引用的 Profile，且拒改其绑定的 Identity。
	if _, err := mcpSvc.DeleteProfile(ctx, ucinv.DeleteProfileRequest{ID: pRule.ID()}); !errors.Is(err, ucinv.ErrAssetStillReferenced) {
		t.Fatalf("MCP DeleteProfile(adhoc_rules 引用) 期望 ErrAssetStillReferenced，实际=%v", err)
	}
	if _, err := mcpSvc.UpdateProfile(ctx, ucinv.ProfileMutationRequest{Profile: pRule}); !isErrWithKey(err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvAdHocRuleProfileProtected) {
		t.Fatalf("MCP UpdateProfile(adhoc_rules 引用) 期望 KeyUCInvAdHocRuleProfileProtected，实际=%v", err)
	}
	pGhost := mustNewProfile(t, inventory.ProfileSpec{ID: pGhostID})
	if _, err := mcpSvc.CreateProfile(ctx, ucinv.ProfileMutationRequest{Profile: pGhost}); !isErrWithKey(err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvAdHocRuleProfileProtected) {
		t.Fatalf("MCP CreateProfile(抢注 adhoc_rules 悬空引用) 期望 KeyUCInvAdHocRuleProfileProtected，实际=%v", err)
	}
	if _, err := mcpSvc.UpsertProfile(ctx, ucinv.ProfileMutationRequest{Profile: pRule}); !isErrWithKey(err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvAdHocRuleProfileProtected) {
		t.Fatalf("MCP UpsertProfile(adhoc_rules 引用) 期望 KeyUCInvAdHocRuleProfileProtected，实际=%v", err)
	}
	idRuleMut := mustIdentWithAuth(t, idRule.ID().String(), "eviluser", mustAgentAuth(t))
	if _, err := mcpSvc.UpdateIdentity(ctx, ucinv.IdentityMutationRequest{Identity: idRuleMut}); !isErrWithKey(err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvAdHocRuleProfileProtected) {
		t.Fatalf("MCP UpdateIdentity(被 adhoc_rules Profile 绑定) 期望 KeyUCInvAdHocRuleProfileProtected，实际=%v", err)
	}
}

// TestADR021_ProfileCRUDSetDefaultIdentityAndAffectedGuards 验证 R-B4 / R-B6：
//  1. ListProfiles / GetProfile / CreateProfile / UpdateProfile / UpsertProfile / DeleteProfile（含提权凭据 GC）与 SetDefaultIdentity；
//  2. DeleteProfile 拒删被节点引用 Profile；DeleteIdentity 拒删被 Profile 或 DefaultIdentity 引用的 Identity；
//  3. 清除 DefaultIdentity 在有节点依赖时 fail-closed 返回 ErrMissingAssetRef；
//  4. UpdateIdentity / UpdateProfile / SetDefaultIdentity 按 EffectiveNodeIdentity 与 Profile 归属对受影响 Deny/NeedApproval 节点执行护栏校验。
func TestADR021_ProfileCRUDSetDefaultIdentityAndAffectedGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	ruleDeny, _ := security.NewNodeOverrideRuleWithFloor("prod-*", security.RiskSafe, security.DecisionKindDeny)
	ruleAppr, _ := security.NewNodeOverrideRuleWithFloor("appr-*", security.RiskSafe, security.DecisionKindNeedApproval)
	ov, _ := security.NewNodeOverrides(ruleDeny, ruleAppr)
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous, NoElicitFallback: gate.NoElicitFallbackDeny, NodeOverrides: algebraic.Some(ov),
	})
	h, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, pol)

	refPriv := mustTestRef(t, "prof-gc-sudo")
	putTestSecret(t, h.vault, refPriv, "prof-sudo-secret")
	sudoPol := mustPrivPolicy(t, inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})

	h1 := mustHostWithAliases(t, "h-crud", "10.50.0.1", 22)
	idDef := mustIdentWithAuth(t, "id-def", "defops", mustAgentAuth(t))
	idProf := mustIdentWithAuth(t, "id-prof", "profops", mustAgentAuth(t))
	idAlt := mustIdentWithAuth(t, "id-alt", "altops", mustAgentAuth(t))
	mustCreateHost(t, h.svc, h1)
	for _, id := range []inventory.Identity{idDef, idProf, idAlt} {
		mustCreateIdentity(t, h.svc, id)
	}
	if _, err := h.svc.SetDefaultIdentity(ctx, ucinv.SetDefaultIdentityRequest{IdentityID: algebraic.Some(idDef.ID())}); err != nil {
		t.Fatalf("SetDefaultIdentity: %v", err)
	}

	pProd := mustNewProfile(t, inventory.ProfileSpec{ID: mustParseProfileID(t, "p-prod"), IdentityRef: algebraic.Some(idProf.ID())})
	pGC := mustNewProfile(t, inventory.ProfileSpec{
		ID: mustParseProfileID(t, "p-gc"), Privilege: algebraic.Some(sudoPol), PrivilegePasswordRef: algebraic.Some(refPriv),
	})
	mustCreateProfile(t, h.svc, pProd)
	if _, err := h.svc.UpsertProfile(ctx, ucinv.ProfileMutationRequest{Profile: pGC}); err != nil {
		t.Fatalf("UpsertProfile(create): %v", err)
	}
	list, _, err := h.svc.ListProfiles(ctx, ucinv.QueryRequest{})
	if err != nil || len(list) != 2 {
		t.Fatalf("ListProfiles 期望 2 条，实际 len=%d err=%v", len(list), err)
	}
	if _, _, err := h.svc.GetProfile(ctx, mustParseProfileID(t, "no-such"), ucinv.QueryRequest{}); !isErrWithKey(err, ucinv.ErrAssetNotFound, domi18n.KeyUCInvProfileNotFound) {
		t.Fatalf("GetProfile(missing) 期望 ErrAssetNotFound+KeyUCInvProfileNotFound，实际=%v", err)
	}
	if got, _, err := h.svc.GetProfile(ctx, pProd.ID(), ucinv.QueryRequest{}); err != nil || !got.Equal(pProd) {
		t.Fatalf("GetProfile(p-prod) 失配: got=%+v err=%v", got, err)
	}

	// prod-via-prof 借 Profile 继承 id-prof；appr-via-def 借 DefaultIdentity 继承 id-def。
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-via-prof"), HostRef: h1.ID(), Profiles: []inventory.ProfileID{pProd.ID()}, Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "appr-via-def"), HostRef: h1.ID(), Origin: inventory.NewOriginManaged(),
	}))

	assertProfileRefGuardsAndGC(t, ctx, h.svc, pProd.ID(), pGC.ID(), idProf.ID(), idDef.ID(), refPriv)
	assertProfileIndirectAffectedNodeGuards(t, ctx, svcStrict, pProd.ID(), idProf.ID(), idDef.ID(), idAlt.ID())
}

func assertProfileRefGuardsAndGC(
	t *testing.T,
	ctx context.Context,
	svc *ucinv.Service,
	pProdID, pGCID inventory.ProfileID,
	idProfID, idDefID inventory.IdentityID,
	refPriv secret.Ref,
) {
	t.Helper()
	// 1. 反向引用保护与清除 DefaultIdentity fail-closed。
	if _, err := svc.DeleteProfile(ctx, ucinv.DeleteProfileRequest{ID: pProdID}); !errors.Is(err, ucinv.ErrAssetStillReferenced) {
		t.Fatalf("DeleteProfile(被节点引用) 期望 ErrAssetStillReferenced，实际=%v", err)
	}
	if _, err := svc.DeleteIdentity(ctx, ucinv.DeleteIdentityRequest{ID: idProfID}); !errors.Is(err, ucinv.ErrAssetStillReferenced) {
		t.Fatalf("DeleteIdentity(被 Profile 引用) 期望 ErrAssetStillReferenced，实际=%v", err)
	}
	if _, err := svc.DeleteIdentity(ctx, ucinv.DeleteIdentityRequest{ID: idDefID}); !errors.Is(err, ucinv.ErrAssetStillReferenced) {
		t.Fatalf("DeleteIdentity(被 DefaultIdentity 引用) 期望 ErrAssetStillReferenced，实际=%v", err)
	}
	if _, err := svc.SetDefaultIdentity(ctx, ucinv.SetDefaultIdentityRequest{IdentityID: algebraic.None[inventory.IdentityID]()}); !errors.Is(err, inventory.ErrMissingAssetRef) {
		t.Fatalf("存在依赖节点时清除 DefaultIdentity 期望 ErrMissingAssetRef，实际=%v", err)
	}

	// 2. DeleteProfile(DeleteUnusedSecrets=true) 回收未引用 Profile 的提权凭据。
	delRes, err := svc.DeleteProfile(ctx, ucinv.DeleteProfileRequest{ID: pGCID, DeleteUnusedSecrets: true})
	if err != nil || len(delRes.DeletedSecrets()) != 1 || !delRes.DeletedSecrets()[0].Equal(refPriv) {
		t.Fatalf("DeleteProfile 未回收提权凭据: res=%+v err=%v", delRes, err)
	}
}

func assertProfileIndirectAffectedNodeGuards(
	t *testing.T,
	ctx context.Context,
	svcStrict *ucinv.Service,
	pProdID inventory.ProfileID,
	idProfID, idDefID, idAltID inventory.IdentityID,
) {
	t.Helper()
	// 3. 间接影响面护栏：UpdateIdentity(id-prof)/UpdateProfile(p-prod) 影响 prod-via-prof(Deny)；
	//    UpdateIdentity(id-def)/SetDefaultIdentity(id-alt) 影响 appr-via-def(NeedApproval)。
	if _, err := svcStrict.UpdateIdentity(ctx, ucinv.IdentityMutationRequest{
		Identity: mustIdentWithAuth(t, idProfID.String(), "newu", mustAgentAuth(t)),
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("UpdateIdentity 间接影响 Profile 归属 Deny 节点期望 ErrAuthorizationDenied，实际=%v", err)
	}
	pProdUpd := mustNewProfile(t, inventory.ProfileSpec{ID: pProdID, IdentityRef: algebraic.Some(idAltID)})
	if _, err := svcStrict.UpdateProfile(ctx, ucinv.ProfileMutationRequest{Profile: pProdUpd}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("UpdateProfile 影响 Deny 节点期望 ErrAuthorizationDenied，实际=%v", err)
	}
	if _, err := svcStrict.UpdateIdentity(ctx, ucinv.IdentityMutationRequest{
		Identity: mustIdentWithAuth(t, idDefID.String(), "newdef", mustAgentAuth(t)),
	}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("UpdateIdentity 间接影响 DefaultIdentity 归属 NeedApproval 节点期望 ErrScopeEscalated，实际=%v", err)
	}
	if _, err := svcStrict.SetDefaultIdentity(ctx, ucinv.SetDefaultIdentityRequest{
		IdentityID: algebraic.Some(idAltID),
	}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("SetDefaultIdentity 影响 NeedApproval 节点期望 ErrScopeEscalated，实际=%v", err)
	}
}

// TestADR021_AntiErasureCascadePruneBundleRememberDoctor 验证防静默擦除清单 #4/#5/#6、
// Profile.Proxy 级联重写、pruneOrphans 保底、Option[Identity] 资产包、--remember 与 Doctor 新增告警。
func TestADR021_AntiErasureCascadePruneBundleRememberDoctor(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	idDef := mustIdentWithAuth(t, "id-def", "defops", mustAgentAuth(t))
	idSolo := mustIdentWithAuth(t, "id-solo", "solo", mustAgentAuth(t))
	idUnused := mustIdentWithAuth(t, "id-unused", "unused", mustAgentAuth(t))
	refVault := mustTestRef(t, "rem-prof-vault")
	putTestSecret(t, h.vault, refVault, "rem-pw")
	vaultAuth, _ := inventory.NewAuthPassword(refVault)
	idVault := mustIdentWithAuth(t, "id-vault", "vops", vaultAuth)
	for _, id := range []inventory.Identity{idDef, idSolo, idUnused, idVault} {
		mustCreateIdentity(t, h.svc, id)
	}
	if _, err := h.svc.SetDefaultIdentity(ctx, ucinv.SetDefaultIdentityRequest{IdentityID: algebraic.Some(idDef.ID())}); err != nil {
		t.Fatalf("SetDefaultIdentity: %v", err)
	}

	hJump := mustHostWithAliases(t, "h-j", "10.60.0.1", 22)
	hApp := mustHostWithAliases(t, "h-a", "10.60.0.2", 22)
	mustCreateHost(t, h.svc, hJump)
	mustCreateHost(t, h.svc, hApp)

	ssNode, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "openssh", SourceKey: "/etc/ssh/config", ExternalID: "jump-old"})
	alJump, _ := inventory.ParseAlias("jump-al")
	nJump := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "jump-old"), HostRef: hJump.ID(), IdentityRef: algebraic.Some(idSolo.ID()),
		Aliases: []inventory.Alias{alJump}, SyncSource: algebraic.Some(ssNode), Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, h.svc, nJump)

	pJump := mustNewProfile(t, inventory.ProfileSpec{
		ID: mustParseProfileID(t, "p-jump"), IdentityRef: algebraic.Some(idVault.ID()), Proxy: mustProxyJump(t, "jump-old"),
	})
	pUnused := mustNewProfile(t, inventory.ProfileSpec{ID: mustParseProfileID(t, "p-unused")})
	pAdHocOnly := mustNewProfile(t, inventory.ProfileSpec{ID: mustParseProfileID(t, "p-adhoc-only")})
	for _, p := range []inventory.Profile{pJump, pUnused, pAdHocOnly} {
		mustCreateProfile(t, h.svc, p)
	}

	assertRenameCascadeAndAntiErasure(t, ctx, h, nJump, hApp, idSolo, pJump)
	assertBundlePruneRememberAndDoctor(t, ctx, h, hApp, idDef, idVault, pJump, pUnused, pAdHocOnly)
}

func assertRenameCascadeAndAntiErasure(
	t *testing.T,
	ctx context.Context,
	h *invTestHarness,
	nJump inventory.Node,
	hApp inventory.Host,
	idSolo inventory.Identity,
	pJump inventory.Profile,
) {
	t.Helper()
	// 1. RenameNode 级联重写 Profile.Proxy 且保留 Node.SyncSource 与 Graph.Profiles/DefaultIdentity。
	renRes, err := h.svc.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID: nJump.ID(), NewID: mustParseNodeID(t, "jump-new"), CascadeReferences: true,
	})
	if err != nil || len(renRes.RewrittenJumpProfiles()) != 1 || !renRes.RewrittenJumpProfiles()[0].Equal(pJump.ID()) {
		t.Fatalf("RenameNode 必须级联重写 Profile.Proxy 并回报 RewrittenJumpProfiles: res=%+v err=%v", renRes, err)
	}
	gotJump, _, _ := h.svc.GetNode(ctx, mustParseNodeID(t, "jump-new"), ucinv.QueryRequest{})
	if !gotJump.SyncSource().IsSome() {
		t.Fatal("防擦除清单 #6：RenameNode 不得擦除 Node.SyncSource")
	}
	gotProf, _, _ := h.svc.GetProfile(ctx, pJump.ID(), ucinv.QueryRequest{})
	if jc, ok := gotProf.Proxy().(*option.ProxyJumpChain); !ok || jc.Hops().Slice()[0].Host() != "jump-new" {
		t.Fatalf("Profile.Proxy 应级联改写为 jump-new，实际=%v", gotProf.Proxy())
	}

	// 2. PendingEnrollment Commit、EnrollTOTP、EnrollEncryptedPrivateKey(Replace) 均保留 Profiles / DefaultIdentity / Identity.SyncSource。
	ssIdent, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "openssh", SourceKey: "/etc/ssh/config", ExternalID: "id-sync"})
	uOps, _ := option.ParseUsername("ops")
	idSync, _ := inventory.NewIdentity(inventory.IdentitySpec{
		ID: mustParseIdentityID(t, "id-sync"), User: uOps, Auth: mustAgentAuth(t), SyncSource: algebraic.Some(ssIdent),
	})
	mustCreateIdentity(t, h.svc, idSync)
	nPend := mustNewNode(t, inventory.NodeSpec{ID: mustParseNodeID(t, "n-pend-keep"), HostRef: hApp.ID(), Origin: inventory.NewOriginManaged()})
	if _, err := h.svc.WithPendingEnrollment(ctx, ucinv.PendingEnrollmentRequest{Node: nPend}, func(c context.Context, lease *ucinv.PendingEnrollmentLease) error {
		if _, pErr := lease.Probe(c, func(context.Context) (inventory.KeyFingerprint, error) { return mustTestFP(t, 5), nil }); pErr != nil {
			return pErr
		}
		_, cErr := lease.Commit(c)
		return cErr
	}); err != nil {
		t.Fatalf("WithPendingEnrollment(Commit): %v", err)
	}
	if _, err := h.svc.EnrollTOTPFromBytes(ctx, ucinv.EnrollTOTPRequest{
		IdentityID: idSync.ID(), TargetStore: testStoreName,
		OTPAuthSpec: secret.OTPAuthSpec{Issuer: "XOps", Account: "ops@sync"},
		RuleMeta:    inventory.ChallengeRuleMeta{Name: "totp-1", PromptPattern: "OTP:"},
	}, []byte("JBSWY3DPEHPK3PXP")); err != nil {
		t.Fatalf("EnrollTOTPFromBytes: %v", err)
	}
	kp, _ := inventory.ParseKeyPathSpec("~/.ssh/keep_sync_key")
	h.signer.Register(kp.String(), "pass123", mustTestFP(t, 7))
	h.ui.SetReplies("", []byte("pass123"))
	if _, err := h.svc.EnrollEncryptedPrivateKeyIdentity(ctx, ucinv.EnrollEncryptedPrivateKeyRequest{
		IdentityID: idSync.ID(), User: uOps, KeyPath: kp, NewRef: mustTestRef(t, "sync-key-pp"), ReplaceExisting: true,
	}); err != nil {
		t.Fatalf("EnrollEncryptedPrivateKeyIdentity(Replace): %v", err)
	}
	snap, _ := h.store.Load(ctx)
	if len(snap.Graph().Profiles()) != 3 || !snap.Graph().DefaultIdentity().IsSome() {
		t.Fatalf("防擦除清单 #4/#5：Profiles(%d)/DefaultIdentity(%v) 被擦除", len(snap.Graph().Profiles()), snap.Graph().DefaultIdentity())
	}
	gotIDSync, _, _ := h.svc.GetIdentity(ctx, idSync.ID(), ucinv.QueryRequest{})
	if !gotIDSync.SyncSource().IsSome() {
		t.Fatal("防擦除清单 #5：EnrollEncryptedPrivateKey/EnrollTOTP 不得擦除 Identity.SyncSource")
	}
	_ = idSolo
}

func assertBundlePruneRememberAndDoctor(
	t *testing.T,
	ctx context.Context,
	h *invTestHarness,
	hApp inventory.Host,
	idDef, idVault inventory.Identity,
	pJump, pUnused, pAdHocOnly inventory.Profile,
) {
	t.Helper()
	// 1. UpsertManagedNodeBundle(Identity: None, PruneOrphanedEntities: true)：
	//    节点原绑定 idVault，现切到仅继承 DefaultIdentity；idVault 仍被 pJump 引用，绝不可被 pruneOrphans 误删！
	nVaultPrev := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "n-bundle-opt"), HostRef: hApp.ID(), IdentityRef: algebraic.Some(idVault.ID()), Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, h.svc, nVaultPrev)
	nInherited := mustNewNode(t, inventory.NodeSpec{
		ID: nVaultPrev.ID(), HostRef: hApp.ID(), Origin: inventory.NewOriginManaged(),
	})
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hApp, Identity: algebraic.None[inventory.Identity](), Node: nInherited, PruneOrphanedEntities: true,
	}); err != nil {
		t.Fatalf("UpsertManagedNodeBundle(Identity=None): %v", err)
	}
	if _, _, err := h.svc.GetIdentity(ctx, idVault.ID(), ucinv.QueryRequest{}); err != nil {
		t.Fatalf("pruneOrphans 误删了仍被 Profile 引用的 idVault: %v", err)
	}

	// 2. RememberTarget 支持 Profiles=[pJump] + IdentityRef=None（含 Vault 认证的 Profile 无需裸密码也能建档并返回有效 Identity）。
	epRem, _ := netaddr.ParseEndpoint("10.60.0.99:22")
	adHocOrig, _ := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	remRes, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHocOrig,
		NodeID: algebraic.Some(mustParseNodeID(t, "rem-via-prof")), Endpoint: epRem, Profiles: []inventory.ProfileID{pJump.ID()},
	})
	if err != nil || !remRes.IsValid() || remRes.Node().IdentityRef().IsSome() || !remRes.Identity().ID().Equal(idVault.ID()) {
		t.Fatalf("RememberTarget(Profiles) 失配: res=%+v err=%v", remRes, err)
	}

	// 3. Doctor：报告 ProfileCount=3、unused_profile(仅 p-unused，不误报 p-adhoc-only)、adhoc_rule_missing_profile(Error, Healthy=false)、
	//    unused_identity(仅 id-unused，不误报被 DefaultIdentity 引用的 idDef 或被 Profile 引用的 idVault)。
	rules := mustNewAdHocRuleSet(t,
		inventory.AdHocRuleSpec{Name: "r-ok", Domains: []string{"ok.internal"}, Profile: pAdHocOnly.ID()},
		inventory.AdHocRuleSpec{Name: "r-broken", Domains: []string{"bad.internal"}, Profile: mustParseProfileID(t, "p-deleted")},
	)
	docSvc, _ := ucinv.NewService(ucinv.ServiceConfig{
		Store: h.store, Gate: h.gate, Vault: h.vault, VaultControl: h.vault,
		Clock: h.clock, Entropy: h.rng.Fork(), KnownStores: []string{testStoreName}, AdHocRules: rules,
	})
	rep, err := docSvc.Doctor(ctx, ucinv.DoctorRequest{})
	if err != nil || rep.Healthy || rep.ProfileCount != 3 {
		t.Fatalf("Doctor 摘要失配: healthy=%v profiles=%d err=%v findings=%+v", rep.Healthy, rep.ProfileCount, err, rep.Findings)
	}
	assertDoctorFindingSubject(t, rep.Findings, ucinv.DoctorSeverityError, "adhoc_rule_missing_profile", "r-broken", true)
	assertDoctorFindingSubject(t, rep.Findings, ucinv.DoctorSeverityInfo, "unused_profile", pUnused.ID().String(), true)
	assertDoctorFindingSubject(t, rep.Findings, ucinv.DoctorSeverityInfo, "unused_profile", pAdHocOnly.ID().String(), false)
	assertDoctorFindingSubject(t, rep.Findings, ucinv.DoctorSeverityInfo, "unused_identity", "id-unused", true)
	assertDoctorFindingSubject(t, rep.Findings, ucinv.DoctorSeverityInfo, "unused_identity", idDef.ID().String(), false)
	assertDoctorFindingSubject(t, rep.Findings, ucinv.DoctorSeverityInfo, "unused_identity", idVault.ID().String(), false)
}

func assertDoctorFindingSubject(t *testing.T, findings []ucinv.DoctorFinding, sev ucinv.DoctorSeverity, code, subject string, want bool) {
	t.Helper()
	found := false
	for _, f := range findings {
		if f.Severity == sev && f.Code == code && f.Subject == subject {
			found = true
			break
		}
	}
	if found != want {
		t.Fatalf("DoctorFinding(%s/%s/%s) found=%v, want=%v; all=%+v", sev, code, subject, found, want, findings)
	}
}

func isErrWithKey(err, wantSentinel error, wantKey domi18n.MessageID) bool {
	id, ok := domi18n.ErrorID(err)
	return errors.Is(err, wantSentinel) && ok && id == wantKey
}

func mustParseIdentityID(t *testing.T, raw string) inventory.IdentityID {
	t.Helper()
	id, err := inventory.ParseIdentityID(raw)
	if err != nil {
		t.Fatalf("ParseIdentityID(%q): %v", raw, err)
	}
	return id
}

// TestADR021_R_B10_RememberNoDefaultIdentityFallback 验证 R-B10 记忆入库身份保真契约：
//  1. 即使存在 Graph.DefaultIdentity，当 req.Profiles 均未声明 IdentityRef 且未提供显式 User/Auth 时，
//     RememberTarget 必须严格失败关闭返回 inventory.ErrMissingAssetRef（KeyInventoryNodeNoEffectiveIdentity），绝不隐式回落 DefaultIdentity；
//  2. 传入 Profiles + 显式 User 但 Auth==nil 时必须拒绝（KeyUCInvRememberAuthForbidden），绝不静默丢弃 User；
//  3. 传入无 IdentityRef 的 Profile 同时显式提供 User + 安全 Auth 时，准确落盘 Node.Profiles=[pNoIdent] + Node.IdentityRef=Some(新身份)，绝不误绑 DefaultIdentity；
//  4. Profiles 多模板中后续模板声明 IdentityRef 时可跳过无身份模板正常继承，且显式 ExistingIdentityRef 仍可显式复用默认身份。
func TestADR021_R_B10_RememberNoDefaultIdentityFallback(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	idDef := mustIdentWithAuth(t, "id-def-forbid", "ops-default", mustAgentAuth(t))
	idProf := mustIdentWithAuth(t, "id-prof-bound", "deploy-prof", mustAgentAuth(t))
	mustCreateIdentity(t, h.svc, idDef)
	mustCreateIdentity(t, h.svc, idProf)
	if _, err := h.svc.SetDefaultIdentity(ctx, ucinv.SetDefaultIdentityRequest{IdentityID: algebraic.Some(idDef.ID())}); err != nil {
		t.Fatalf("SetDefaultIdentity: %v", err)
	}

	pNoIdent := mustNewProfile(t, inventory.ProfileSpec{
		ID:      mustParseProfileID(t, "p-no-ident"),
		Options: option.UnsetOptionLayer().WithServerAliveCountMax(4),
	})
	pWithIdent := mustNewProfile(t, inventory.ProfileSpec{
		ID:          mustParseProfileID(t, "p-with-ident"),
		IdentityRef: algebraic.Some(idProf.ID()),
	})
	mustCreateProfile(t, h.svc, pNoIdent)
	mustCreateProfile(t, h.svc, pWithIdent)

	adHocOrig, _ := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	ep1, _ := netaddr.ParseEndpoint("10.61.0.1:22")
	uAlice, _ := option.ParseUsername("alice")

	// 1. 无 IdentityRef 的 Profile + 存在 DefaultIdentity -> 严禁回落 DefaultIdentity，失败关闭返回 ErrMissingAssetRef。
	if _, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHocOrig,
		Endpoint: ep1, Profiles: []inventory.ProfileID{pNoIdent.ID()},
	}); !isErrWithKey(err, inventory.ErrMissingAssetRef, domi18n.KeyInventoryNodeNoEffectiveIdentity) {
		t.Fatalf("无 IdentityRef 模板不得隐式回落 DefaultIdentity，期望 KeyInventoryNodeNoEffectiveIdentity，实际=%v", err)
	}

	// 2. 传 Profiles + 显式 User 但 Auth==nil -> 必须拒绝，严禁静默丢弃 User。
	if _, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHocOrig,
		Endpoint: ep1, Profiles: []inventory.ProfileID{pWithIdent.ID()}, User: uAlice,
	}); !isErrWithKey(err, ucinv.ErrInvalidRequest, domi18n.KeyUCInvRememberAuthForbidden) {
		t.Fatalf("Profiles + User + Auth==nil 期望 KeyUCInvRememberAuthForbidden，实际=%v", err)
	}

	// 3. 无 IdentityRef 模板 + 显式 User(alice) + AuthAgent -> 精确绑定 Profiles=[pNoIdent] 与新建 alice 身份。
	resExplicit, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHocOrig,
		NodeID: algebraic.Some(mustParseNodeID(t, "rem-alice-prof")), Endpoint: ep1,
		Profiles: []inventory.ProfileID{pNoIdent.ID()}, User: uAlice, Auth: mustAgentAuth(t),
	})
	if err != nil || !resExplicit.IsValid() || resExplicit.Identity().User().String() != "alice" ||
		resExplicit.Identity().ID().Equal(idDef.ID()) || !resExplicit.Node().IdentityRef().IsSome() ||
		len(resExplicit.Node().Profiles()) != 1 || !resExplicit.Node().Profiles()[0].Equal(pNoIdent.ID()) {
		t.Fatalf("无 IdentityRef 模板带显式 User/Auth 记忆入库失配: res=%+v err=%v", resExplicit, err)
	}

	// 4. 多模板 [pNoIdent, pWithIdent] 跳过无身份模板继承 pWithIdent；显式 ExistingIdentityRef 仍允许复用 idDef。
	ep2, _ := netaddr.ParseEndpoint("10.61.0.2:22")
	resSecond, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHocOrig,
		NodeID: algebraic.Some(mustParseNodeID(t, "rem-second-prof")), Endpoint: ep2,
		Profiles: []inventory.ProfileID{pNoIdent.ID(), pWithIdent.ID()},
	})
	if err != nil || !resSecond.IsValid() || resSecond.Node().IdentityRef().IsSome() || !resSecond.Identity().ID().Equal(idProf.ID()) {
		t.Fatalf("多模板继承后续含 IdentityRef 模板失配: res=%+v err=%v", resSecond, err)
	}
	ep3, _ := netaddr.ParseEndpoint("10.61.0.3:22")
	resRef, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHocOrig,
		NodeID: algebraic.Some(mustParseNodeID(t, "rem-explicit-ref")), Endpoint: ep3,
		Profiles: []inventory.ProfileID{pNoIdent.ID()}, ExistingIdentityRef: algebraic.Some(idDef.ID()),
	})
	if err != nil || !resRef.IsValid() || !resRef.Identity().ID().Equal(idDef.ID()) || !resRef.Node().IdentityRef().IsSome() {
		t.Fatalf("显式 ExistingIdentityRef 复用失配: res=%+v err=%v", resRef, err)
	}
}
