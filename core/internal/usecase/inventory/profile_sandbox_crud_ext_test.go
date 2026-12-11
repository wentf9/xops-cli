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

func TestInventory_ForMCPSandboxIsolationAndSharedPendingState(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	fileImp := sim.NewSimFileFormatImporter("openssh")
	rootPath, _ := pathalg.ParseLocalSourcePath("/home/ops/.ssh/config")
	_ = fileImp.PutFile(rootPath, []byte("box1,10.0.1.1,22,ops\n"))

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
	t.Run("adhoc_rules_locked_off_in_mcp_sandbox", func(t *testing.T) {
		rtHost := mustResolveOK(t, hostSvc, ucinv.ResolveTargetRequest{Target: "10.77.0.5", AllowAdHocRules: true})
		if !rtHost.MatchedAdHocProfile().IsSome() {
			t.Fatal("hostSvc 应正常命中 AdHocRule")
		}
		rtMCP := mustResolveOK(t, mcpSvc, ucinv.ResolveTargetRequest{Target: "10.77.0.5", AllowAdHocRules: true})
		if rtMCP.MatchedAdHocProfile().IsSome() {
			t.Fatal("ForMCPSandbox 绝不可命中 AdHocRule")
		}
	})

	t.Run("file_import_follow_includes_and_prune_forbidden", func(t *testing.T) {
		if _, err := mcpSvc.PlanImport(ctx, ucinv.ImportSourceRequest{
			Format:   "openssh",
			FilePath: algebraic.Some(rootPath),
		}); !isErrWithKey(err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvImportFileForbidden) {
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
	})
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
	t.Run("shared_pending_state_and_enrollment_conflict_guard", func(t *testing.T) {
		assertMCPSandboxSharedPending(t, ctx, hostSvc, mcpSvc, idRule)
	})
	t.Run("adhoc_rule_profile_and_bound_identity_protected", func(t *testing.T) {
		assertMCPSandboxAdHocProfileGuards(t, ctx, mcpSvc, pRule, pGhostID, idRule)
	})
}

func assertMCPSandboxSharedPending(t *testing.T, ctx context.Context, hostSvc, mcpSvc *ucinv.Service, idRule inventory.Identity) {
	t.Helper()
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
}

func assertMCPSandboxAdHocProfileGuards(t *testing.T, ctx context.Context, mcpSvc *ucinv.Service, pRule inventory.Profile, pGhostID inventory.ProfileID, idRule inventory.Identity) {
	t.Helper()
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

func TestInventory_ProfileCRUDSetDefaultIdentityAndAffectedGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	ruleDeny, _ := security.NewNodeOverrideRuleWithFloor("prod-*", security.RiskSafe, security.DecisionKindDeny)
	ruleAppr, _ := security.NewNodeOverrideRuleWithFloor("appr-*", security.RiskSafe, security.DecisionKindNeedApproval)
	ov, _ := security.NewNodeOverrides(ruleDeny, ruleAppr)
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous, NodeOverrides: algebraic.Some(ov),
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
	t.Run("reverse_reference_guards_and_clear_default_identity_fail_closed", func(t *testing.T) {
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
	})

	t.Run("delete_profile_gc_unused_privilege_secret", func(t *testing.T) {
		delRes, err := svc.DeleteProfile(ctx, ucinv.DeleteProfileRequest{ID: pGCID, DeleteUnusedSecrets: true})
		if err != nil || len(delRes.DeletedSecrets()) != 1 || !delRes.DeletedSecrets()[0].Equal(refPriv) {
			t.Fatalf("DeleteProfile 未回收提权凭据: res=%+v err=%v", delRes, err)
		}
	})
}

func assertProfileIndirectAffectedNodeGuards(
	t *testing.T,
	ctx context.Context,
	svcStrict *ucinv.Service,
	pProdID inventory.ProfileID,
	idProfID, idDefID, idAltID inventory.IdentityID,
) {
	t.Helper()
	t.Run("indirect_affected_node_guards", func(t *testing.T) {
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
	})
}

func TestInventory_AntiErasureCascadePruneBundleRememberDoctor(t *testing.T) {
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
	t.Run("rename_node_cascades_profile_proxy_and_preserves_sync_source", func(t *testing.T) {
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
	})

	t.Run("enroll_flows_preserve_profiles_default_identity_and_sync_source", func(t *testing.T) {
		assertEnrollFlowsPreserveGraphMetadata(t, ctx, h, hApp)
	})
	_ = idSolo
}

func assertEnrollFlowsPreserveGraphMetadata(t *testing.T, ctx context.Context, h *invTestHarness, hApp inventory.Host) {
	t.Helper()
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
	t.Run("bundle_prune_keeps_profile_referenced_identity", func(t *testing.T) {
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
	})

	t.Run("remember_target_inherits_profile_vault_identity", func(t *testing.T) {
		epRem, _ := netaddr.ParseEndpoint("10.60.0.99:22")
		adHocOrig, _ := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
		remRes, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
			ExplicitCLI: true, HostKeyVerified: true, Origin: adHocOrig,
			NodeID: algebraic.Some(mustParseNodeID(t, "rem-via-prof")), Endpoint: epRem, Profiles: []inventory.ProfileID{pJump.ID()},
		})
		if err != nil || !remRes.IsValid() || remRes.Node().IdentityRef().IsSome() || !remRes.Identity().ID().Equal(idVault.ID()) {
			t.Fatalf("RememberTarget(Profiles) 失配: res=%+v err=%v", remRes, err)
		}
	})

	t.Run("doctor_reports_unused_and_missing_profile_findings", func(t *testing.T) {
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
	})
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

func TestInventory_RememberNoDefaultIdentityFallback(t *testing.T) {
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

	t.Run("profile_without_identity_never_falls_back_to_default_identity", func(t *testing.T) {
		if _, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
			ExplicitCLI: true, HostKeyVerified: true, Origin: adHocOrig,
			Endpoint: ep1, Profiles: []inventory.ProfileID{pNoIdent.ID()},
		}); !isErrWithKey(err, inventory.ErrMissingAssetRef, domi18n.KeyInventoryNodeNoEffectiveIdentity) {
			t.Fatalf("无 IdentityRef 模板不得隐式回落 DefaultIdentity，期望 KeyInventoryNodeNoEffectiveIdentity，实际=%v", err)
		}
	})

	t.Run("profiles_with_explicit_user_and_nil_auth_rejected", func(t *testing.T) {
		if _, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
			ExplicitCLI: true, HostKeyVerified: true, Origin: adHocOrig,
			Endpoint: ep1, Profiles: []inventory.ProfileID{pWithIdent.ID()}, User: uAlice,
		}); !isErrWithKey(err, ucinv.ErrInvalidRequest, domi18n.KeyUCInvRememberAuthForbidden) {
			t.Fatalf("Profiles + User + Auth==nil 期望 KeyUCInvRememberAuthForbidden，实际=%v", err)
		}
	})

	t.Run("profile_without_identity_with_explicit_user_and_auth_binds_new_identity", func(t *testing.T) {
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
	})

	t.Run("multi_profile_fallback_and_explicit_existing_identity_ref", func(t *testing.T) {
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
	})
}
