package inventory_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invmutate"
	"github.com/wentf9/xops-cli/core/ports"
)

func buildBaselineGuardPolicy(t *testing.T, baseThreshold security.RiskLevel) gate.GuardrailPolicy {
	t.Helper()
	rDev, _ := security.NewNodeOverrideRule("dev-*", security.RiskDangerous)
	rAppr, _ := security.NewNodeOverrideRuleWithFloor("prod-appr*", security.RiskSafe, security.DecisionKindNeedApproval)
	rDeny, _ := security.NewNodeOverrideRuleWithFloor("prod-deny*", security.RiskSafe, security.DecisionKindDeny)
	rDynDeny, _ := security.NewNodeOverrideRuleWithFloor("10.99.*", security.RiskSafe, security.DecisionKindDeny)
	rRootDeny, _ := security.NewNodeOverrideRuleWithFloor("root-*", security.RiskSafe, security.DecisionKindDeny)
	ov, err := security.NewNodeOverrides(rDev, rAppr, rDeny, rDynDeny, rRootDeny)
	if err != nil {
		t.Fatalf("NewNodeOverrides: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: baseThreshold,
		NodeOverrides:     algebraic.Some(ov),
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	return pol
}

func newInvApprover(decision ports.ApprovalDecisionKind) *sim.SimApprovalPort {
	ap := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	ap.SetDecision(decision)
	ap.SetComment("approved")
	return ap
}

func requireInvApprovalUnavailable(t *testing.T, label string, err error) {
	t.Helper()
	if !errors.Is(err, gate.ErrApprovalRequired) || !errors.Is(err, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("%s: 期望 ErrApprovalRequired+ErrApprovalChannelUnavailable，实际=%v", label, err)
	}
}

func TestP0_3_UpsertManagedNodeBundle_RelaxedNodeCannotBypassSiblingGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	pol := buildBaselineGuardPolicy(t, security.RiskModerate)
	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, pol)
	agentAuth := mustAgentAuth(t)

	hShared := mustHostWithAliases(t, "h-shared", "10.60.0.1", 22)
	idShared := mustIdentWithAuth(t, "id-shared", "ops", agentAuth)
	hDenyShared := mustHostWithAliases(t, "h-deny-shared", "10.60.0.2", 22)
	mustCreateHost(t, hSeed.svc, hShared)
	mustCreateHost(t, hSeed.svc, hDenyShared)
	mustCreateIdentity(t, hSeed.svc, idShared)

	devWeb := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "dev-web"), HostRef: hShared.ID(), IdentityRef: algebraic.Some(idShared.ID()), Origin: inventory.NewOriginManaged(),
	})
	otherApp := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "other-app"), HostRef: hShared.ID(), IdentityRef: algebraic.Some(idShared.ID()), Origin: inventory.NewOriginManaged(),
	})
	devPair := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "dev-pair"), HostRef: hDenyShared.ID(), IdentityRef: algebraic.Some(idShared.ID()), Origin: inventory.NewOriginManaged(),
	})
	prodDeny := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-deny-1"), HostRef: hDenyShared.ID(), IdentityRef: algebraic.Some(idShared.ID()), Origin: inventory.NewOriginManaged(),
	})
	for _, n := range []inventory.Node{devWeb, otherApp, devPair, prodDeny} {
		mustCreateNode(t, hSeed.svc, n)
	}

	tagV2, _ := inventory.ParseTag("v2")
	devWebV2 := mustNewNode(t, inventory.NodeSpec{
		ID: devWeb.ID(), HostRef: hShared.ID(), IdentityRef: algebraic.Some(idShared.ID()),
		Tags: []inventory.Tag{tagV2}, Origin: inventory.NewOriginManaged(),
	})

	t.Run("relaxed_node_self_update_keeps_no_approval_fast_path", func(t *testing.T) {
		if _, err := svcStrict.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
			Host: hShared, Identity: algebraic.Some(idShared), Node: devWebV2,
		}); err != nil {
			t.Fatalf("仅更新放宽节点 dev-web 自身应保留放宽免审批通过，实际=%v", err)
		}
	})

	t.Run("tampering_shared_host_via_relaxed_node_escalates", func(t *testing.T) {
		hSharedTampered := mustHostWithAliases(t, "h-shared", "10.60.0.99", 22)
		if _, err := svcStrict.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
			Host: hSharedTampered, Identity: algebraic.Some(idShared), Node: devWebV2,
		}); !errors.Is(err, gate.ErrScopeEscalated) {
			t.Fatalf("P0-3: dev-web 篡改共享 Host 影响普通兄弟 other-app 期望 ErrScopeEscalated，实际=%v", err)
		}
	})

	t.Run("tampering_shared_identity_via_relaxed_node_escalates", func(t *testing.T) {
		idSharedTampered := mustIdentWithAuth(t, "id-shared", "admin", agentAuth)
		if _, err := svcStrict.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
			Host: hShared, Identity: algebraic.Some(idSharedTampered), Node: devWebV2,
		}); !errors.Is(err, gate.ErrScopeEscalated) {
			t.Fatalf("P0-3: dev-web 篡改共享 Identity 影响普通兄弟 other-app 期望 ErrScopeEscalated，实际=%v", err)
		}
	})

	t.Run("direct_operator_tampering_denied_sibling_host_blocked", func(t *testing.T) {
		svcDirect := mustNewServiceWithGate(t, hSeed, gate.PolicyProfileDirectOperator, pol)
		hDenyTampered := mustHostWithAliases(t, "h-deny-shared", "10.60.0.88", 22)
		if _, err := svcDirect.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
			Host: hDenyTampered, Identity: algebraic.Some(idShared), Node: devPair,
		}); !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, gate.ErrScopeEscalated) {
			t.Fatalf("DirectOperator 下篡改 prod-deny-1 共享 Host 期望 ErrAuthorizationDenied+ErrScopeEscalated，实际=%v", err)
		}
	})
}

func TestP1_5_ExplicitRename_BindsBothOldAndNewIDs(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	polDang := buildBaselineGuardPolicy(t, security.RiskDangerous)
	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, polDang)
	svcDirect := mustNewServiceWithGate(t, hSeed, gate.PolicyProfileDirectOperator, polDang)

	h1 := mustHostWithAliases(t, "h-ren", "10.61.0.1", 22)
	id1 := mustIdentWithAuth(t, "id-ren", "ops", mustAgentAuth(t))
	mustCreateHost(t, hSeed.svc, h1)
	mustCreateIdentity(t, hSeed.svc, id1)
	dev1 := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "dev-1"), HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: inventory.NewOriginManaged(),
	})
	devBundle := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "dev-bundle"), HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, hSeed.svc, dev1)
	mustCreateNode(t, hSeed.svc, devBundle)

	t.Run("rename_to_denied_node_rejected_in_both_profiles", func(t *testing.T) {
		for name, svc := range map[string]*ucinv.Service{"direct": svcDirect, "strict": svcStrict} {
			if _, err := svc.RenameNode(ctx, ucinv.RenameNodeRequest{
				OldID: dev1.ID(), NewID: mustParseNodeID(t, "prod-deny-x"),
			}); !errors.Is(err, gate.ErrAuthorizationDenied) {
				t.Fatalf("%s RenameNode(->prod-deny-x) 期望 ErrAuthorizationDenied，实际=%v", name, err)
			}
		}
	})

	t.Run("rename_to_approval_node_binds_both_ids", func(t *testing.T) {
		_, chErr := svcStrict.RenameNode(ctx, ucinv.RenameNodeRequest{
			OldID: dev1.ID(), NewID: mustParseNodeID(t, "prod-appr-1"),
		})
		requireInvApprovalUnavailable(t, "RenameNode(dev-1->prod-appr-1)", chErr)
		apprRen := newInvApprover(ports.ApprovalDecisionApproved)
		if _, err := svcStrict.RenameNode(ctx, ucinv.RenameNodeRequest{
			OldID: dev1.ID(), NewID: mustParseNodeID(t, "prod-appr-1"), Approver: apprRen,
		}); err != nil {
			t.Fatalf("获批后 RenameNode(dev-1->prod-appr-1) 应成功，实际=%v", err)
		}
		if !slices.Equal(apprRen.LastRequest().Envelope().Binding().NodeIDs(), []string{"dev-1", "prod-appr-1"}) {
			t.Fatalf("RenameNode 绑定 NodeIDs 期望 [dev-1 prod-appr-1]，实际=%v", apprRen.LastRequest().Envelope().Binding().NodeIDs())
		}
	})

	t.Run("bundle_rename_from_binds_both_ids", func(t *testing.T) {
		nextBundleNode := mustNewNode(t, inventory.NodeSpec{
			ID: mustParseNodeID(t, "prod-appr-2"), HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: inventory.NewOriginManaged(),
		})
		_, bChErr := svcStrict.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
			Host: h1, Identity: algebraic.Some(id1), Node: nextBundleNode, RenameFrom: algebraic.Some(devBundle.ID()),
		})
		requireInvApprovalUnavailable(t, "Bundle(RenameFrom=dev-bundle->prod-appr-2)", bChErr)
		apprB := newInvApprover(ports.ApprovalDecisionApproved)
		if _, err := svcStrict.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
			Host: h1, Identity: algebraic.Some(id1), Node: nextBundleNode, RenameFrom: algebraic.Some(devBundle.ID()), Approver: apprB,
		}); err != nil {
			t.Fatalf("获批后 Bundle(RenameFrom) 应成功，实际=%v", err)
		}
		if !slices.Equal(apprB.LastRequest().Envelope().Binding().NodeIDs(), []string{"dev-bundle", "prod-appr-2"}) {
			t.Fatalf("Bundle RenameFrom 绑定 NodeIDs 期望 [dev-bundle prod-appr-2]，实际=%v", apprB.LastRequest().Envelope().Binding().NodeIDs())
		}
	})

	t.Run("relaxed_node_rename_under_moderate_threshold_requires_batch_approval", func(t *testing.T) {
		polMod := buildBaselineGuardPolicy(t, security.RiskModerate)
		svcMod := mustNewServiceWithGate(t, hSeed, gate.PolicyProfileStrictAgent, polMod)
		devA := mustNewNode(t, inventory.NodeSpec{
			ID: mustParseNodeID(t, "dev-a"), HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: inventory.NewOriginManaged(),
		})
		mustCreateNode(t, hSeed.svc, devA)
		_, modChErr := svcMod.RenameNode(ctx, ucinv.RenameNodeRequest{OldID: devA.ID(), NewID: mustParseNodeID(t, "dev-b")})
		requireInvApprovalUnavailable(t, "RenameNode(dev-a->dev-b under RiskModerate)", modChErr)
	})
}

func TestP1_5_DynamicRename_SyncDerivedIDsGuarded(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	polMod := buildBaselineGuardPolicy(t, security.RiskModerate)
	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, polMod)
	svcDirect := mustNewServiceWithGate(t, hSeed, gate.PolicyProfileDirectOperator, polMod)
	agentAuth := mustAgentAuth(t)

	t.Run("bundle_sync_derived_id_escalates_relaxed_node", func(t *testing.T) {
		hDev := mustHostWithAliases(t, "h-dev-sync", "10.62.0.1", 22)
		idDev := mustIdentWithAuth(t, "id-dev-sync", "dev", agentAuth)
		mustCreateHost(t, hSeed.svc, hDev)
		mustCreateIdentity(t, hSeed.svc, idDev)
		nDevSync := mustNewNode(t, inventory.NodeSpec{
			ID: mustParseNodeID(t, "dev-10.62.0.1-22"), HostRef: hDev.ID(), IdentityRef: algebraic.Some(idDev.ID()), Origin: inventory.NewOriginManaged(),
		})
		mustCreateNode(t, hSeed.svc, nDevSync)
		hDevNext := mustHostWithAliases(t, "h-dev-sync", "10.62.0.2", 22)
		if _, err := svcStrict.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
			Host: hDevNext, Identity: algebraic.Some(idDev), Node: nDevSync, SyncDerivedID: true,
		}); !errors.Is(err, gate.ErrScopeEscalated) {
			t.Fatalf("Bundle(SyncDerivedID) 放宽节点动态改名期望 ErrScopeEscalated，实际=%v", err)
		}
	})

	t.Run("update_host_sync_derived_id_into_deny_rule_blocked", func(t *testing.T) {
		hIP := mustHostWithAliases(t, "h-ip-sync", "10.62.0.10", 22)
		idOps := mustIdentWithAuth(t, "id-ops-sync", "ops", agentAuth)
		mustCreateHost(t, hSeed.svc, hIP)
		mustCreateIdentity(t, hSeed.svc, idOps)
		mustCreateNode(t, hSeed.svc, mustNewNode(t, inventory.NodeSpec{
			ID: mustParseNodeID(t, "10.62.0.10-22"), HostRef: hIP.ID(), IdentityRef: algebraic.Some(idOps.ID()), Origin: inventory.NewOriginManaged(),
		}))
		if _, err := svcDirect.UpdateHost(ctx, ucinv.HostMutationRequest{
			Host: mustHostWithAliases(t, "h-ip-sync", "10.99.0.10", 22), SyncDerivedNodeIDs: true,
		}); !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, gate.ErrScopeEscalated) {
			t.Fatalf("DirectOperator UpdateHost 派生 newDenied(10.99.*) 期望 ErrAuthorizationDenied+ErrScopeEscalated，实际=%v", err)
		}
	})

	t.Run("update_identity_sync_derived_id_into_deny_rule_blocked", func(t *testing.T) {
		hUser := mustHostWithAliases(t, "h-user-sync", "10.62.0.20", 22)
		idUser := mustIdentWithAuth(t, "id-user-sync", "ops", agentAuth)
		mustCreateHost(t, hSeed.svc, hUser)
		mustCreateIdentity(t, hSeed.svc, idUser)
		mustCreateNode(t, hSeed.svc, mustNewNode(t, inventory.NodeSpec{
			ID: mustParseNodeID(t, "ops-10.62.0.20-22"), HostRef: hUser.ID(), IdentityRef: algebraic.Some(idUser.ID()), Origin: inventory.NewOriginManaged(),
		}))
		if _, err := svcDirect.UpdateIdentity(ctx, ucinv.IdentityMutationRequest{
			Identity: mustIdentWithAuth(t, "id-user-sync", "root", agentAuth), SyncDerivedNodeIDs: true,
		}); !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, gate.ErrScopeEscalated) {
			t.Fatalf("DirectOperator UpdateIdentity 派生 newDenied(root-*) 期望 ErrAuthorizationDenied+ErrScopeEscalated，实际=%v", err)
		}
	})
}

func TestP1_6_ApplyImport_AddOnlySyncAndSingleRelaxedNode(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	polDang := buildBaselineGuardPolicy(t, security.RiskDangerous)
	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, polDang)
	svcDirect := mustNewServiceWithGate(t, hSeed, gate.PolicyProfileDirectOperator, polDang)

	t.Run("add_only_denied_node_rejected_in_both_profiles", func(t *testing.T) {
		denyBundle := mustBuildImportBundle(t, "csv", algebraic.None[inventory.SyncScope](), "prod-deny-add")
		for name, svc := range map[string]*ucinv.Service{"direct": svcDirect, "strict": svcStrict} {
			if _, err := svc.ApplyImport(ctx, ucinv.ApplyImportRequest{
				Source: ucinv.ImportSourceRequest{Bundle: algebraic.Some(denyBundle), SyncMode: inventory.ImportSyncAddOnly},
			}); !errors.Is(err, gate.ErrAuthorizationDenied) {
				t.Fatalf("%s AddOnly 新增 prod-deny-add 期望 ErrAuthorizationDenied，实际=%v", name, err)
			}
		}
	})

	t.Run("add_only_approval_node_requires_and_accepts_approval", func(t *testing.T) {
		apprBundle := mustBuildImportBundle(t, "csv", algebraic.None[inventory.SyncScope](), "prod-appr-add")
		_, chErr := svcStrict.ApplyImport(ctx, ucinv.ApplyImportRequest{
			Source: ucinv.ImportSourceRequest{Bundle: algebraic.Some(apprBundle), SyncMode: inventory.ImportSyncAddOnly},
		})
		requireInvApprovalUnavailable(t, "AddOnly(prod-appr-add)", chErr)
		res, err := svcStrict.ApplyImport(ctx, ucinv.ApplyImportRequest{
			Source: ucinv.ImportSourceRequest{
				Bundle: algebraic.Some(apprBundle), SyncMode: inventory.ImportSyncAddOnly, Approver: newInvApprover(ports.ApprovalDecisionApproved),
			},
		})
		if err != nil || !res.Applied() {
			t.Fatalf("获批后 AddOnly(prod-appr-add) 应成功，实际 res=%+v err=%v", res, err)
		}
	})

	t.Run("add_only_single_relaxed_node_keeps_multi_node_batch_threshold", func(t *testing.T) {
		polMod := buildBaselineGuardPolicy(t, security.RiskModerate)
		svcMod := mustNewServiceWithGate(t, hSeed, gate.PolicyProfileStrictAgent, polMod)
		singleDevBundle := mustBuildImportBundle(t, "csv", algebraic.None[inventory.SyncScope](), "dev-single")
		denySingle := newInvApprover(ports.ApprovalDecisionDenied)
		_, singleChErr := svcMod.ApplyImport(ctx, ucinv.ApplyImportRequest{
			Source: ucinv.ImportSourceRequest{Bundle: algebraic.Some(singleDevBundle), SyncMode: inventory.ImportSyncAddOnly, Approver: denySingle},
		})
		if !errors.Is(singleChErr, gate.ErrApprovalRejected) {
			t.Fatalf("AddOnly(single relaxed dev-single) 期望 ErrApprovalRejected，实际=%v", singleChErr)
		}
		singleBind := denySingle.LastRequest().Envelope().Binding()
		if singleBind.NodeID() != "" || !slices.Equal(singleBind.NodeIDs(), []string{"dev-single"}) {
			t.Fatalf("单节点导入必须绑定 NodeID=\"\" + NodeIDs=[dev-single]，实际 id=%q ids=%v",
				singleBind.NodeID(), singleBind.NodeIDs())
		}
	})

	t.Run("sync_upsert_guards_new_denied_and_approval_nodes", func(t *testing.T) {
		scope, _ := inventory.NewSyncScope("csv", "sync-src")
		syncDenyBundle := mustBuildImportBundle(t, "csv", algebraic.Some(scope), "dev-sync-ok", "prod-deny-sync")
		if _, err := svcStrict.ApplyImport(ctx, ucinv.ApplyImportRequest{
			Source: ucinv.ImportSourceRequest{
				Bundle: algebraic.Some(syncDenyBundle), SyncMode: inventory.ImportSyncUpsert, SyncScope: algebraic.Some(scope),
			},
		}); !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("SyncUpsert 新增 prod-deny-sync 期望 ErrAuthorizationDenied，实际=%v", err)
		}
		syncApprBundle := mustBuildImportBundle(t, "csv", algebraic.Some(scope), "dev-sync-ok", "prod-appr-sync")
		_, syncChErr := svcStrict.ApplyImport(ctx, ucinv.ApplyImportRequest{
			Source: ucinv.ImportSourceRequest{
				Bundle: algebraic.Some(syncApprBundle), SyncMode: inventory.ImportSyncUpsert, SyncScope: algebraic.Some(scope),
			},
		})
		requireInvApprovalUnavailable(t, "SyncUpsert(new prod-appr-sync)", syncChErr)
	})
}

func TestP1_6_ApplyImport_LargeScale300NodesStrictnessProjection(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rAppr, _ := security.NewNodeOverrideRuleWithFloor("zz-prod-appr*", security.RiskSafe, security.DecisionKindNeedApproval)
	rDeny, _ := security.NewNodeOverrideRuleWithFloor("zz-prod-deny*", security.RiskSafe, security.DecisionKindDeny)
	ov, _ := security.NewNodeOverrides(rAppr, rDeny)
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous, NodeOverrides: algebraic.Some(ov),
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	_, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, pol)

	t.Run("tail_approval_node_preserved_in_256_projection", func(t *testing.T) {
		assertLargeScaleApprovalProjection(t, ctx, svcStrict, pol)
	})

	t.Run("tail_denied_node_immediately_rejected", func(t *testing.T) {
		denyNames := make([]string, 0, 300)
		for i := range 299 {
			denyNames = append(denyNames, fmt.Sprintf("b-node-%03d", i))
		}
		denyNames = append(denyNames, "zz-prod-deny-999")
		bundleDeny := mustBuildImportBundle(t, "csv", algebraic.None[inventory.SyncScope](), denyNames...)
		if _, err := svcStrict.ApplyImport(ctx, ucinv.ApplyImportRequest{
			Source: ucinv.ImportSourceRequest{Bundle: algebraic.Some(bundleDeny), SyncMode: inventory.ImportSyncAddOnly},
		}); !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("300 节点含尾端 Deny 节点期望 ErrAuthorizationDenied，实际=%v", err)
		}
	})
}

func assertLargeScaleApprovalProjection(t *testing.T, ctx context.Context, svcStrict *ucinv.Service, pol gate.GuardrailPolicy) {
	t.Helper()
	apprNames := make([]string, 0, 300)
	for i := range 299 {
		apprNames = append(apprNames, fmt.Sprintf("a-node-%03d", i))
	}
	apprNames = append(apprNames, "zz-prod-appr-999")
	bundleAppr := mustBuildImportBundle(t, "csv", algebraic.None[inventory.SyncScope](), apprNames...)

	selected, total, truncated := invmutate.SelectImportBoundNodeIDs(bundleAppr, pol, security.RiskModerate, invmutate.DefaultMaxImportBoundNodeIDs)
	if len(selected) != 256 || total != 300 || !truncated || !slices.Contains(selected, "zz-prod-appr-999") {
		t.Fatalf("SelectImportBoundNodeIDs(300) 失配: len=%d total=%d truncated=%v hasTail=%v",
			len(selected), total, truncated, slices.Contains(selected, "zz-prod-appr-999"))
	}

	_, chErr := svcStrict.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{Bundle: algebraic.Some(bundleAppr), SyncMode: inventory.ImportSyncAddOnly},
	})
	requireInvApprovalUnavailable(t, "300节点含尾端需审批节点", chErr)
	appr300 := newInvApprover(ports.ApprovalDecisionApproved)
	res, err := svcStrict.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{
			Bundle: algebraic.Some(bundleAppr), SyncMode: inventory.ImportSyncAddOnly, Approver: appr300,
		},
	})
	if err != nil || !res.Applied() || res.Report().AddCount < 300 {
		t.Fatalf("300 节点获批后应全量落盘: res=%+v err=%v", res, err)
	}
	b := appr300.LastRequest().Envelope().Binding()
	if len(b.NodeIDs()) != 256 || !slices.Contains(b.NodeIDs(), "zz-prod-appr-999") {
		t.Fatalf("审批信封 NodeIDs 须截断至 256 且保留严苛代表 zz-prod-appr-999: len=%d", len(b.NodeIDs()))
	}
	if cnt, _ := b.Param("bundle_node_count"); cnt != "300" {
		t.Fatalf("bundle_node_count 期望 300，实际=%q", cnt)
	}
	if tr, _ := b.Param("node_ids_truncated"); tr != "true" {
		t.Fatalf("node_ids_truncated 期望 true，实际=%q", tr)
	}
}

func mustNewServiceWithGate(t *testing.T, h *invTestHarness, profile gate.PolicyProfileKind, pol gate.GuardrailPolicy) *ucinv.Service {
	t.Helper()
	pid, _ := ports.ParseProcessInstanceID("proc-guard-" + profile.String() + "-" + pol.ApprovalThreshold().String())
	sink, err := h.cluster.NewSink(pid)
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	g, err := gate.NewGate(gate.GateConfig{
		Profile: profile, Policy: pol, AuditSink: sink, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: h.store, Gate: g, Vault: h.vault, VaultControl: h.vault, KeySigner: h.signer,
		Clock: h.clock, Entropy: h.rng.Fork(), KnownStores: []string{testStoreName},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

func mustBuildImportBundle(t *testing.T, format string, scopeOpt algebraic.Option[inventory.SyncScope], nodeNames ...string) inventory.ImportBundle {
	t.Helper()
	agentAuth := mustAgentAuth(t)
	u, _ := option.ParseUsername("ops")
	var ssOpt algebraic.Option[inventory.SyncSource]
	if sc, ok := scopeOpt.Get(); ok {
		ss, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
			Format: sc.Format(), SourceKey: sc.SourceKey(), ExternalID: "shared-ident",
		})
		if err != nil {
			t.Fatalf("NewSyncSource: %v", err)
		}
		ssOpt = algebraic.Some(ss)
	}
	identID, _ := inventory.ParseIdentityID("id-imp-shared")
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: identID, User: u, Auth: agentAuth, SyncSource: ssOpt})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	hosts := make([]inventory.Host, 0, len(nodeNames))
	nodes := make([]inventory.Node, 0, len(nodeNames))
	for i, name := range nodeNames {
		hid, _ := inventory.ParseHostID("h-imp-" + name)
		ep, _ := netaddr.ParseEndpoint(fmt.Sprintf("10.77.%d.%d:22", (i/200)+1, (i%200)+1))
		var hSS, nSS algebraic.Option[inventory.SyncSource]
		if sc, ok := scopeOpt.Get(); ok {
			hs, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: sc.Format(), SourceKey: sc.SourceKey(), ExternalID: "h-" + name})
			ns, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: sc.Format(), SourceKey: sc.SourceKey(), ExternalID: "n-" + name})
			hSS, nSS = algebraic.Some(hs), algebraic.Some(ns)
		}
		h, hErr := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep, SyncSource: hSS})
		if hErr != nil {
			t.Fatalf("NewHost(%s): %v", name, hErr)
		}
		nid, _ := inventory.ParseNodeID(name)
		n, nErr := inventory.NewNode(inventory.NodeSpec{
			ID: nid, HostRef: hid, IdentityRef: algebraic.Some(identID), Origin: inventory.NewOriginManaged(), SyncSource: nSS,
		})
		if nErr != nil {
			t.Fatalf("NewNode(%s): %v", name, nErr)
		}
		hosts = append(hosts, h)
		nodes = append(nodes, n)
	}
	bundle, err := inventory.NewImportBundle(inventory.ImportBundleSpec{
		SourceFormat: format, Hosts: hosts, Identities: []inventory.Identity{ident}, Nodes: nodes,
	})
	if err != nil {
		t.Fatalf("NewImportBundle: %v", err)
	}
	return bundle
}
