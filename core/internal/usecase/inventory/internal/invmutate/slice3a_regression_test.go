package invmutate_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invmutate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/ports"
)

func buildSlice3APolicy(t *testing.T, baseThreshold security.RiskLevel) gate.GuardrailPolicy {
	t.Helper()
	rDev, _ := security.NewNodeOverrideRule("dev-*", security.RiskDangerous)
	rAppr, _ := security.NewNodeOverrideRuleWithFloor("prod-appr*", security.RiskSafe, security.DecisionKindNeedApproval)
	rDeny, _ := security.NewNodeOverrideRuleWithFloor("prod-deny*", security.RiskSafe, security.DecisionKindDeny)
	ov, err := security.NewNodeOverrides(rDev, rAppr, rDeny)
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

func captureTestBaseline(t *testing.T, profile gate.PolicyProfileKind, pol gate.GuardrailPolicy, singleNode string, nodeIDs []string, risk security.RiskLevel) gate.AuthorizedBaseline {
	t.Helper()
	ctx := context.Background()
	clk := sim.NewSimClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	rng := sim.NewSeededRand(42)
	cluster := sim.NewSimAuditCluster()
	pid, _ := ports.ParseProcessInstanceID("proc-slice3a-" + profile.String())
	sink, err := cluster.NewSink(pid)
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	g, err := gate.NewGate(gate.GateConfig{
		Profile:   profile,
		Policy:    pol,
		AuditSink: sink,
		Clock:     clk,
		Entropy:   rng,
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityMutate,
		Tool:       "inventory",
		Action:     "test_mutate",
		NodeID:     singleNode,
		NodeIDs:    nodeIDs,
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	req, err := gate.NewGateRequest[security.CapMutate](gate.GateRequestSpec[security.CapMutate]{
		Binding: binding,
		Risk:    risk,
	})
	if err != nil {
		t.Fatalf("NewGateRequest: %v", err)
	}
	var base gate.AuthorizedBaseline
	if err := gate.WithAuthorized[security.CapMutate](ctx, g, req, func(_ context.Context, auth gate.Authorized[security.CapMutate]) error {
		base = auth.Baseline()
		return nil
	}); err != nil {
		t.Fatalf("WithAuthorized: %v", err)
	}
	return base
}

func mustNodeID(t *testing.T, raw string) inventory.NodeID {
	t.Helper()
	id, err := inventory.ParseNodeID(raw)
	if err != nil {
		t.Fatalf("ParseNodeID(%q): %v", raw, err)
	}
	return id
}

func mustHostID(t *testing.T, raw string) inventory.HostID {
	t.Helper()
	id, err := inventory.ParseHostID(raw)
	if err != nil {
		t.Fatalf("ParseHostID(%q): %v", raw, err)
	}
	return id
}

func mustIdentID(t *testing.T, raw string) inventory.IdentityID {
	t.Helper()
	id, err := inventory.ParseIdentityID(raw)
	if err != nil {
		t.Fatalf("ParseIdentityID(%q): %v", raw, err)
	}
	return id
}

func mustProfileID(t *testing.T, raw string) inventory.ProfileID {
	t.Helper()
	id, err := inventory.ParseProfileID(raw)
	if err != nil {
		t.Fatalf("ParseProfileID(%q): %v", raw, err)
	}
	return id
}

func TestMCPSandbox_RenamePolicyAndAffectedNodesFailClosedUnderDirectOperator(t *testing.T) {
	defer goleak.VerifyNone(t)
	pol := buildSlice3APolicy(t, security.RiskDangerous)
	baseDirect := captureTestBaseline(t, gate.PolicyProfileDirectOperator, pol, "", nil, security.RiskModerate)
	mcpGuard := invmutate.GuardInput{Baseline: baseDirect, MCPSandbox: true}

	t.Run("weakening_rename_blocked", func(t *testing.T) {
		_, err := invmutate.CheckGuardrailRenamePolicy(mcpGuard, []invmutate.RenamePair{
			{OldID: mustNodeID(t, "prod-appr-1"), NewID: mustNodeID(t, "dev-1")},
		}, false, false)
		if !errors.Is(err, gate.ErrScopeEscalated) {
			t.Fatalf("MCPSandbox weakening rename expected ErrScopeEscalated, got=%v", err)
		}
	})

	t.Run("escalating_rename_blocked", func(t *testing.T) {
		_, err := invmutate.CheckGuardrailRenamePolicy(mcpGuard, []invmutate.RenamePair{
			{OldID: mustNodeID(t, "dev-1"), NewID: mustNodeID(t, "prod-appr-1")},
		}, false, false)
		if !errors.Is(err, gate.ErrScopeEscalated) {
			t.Fatalf("MCPSandbox escalating rename expected ErrScopeEscalated, got=%v", err)
		}
	})

	t.Run("old_denied_rename_blocked", func(t *testing.T) {
		_, err := invmutate.CheckGuardrailRenamePolicy(mcpGuard, []invmutate.RenamePair{
			{OldID: mustNodeID(t, "prod-deny-1"), NewID: mustNodeID(t, "prod-deny-2")},
		}, false, false)
		if !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("MCPSandbox oldDenied rename expected ErrAuthorizationDenied, got=%v", err)
		}
	})

	t.Run("affected_need_approval_node_blocked", func(t *testing.T) {
		err := invmutate.CheckAffectedNodeIDsGuard([]inventory.NodeID{mustNodeID(t, "prod-appr-1")}, mcpGuard)
		if !errors.Is(err, gate.ErrScopeEscalated) {
			t.Fatalf("MCPSandbox affected NeedApproval node expected ErrScopeEscalated, got=%v", err)
		}
		baseSingleDirect := captureTestBaseline(t, gate.PolicyProfileDirectOperator, pol, "prod-appr-1", nil, security.RiskModerate)
		mcpSingleGuard := invmutate.GuardInput{Baseline: baseSingleDirect, MCPSandbox: true}
		if err := invmutate.CheckAffectedNodeIDsGuard([]inventory.NodeID{mustNodeID(t, "prod-appr-1")}, mcpSingleGuard); !errors.Is(err, gate.ErrScopeEscalated) {
			t.Fatalf("MCPSandbox single-node binding NeedApproval expected ErrScopeEscalated, got=%v", err)
		}
	})
}

func TestBundleRename_MissingSameIDAndAliasCascadeRecords(t *testing.T) {
	defer goleak.VerifyNone(t)
	pol := buildSlice3APolicy(t, security.RiskDangerous)
	baseDirect := captureTestBaseline(t, gate.PolicyProfileDirectOperator, pol, "", nil, security.RiskModerate)
	guard := invmutate.GuardInput{Baseline: baseDirect}

	ep, _ := netaddr.ParseEndpoint("10.90.0.1:22")
	u, _ := option.ParseUsername("ops")
	ag, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	h1, _ := inventory.NewHost(inventory.HostSpec{ID: mustHostID(t, "h-b1"), Endpoint: ep})
	id1, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: mustIdentID(t, "id-b1"), User: u, Auth: ag})
	alGW, _ := inventory.ParseAlias("gw-al")
	gwOld, _ := inventory.NewNode(inventory.NodeSpec{
		ID: mustNodeID(t, "gw-old"), HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()),
		Aliases: []inventory.Alias{alGW}, Origin: inventory.NewOriginManaged(),
	})
	pjAlias, _ := option.ParseProxyJump("gw-al")
	appJump, _ := inventory.NewNode(inventory.NodeSpec{
		ID: mustNodeID(t, "app-jump"), HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()),
		Proxy: pjAlias, Origin: inventory.NewOriginManaged(),
	})
	pJumpID := mustProfileID(t, "p-jump")
	pJump, _ := inventory.NewProfile(inventory.ProfileSpec{ID: pJumpID, Proxy: pjAlias})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h1}, Identities: []inventory.Identity{id1}, Profiles: []inventory.Profile{pJump},
		Nodes: []inventory.Node{gwOld, appJump},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	t.Run("rename_from_same_missing_id_returns_not_found", func(t *testing.T) {
		ghostID := mustNodeID(t, "ghost-node")
		ghostNode, _ := inventory.NewNode(inventory.NodeSpec{
			ID: ghostID, HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: inventory.NewOriginManaged(),
		})
		_, _, _, _, _, _, _, err := invmutate.ApplyManagedNodeBundleWithRename(g, invresolve.UpsertManagedNodeBundleRequest{
			Host: h1, Identity: algebraic.Some(id1), Node: ghostNode, RenameFrom: algebraic.Some(ghostID),
		}, guard)
		if !errors.Is(err, invresolve.ErrAssetNotFound) {
			t.Fatalf("RenameFrom=Some(missing)==Node.ID expected ErrAssetNotFound, got=%v", err)
		}
	})

	t.Run("rename_from_same_existing_id_updates_in_place", func(t *testing.T) {
		gwUpdated, _ := inventory.NewNode(inventory.NodeSpec{
			ID: gwOld.ID(), HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()),
			Aliases: []inventory.Alias{alGW}, Options: option.UnsetOptionLayer().WithForwardAgent(true),
			Origin: inventory.NewOriginManaged(),
		})
		_, _, _, nodes, _, recs, _, err := invmutate.ApplyManagedNodeBundleWithRename(g, invresolve.UpsertManagedNodeBundleRequest{
			Host: h1, Identity: algebraic.Some(id1), Node: gwUpdated, RenameFrom: algebraic.Some(gwOld.ID()),
		}, guard)
		if err != nil || len(recs) != 0 || len(nodes) != len(g.Nodes()) {
			t.Fatalf("RenameFrom=Some(existing)==Node.ID expected in-place update, err=%v recs=%d nodes=%d", err, len(recs), len(nodes))
		}
	})

	t.Run("bundle_rename_records_include_alias_cascaded_nodes_and_profiles", func(t *testing.T) {
		gwNew, _ := inventory.NewNode(inventory.NodeSpec{
			ID: mustNodeID(t, "gw-new"), HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()),
			Origin: inventory.NewOriginManaged(), // drops alias gw-al
		})
		_, _, _, _, _, records, _, err := invmutate.ApplyManagedNodeBundleWithRename(g, invresolve.UpsertManagedNodeBundleRequest{
			Host: h1, Identity: algebraic.Some(id1), Node: gwNew,
			RenameFrom: algebraic.Some(gwOld.ID()), CascadeReferences: true,
		}, guard)
		if err != nil {
			t.Fatalf("ApplyManagedNodeBundleWithRename: %v", err)
		}
		if len(records) != 1 {
			t.Fatalf("expected 1 NodeRenameRecord, got %d", len(records))
		}
		if !slices.Equal(records[0].RewrittenJumpNodes, []inventory.NodeID{appJump.ID()}) {
			t.Fatalf("RewrittenJumpNodes = %v, want [%s]", records[0].RewrittenJumpNodes, appJump.ID())
		}
		if !slices.Equal(records[0].RewrittenJumpProfiles, []inventory.ProfileID{pJumpID}) {
			t.Fatalf("RewrittenJumpProfiles = %v, want [%s]", records[0].RewrittenJumpProfiles, pJumpID)
		}
	})
}

func TestInvMutate_TransitiveProxyJumpAndCascadeGuardrails(t *testing.T) {
	defer goleak.VerifyNone(t)
	pol := buildSlice3APolicy(t, security.RiskDangerous)
	ep1, _ := netaddr.ParseEndpoint("10.91.0.1:22")
	ep2, _ := netaddr.ParseEndpoint("10.91.0.2:22")
	epEvil, _ := netaddr.ParseEndpoint("10.91.0.99:22")
	u1, _ := option.ParseUsername("ops")
	uEvil, _ := option.ParseUsername("evil")
	ag, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	hGW, _ := inventory.NewHost(inventory.HostSpec{ID: mustHostID(t, "h-gw"), Endpoint: ep1})
	hApp, _ := inventory.NewHost(inventory.HostSpec{ID: mustHostID(t, "h-app"), Endpoint: ep2})
	idGW, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: mustIdentID(t, "id-gw"), User: u1, Auth: ag})
	idApp, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: mustIdentID(t, "id-app"), User: u1, Auth: ag})
	pGWID := mustProfileID(t, "p-gw")
	pGW, _ := inventory.NewProfile(inventory.ProfileSpec{ID: pGWID, Options: option.UnsetOptionLayer().WithForwardAgent(false)})

	alGW, _ := inventory.ParseAlias("gw-al")
	devGW, _ := inventory.NewNode(inventory.NodeSpec{
		ID: mustNodeID(t, "dev-gw"), HostRef: hGW.ID(), IdentityRef: algebraic.Some(idGW.ID()),
		Profiles: []inventory.ProfileID{pGWID}, Aliases: []inventory.Alias{alGW}, Origin: inventory.NewOriginManaged(),
	})
	devSolo, _ := inventory.NewNode(inventory.NodeSpec{
		ID: mustNodeID(t, "dev-solo"), HostRef: hApp.ID(), IdentityRef: algebraic.Some(idApp.ID()), Origin: inventory.NewOriginManaged(),
	})
	pjAlias, _ := option.ParseProxyJump("gw-al")
	midGW, _ := inventory.NewNode(inventory.NodeSpec{
		ID: mustNodeID(t, "mid-gw"), HostRef: hApp.ID(), IdentityRef: algebraic.Some(idApp.ID()),
		Proxy: pjAlias, Origin: inventory.NewOriginManaged(),
	})
	pjMid, _ := option.ParseProxyJump("mid-gw")
	prodDenyChain, _ := inventory.NewNode(inventory.NodeSpec{
		ID: mustNodeID(t, "prod-deny-chain"), HostRef: hApp.ID(), IdentityRef: algebraic.Some(idApp.ID()),
		Proxy: pjMid, Origin: inventory.NewOriginManaged(),
	})
	pjDevGW, _ := option.ParseProxyJump("dev-gw")
	pUseGWID := mustProfileID(t, "p-use-gw")
	pUseGW, _ := inventory.NewProfile(inventory.ProfileSpec{ID: pUseGWID, Proxy: pjDevGW})
	prodApprProf, _ := inventory.NewNode(inventory.NodeSpec{
		ID: mustNodeID(t, "prod-appr-prof"), HostRef: hApp.ID(), IdentityRef: algebraic.Some(idApp.ID()),
		Profiles: []inventory.ProfileID{pUseGWID}, Origin: inventory.NewOriginManaged(),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hGW, hApp}, Identities: []inventory.Identity{idGW, idApp},
		Profiles: []inventory.Profile{pGW, pUseGW},
		Nodes:    []inventory.Node{devGW, devSolo, midGW, prodDenyChain, prodApprProf},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	baseGlobal := captureTestBaseline(t, gate.PolicyProfileStrictAgent, pol, "", nil, security.RiskModerate)
	guardGlobal := invmutate.GuardInput{Baseline: baseGlobal}
	baseDevGW := captureTestBaseline(t, gate.PolicyProfileStrictAgent, pol, "dev-gw", nil, security.RiskModerate)
	guardDevGW := invmutate.GuardInput{Baseline: baseDevGW}
	baseDevSolo := captureTestBaseline(t, gate.PolicyProfileStrictAgent, pol, "dev-solo", nil, security.RiskModerate)
	guardDevSolo := invmutate.GuardInput{Baseline: baseDevSolo}

	t.Run("update_bastion_host_blocked_by_downstream_deny", func(t *testing.T) {
		hGWEvil, _ := inventory.NewHost(inventory.HostSpec{ID: hGW.ID(), Endpoint: epEvil})
		_, _, _, _, _, err := invmutate.ApplyHostUpdateWithDerivedSync(g, hGWEvil, false, guardGlobal)
		if !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("updating bastion host with downstream prod-deny-chain expected ErrAuthorizationDenied, got=%v", err)
		}
	})

	t.Run("update_bastion_identity_blocked_by_downstream_deny", func(t *testing.T) {
		idGWEvil, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idGW.ID(), User: uEvil, Auth: ag})
		_, _, _, _, _, _, err := invmutate.ApplyIdentityUpdateWithDerivedSync(g, idGWEvil, false, guardGlobal)
		if !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("updating bastion identity with downstream prod-deny-chain expected ErrAuthorizationDenied, got=%v", err)
		}
	})

	t.Run("update_bastion_profile_blocked_by_downstream_deny", func(t *testing.T) {
		pGWEvil, _ := inventory.NewProfile(inventory.ProfileSpec{ID: pGWID, Options: option.UnsetOptionLayer().WithForwardAgent(true)})
		_, err := invmutate.ApplyProfileMutation(g, invmutate.ProfileMutationRequest{Profile: pGWEvil}, invmutate.ProfileMutateUpdate, guardGlobal)
		if !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("updating bastion profile with downstream prod-deny-chain expected ErrAuthorizationDenied, got=%v", err)
		}
	})

	t.Run("update_bastion_node_blocked_by_downstream_deny", func(t *testing.T) {
		devGWNext, _ := inventory.NewNode(inventory.NodeSpec{
			ID: devGW.ID(), HostRef: hGW.ID(), IdentityRef: algebraic.Some(idGW.ID()),
			Profiles: []inventory.ProfileID{pGWID}, Aliases: []inventory.Alias{alGW},
			Options: option.UnsetOptionLayer().WithForwardAgent(true), Origin: inventory.NewOriginManaged(),
		})
		_, err := invmutate.ApplyNodeMutation(g, invmutate.NodeMutationRequest{Node: devGWNext}, true, guardDevGW)
		if !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("updating bastion node with downstream prod-deny-chain expected ErrAuthorizationDenied, got=%v", err)
		}
	})

	t.Run("bundle_update_dedicated_bastion_host_blocked_by_downstream_deny", func(t *testing.T) {
		hGWEvil, _ := inventory.NewHost(inventory.HostSpec{ID: hGW.ID(), Endpoint: epEvil})
		_, _, _, _, _, _, _, err := invmutate.ApplyManagedNodeBundleWithRename(g, invresolve.UpsertManagedNodeBundleRequest{
			Host: hGWEvil, Identity: algebraic.Some(idGW), Node: devGW,
		}, guardDevGW)
		if !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("bundle tampering bastion dedicated host expected ErrAuthorizationDenied, got=%v", err)
		}
	})

	t.Run("direct_batch_rename_checks_cascade_rewritten_and_downstream_nodes", func(t *testing.T) {
		baseRename := captureTestBaseline(t, gate.PolicyProfileStrictAgent, pol, "", []string{"dev-gw", "dev-gw2"}, security.RiskModerate)
		_, _, _, err := invmutate.ApplyBatchNodeRename(g, invmutate.BatchRenameSpec{
			Pairs:             []invmutate.RenamePair{{OldID: devGW.ID(), NewID: mustNodeID(t, "dev-gw2")}},
			CascadeReferences: true,
			Guard:             invmutate.GuardInput{Baseline: baseRename},
		})
		if !errors.Is(err, gate.ErrAuthorizationDenied) && !errors.Is(err, gate.ErrScopeEscalated) {
			t.Fatalf("ApplyBatchNodeRename cascading into prod-appr-prof/prod-deny-chain expected auth/scope error, got=%v", err)
		}
	})

	t.Run("set_default_identity_on_bastion_blocked_by_downstream_deny", func(t *testing.T) {
		devGWDef, _ := inventory.NewNode(inventory.NodeSpec{
			ID: devGW.ID(), HostRef: hGW.ID(), Profiles: []inventory.ProfileID{pGWID},
			Aliases: []inventory.Alias{alGW}, Origin: inventory.NewOriginManaged(),
		})
		gDef, err := inventory.NewGraph(inventory.GraphSpec{
			Hosts: []inventory.Host{hGW, hApp}, Identities: []inventory.Identity{idGW, idApp},
			Profiles: []inventory.Profile{pGW, pUseGW}, DefaultIdentity: algebraic.Some(idGW.ID()),
			Nodes: []inventory.Node{devGWDef, midGW, prodDenyChain},
		})
		if err != nil {
			t.Fatalf("NewGraph(gDef): %v", err)
		}
		if _, err := invmutate.ApplySetDefaultIdentity(gDef, algebraic.Some(idApp.ID()), guardGlobal); !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("SetDefaultIdentity affecting bastion with downstream prod-deny-chain expected ErrAuthorizationDenied, got=%v", err)
		}
	})

	t.Run("relaxed_solo_node_update_keeps_fast_path", func(t *testing.T) {
		devSoloNext, _ := inventory.NewNode(inventory.NodeSpec{
			ID: devSolo.ID(), HostRef: hApp.ID(), IdentityRef: algebraic.Some(idApp.ID()),
			Options: option.UnsetOptionLayer().WithForwardAgent(true), Origin: inventory.NewOriginManaged(),
		})
		if _, err := invmutate.ApplyNodeMutation(g, invmutate.NodeMutationRequest{Node: devSoloNext}, true, guardDevSolo); err != nil {
			t.Fatalf("solo relaxed node update must keep fast path, got=%v", err)
		}
		if _, _, _, _, _, _, _, err := invmutate.ApplyManagedNodeBundleWithRename(g, invresolve.UpsertManagedNodeBundleRequest{
			Host: hApp, Identity: algebraic.Some(idApp), Node: devSoloNext,
		}, guardDevSolo); err != nil {
			t.Fatalf("solo relaxed bundle self-update must keep fast path, got=%v", err)
		}
	})
}
