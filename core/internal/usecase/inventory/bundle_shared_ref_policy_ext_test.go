package inventory_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

func TestUpsertManagedNodeBundle_SharedRefPolicy_RejectAndForkDedicated(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertSharedRefValidationGuards(t, ctx)
	assertSharedRefRejectAndExclusiveInPlace(t, ctx)
	assertSharedRefForkDedicatedStrictAndBounded(t, ctx)
}

func assertSharedRefValidationGuards(t *testing.T, ctx context.Context) {
	t.Helper()
	h := newInvHarness(t, nil)
	agentAuth := mustAgentAuth(t)
	host := mustTestHost(t, "h-val", "10.90.0.1", 22)
	ident := mustTestIdentity(t, "id-val", "ops", agentAuth)
	node := mustTestNode(t, "node-val", "h-val", "id-val", nil, nil, algebraic.None[secret.Ref](), nil)

	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: host, Identity: algebraic.Some(ident), Node: node,
		SharedRefPolicy: ucinv.SharedRefPolicy(99),
	}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("非法 SharedRefPolicy 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: host, Identity: algebraic.Some(ident), Node: node,
		CreateOnly: true, SharedRefPolicy: ucinv.SharedRefPolicyForkDedicated,
	}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("CreateOnly + SharedRefPolicyForkDedicated 期望 ErrInvalidRequest，实际=%v", err)
	}
}

func assertSharedRefRejectAndExclusiveInPlace(t *testing.T, ctx context.Context) {
	t.Helper()
	h := newInvHarness(t, nil)
	agentAuth := mustAgentAuth(t)
	pwRef := mustTestRef(t, "shared-id-pw")
	putTestSecret(t, h.vault, pwRef, "keep-shared-pw")
	pwAuth, _ := inventory.NewAuthPassword(pwRef)

	hShared := mustTestHost(t, "h-shared", "10.90.1.1", 22)
	idShared := mustTestIdentity(t, "id-shared", "ops", pwAuth)
	idProf := mustTestIdentity(t, "id-prof", "profuser", agentAuth)
	idDef := mustTestIdentity(t, "id-def", "defuser", agentAuth)
	mustCreateHost(t, h.svc, hShared)
	mustCreateIdentity(t, h.svc, idShared)
	mustCreateIdentity(t, h.svc, idProf)
	mustCreateIdentity(t, h.svc, idDef)

	profID, _ := inventory.ParseProfileID("prof-shared")
	prof, err := inventory.NewProfile(inventory.ProfileSpec{ID: profID, IdentityRef: algebraic.Some(idProf.ID())})
	if err != nil {
		t.Fatalf("NewProfile: %v", err)
	}
	if _, err := h.svc.CreateProfile(ctx, ucinv.ProfileMutationRequest{Profile: prof}); err != nil {
		t.Fatalf("CreateProfile: %v", err)
	}
	if _, err := h.svc.SetDefaultIdentity(ctx, ucinv.SetDefaultIdentityRequest{IdentityID: algebraic.Some(idDef.ID())}); err != nil {
		t.Fatalf("SetDefaultIdentity: %v", err)
	}

	nodeA := mustTestNode(t, "node-a", "h-shared", "id-shared", nil, nil, algebraic.None[secret.Ref](), nil)
	nodeB := mustTestNode(t, "node-b", "h-shared", "id-shared", nil, nil, algebraic.None[secret.Ref](), nil)
	nodeProf := mustTestNode(t, "node-p", "h-shared", "id-prof", nil, nil, algebraic.None[secret.Ref](), nil)
	nodeDef := mustTestNode(t, "node-d", "h-shared", "id-def", nil, nil, algebraic.None[secret.Ref](), nil)
	for _, n := range []inventory.Node{nodeA, nodeB, nodeProf, nodeDef} {
		mustCreateNode(t, h.svc, n)
	}

	assertSharedRefRejectCases(t, ctx, h.svc, agentAuth, hShared, idShared, nodeA, nodeProf, nodeDef)

	assertSharedRefUnchangedAndExclusive(t, ctx, h, agentAuth, pwRef, hShared, idShared, nodeA)
}

func assertSharedRefRejectCases(
	t *testing.T,
	ctx context.Context,
	svc *ucinv.Service,
	agentAuth inventory.AuthMethod,
	hShared inventory.Host,
	idShared inventory.Identity,
	nodeA, nodeProf, nodeDef inventory.Node,
) {
	t.Helper()
	cases := []struct {
		label string
		req   ucinv.UpsertManagedNodeBundleRequest
	}{
		{"兄弟共享 Host", ucinv.UpsertManagedNodeBundleRequest{
			Host: mustTestHost(t, "h-shared", "10.90.1.99", 22), Identity: algebraic.Some(idShared), Node: nodeA,
		}},
		{"兄弟共享 Identity", ucinv.UpsertManagedNodeBundleRequest{
			Host: hShared, Identity: algebraic.Some(mustTestIdentity(t, "id-shared", "root", agentAuth)), Node: nodeA,
		}},
		{"Profile 共享 Identity", ucinv.UpsertManagedNodeBundleRequest{
			Host: hShared, Identity: algebraic.Some(mustTestIdentity(t, "id-prof", "changed", agentAuth)), Node: nodeProf,
		}},
		{"DefaultIdentity", ucinv.UpsertManagedNodeBundleRequest{
			Host: hShared, Identity: algebraic.Some(mustTestIdentity(t, "id-def", "changed", agentAuth)), Node: nodeDef,
		}},
	}
	for _, tc := range cases {
		if _, err := svc.UpsertManagedNodeBundle(ctx, tc.req); !errors.Is(err, ucinv.ErrAssetStillReferenced) {
			t.Fatalf("Reject 策略篡改 %s 期望 ErrAssetStillReferenced，实际=%v", tc.label, err)
		}
	}
}

func assertSharedRefUnchangedAndExclusive(
	t *testing.T,
	ctx context.Context,
	h *invTestHarness,
	agentAuth inventory.AuthMethod,
	pwRef secret.Ref,
	hShared inventory.Host,
	idShared inventory.Identity,
	nodeA inventory.Node,
) {
	t.Helper()
	tag, _ := inventory.ParseTag("edited")
	nodeATagged := mustNewNode(t, inventory.NodeSpec{
		ID: nodeA.ID(), HostRef: hShared.ID(), IdentityRef: algebraic.Some(idShared.ID()),
		Tags: []inventory.Tag{tag}, Origin: inventory.NewOriginManaged(),
	})
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hShared, Identity: algebraic.Some(idShared), Node: nodeATagged,
		SharedRefPolicy: ucinv.SharedRefPolicyForkDedicated,
	}); err != nil {
		t.Fatalf("未修改共享实体更新节点标签应成功: %v", err)
	}
	gotA, _, _ := h.svc.GetNode(ctx, nodeA.ID(), ucinv.QueryRequest{})
	gotAIdent, _ := gotA.IdentityRef().Get()
	if !gotA.HostRef().Equal(hShared.ID()) || !gotAIdent.Equal(idShared.ID()) {
		t.Fatalf("未修改共享实体不应多余分叉: host=%s ident=%v", gotA.HostRef(), gotA.IdentityRef())
	}

	idChanged := mustTestIdentity(t, "id-shared", "root", agentAuth)
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hShared, Identity: algebraic.Some(idChanged), Node: nodeA,
		SharedRefPolicy: ucinv.SharedRefPolicyForkDedicated, GCUnreferencedOldSecrets: true,
	}); err != nil {
		t.Fatalf("ForkDedicated 编辑共享 Identity 失败: %v", err)
	}
	gotAAfter, _, _ := h.svc.GetNode(ctx, nodeA.ID(), ucinv.QueryRequest{})
	gotAAfterIdent, _ := gotAAfter.IdentityRef().Get()
	if gotAAfterIdent.Equal(idShared.ID()) || gotAAfterIdent.String() != "id-node-a" {
		t.Fatalf("node-a 期望分叉至 id-node-a，实际=%v", gotAAfter.IdentityRef())
	}
	origIdent, _, _ := h.svc.GetIdentity(ctx, idShared.ID(), ucinv.QueryRequest{})
	if origIdent.User().String() != "ops" {
		t.Fatalf("原共享 Identity 被污染: user=%s", origIdent.User())
	}
	if _, exists := h.vault.CiphertextFor(pwRef); !exists {
		t.Fatal("分叉后原共享 Identity 的 Vault 凭据绝不得被 GC 删除")
	}

	hSolo := mustTestHost(t, "h-solo", "10.90.2.1", 22)
	idSolo := mustTestIdentity(t, "id-solo", "solo", agentAuth)
	nodeSolo := mustTestNode(t, "node-solo", "h-solo", "id-solo", nil, nil, algebraic.None[secret.Ref](), nil)
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hSolo, Identity: algebraic.Some(idSolo), Node: nodeSolo, CreateOnly: true,
	}); err != nil {
		t.Fatalf("CreateOnly(solo): %v", err)
	}
	hSoloV2 := mustTestHost(t, "h-solo", "10.90.2.2", 22)
	idSoloV2 := mustTestIdentity(t, "id-solo", "solo2", agentAuth)
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hSoloV2, Identity: algebraic.Some(idSoloV2), Node: nodeSolo,
		SharedRefPolicy: ucinv.SharedRefPolicyForkDedicated,
	}); err != nil {
		t.Fatalf("独占实体 ForkDedicated 就地更新失败: %v", err)
	}
	gotSolo, _, _ := h.svc.GetNode(ctx, nodeSolo.ID(), ucinv.QueryRequest{})
	gotSoloIdent, _ := gotSolo.IdentityRef().Get()
	if !gotSolo.HostRef().Equal(hSolo.ID()) || !gotSoloIdent.Equal(idSolo.ID()) {
		t.Fatalf("独占实体不应多余分叉: host=%s ident=%v", gotSolo.HostRef(), gotSolo.IdentityRef())
	}
}

func assertSharedRefForkDedicatedStrictAndBounded(t *testing.T, ctx context.Context) {
	t.Helper()
	pol := buildBaselineGuardPolicy(t, security.RiskModerate)
	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, pol)
	agentAuth := mustAgentAuth(t)

	ss, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "openssh", SourceKey: "cfg", ExternalID: "ext-1"})
	al, _ := inventory.ParseAlias("shared-alias")
	hID, _ := inventory.ParseHostID("h-prod-shared")
	epOrig := mustTestHost(t, "h-tmp", "10.90.3.1", 22).Endpoint()
	hShared, err := inventory.NewHost(inventory.HostSpec{
		ID: hID, Endpoint: epOrig, Aliases: []inventory.Alias{al}, SyncSource: algebraic.Some(ss),
	})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	idShared, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID:   func() inventory.IdentityID { x, _ := inventory.ParseIdentityID("id-prod-shared"); return x }(),
		User: mustTestIdentity(t, "id-tmp", "ops", agentAuth).User(), Auth: agentAuth, SyncSource: algebraic.Some(ss),
	})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	mustCreateHost(t, hSeed.svc, hShared)
	mustCreateIdentity(t, hSeed.svc, idShared)

	longNodeName := "dev-" + strings.Repeat("a", 120)
	longNode := mustTestNode(t, longNodeName, "h-prod-shared", "id-prod-shared", nil, nil, algebraic.None[secret.Ref](), nil)
	prodDeny := mustTestNode(t, "prod-deny-1", "h-prod-shared", "id-prod-shared", nil, nil, algebraic.None[secret.Ref](), nil)
	mustCreateNode(t, hSeed.svc, longNode)
	mustCreateNode(t, hSeed.svc, prodDeny)

	hEdited := mustTestHost(t, "h-prod-shared", "10.90.3.99", 22)
	idEdited := mustTestIdentity(t, "id-prod-shared", "devuser", agentAuth)
	if _, err := svcStrict.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hEdited, Identity: algebraic.Some(idEdited), Node: longNode,
		SharedRefPolicy: ucinv.SharedRefPolicyForkDedicated,
	}); err != nil {
		t.Fatalf("StrictAgent 下 ForkDedicated 编辑超长节点失败: %v", err)
	}

	gotLong, _, err := hSeed.svc.GetNode(ctx, longNode.ID(), ucinv.QueryRequest{})
	if err != nil {
		t.Fatalf("GetNode(long): %v", err)
	}
	if gotLong.HostRef().Equal(hShared.ID()) || len(gotLong.HostRef().String()) > 128 {
		t.Fatalf("超长节点分叉 HostID 不合法: %q (len=%d)", gotLong.HostRef(), len(gotLong.HostRef().String()))
	}
	forkedHost, _, err := hSeed.svc.GetHost(ctx, gotLong.HostRef(), ucinv.QueryRequest{})
	if err != nil || !forkedHost.SyncSource().IsNone() || len(forkedHost.Aliases()) != 0 {
		t.Fatalf("分叉 Host 必须剥离 SyncSource 与 Aliases: err=%v sync=%v aliases=%v", err, forkedHost.SyncSource(), forkedHost.Aliases())
	}
	forkedIdentID, _ := gotLong.IdentityRef().Get()
	if forkedIdentID.Equal(idShared.ID()) || len(forkedIdentID.String()) > 128 {
		t.Fatalf("超长节点分叉 IdentityID 不合法: %q (len=%d)", forkedIdentID, len(forkedIdentID.String()))
	}
	forkedIdent, _, err := hSeed.svc.GetIdentity(ctx, forkedIdentID, ucinv.QueryRequest{})
	if err != nil || !forkedIdent.SyncSource().IsNone() || forkedIdent.User().String() != "devuser" {
		t.Fatalf("分叉 Identity 必须剥离 SyncSource 并保留新 User: err=%v sync=%v user=%s", err, forkedIdent.SyncSource(), forkedIdent.User())
	}
	origHost, _, _ := hSeed.svc.GetHost(ctx, hShared.ID(), ucinv.QueryRequest{})
	if !origHost.Endpoint().Equal(epOrig) {
		t.Fatalf("prod-deny-1 原共享 Host 被篡改: got=%s want=%s", origHost.Endpoint(), epOrig)
	}
}
