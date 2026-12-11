package inventory_test

import (
	"context"
	"errors"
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
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustInvStoreRev(t *testing.T, st *sim.SimInventoryStore) ports.Revision {
	t.Helper()
	snap, err := st.Load(context.Background())
	if err != nil {
		t.Fatalf("Store.Load: %v", err)
	}
	return snap.Revision()
}

func TestP1_6_ApplyImport_DryRunGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	pol := buildBaselineGuardPolicy(t, security.RiskDangerous)
	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, pol)
	svcDirect := mustNewServiceWithGate(t, hSeed, gate.PolicyProfileDirectOperator, pol)

	denyBundle := mustBuildImportBundle(t, "csv", algebraic.None[inventory.SyncScope](), "prod-deny-dry")
	if _, err := svcStrict.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{Bundle: algebraic.Some(denyBundle), SyncMode: inventory.ImportSyncAddOnly},
		DryRun: true,
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("DryRun AddOnly(prod-deny-dry) 期望 ErrAuthorizationDenied，实际=%v", err)
	}

	scope, _ := inventory.NewSyncScope("csv", "prune-dry-src")
	initBundle := mustBuildImportBundle(t, "csv", algebraic.Some(scope), "dev-keep", "prod-deny-prune")
	if res, err := hSeed.svc.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{
			Bundle: algebraic.Some(initBundle), SyncMode: inventory.ImportSyncUpsert, SyncScope: algebraic.Some(scope),
		},
	}); err != nil || !res.Applied() {
		t.Fatalf("种子 SyncUpsert 失败: res=%+v err=%v", res, err)
	}
	revBefore := mustInvStoreRev(t, hSeed.store)
	pruneBundle := mustBuildImportBundle(t, "csv", algebraic.Some(scope), "dev-keep")
	if _, err := svcDirect.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{
			Bundle: algebraic.Some(pruneBundle), SyncMode: inventory.ImportSyncPrune, SyncScope: algebraic.Some(scope),
		},
		DryRun: true,
	}); !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("DryRun SyncPrune 裁剪既有 prod-deny-prune 期望 ErrAuthorizationDenied+ErrScopeEscalated，实际=%v", err)
	}
	if !mustInvStoreRev(t, hSeed.store).Equal(revBefore) {
		t.Fatalf("DryRun 被拦截时绝不得写入配置")
	}
}

func TestCascadeRewrite_NodeAndProfileProxyBaselineGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	pol := buildBaselineGuardPolicy(t, security.RiskDangerous)
	hSeed := newInvHarness(t, nil)
	svcStrict := mustNewServiceWithGate(t, hSeed, gate.PolicyProfileStrictAgent, pol)
	agentAuth := mustAgentAuth(t)

	h := mustHostWithAliases(t, "h-cas", "10.63.0.1", 22)
	id := mustIdentWithAuth(t, "id-cas", "ops", agentAuth)
	mustCreateHost(t, hSeed.svc, h)
	mustCreateIdentity(t, hSeed.svc, id)

	alGW, _ := inventory.ParseAlias("gw-al")
	devGW := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "dev-gw"), HostRef: h.ID(), IdentityRef: algebraic.Some(id.ID()),
		Aliases: []inventory.Alias{alGW}, Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, hSeed.svc, devGW)

	pjAlias := mustProxyJump(t, "gw-al")
	prodDown := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-appr-app"), HostRef: h.ID(), IdentityRef: algebraic.Some(id.ID()),
		Proxy: pjAlias, Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, hSeed.svc, prodDown)

	devGWNoAlias := mustNewNode(t, inventory.NodeSpec{
		ID: devGW.ID(), HostRef: h.ID(), IdentityRef: algebraic.Some(id.ID()), Origin: inventory.NewOriginManaged(),
	})
	if _, err := svcStrict.UpdateNode(ctx, ucinv.NodeMutationRequest{
		Node: devGWNoAlias, CascadeRemovedAliasRefs: true,
	}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("UpdateNode 别名级联改写 prod-appr-app 期望 ErrScopeEscalated，实际=%v", err)
	}

	pjDevGW := mustProxyJump(t, "dev-gw")
	profID := mustParseProfileID(t, "p-jump-prod")
	mustCreateProfile(t, hSeed.svc, mustNewProfile(t, inventory.ProfileSpec{ID: profID, Proxy: pjDevGW}))
	prodViaProf := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-appr-prof"), HostRef: h.ID(), IdentityRef: algebraic.Some(id.ID()),
		Profiles: []inventory.ProfileID{profID}, Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, hSeed.svc, prodViaProf)
	if _, err := svcStrict.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID: devGW.ID(), NewID: mustParseNodeID(t, "dev-gw2"), CascadeReferences: true,
	}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("RenameNode 级联改写 Profile.Proxy 影响 prod-appr-prof 期望 ErrScopeEscalated，实际=%v", err)
	}
}

func TestRememberTarget_DynamicNodeIDBaselineGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	ep, _ := netaddr.ParseEndpoint("10.64.0.10:22")
	u, _ := option.ParseUsername("deploy")
	adHoc, _ := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	agentAuth := mustAgentAuth(t)
	req := ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		Endpoint: ep, User: u, Auth: agentAuth,
	}

	rDeny, _ := security.NewNodeOverrideRuleWithFloor("node-*", security.RiskSafe, security.DecisionKindDeny)
	ovDeny, _ := security.NewNodeOverrides(rDeny)
	polDeny, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous, NodeOverrides: algebraic.Some(ovDeny),
	})
	hDeny, svcDirect := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileDirectOperator, polDeny)
	revBefore := mustInvStoreRev(t, hDeny.store)
	if _, err := svcDirect.RememberTarget(ctx, req); !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("RememberTarget 动态 node-<8hex> 命中 Deny 期望 ErrAuthorizationDenied+ErrScopeEscalated，实际=%v", err)
	}
	if !mustInvStoreRev(t, hDeny.store).Equal(revBefore) {
		t.Fatalf("RememberTarget 被拦截时不得落盘")
	}

	rAppr, _ := security.NewNodeOverrideRuleWithFloor("node-*", security.RiskSafe, security.DecisionKindNeedApproval)
	ovAppr, _ := security.NewNodeOverrides(rAppr)
	polAppr, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous, NodeOverrides: algebraic.Some(ovAppr),
	})
	_, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, polAppr)
	if _, err := svcStrict.RememberTarget(ctx, req); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("RememberTarget 动态 node-<8hex> 命中 NeedApproval 期望 ErrScopeEscalated，实际=%v", err)
	}
}

func TestPendingEnrollment_RiskFloorParamsAntiReplayAndBaselineGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	pol := buildBaselineGuardPolicy(t, security.RiskModerate)
	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, pol)
	agentAuth := mustAgentAuth(t)
	idEnroll := mustIdentWithAuth(t, "id-enr", "ops", agentAuth)
	mustCreateIdentity(t, hSeed.svc, idEnroll)

	h1 := mustHostWithAliases(t, "h-enr-1", "10.65.0.1", 22)
	h2 := mustHostWithAliases(t, "h-enr-1", "10.65.0.99", 22)
	nEnroll := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "app-enr-1"), HostRef: h1.ID(), IdentityRef: algebraic.Some(idEnroll.ID()), Origin: inventory.NewOriginManaged(),
	})

	_, noChErr := svcStrict.WithPendingEnrollment(ctx, ucinv.PendingEnrollmentRequest{
		Host: algebraic.Some(h1), Node: nEnroll, Risk: algebraic.Some(security.RiskSafe),
	}, func(_ context.Context, _ *ucinv.PendingEnrollmentLease) error {
		t.Fatal("未获审批不得进入 WithPendingEnrollment 回调")
		return nil
	})
	requireInvApprovalUnavailable(t, "WithPendingEnrollment(RiskSafe)", noChErr)
	denyAppr := newInvApprover(ports.ApprovalDecisionDenied)
	_, rejH1 := svcStrict.WithPendingEnrollment(ctx, ucinv.PendingEnrollmentRequest{
		Host: algebraic.Some(h1), Node: nEnroll, Risk: algebraic.Some(security.RiskSafe), Approver: denyAppr,
	}, func(_ context.Context, _ *ucinv.PendingEnrollmentLease) error {
		t.Fatal("拒绝审批不得进入 WithPendingEnrollment 回调")
		return nil
	})
	if !errors.Is(rejH1, gate.ErrApprovalRejected) || denyAppr.LastRequest().Envelope().Risk() != security.RiskModerate {
		t.Fatalf("WithPendingEnrollment(RiskSafe) 期望 ErrApprovalRejected+RiskModerate，实际 err=%v risk=%v", rejH1, denyAppr.LastRequest().Envelope().Risk())
	}
	bindH1 := denyAppr.LastRequest().Envelope().Binding()

	_, rejH2 := svcStrict.WithPendingEnrollment(ctx, ucinv.PendingEnrollmentRequest{
		Host: algebraic.Some(h2), Node: nEnroll, Approver: denyAppr,
	}, func(_ context.Context, _ *ucinv.PendingEnrollmentLease) error {
		t.Fatal("拒绝审批不得进入回调")
		return nil
	})
	if !errors.Is(rejH2, gate.ErrApprovalRejected) || bindH1.Equal(denyAppr.LastRequest().Envelope().Binding()) {
		t.Fatalf("WithPendingEnrollment 篡改 Host 必须改变 OperationBinding 载荷摘要，err=%v", rejH2)
	}
	tamperAppr := newInvApprover(ports.ApprovalDecisionApproved)
	tamperAppr.SetTamperDigest(true)
	if _, tamperErr := svcStrict.WithPendingEnrollment(ctx, ucinv.PendingEnrollmentRequest{
		Host: algebraic.Some(h2), Node: nEnroll, Approver: tamperAppr,
	}, func(_ context.Context, _ *ucinv.PendingEnrollmentLease) error {
		t.Fatal("摘要篡改不得进入回调")
		return nil
	}); !errors.Is(tamperErr, gate.ErrApprovalMismatch) {
		t.Fatalf("WithPendingEnrollment 摘要篡改期望 ErrApprovalMismatch，实际=%v", tamperErr)
	}

	nDeny := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-deny-enr"), HostRef: h1.ID(), IdentityRef: algebraic.Some(idEnroll.ID()), Origin: inventory.NewOriginManaged(),
	})
	if _, denyErr := svcStrict.WithPendingEnrollment(ctx, ucinv.PendingEnrollmentRequest{
		Host: algebraic.Some(h1), Node: nDeny,
	}, func(_ context.Context, _ *ucinv.PendingEnrollmentLease) error {
		t.Fatal("Deny 节点不得进入回调")
		return nil
	}); !errors.Is(denyErr, gate.ErrAuthorizationDenied) {
		t.Fatalf("WithPendingEnrollment(prod-deny-enr) 期望 ErrAuthorizationDenied，实际=%v", denyErr)
	}
}

func TestEnrollTOTPAndPrivateKey_NeedApprovalBaselineAndZeroOrphanCompensate(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	pol := buildBaselineGuardPolicy(t, security.RiskDangerous)
	hSeed := newInvHarness(t, nil)
	svcStrict := mustNewServiceWithGate(t, hSeed, gate.PolicyProfileStrictAgent, pol)
	agentAuth := mustAgentAuth(t)

	h := mustHostWithAliases(t, "h-t16", "10.66.0.1", 22)
	idShared := mustIdentWithAuth(t, "id-t16-appr", "ops", agentAuth)
	mustCreateHost(t, hSeed.svc, h)
	mustCreateIdentity(t, hSeed.svc, idShared)
	pID := mustParseProfileID(t, "p-t16")
	mustCreateProfile(t, hSeed.svc, mustNewProfile(t, inventory.ProfileSpec{ID: pID, IdentityRef: algebraic.Some(idShared.ID())}))
	mustCreateNode(t, hSeed.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-appr-t16"), HostRef: h.ID(), Profiles: []inventory.ProfileID{pID}, Origin: inventory.NewOriginManaged(),
	}))

	totpRef := mustTestRef(t, "t16-totp-orphan")
	totpRes, totpErr := svcStrict.EnrollTOTPFromBytes(ctx, ucinv.EnrollTOTPRequest{
		IdentityID:  idShared.ID(),
		TargetStore: testStoreName,
		NewRef:      totpRef,
		OTPAuthSpec: secret.OTPAuthSpec{Issuer: "XOps", Account: "ops@t16"},
		RuleMeta:    inventory.ChallengeRuleMeta{Name: "totp-t16", PromptPattern: "OTP:"},
	}, []byte("JBSWY3DPEHPK3PXP"))
	if !errors.Is(totpErr, credential.ErrSagaRolledBack) || !errors.Is(totpErr, gate.ErrScopeEscalated) || !totpRes.SagaResult().Compensated() {
		t.Fatalf("EnrollTOTP 命中需审批节点期望 ErrSagaRolledBack+ErrScopeEscalated+Compensated，实际 res=%+v err=%v", totpRes, totpErr)
	}
	if _, exists := hSeed.vault.CiphertextFor(totpRef); exists {
		t.Fatalf("EnrollTOTP 被基线守恒拦截后必须补偿删除 Vault 凭据 %s", totpRef)
	}

	kp, _ := inventory.ParseKeyPathSpec("~/.ssh/t16_ed25519")
	keyRef := mustTestRef(t, "t16-key-orphan")
	hSeed.signer.Register(kp.String(), "pass-t16", mustTestFP(t, 61))
	uOps, _ := option.ParseUsername("ops")
	keyRes, keyErr := svcStrict.EnrollEncryptedPrivateKeyIdentityFromBytes(ctx, ucinv.EnrollEncryptedPrivateKeyRequest{
		IdentityID: idShared.ID(), User: uOps, KeyPath: kp, NewRef: keyRef, ReplaceExisting: true,
	}, []byte("pass-t16"))
	if !errors.Is(keyErr, credential.ErrSagaRolledBack) || !errors.Is(keyErr, gate.ErrScopeEscalated) || !keyRes.SagaResult().Compensated() {
		t.Fatalf("EnrollEncryptedPrivateKey 命中需审批节点期望 ErrSagaRolledBack+ErrScopeEscalated+Compensated，实际 res=%+v err=%v", keyRes, keyErr)
	}
	if _, exists := hSeed.vault.CiphertextFor(keyRef); exists {
		t.Fatalf("EnrollEncryptedPrivateKey 被基线守恒拦截后必须补偿删除 Vault 凭据 %s", keyRef)
	}
}
