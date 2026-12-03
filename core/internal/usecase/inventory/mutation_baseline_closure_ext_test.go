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

// TestP1_6_ApplyImport_DryRunGuards 验证 T-12（P1-6 DryRun 护栏一致性）：
//  1. DryRun 导入新增 prod-deny* 节点直接被外层 Gate 拦截，零写盘；
//  2. DryRun 执行 ImportSyncPrune 裁剪不在入站包内的既有 prod-deny* 节点，亦被 CheckImportAffectedNodeGuards 拦断，零写盘。
func TestP1_6_ApplyImport_DryRunGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	pol := buildBaselineGuardPolicy(t, security.RiskDangerous)
	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, pol)
	svcDirect := mustNewServiceWithGate(t, hSeed, gate.PolicyProfileDirectOperator, pol)

	// 1. DryRun AddOnly 新增 prod-deny-dry 必拒。
	denyBundle := mustBuildImportBundle(t, "csv", algebraic.None[inventory.SyncScope](), "prod-deny-dry")
	if _, err := svcStrict.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{Bundle: algebraic.Some(denyBundle), SyncMode: inventory.ImportSyncAddOnly},
		DryRun: true,
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("DryRun AddOnly(prod-deny-dry) 期望 ErrAuthorizationDenied，实际=%v", err)
	}

	// 2. 先在无护栏种子服务上以 SyncUpsert 写入 prod-deny-prune 与 dev-keep，再在 DirectOperator 下以 DryRun SyncPrune 裁剪 prod-deny-prune。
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

// TestCascadeRewrite_NodeAndProfileProxyBaselineGuard 验证 T-13（级联重写护栏守恒）：
//  1. UpdateNode(dev-gw, CascadeRemovedAliasRefs=true) 级联改写下游 prod-appr-app 的 ProxyJump 被 CheckGraphMutationBaseline 阻断；
//  2. RenameNode(dev-gw -> dev-gw2, CascadeReferences=true) 级联改写下游 Profile.Proxy（由 prod-appr-prof 引用）被阻断。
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

	// 1. UpdateNode(dev-gw) 移除 gw-al 并级联重写 prod-appr-app.ProxyJump -> 外层只绑定 dev-gw(Allow, rank=1)，
	//    CAS 内图差分检出 prod-appr-app(NeedApproval, rank=2) -> 返回 ErrScopeEscalated！
	devGWNoAlias := mustNewNode(t, inventory.NodeSpec{
		ID: devGW.ID(), HostRef: h.ID(), IdentityRef: algebraic.Some(id.ID()), Origin: inventory.NewOriginManaged(),
	})
	if _, err := svcStrict.UpdateNode(ctx, ucinv.NodeMutationRequest{
		Node: devGWNoAlias, CascadeRemovedAliasRefs: true,
	}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("UpdateNode 别名级联改写 prod-appr-app 期望 ErrScopeEscalated，实际=%v", err)
	}

	// 2. RenameNode(dev-gw -> dev-gw2) 级联改写 Profile.Proxy（被 prod-appr-prof 引用）-> 检出 prod-appr-prof 返回 ErrScopeEscalated！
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

// TestRememberTarget_DynamicNodeIDBaselineGuard 验证 T-14：
// RememberTarget(NodeID=None) 动态派生 node-<8hex> 节点 ID 时，命中 node-* Deny 或 NeedApproval 规则
// 均被 CheckGraphMutationBaseline 拦截，杜绝外层空 NodeID 绑定绕过。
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

	// 1. DirectOperator + node-*=Deny：动态 node-<8hex> 被拦截，零写盘。
	rDeny, _ := security.NewNodeOverrideRuleWithFloor("node-*", security.RiskSafe, security.DecisionKindDeny)
	ovDeny, _ := security.NewNodeOverrides(rDeny)
	polDeny, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous, NoElicitFallback: gate.NoElicitFallbackDeny, NodeOverrides: algebraic.Some(ovDeny),
	})
	hDeny, svcDirect := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileDirectOperator, polDeny)
	revBefore := mustInvStoreRev(t, hDeny.store)
	if _, err := svcDirect.RememberTarget(ctx, req); !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("RememberTarget 动态 node-<8hex> 命中 Deny 期望 ErrAuthorizationDenied+ErrScopeEscalated，实际=%v", err)
	}
	if !mustInvStoreRev(t, hDeny.store).Equal(revBefore) {
		t.Fatalf("RememberTarget 被拦截时不得落盘")
	}

	// 2. StrictAgent + node-*=NeedApproval（全局 RiskDangerous，外层空绑定 Allow rank=1）：返回 ErrScopeEscalated！
	rAppr, _ := security.NewNodeOverrideRuleWithFloor("node-*", security.RiskSafe, security.DecisionKindNeedApproval)
	ovAppr, _ := security.NewNodeOverrides(rAppr)
	polAppr, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous, NoElicitFallback: gate.NoElicitFallbackDeny, NodeOverrides: algebraic.Some(ovAppr),
	})
	_, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, polAppr)
	if _, err := svcStrict.RememberTarget(ctx, req); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("RememberTarget 动态 node-<8hex> 命中 NeedApproval 期望 ErrScopeEscalated，实际=%v", err)
	}
}

// TestPendingEnrollment_RiskFloorParamsAntiReplayAndBaselineGuard 验证 T-15：
//  1. WithPendingEnrollment 传 RiskSafe 强制提升至 RiskModerate 下界，不可绕过审批；
//  2. PendingEnrollGateParams 绑定载荷摘要，篡改暂存 Host/PinnedRefs 触发 ErrApprovalMismatch；
//  3. 针对 prod-deny* 节点在入口门控直接被 ErrAuthorizationDenied 阻断。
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

	// 1. 企图传 RiskSafe 降级绕过 RiskModerate 审批阈值 -> 必返回 ApprovalChallengeError。
	_, chErr := svcStrict.WithPendingEnrollment(ctx, ucinv.PendingEnrollmentRequest{
		Host: algebraic.Some(h1), Node: nEnroll, Risk: algebraic.Some(security.RiskSafe),
	}, func(_ context.Context, _ *ucinv.PendingEnrollmentLease) error {
		t.Fatal("未获审批不得进入 WithPendingEnrollment 回调")
		return nil
	})
	sub, _ := approveChallengeErr(t, "WithPendingEnrollment(RiskSafe)", chErr)

	// 2. 重放该审批令牌但篡改 Host 端点（h1 -> h2）：必被 PendingEnrollGateParams 的 payload_digest 阻断！
	if _, tamperErr := svcStrict.WithPendingEnrollment(ctx, ucinv.PendingEnrollmentRequest{
		Host: algebraic.Some(h2), Node: nEnroll, Approval: algebraic.Some(sub),
	}, func(_ context.Context, _ *ucinv.PendingEnrollmentLease) error {
		t.Fatal("参数掉包不得进入回调")
		return nil
	}); !errors.Is(tamperErr, gate.ErrApprovalMismatch) {
		t.Fatalf("WithPendingEnrollment 篡改 Host 期望 ErrApprovalMismatch，实际=%v", tamperErr)
	}

	// 3. 针对 prod-deny-enr 节点在门控直接被拒。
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

// TestEnrollTOTPAndPrivateKey_NeedApprovalBaselineAndZeroOrphanCompensate 验证 T-16：
// EnrollTOTP 与 EnrollEncryptedPrivateKeyIdentity(ReplaceExisting=true) 修改被 prod-appr* 节点（经 Profile 继承）
// 使用的身份时，由 credential/saga_effects.go 机械执行 CheckGraphMutationBaseline 拦截并返回 ErrSagaRolledBack + ErrScopeEscalated，
// 同时触发 VaultSagaFSM 零孤儿补偿删除新写入凭据。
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

	// 1. EnrollTOTPFromBytes 命中经 Profile 继承的 prod-appr-t16 -> 回滚并补偿删除新 TOTP 凭据。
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

	// 2. EnrollEncryptedPrivateKeyIdentityFromBytes(ReplaceExisting=true) 同样拦截并补偿删除口令凭据。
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
