package inventory_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestADR021_ReviewBlocker1_OfflineHostAndIdentityLookups 验证对称只读离线查询 LookupHostOffline 与 LookupIdentityOffline：
// 覆盖规范 ID、Host 别名、保留 SyncSource、单次 store.Load、零嵌套 Gate 与全部失败关闭边界。
func TestADR021_ReviewBlocker1_OfflineHostAndIdentityLookups(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	ssH, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "openssh", SourceKey: "/home/ops/.ssh/config", ExternalID: "web-1"})
	ssI, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "openssh", SourceKey: "/home/ops/.ssh/config", ExternalID: "id-web-1"})
	host, err := inventory.NewHost(inventory.HostSpec{
		ID:         mustParseHostID(t, "h-off-sync"),
		Endpoint:   mustParseEndpoint(t, "10.81.0.1", 22),
		Aliases:    []inventory.Alias{mustAlias(t, "web-sync-al")},
		SyncSource: algebraic.Some(ssH),
	})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	uOps, _ := option.ParseUsername("ops")
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID:         mustParseIdentityID(t, "id-off-sync"),
		User:       uOps,
		Auth:       mustAgentAuth(t),
		SyncSource: algebraic.Some(ssI),
	})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	mustCreateHost(t, h.svc, host)
	mustCreateIdentity(t, h.svc, ident)

	cntStore := &countingStoreWrapper{inner: h.store}
	// 不注入 Gate，确认零嵌套门控依赖且每次查询仅 1 次 store.Load。
	svcNoGate, err := ucinv.NewService(ucinv.ServiceConfig{Store: cntStore})
	if err != nil {
		t.Fatalf("NewService(noGate): %v", err)
	}
	gotHByID, rev1, err := svcNoGate.LookupHostOffline(ctx, "h-off-sync")
	if err != nil || !gotHByID.Equal(host) || !gotHByID.SyncSource().IsSome() || !rev1.IsValid() {
		t.Fatalf("LookupHostOffline(id) 失配: host=%+v rev=%v err=%v", gotHByID, rev1, err)
	}
	gotHByAlias, rev2, err := svcNoGate.LookupHostOffline(ctx, "web-sync-al")
	if err != nil || !gotHByAlias.ID().Equal(host.ID()) || !rev2.Equal(rev1) {
		t.Fatalf("LookupHostOffline(alias) 失配: host=%+v rev=%v err=%v", gotHByAlias, rev2, err)
	}
	gotIdent, rev3, err := svcNoGate.LookupIdentityOffline(ctx, "id-off-sync")
	if err != nil || !gotIdent.Equal(ident) || !gotIdent.SyncSource().IsSome() || !rev3.Equal(rev1) {
		t.Fatalf("LookupIdentityOffline(id) 失配: ident=%+v rev=%v err=%v", gotIdent, rev3, err)
	}
	if cntStore.loads.Load() != 3 {
		t.Fatalf("3 次离线查询期望精确 3 次 store.Load，实际=%d", cntStore.loads.Load())
	}
	assertOfflineLookupFailClosed(t, ctx, svcNoGate)
}

func assertOfflineLookupFailClosed(t *testing.T, ctx context.Context, svcNoGate *ucinv.Service) {
	t.Helper()
	var nilCtx context.Context
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	var zeroSvc ucinv.Service
	svcNoStore, _ := ucinv.NewService(ucinv.ServiceConfig{})

	if _, _, err := svcNoGate.LookupHostOffline(ctx, "missing-h"); !errors.Is(err, resolver.ErrAssetNotFound) {
		t.Fatalf("LookupHostOffline(missing) 期望 ErrAssetNotFound，实际=%v", err)
	}
	if _, _, err := svcNoGate.LookupIdentityOffline(ctx, "missing-id"); !errors.Is(err, resolver.ErrAssetNotFound) {
		t.Fatalf("LookupIdentityOffline(missing) 期望 ErrAssetNotFound，实际=%v", err)
	}
	if _, _, err := svcNoGate.LookupHostOffline(ctx, "  "); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("LookupHostOffline(blank) 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, _, err := svcNoGate.LookupIdentityOffline(ctx, "  "); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("LookupIdentityOffline(blank) 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, _, err := svcNoGate.LookupHostOffline(nilCtx, "h-off-sync"); !errors.Is(err, ucinv.ErrNilContext) {
		t.Fatalf("LookupHostOffline(nil ctx) 期望 ErrNilContext，实际=%v", err)
	}
	if _, _, err := svcNoGate.LookupIdentityOffline(canceledCtx, "id-off-sync"); !errors.Is(err, context.Canceled) {
		t.Fatalf("LookupIdentityOffline(canceled) 期望 context.Canceled，实际=%v", err)
	}
	if _, _, err := zeroSvc.LookupHostOffline(ctx, "h-off-sync"); !errors.Is(err, ucinv.ErrServiceNotInitialized) {
		t.Fatalf("zero LookupHostOffline 期望 ErrServiceNotInitialized，实际=%v", err)
	}
	if _, _, err := zeroSvc.LookupIdentityOffline(ctx, "id-off-sync"); !errors.Is(err, ucinv.ErrServiceNotInitialized) {
		t.Fatalf("zero LookupIdentityOffline 期望 ErrServiceNotInitialized，实际=%v", err)
	}
	if _, _, err := svcNoStore.LookupHostOffline(ctx, "h-off-sync"); !errors.Is(err, ucinv.ErrStoreUnavailable) {
		t.Fatalf("noStore LookupHostOffline 期望 ErrStoreUnavailable，实际=%v", err)
	}
	if _, _, err := svcNoStore.LookupIdentityOffline(ctx, "id-off-sync"); !errors.Is(err, ucinv.ErrStoreUnavailable) {
		t.Fatalf("noStore LookupIdentityOffline 期望 ErrStoreUnavailable，实际=%v", err)
	}
}

// TestADR021_ReviewBlocker2AndMajor1_PrivOnlyAdHocProfileINVE2 验证仅含 PrivilegePasswordRef（无 IdentityRef）的 AdHocRule Profile：
//  1. 默认调用按 GlobalOptions.User > 本机 Env 用户绑定基线用户并保留提权密码与 MatchedAdHocProfile；
//  2. 任何 -l / user@ / -p / :port / -o HostName / DNS+HasDNSOverride 偏离均立即剥离 Privilege、PrivilegePasswordRef 并清零 MatchedAdHocProfile；
//  3. 无基线用户（GlobalOptions.User==None 且 Env==nil）时 fail-closed 剥离提权密码并清零 MatchedAdHocProfile。
func TestADR021_ReviewBlocker2AndMajor1_PrivOnlyAdHocProfileINVE2(t *testing.T) {
	defer goleak.VerifyNone(t)
	h := newInvHarness(t, nil)

	refPriv := mustTestRef(t, "priv-only-sudo")
	putTestSecret(t, h.vault, refPriv, "priv-only-pass")
	sudoPol := mustPrivPolicy(t, inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	pPrivOnly := mustNewProfile(t, inventory.ProfileSpec{
		ID:                   mustParseProfileID(t, "p-priv-only"),
		Privilege:            algebraic.Some(sudoPol),
		PrivilegePasswordRef: algebraic.Some(refPriv),
	})
	mustCreateProfile(t, h.svc, pPrivOnly)

	rules := mustNewAdHocRuleSet(t, inventory.AdHocRuleSpec{
		Name:    "r-priv-only",
		CIDRs:   []netaddr.IPPrefix{mustParseIPPrefix(t, "10.88.0.0/24")},
		Domains: []string{"privonly.internal"},
		Profile: pPrivOnly.ID(),
	})

	svcLocal, _ := ucinv.NewService(ucinv.ServiceConfig{
		Store: h.store, Env: mustLocalEnv(t, nil), AllowAdHocRules: true, AdHocRules: rules,
	})
	globUser, _ := option.ParseUsername("globops")
	svcGlobalU, _ := ucinv.NewService(ucinv.ServiceConfig{
		Store: h.store, Env: mustLocalEnv(t, nil), AllowAdHocRules: true, AdHocRules: rules,
		GlobalOptions: option.UnsetOptionLayer().WithUser(globUser),
	})
	svcDNSOv, _ := ucinv.NewService(ucinv.ServiceConfig{
		Store: h.store, Env: mustLocalEnv(t, nil), AllowAdHocRules: true, AdHocRules: rules, HasDNSOverride: true,
	})
	svcNoBaseline, _ := ucinv.NewService(ucinv.ServiceConfig{
		Store: h.store, AllowAdHocRules: true, AdHocRules: rules,
	})

	// 1. 默认调用（基线用户 localops 与 GlobalOptions.User globops）均保留提权密码与 MatchedAdHocProfile。
	assertPrivOnlyKept(t, "env_baseline", mustResolveOK(t, svcLocal, ucinv.ResolveTargetRequest{Target: "10.88.0.5", AllowAdHocRules: true}), "localops", refPriv, pPrivOnly.ID())
	assertPrivOnlyKept(t, "global_user_baseline", mustResolveOK(t, svcGlobalU, ucinv.ResolveTargetRequest{Target: "10.88.0.5", AllowAdHocRules: true}), "globops", refPriv, pPrivOnly.ID())

	// 2. 任意偏离（-l / user@ / -p / :port / -o HostName / DNS+HasDNSOverride / 无基线用户）全量剥离且清零 MatchedAdHocProfile！
	attackerU, _ := option.ParseUsername("attacker")
	evilHN, _ := option.ParseHostNameSpec("10.88.0.99")
	stripCases := []struct {
		name string
		svc  *ucinv.Service
		req  ucinv.ResolveTargetRequest
	}{
		{"cli_user_override", svcLocal, ucinv.ResolveTargetRequest{Target: "10.88.0.5", AllowAdHocRules: true, CLIOptions: option.UnsetOptionLayer().WithUser(attackerU)}},
		{"inline_user_override", svcLocal, ucinv.ResolveTargetRequest{Target: "attacker@10.88.0.5", AllowAdHocRules: true}},
		{"global_user_diverge", svcGlobalU, ucinv.ResolveTargetRequest{Target: "localops@10.88.0.5", AllowAdHocRules: true}},
		{"cli_port_override", svcLocal, ucinv.ResolveTargetRequest{Target: "10.88.0.5", AllowAdHocRules: true, CLIOptions: option.UnsetOptionLayer().WithPort(2222)}},
		{"inline_port_override", svcLocal, ucinv.ResolveTargetRequest{Target: "10.88.0.5:2222", AllowAdHocRules: true}},
		{"cli_hostname_override", svcLocal, ucinv.ResolveTargetRequest{Target: "10.88.0.5", AllowAdHocRules: true, CLIOptions: option.UnsetOptionLayer().WithHostName(evilHN)}},
		{"dns_override_strip", svcDNSOv, ucinv.ResolveTargetRequest{Target: "box.privonly.internal", AllowAdHocRules: true}},
		{"no_baseline_user_failclosed", svcNoBaseline, ucinv.ResolveTargetRequest{Target: "ops@10.88.0.5", AllowAdHocRules: true}},
	}
	for _, tc := range stripCases {
		rt := mustResolveOK(t, tc.svc, tc.req)
		if rt.Privilege().IsSome() || rt.PrivilegePasswordRef().IsSome() || rt.MatchedAdHocProfile().IsSome() {
			t.Fatalf("%s: 必须剥离 Privilege/PrivilegePasswordRef 并清零 MatchedAdHocProfile: priv=%v ref=%v prof=%v",
				tc.name, rt.Privilege(), rt.PrivilegePasswordRef(), rt.MatchedAdHocProfile())
		}
	}
}

func assertPrivOnlyKept(t *testing.T, label string, rt ucinv.ResolvedTarget, wantUser string, wantRef secret.Ref, wantProf inventory.ProfileID) {
	t.Helper()
	leaf, _ := rt.Plan().Target()
	if leaf.Username().String() != wantUser {
		t.Fatalf("%s: 用户名=%q want=%q", label, leaf.Username(), wantUser)
	}
	gotRef, hasRef := rt.PrivilegePasswordRef().Get()
	gotProf, hasProf := rt.MatchedAdHocProfile().Get()
	if !rt.Privilege().IsSome() || !hasRef || !gotRef.Equal(wantRef) || !hasProf || !gotProf.Equal(wantProf) {
		t.Fatalf("%s: 应保留提权策略、凭据与 MatchedAdHocProfile: priv=%v ref=(%v,%v) prof=(%v,%v)",
			label, rt.Privilege(), gotRef, hasRef, gotProf, hasProf)
	}
}

// TestADR021_ReviewMinor2_EnrollIdentityMutationGuards 验证 EnrollTOTP / EnrollChallenge /
// EnrollEncryptedPrivateKeyIdentity(ReplaceExisting=true) 在 strict_agent 下对称执行
// CheckIdentityAdHocProfileGuard 与 CheckAffectedNodesMutationGuard，且失败时 VaultSaga 自动回滚零孤儿凭据。
func TestADR021_ReviewMinor2_EnrollIdentityMutationGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	ruleDeny, _ := security.NewNodeOverrideRuleWithFloor("prod-*", security.RiskSafe, security.DecisionKindDeny)
	ov, _ := security.NewNodeOverrides(ruleDeny)
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous, NoElicitFallback: gate.NoElicitFallbackDeny, NodeOverrides: algebraic.Some(ov),
	})
	h := newInvHarness(t, nil)
	idAdHoc := mustIdentWithAuth(t, "id-enroll-adhoc", "ops", mustAgentAuth(t))
	idDeny := mustIdentWithAuth(t, "id-enroll-deny", "ops", mustAgentAuth(t))
	hProd := mustHostWithAliases(t, "h-enroll-prod", "10.89.0.1", 22)
	mustCreateHost(t, h.svc, hProd)
	mustCreateIdentity(t, h.svc, idAdHoc)
	mustCreateIdentity(t, h.svc, idDeny)
	pAdHoc := mustNewProfile(t, inventory.ProfileSpec{
		ID: mustParseProfileID(t, "p-enroll-adhoc"), IdentityRef: algebraic.Some(idAdHoc.ID()),
	})
	mustCreateProfile(t, h.svc, pAdHoc)
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-enroll-db"), HostRef: hProd.ID(), IdentityRef: algebraic.Some(idDeny.ID()), Origin: inventory.NewOriginManaged(),
	}))

	rules := mustNewAdHocRuleSet(t, inventory.AdHocRuleSpec{
		Name: "r-enroll-prot", CIDRs: []netaddr.IPPrefix{mustParseIPPrefix(t, "10.89.1.0/24")}, Profile: pAdHoc.ID(),
	})
	pid, _ := ports.ParseProcessInstanceID("proc-enroll-guards")
	sink, _ := h.cluster.NewSink(pid)
	t.Cleanup(func() { _ = sink.Close() })
	gStrict, _ := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	svcStrict, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: h.store, Gate: gStrict, Vault: h.vault, VaultControl: h.vault, KeySigner: h.signer,
		Clock: h.clock, Entropy: h.rng.Fork(), KnownStores: []string{testStoreName}, AdHocRules: rules,
	})
	if err != nil {
		t.Fatalf("NewService(strict): %v", err)
	}

	assertEnrollIdentityGuardBlocked(t, ctx, h, svcStrict, idAdHoc.ID(), true)
	assertEnrollIdentityGuardBlocked(t, ctx, h, svcStrict, idDeny.ID(), false)
}

func assertEnrollIdentityGuardBlocked(
	t *testing.T,
	ctx context.Context,
	h *invTestHarness,
	svcStrict *ucinv.Service,
	identID inventory.IdentityID,
	expectAdHocKey bool,
) {
	t.Helper()
	checkErr := func(label string, err error) {
		if !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("%s(%s) 期望 ErrAuthorizationDenied，实际=%v", label, identID, err)
		}
		if expectAdHocKey {
			assertErrorKeyInChain(t, label, err, domi18n.KeyUCInvAdHocRuleProfileProtected)
		}
	}

	// 1. EnrollChallenge 被拦截。
	loginRule, _ := inventory.NewRuleLoginPassword(inventory.ChallengeRuleMeta{Name: "chal-" + identID.String(), PromptPattern: "Password:"})
	_, chErr := svcStrict.EnrollChallenge(ctx, ucinv.EnrollChallengeRequest{IdentityID: identID, Rule: loginRule})
	checkErr("EnrollChallenge", chErr)

	// 2. EnrollTOTPFromBytes 被拦截且 VaultSaga 回滚新写入的 TOTP 凭据（零孤儿）。
	totpRef := mustTestRef(t, "rollback-totp-"+identID.String())
	_, totpErr := svcStrict.EnrollTOTPFromBytes(ctx, ucinv.EnrollTOTPRequest{
		IdentityID: identID, TargetStore: testStoreName, NewRef: totpRef,
		OTPAuthSpec: secret.OTPAuthSpec{Issuer: "XOps", Account: "ops@test"},
		RuleMeta:    inventory.ChallengeRuleMeta{Name: "totp-blk", PromptPattern: "OTP:"},
	}, []byte("JBSWY3DPEHPK3PXP"))
	checkErr("EnrollTOTPFromBytes", totpErr)
	if _, exists := h.vault.CiphertextFor(totpRef); exists {
		t.Fatalf("EnrollTOTP 被护栏拦截后必须回滚 Vault 凭据 %s", totpRef)
	}

	// 3. EnrollEncryptedPrivateKeyIdentityFromBytes(ReplaceExisting=true) 被拦截且 VaultSaga 回滚新写入的口令（零孤儿）。
	kp, _ := inventory.ParseKeyPathSpec("~/.ssh/blocked_" + identID.String())
	keyRef := mustTestRef(t, "rollback-key-"+identID.String())
	h.signer.Register(kp.String(), "pass-blk", mustTestFP(t, 41))
	uOps, _ := option.ParseUsername("ops")
	_, keyErr := svcStrict.EnrollEncryptedPrivateKeyIdentityFromBytes(ctx, ucinv.EnrollEncryptedPrivateKeyRequest{
		IdentityID: identID, User: uOps, KeyPath: kp, NewRef: keyRef, ReplaceExisting: true,
	}, []byte("pass-blk"))
	checkErr("EnrollEncryptedPrivateKeyIdentityFromBytes", keyErr)
	if _, exists := h.vault.CiphertextFor(keyRef); exists {
		t.Fatalf("EnrollEncryptedPrivateKey 被护栏拦截后必须回滚 Vault 凭据 %s", keyRef)
	}
}

func assertErrorKeyInChain(t *testing.T, label string, err error, want domi18n.MessageID) {
	t.Helper()
	for cur := err; cur != nil; {
		view, ok := domi18n.InspectNode(cur)
		if ok && view.Message.IsValid() && view.Message.ID() == want {
			return
		}
		if ok && view.Cause != nil {
			cur = view.Cause
			continue
		}
		cur = errors.Unwrap(cur)
	}
	t.Fatalf("%s 错误链缺少 %s，实际=%v", label, want, err)
}
