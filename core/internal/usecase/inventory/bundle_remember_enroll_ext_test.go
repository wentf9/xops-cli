package inventory_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestUpsertManagedNodeBundle_AtomicCASAndConflictRollback(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	refOld := mustTestRef(t, "bundle-old-pwd")
	refNew := mustTestRef(t, "bundle-new-pwd")
	putTestSecret(t, h.vault, refOld, "old-secret-val")
	putTestSecret(t, h.vault, refNew, "new-secret-val")

	authOld, _ := inventory.NewAuthPassword(refOld)
	host1 := mustTestHost(t, "h-bundle-1", "198.51.100.11", 22)
	id1 := mustTestIdentity(t, "id-bundle-1", "ops", authOld)
	node1 := mustTestNode(t, "n-bundle-1", "h-bundle-1", "id-bundle-1", nil, nil, algebraic.None[secret.Ref](), nil)

	badNode := mustTestNode(t, "n-bundle-bad", "h-other", "id-bundle-1", nil, nil, algebraic.None[secret.Ref](), nil)
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: host1, Identity: algebraic.Some(id1), Node: badNode,
	}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("不匹配的 Node.HostRef 期望 ErrInvalidRequest，实际=%v", err)
	}

	res1, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: host1, Identity: algebraic.Some(id1), Node: node1,
	})
	if err != nil || !res1.IsValid() {
		t.Fatalf("UpsertManagedNodeBundle(create) 失败: res=%+v err=%v", res1, err)
	}
	snap1, _ := h.store.Load(ctx)
	if len(snap1.Graph().Hosts()) != 1 || len(snap1.Graph().Identities()) != 1 || len(snap1.Graph().Nodes()) != 1 {
		t.Fatalf("3 实体应一次性原子写入，实际 hosts=%d idents=%d nodes=%d",
			len(snap1.Graph().Hosts()), len(snap1.Graph().Identities()), len(snap1.Graph().Nodes()))
	}

	authNew, _ := inventory.NewAuthPassword(refNew)
	host1Upd := mustTestHost(t, "h-bundle-1", "198.51.100.12", 2222)
	id1Upd := mustTestIdentity(t, "id-bundle-1", "admin", authNew)
	staleRev, _ := ports.ParseRevision("rev-stale-999")
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: host1Upd, Identity: algebraic.Some(id1Upd), Node: node1,
		ExpectedRevision: algebraic.Some(staleRev), GCUnreferencedOldSecrets: true,
	}); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("陈旧 ExpectedRevision 期望 ErrRevisionConflict，实际=%v", err)
	}
	snapAfterConflict, _ := h.store.Load(ctx)
	if !snapAfterConflict.Revision().Equal(snap1.Revision()) || snapAfterConflict.Graph().Hosts()[0].Endpoint().Port() != 22 {
		t.Fatalf("CAS 冲突后资产图不应发生部分变更")
	}

	res2, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: host1Upd, Identity: algebraic.Some(id1Upd), Node: node1,
		ExpectedRevision: algebraic.Some(snap1.Revision()), GCUnreferencedOldSecrets: true,
	})
	if err != nil || !res2.IsValid() || len(res2.DeletedSecrets()) != 1 || !res2.DeletedSecrets()[0].Equal(refOld) {
		t.Fatalf("UpsertManagedNodeBundle(update+gc) 失败: res=%+v err=%v", res2, err)
	}
	snap2, _ := h.store.Load(ctx)
	if snap2.Graph().Hosts()[0].Endpoint().Port() != 2222 || snap2.Graph().Identities()[0].User().String() != "admin" {
		t.Fatalf("3 实体更新未生效")
	}
}

func TestRememberTarget_FailClosedGuardsAndAtomicCommit(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	adHoc, _ := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	ep, _ := netaddr.ParseEndpoint("198.51.100.55:22")
	userOps, _ := option.ParseUsername("ops")
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	kp, _ := inventory.ParseKeyPathSpec("~/.ssh/id_ed25519")
	keyAuth, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	nodeID1, _ := inventory.ParseNodeID("web-01")
	nodeID2, _ := inventory.ParseNodeID("web-02")

	if _, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: false, HostKeyVerified: true, Origin: adHoc,
		NodeID: algebraic.Some(nodeID1), Endpoint: ep, User: userOps, Auth: agentAuth,
	}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("ExplicitCLI=false 期望 ErrInvalidRequest，实际=%v", err)
	}

	if _, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: false, Origin: adHoc,
		NodeID: algebraic.Some(nodeID1), Endpoint: ep, User: userOps, Auth: agentAuth,
	}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("HostKeyVerified=false 期望 ErrInvalidRequest，实际=%v", err)
	}

	if _, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: inventory.NewOriginManaged(),
		NodeID: algebraic.Some(nodeID1), Endpoint: ep, User: userOps, Auth: agentAuth,
	}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("OriginManaged 期望 ErrInvalidRequest，实际=%v", err)
	}

	pwdRef := mustTestRef(t, "remember-pwd")
	pwdAuth, _ := inventory.NewAuthPassword(pwdRef)
	compPromptBad, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](agentAuth, inventory.NewAuthPasswordPrompt()))
	kiRule, _ := inventory.NewRuleSecretRef(inventory.ChallengeRuleMeta{Name: "pin", PromptPattern: "PIN:"}, pwdRef)
	kiAuth, _ := inventory.NewAuthKeyboardInteractive(algebraic.NewNonEmpty[inventory.ChallengeRule](kiRule))
	for _, badAuth := range []inventory.AuthMethod{inventory.NewAuthPasswordPrompt(), compPromptBad, kiAuth} {
		if _, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
			ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
			NodeID: algebraic.Some(nodeID1), Endpoint: ep, User: userOps, Auth: badAuth,
		}); !errors.Is(err, ucinv.ErrInvalidRequest) {
			t.Fatalf("不安全认证 %T 期望 ErrInvalidRequest，实际=%v", badAuth, err)
		}
	}
	assertRememberVerifiedPasswordAndPrivilege(t, ctx, h, adHoc, ep, userOps, pwdRef, pwdAuth)

	res1, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		NodeID: algebraic.Some(nodeID1), Endpoint: ep, User: userOps, Auth: keyAuth,
	})
	if err != nil || !res1.IsValid() || !res1.Node().ID().Equal(nodeID1) || res1.Node().Origin().Kind() != option.OriginManaged {
		t.Fatalf("RememberTarget(AdHoc) 失败: res=%+v err=%v", res1, err)
	}

	if _, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		NodeID: algebraic.Some(nodeID1), Endpoint: ep, User: userOps, Auth: agentAuth,
	}); !errors.Is(err, ucinv.ErrAssetAlreadyExists) {
		t.Fatalf("覆写既有 NodeID 期望 ErrAssetAlreadyExists，实际=%v", err)
	}

	res2, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		NodeID: algebraic.Some(nodeID2), Endpoint: ep, ExistingIdentityRef: algebraic.Some(res1.Identity().ID()),
	})
	gotRef2, hasRef2 := res2.Node().IdentityRef().Get()
	if err != nil || !res2.IsValid() || !hasRef2 || !gotRef2.Equal(res1.Identity().ID()) {
		t.Fatalf("RememberTarget(AdHoc+ExistingIdentityRef) 失败: res=%+v err=%v", res2, err)
	}

	epAlt, _ := ep.WithPort(10039)
	resOpaque, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		Endpoint: epAlt, User: userOps, Auth: agentAuth,
		Options: option.UnsetOptionLayer().WithPort(10039).WithUser(userOps).WithForwardAgent(true),
	})
	if err != nil || !resOpaque.IsValid() || inventory.IsBareIPLiteral(resOpaque.Node().ID().String()) {
		t.Fatalf("RememberTarget(default opaque ID) 失败: res=%+v err=%v", resOpaque, err)
	}
	if _, forbidden := resOpaque.Node().Options().FirstNodeForbiddenOptionField(); forbidden {
		t.Fatalf("RememberTarget 必须剥离 node.options 禁止字段: %+v", resOpaque.Node().Options())
	}
}

func assertRememberVerifiedPasswordAndPrivilege(
	t *testing.T,
	ctx context.Context,
	h *invTestHarness,
	adHoc inventory.NodeOrigin,
	ep netaddr.Endpoint,
	userOps option.Username,
	pwdRef secret.Ref,
	pwdAuth inventory.AuthMethod,
) {
	t.Helper()
	nodeIDPwd, _ := inventory.ParseNodeID("web-pwd-ref")
	privPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	resPwd, err := h.svc.RememberTarget(ctx, ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		NodeID: algebraic.Some(nodeIDPwd), Endpoint: ep, User: userOps, Auth: pwdAuth,
		Privilege: algebraic.Some(privPol), PrivilegePasswordRef: algebraic.Some(pwdRef),
	})
	if err != nil || !resPwd.IsValid() || !inventory.EqualAuthMethod(resPwd.Identity().Auth(), pwdAuth) {
		t.Fatalf("绑定有效 secret.Ref 的 AuthPassword 记忆建档失败: res=%+v err=%v", resPwd, err)
	}
	if gotPriv, ok := resPwd.Node().Privilege().Get(); !ok || !gotPriv.Equal(privPol) {
		t.Fatalf("RememberTarget 持久化提权策略失配: got=%v ok=%v", gotPriv, ok)
	}
	if gotRef, ok := resPwd.Node().PrivilegePasswordRef().Get(); !ok || !gotRef.Equal(pwdRef) {
		t.Fatalf("RememberTarget 持久化提权凭据引用失配: got=%v ok=%v", gotRef, ok)
	}
}

func TestEnrollTOTPAndEnrollChallenge_EndToEnd(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	h := newInvHarness(t, nil)
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident := mustTestIdentity(t, "id-mfa", "ops", agentAuth)
	if _, err := h.svc.CreateIdentity(ctx, ucinv.IdentityMutationRequest{Identity: ident}); err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	assertEnrollTOTPFlow(t, ctx, h, ident.ID())
	assertEnrollChallengeFlow(t, ctx, h, ident.ID())
}

func assertEnrollTOTPFlow(t *testing.T, ctx context.Context, h *invTestHarness, identID inventory.IdentityID) {
	t.Helper()
	if _, err := h.svc.EnrollTOTPFromBytes(ctx, ucinv.EnrollTOTPRequest{
		IdentityID: identID, TargetStore: "sim-aes256gcm",
		OTPAuthSpec: secret.OTPAuthSpec{Issuer: "XOps", Account: "ops@prod"},
		RuleMeta:    inventory.ChallengeRuleMeta{Name: "mfa-totp"},
	}, []byte("NOT!BASE32!!!")); !errors.Is(err, secret.ErrInvalidBase32) {
		t.Fatalf("非法 Base32 种子期望 secret.ErrInvalidBase32，实际=%v", err)
	}

	rawSeed := []byte("jbsw y3dp ehpk 3pxp")
	totpRes, err := h.svc.EnrollTOTPFromBytes(ctx, ucinv.EnrollTOTPRequest{
		IdentityID: identID, TargetStore: "sim-aes256gcm",
		OTPAuthSpec: secret.OTPAuthSpec{Issuer: "XOps", Account: "ops@prod", Algorithm: secret.OTPAuthSHA256, Digits: 8, Period: 60},
		RuleMeta:    inventory.ChallengeRuleMeta{Name: "mfa-totp", PromptPattern: "(?i)verification code"},
	}, rawSeed)
	if err != nil || !totpRes.IsValid() {
		t.Fatalf("EnrollTOTPFromBytes 失败: res=%+v err=%v", totpRes, err)
	}
	if !bytes.Equal(rawSeed, make([]byte, len(rawSeed))) {
		t.Fatalf("EnrollTOTPFromBytes 退出后必须清零 rawSeed")
	}
	wantURI := []byte("otpauth://totp/XOps:ops%40prod?secret=JBSWY3DPEHPK3PXP&issuer=XOps&algorithm=SHA256&digits=8&period=60")
	if err := secret.WithBytes(wantURI, func(expectBox *secret.SecretBox) error {
		return h.vault.WithSecret(ctx, totpRes.SecretRef(), func(gotBox *secret.SecretBox) error {
			if !gotBox.Equal(expectBox) {
				t.Fatalf("Vault 内存储的 otpauth URI 与规范格式不符")
			}
			return nil
		})
	}); err != nil {
		t.Fatalf("WithSecret 校验失败: %v", err)
	}

	oldTOTPRef := totpRes.SecretRef()
	totpRes2, err := h.svc.EnrollTOTPFromBytes(ctx, ucinv.EnrollTOTPRequest{
		IdentityID: identID, TargetStore: "sim-aes256gcm",
		OTPAuthSpec: secret.OTPAuthSpec{Issuer: "XOps", Account: "ops@prod"},
		RuleMeta:    inventory.ChallengeRuleMeta{Name: "mfa-totp", PromptPattern: "(?i)totp"},
		ReplaceRule: true,
	}, []byte("MFRGGZDFMZTWQ2LK"))
	if err != nil || !totpRes2.IsValid() || !totpRes2.SagaResult().OldDeleted() {
		t.Fatalf("ReplaceRule TOTP 轮换失败或未回收旧凭据: res=%+v err=%v", totpRes2, err)
	}
	if err := h.vault.WithSecret(ctx, oldTOTPRef, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("被替换旧 TOTP 凭据应已回收，实际=%v", err)
	}
}

func assertEnrollChallengeFlow(t *testing.T, ctx context.Context, h *invTestHarness, identID inventory.IdentityID) {
	t.Helper()
	unknownRef, _ := secret.NewRef("unknown-vault", "pin")
	badSecRule, _ := inventory.NewRuleSecretRef(inventory.ChallengeRuleMeta{Name: "pin", PromptPattern: "PIN:"}, unknownRef)
	if _, err := h.svc.EnrollChallenge(ctx, ucinv.EnrollChallengeRequest{
		IdentityID: identID, Rule: badSecRule,
	}); !errors.Is(err, inventory.ErrUnknownSecretStore) {
		t.Fatalf("未知存储 RuleSecretRef 期望 ErrUnknownSecretStore，实际=%v", err)
	}

	knownRef := mustTestRef(t, "chal-pin")
	putTestSecret(t, h.vault, knownRef, "123456")
	secRule, _ := inventory.NewRuleSecretRef(inventory.ChallengeRuleMeta{Name: "pin", PromptPattern: "PIN:"}, knownRef)
	if chRes1, err := h.svc.EnrollChallenge(ctx, ucinv.EnrollChallengeRequest{IdentityID: identID, Rule: secRule}); err != nil || !chRes1.IsValid() {
		t.Fatalf("EnrollChallenge(RuleSecretRef) 失败: res=%+v err=%v", chRes1, err)
	}
	if _, err := h.svc.EnrollChallenge(ctx, ucinv.EnrollChallengeRequest{
		IdentityID: identID, Rule: secRule, ReplaceRule: false,
	}); !errors.Is(err, ucinv.ErrAssetAlreadyExists) {
		t.Fatalf("重复质询规则名期望 ErrAssetAlreadyExists，实际=%v", err)
	}
	cmdRule, _ := inventory.NewRuleCommand(inventory.ChallengeRuleMeta{Name: "yubikey", PromptPattern: "Touch:"}, "/usr/local/bin/yk-code", []string{"--oath"}, algebraic.None[algebraic.Duration]())
	if _, err := h.svc.EnrollChallenge(ctx, ucinv.EnrollChallengeRequest{IdentityID: identID, Rule: cmdRule}); err != nil {
		t.Fatalf("EnrollChallenge(RuleCommand) 失败: %v", err)
	}
	loginRule, _ := inventory.NewRuleLoginPassword(inventory.ChallengeRuleMeta{Name: "login-pwd", PromptPattern: "Password:"})
	if chRes3, err := h.svc.EnrollChallenge(ctx, ucinv.EnrollChallengeRequest{IdentityID: identID, Rule: loginRule}); err != nil || !chRes3.IsValid() {
		t.Fatalf("EnrollChallenge(RuleLoginPassword) 失败: res=%+v err=%v", chRes3, err)
	}
	knownRef2 := mustTestRef(t, "chal-pin-2")
	putTestSecret(t, h.vault, knownRef2, "654321")
	secRule2, _ := inventory.NewRuleSecretRef(inventory.ChallengeRuleMeta{Name: "pin", PromptPattern: "PIN:"}, knownRef2)
	chRep, err := h.svc.EnrollChallenge(ctx, ucinv.EnrollChallengeRequest{
		IdentityID: identID, Rule: secRule2, ReplaceRule: true, GCUnreferencedOldSecrets: true,
	})
	if err != nil || len(chRep.Mutation().DeletedSecrets()) != 1 || !chRep.Mutation().DeletedSecrets()[0].Equal(knownRef) {
		t.Fatalf("EnrollChallenge 替换并 GC 旧凭据失败: res=%+v err=%v", chRep, err)
	}
}
