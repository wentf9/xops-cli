package inventory_test

import (
	"context"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

// TestResolveTarget_CredentialScopeInvariantGuard 验证 INV-E2 凭据作用域守卫：
//  1. 符号节点叠加 -o HostName=evil / -p 2222 / other@node 时，强制剥离托管 Vault 密码、PrivilegePasswordRef 与 Privilege；
//  2. 同主机 -o HostName=10.0.0.1 保留托管凭据。
func TestResolveTarget_CredentialScopeInvariantGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	h := newInvHarness(t, nil)
	refPass, _ := secret.NewRef(testStoreName, "prod-pass")
	refPriv, _ := secret.NewRef(testStoreName, "prod-sudo")
	authPass, _ := inventory.NewAuthPassword(refPass)
	privPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})

	hostVM := mustHostWithAliases(t, "h-vm", "10.0.0.1", 10039)
	identRoot := mustIdentWithAuth(t, "id-root", "root", authPass)
	mustCreateHost(t, h.svc, hostVM)
	mustCreateIdentity(t, h.svc, identRoot)
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-vm39"), HostRef: hostVM.ID(), IdentityRef: algebraic.Some(identRoot.ID()),
		Privilege: algebraic.Some(privPol), PrivilegePasswordRef: algebraic.Some(refPriv),
		Origin: inventory.NewOriginManaged(),
	}))

	evilHN, _ := option.ParseHostNameSpec("10.0.0.99")
	sameHN, _ := option.ParseHostNameSpec("10.0.0.1")
	otherUser, _ := option.ParseUsername("attacker")

	// 1. CLI 覆写 HostName / Port / User 均须剥离托管 Vault 密码与提权凭据。
	divergeCases := []struct {
		name string
		req  ucinv.ResolveTargetRequest
	}{
		{"cli_hostname_redirect", ucinv.ResolveTargetRequest{Target: "prod-vm39", CLIOptions: option.UnsetOptionLayer().WithHostName(evilHN)}},
		{"cli_port_override", ucinv.ResolveTargetRequest{Target: "prod-vm39", CLIOptions: option.UnsetOptionLayer().WithPort(2222)}},
		{"inline_user_override", ucinv.ResolveTargetRequest{Target: "attacker@prod-vm39"}},
		{"cli_user_override", ucinv.ResolveTargetRequest{Target: "prod-vm39", CLIOptions: option.UnsetOptionLayer().WithUser(otherUser)}},
	}
	for _, tc := range divergeCases {
		rt, err := h.svc.ResolveTarget(ctx, tc.req)
		if err != nil {
			t.Fatalf("%s: ResolveTarget 失败: %v", tc.name, err)
		}
		leaf, _ := rt.Plan().Target()
		assertNoVaultPasswordRef(t, tc.name, leaf.Auth(), refPass)
		if rt.PrivilegePasswordRef().IsSome() || rt.Privilege().IsSome() {
			t.Fatalf("%s: 偏离作用域时必须剥离 PrivilegePasswordRef 与 Privilege", tc.name)
		}
	}

	// 2. 与原主机一致的 -o HostName=10.0.0.1 不误剥离托管凭据。
	rtSame, err := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target:     "prod-vm39",
		CLIOptions: option.UnsetOptionLayer().WithHostName(sameHN),
	})
	if err != nil {
		t.Fatalf("same HostName ResolveTarget: %v", err)
	}
	leafSame, _ := rtSame.Plan().Target()
	assertPasswordRefEqual(t, "same_hostname", leafSame.Auth(), refPass)
	if !rtSame.PrivilegePasswordRef().IsSome() {
		t.Fatal("same HostName 应保留 PrivilegePasswordRef")
	}
}

// TestResolveTarget_ManagedAuthCompileWithIdentityFileOverrides 验证托管节点认证编译：
//  1. -o IdentityFile=none 仅移除 *AuthPrivateKey，完整保留 Vault *AuthPassword 与 *AuthKeyboardInteractive（TOTP）；
//  2. -i <key> 替换公钥段的同时保留原有 TOTP *AuthKeyboardInteractive；
//  3. 策略层 CertificateFiles 合并至托管 *AuthPrivateKey 并保留 KeyPassphraseBinding（INV-F1）。
func TestResolveTarget_ManagedAuthCompileWithIdentityFileOverrides(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	h := newInvHarness(t, nil)
	refPass, _ := secret.NewRef(testStoreName, "mfa-pass")
	refTOTP, _ := secret.NewRef(testStoreName, "mfa-totp")
	refPP, _ := secret.NewRef(testStoreName, "key-pp")
	fp, _ := inventory.ParseKeyFingerprint("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	binding, _ := inventory.NewKeyPassphraseBinding(refPP, fp)

	kp, _ := inventory.ParseKeyPathSpec("~/.ssh/id_prod")
	authPK, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.Some(binding), nil)
	authPW, _ := inventory.NewAuthPassword(refPass)
	totpRule, _ := inventory.NewRuleTOTP(inventory.ChallengeRuleMeta{Name: "otp", PromptPattern: "code"}, refTOTP)
	authKI, _ := inventory.NewAuthKeyboardInteractive(algebraic.NewNonEmpty[inventory.ChallengeRule](totpRule))
	authComp, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](authPK, authPW, authKI))

	hostM := mustHostWithAliases(t, "h-mfa", "10.0.0.50", 22)
	idM := mustIdentWithAuth(t, "id-mfa", "ops", authComp)
	certList, _ := option.ParsePathListEntries([]string{"~/.ssh/id_prod-cert.pub"})
	mustCreateHost(t, h.svc, hostM)
	mustCreateIdentity(t, h.svc, idM)
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "mfa-node"), HostRef: hostM.ID(), IdentityRef: algebraic.Some(idM.ID()),
		Options: option.UnsetOptionLayer().WithCertificateFiles(certList),
		Origin:  inventory.NewOriginManaged(),
	}))

	// 1. 默认路径：保留顺序且合并 Tier-2 CertificateFiles + 保留 INV-F1 PassphraseBinding。
	rtNorm, err := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "mfa-node"})
	if err != nil {
		t.Fatalf("ResolveTarget(mfa-node): %v", err)
	}
	leafNorm, _ := rtNorm.Plan().Target()
	compNorm, ok := leafNorm.Auth().(*inventory.AuthComposite)
	if !ok || len(compNorm.Methods()) != 3 {
		t.Fatalf("常规路径应保留 3 段复合认证: %T", leafNorm.Auth())
	}
	pkNorm, ok := compNorm.Methods()[0].(*inventory.AuthPrivateKey)
	if !ok || !pkNorm.Passphrase().IsSome() || len(pkNorm.CertPaths()) != 1 {
		t.Fatalf("托管私钥应保留 INV-F1 并合并 CertificateFiles: %+v", compNorm.Methods()[0])
	}

	// 2. -o IdentityFile=none：仅移除私钥，保留 Vault 密码与 TOTP。
	rtNone, err := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target:     "mfa-node",
		CLIOptions: option.UnsetOptionLayer().WithIdentityFiles(option.DisabledPathList()),
	})
	if err != nil {
		t.Fatalf("ResolveTarget(-o IdentityFile=none): %v", err)
	}
	leafNone, _ := rtNone.Plan().Target()
	assertAuthContains(t, "idfile_none", leafNone.Auth(), false, true, true)

	// 3. -i /tmp/cli_key：使用 CLI 私钥同时保留原 TOTP 规则。
	cliKey, _ := option.ParsePathListEntries([]string{"/tmp/cli_key"})
	rtCLIKey, err := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target:     "mfa-node",
		CLIOptions: option.UnsetOptionLayer().WithIdentityFiles(cliKey).WithBatchMode(true),
	})
	if err != nil {
		t.Fatalf("ResolveTarget(-i cli_key): %v", err)
	}
	leafCLI, _ := rtCLIKey.Plan().Target()
	assertAuthContains(t, "cli_key", leafCLI.Auth(), true, false, true)
}

func assertNoVaultPasswordRef(t *testing.T, label string, auth inventory.AuthMethod, forbidden secret.Ref) {
	t.Helper()
	switch v := auth.(type) {
	case *inventory.AuthPassword:
		if ref, ok := v.PasswordRef().Get(); ok && ref.Equal(forbidden) {
			t.Fatalf("%s: 严禁泄露原节点 Vault 密码引用 %s", label, forbidden)
		}
	case *inventory.AuthComposite:
		for _, sub := range v.Methods() {
			assertNoVaultPasswordRef(t, label, sub, forbidden)
		}
	case *inventory.AuthPrivateKey, *inventory.AuthAgent, *inventory.AuthKeyboardInteractive:
		return
	default:
		t.Fatalf("%s: 未知认证变体 %T", label, auth)
	}
}

func assertAuthContains(t *testing.T, label string, auth inventory.AuthMethod, wantPK, wantPW, wantKI bool) {
	t.Helper()
	var hasPK, hasPW, hasKI bool
	var walk func(inventory.AuthMethod)
	walk = func(m inventory.AuthMethod) {
		switch v := m.(type) {
		case *inventory.AuthPrivateKey:
			hasPK = true
		case *inventory.AuthPassword:
			hasPW = true
		case *inventory.AuthKeyboardInteractive:
			hasKI = true
		case *inventory.AuthComposite:
			for _, sub := range v.Methods() {
				walk(sub)
			}
		case *inventory.AuthAgent:
			return
		default:
			t.Fatalf("%s: 未知认证变体 %T", label, m)
		}
	}
	walk(auth)
	if hasPK != wantPK || hasPW != wantPW || hasKI != wantKI {
		t.Fatalf("%s: auth flags (pk=%v pw=%v ki=%v), want (%v %v %v)", label, hasPK, hasPW, hasKI, wantPK, wantPW, wantKI)
	}
}
