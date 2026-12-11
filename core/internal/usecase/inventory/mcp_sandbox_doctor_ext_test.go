package inventory_test

import (
	"context"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

type trapKeySigner struct {
	calls atomic.Int32
}

func (*trapKeySigner) ListPublicKeys(context.Context, inventory.AuthMethod) ([]ports.PublicKeyInfo, error) {
	return nil, ports.ErrUnsupported
}
func (*trapKeySigner) Sign(context.Context, inventory.KeyFingerprint, string, []byte) (ports.Signature, error) {
	return algebraic.Zero[ports.Signature](), ports.ErrUnsupported
}
func (s *trapKeySigner) InspectPrivateKeyFingerprint(context.Context, inventory.KeyPathSpec, algebraic.Option[secret.Ref]) (inventory.KeyFingerprint, error) {
	s.calls.Add(1)
	return algebraic.Zero[inventory.KeyFingerprint](), ports.ErrPermissionDenied
}

func TestForMCPSandbox_DoctorClearsKeySignerAndHonestLockedVault(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	h := newInvHarness(t, nil)
	trap := &trapKeySigner{}
	svcWithTrap, err := ucinv.NewService(ucinv.ServiceConfig{
		Env: mustLocalEnv(t, nil), Store: h.store, Gate: h.gate, Vault: h.vault,
		VaultControl: h.vault, KeySigner: trap, Interaction: h.ui,
		Clock: h.clock, Entropy: h.rng.Fork(), KnownStores: []string{testStoreName},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	iid, _ := inventory.ParseIdentityID("id-keys")
	user, _ := option.ParseUsername("ops")
	kp1, _ := inventory.ParseKeyPathSpec("/home/ops/.ssh/id_ed25519")
	kp2, _ := inventory.ParseKeyPathSpec("/home/ops/.ssh/id_rsa")
	keyAuth, err := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp1, kp2), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	if err != nil {
		t.Fatalf("NewAuthPrivateKey: %v", err)
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: keyAuth})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	if _, err := svcWithTrap.CreateIdentity(ctx, ucinv.IdentityMutationRequest{Identity: ident}); err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	if err := h.vault.Lock(ctx); err != nil {
		t.Fatalf("vault.Lock: %v", err)
	}

	mcpSvc := svcWithTrap.ForMCPSandbox()
	rep, err := mcpSvc.Doctor(ctx, ucinv.DoctorRequest{CheckPrivateKeys: true, CheckVaultSecrets: false})
	if err != nil {
		t.Fatalf("mcpSvc.Doctor(checkKeys=true, checkVault=false): %v", err)
	}
	assertMCPSandboxDoctorUnprobed(t, rep, trap)

	repProbe, err := mcpSvc.Doctor(ctx, ucinv.DoctorRequest{CheckPrivateKeys: false, CheckVaultSecrets: true})
	if err != nil || !repProbe.Healthy || !hasSandboxFinding(repProbe.Findings, ucinv.DoctorSeverityWarn, "vault_locked") {
		t.Fatalf("CheckVaultSecrets=true 且 Vault 锁定时期望 Healthy=true + warn: vault_locked，实际 rep=%+v err=%v", repProbe, err)
	}

	parentRep, err := svcWithTrap.Doctor(ctx, ucinv.DoctorRequest{CheckPrivateKeys: true, CheckVaultSecrets: false})
	if err != nil || trap.calls.Load() != 2 || parentRep.Healthy {
		t.Fatalf("父 Service 应保留原始 keySigner（2 把私钥各检 1 次并报错），实际 err=%v calls=%d healthy=%v", err, trap.calls.Load(), parentRep.Healthy)
	}
}

func assertMCPSandboxDoctorUnprobed(t *testing.T, rep ucinv.DoctorReport, trap *trapKeySigner) {
	t.Helper()
	if !rep.Healthy || trap.calls.Load() != 0 {
		t.Fatalf("MCP 沙盒 Doctor 期望 Healthy=true 且 0 次 keySigner 调用，实际 healthy=%v calls=%d", rep.Healthy, trap.calls.Load())
	}
	if st, ok := rep.VaultStatus.Get(); !ok || st.State() != ports.VaultStateLocked {
		t.Fatalf("VaultStatus 应如实报告 locked，实际=%v", rep.VaultStatus)
	}
	if hasSandboxSeverity(rep.Findings, ucinv.DoctorSeverityError) || hasSandboxFinding(rep.Findings, ucinv.DoctorSeverityWarn, "vault_locked") {
		t.Fatalf("MCP 沙盒无探活 Doctor 不应产生 error 或 vault_locked 警告: %+v", rep.Findings)
	}
	assertKeySignerUnavailableWarn(t, rep.Findings)
}

func assertKeySignerUnavailableWarn(t *testing.T, findings []ucinv.DoctorFinding) {
	t.Helper()
	for _, f := range findings {
		if f.Severity == ucinv.DoctorSeverityWarn && f.Code == "key_signer_unavailable" {
			if msg, ok := f.Localized.Get(); !ok || msg.ID() != domi18n.KeyUCDoctorKeySignerUnavail {
				t.Fatalf("key_signer_unavailable Localized 失配: %+v", f)
			}
			return
		}
	}
	t.Fatalf("MCP 沙盒 Doctor(CheckPrivateKeys=true) 期望发射 warn: key_signer_unavailable，实际=%+v", findings)
}

func hasSandboxFinding(findings []ucinv.DoctorFinding, sev ucinv.DoctorSeverity, code string) bool {
	for _, f := range findings {
		if f.Severity == sev && f.Code == code {
			return true
		}
	}
	return false
}

func hasSandboxSeverity(findings []ucinv.DoctorFinding, sev ucinv.DoctorSeverity) bool {
	for _, f := range findings {
		if f.Severity == sev {
			return true
		}
	}
	return false
}

func TestForMCPSandbox_AdHocOmitsImplicitDefaultPrivateKeys(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	h := newInvHarness(t, nil)
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Env: mustLocalEnv(t, nil), Store: h.store, Gate: h.gate, Vault: h.vault,
		Clock: h.clock, Entropy: h.rng.Fork(), KnownStores: []string{testStoreName},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	mcpSvc := svc.ForMCPSandbox()

	mcpTarget, err := mcpSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "ops@10.88.1.9:22"})
	if err != nil {
		t.Fatalf("mcpSvc.ResolveTarget: %v", err)
	}
	mcpHop, _ := mcpTarget.Plan().Target()
	if authContainsPrivateKey(mcpHop.Auth()) {
		t.Fatalf("MCP 沙箱 Ad-Hoc 目标未配全局 identity_files 时严禁合成默认 ~/.ssh/id_* 私钥，实际=%#v", mcpHop.Auth())
	}

	cliTarget, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "ops@10.88.1.9:22"})
	if err != nil {
		t.Fatalf("svc.ResolveTarget: %v", err)
	}
	cliHop, _ := cliTarget.Plan().Target()
	if !authContainsPrivateKey(cliHop.Auth()) {
		t.Fatalf("父 CLI Service Ad-Hoc 目标应保留默认 ~/.ssh/id_* 候选，实际=%#v", cliHop.Auth())
	}
}

func authContainsPrivateKey(m inventory.AuthMethod) bool {
	switch v := m.(type) {
	case *inventory.AuthPrivateKey:
		return true
	case *inventory.AuthComposite:
		for _, sub := range v.Methods() {
			if authContainsPrivateKey(sub) {
				return true
			}
		}
		return false
	case *inventory.AuthPassword, *inventory.AuthAgent, *inventory.AuthKeyboardInteractive:
		return false
	default:
		return false
	}
}
