package inventory_test

import (
	"context"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubDefaultStoreKeySigner struct {
	fp inventory.KeyFingerprint
}

func (stubDefaultStoreKeySigner) ListPublicKeys(context.Context, inventory.AuthMethod) ([]ports.PublicKeyInfo, error) {
	return nil, nil
}
func (stubDefaultStoreKeySigner) Sign(context.Context, inventory.KeyFingerprint, string, []byte) (sig ports.Signature, err error) {
	return sig, ports.ErrUnsupported
}
func (s stubDefaultStoreKeySigner) InspectPrivateKeyFingerprint(context.Context, inventory.KeyPathSpec, algebraic.Option[secret.Ref]) (inventory.KeyFingerprint, error) {
	return s.fp, nil
}

func TestInventoryEnrollKeyAndTOTP_DefaultVaultStoreFallback(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	credSvc, err := credential.NewService(credential.ServiceConfig{
		Gate:              h.gate,
		Vault:             h.vault,
		Store:             h.store,
		Clock:             h.clock,
		Entropy:           h.rng.Fork(),
		DefaultVaultStore: "os_keychain",
		KnownStores:       []string{"os_keychain"},
	})
	if err != nil {
		t.Fatalf("credential.NewService: %v", err)
	}
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store:       h.store,
		Gate:        h.gate,
		Vault:       h.vault,
		KeySigner:   stubDefaultStoreKeySigner{fp: mustTestFP(t, 99)},
		Credential:  credSvc,
		Clock:       h.clock,
		Entropy:     h.rng.Fork(),
		KnownStores: []string{"os_keychain"},
	})
	if err != nil {
		t.Fatalf("inventory.NewService: %v", err)
	}

	idKey, _ := inventory.ParseIdentityID("id-key-def")
	user, _ := option.ParseUsername("ops")
	keyPath, _ := inventory.ParseKeyPathSpec("~/.ssh/id_ed25519")
	keyRes, err := invSvc.EnrollEncryptedPrivateKeyIdentityFromBytes(ctx, ucinv.EnrollEncryptedPrivateKeyRequest{
		IdentityID: idKey,
		User:       user,
		KeyPath:    keyPath,
	}, []byte("key-passphrase"))
	if err != nil {
		t.Fatalf("EnrollEncryptedPrivateKeyIdentityFromBytes: %v", err)
	}
	if keyRes.PassphraseRef().Store() != "os_keychain" {
		t.Fatalf("enroll-key 省略 TargetStore 期望落位 os_keychain，实际=%s", keyRes.PassphraseRef())
	}

	totpRes, err := invSvc.EnrollTOTPFromBytes(ctx, ucinv.EnrollTOTPRequest{
		IdentityID:  idKey,
		OTPAuthSpec: secret.OTPAuthSpec{Issuer: "Corp", Account: "ops@corp"},
	}, []byte("JBSWY3DPEHPK3PXP"))
	if err != nil {
		t.Fatalf("EnrollTOTPFromBytes: %v", err)
	}
	if totpRes.SecretRef().Store() != "os_keychain" {
		t.Fatalf("enroll-totp 省略 TargetStore 期望落位 os_keychain，实际=%s", totpRes.SecretRef())
	}
}
