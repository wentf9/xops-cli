package legacyvault_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
	"golang.org/x/crypto/ssh"
)

func marshalEncryptedKeyPEM(t *testing.T, priv any, passphrase string) ([]byte, inventory.KeyFingerprint) {
	t.Helper()
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "test-key", []byte(passphrase))
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase 失败: %v", err)
	}
	pemBytes := pem.EncodeToMemory(block)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey 失败: %v", err)
	}
	fp, err := inventory.ParseKeyFingerprint(ssh.FingerprintSHA256(signer.PublicKey()))
	if err != nil {
		t.Fatalf("ParseKeyFingerprint 失败: %v", err)
	}
	return pemBytes, fp
}

func assertDeriveFingerprintMatchAndRejectWrongPass(t *testing.T, pemBytes []byte, pass string, want inventory.KeyFingerprint) {
	t.Helper()
	if err := secret.WithBytes([]byte(pass), func(box *secret.SecretBox) error {
		got, dErr := legacyvault.DeriveEncryptedPrivateKeyFingerprint(pemBytes, box)
		if dErr != nil {
			t.Fatalf("DeriveEncryptedPrivateKeyFingerprint 失败: %v", dErr)
		}
		if !got.Equal(want) {
			t.Fatalf("指纹不匹配: got=%s want=%s", got.String(), want.String())
		}
		return nil
	}); err != nil {
		t.Fatalf("WithBytes 失败: %v", err)
	}
	if err := secret.WithBytes([]byte("wrong-passphrase-secret"), func(wrongBox *secret.SecretBox) error {
		got, dErr := legacyvault.DeriveEncryptedPrivateKeyFingerprint(pemBytes, wrongBox)
		if !errors.Is(dErr, ports.ErrAuthFailed) || got.IsValid() {
			t.Fatalf("错误口令返回 (%v, %v), 期望 (invalid, ErrAuthFailed)", got, dErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithBytes(wrong) 失败: %v", err)
	}
}

func TestDeriveEncryptedPrivateKeyFingerprint_Ed25519AndRSA(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成 Ed25519 密钥失败: %v", err)
	}
	edPEM, edWant := marshalEncryptedKeyPEM(t, edPriv, "ed25519-passphrase")

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成 RSA 密钥失败: %v", err)
	}
	rsaPEM, rsaWant := marshalEncryptedKeyPEM(t, rsaPriv, "rsa-passphrase-2048")

	t.Run("Ed25519", func(t *testing.T) {
		assertDeriveFingerprintMatchAndRejectWrongPass(t, edPEM, "ed25519-passphrase", edWant)
	})
	t.Run("RSA2048", func(t *testing.T) {
		assertDeriveFingerprintMatchAndRejectWrongPass(t, rsaPEM, "rsa-passphrase-2048", rsaWant)
	})
}

func TestDeriveEncryptedPrivateKeyFingerprint_ValidationGuards(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成测试密钥失败: %v", err)
	}
	edPEM, _ := marshalEncryptedKeyPEM(t, edPriv, "valid-pass")

	if _, err := legacyvault.DeriveEncryptedPrivateKeyFingerprint(nil, nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("空 PEM = %v, 期望 ErrInvalidArgument", err)
	}
	oversized := make([]byte, legacyvault.MaxPrivateKeyPEMBytes+1)
	if _, err := legacyvault.DeriveEncryptedPrivateKeyFingerprint(oversized, nil); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("超限 PEM = %v, 期望 ErrLimitExceeded", err)
	}
	if _, err := legacyvault.DeriveEncryptedPrivateKeyFingerprint(edPEM, nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("nil SecretBox = %v, 期望 ErrInvalidArgument", err)
	}
	var zeroBox secret.SecretBox
	if _, err := legacyvault.DeriveEncryptedPrivateKeyFingerprint(edPEM, &zeroBox); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 SecretBox = %v, 期望 ErrInvalidArgument", err)
	}
	if err := secret.WithBytes([]byte("valid-pass"), func(box *secret.SecretBox) error {
		if _, dErr := legacyvault.DeriveEncryptedPrivateKeyFingerprint([]byte("not-a-pem"), box); !errors.Is(dErr, ports.ErrCorruptData) {
			t.Fatalf("损坏 PEM = %v, 期望 ErrCorruptData", dErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithBytes 失败: %v", err)
	}
}
