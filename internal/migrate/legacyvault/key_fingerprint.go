package legacyvault

import (
	"crypto/x509"
	"errors"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/crypto/ssh"
)

// DeriveEncryptedPrivateKeyFingerprint 在借用口令作用域内解密加密 SSH 私钥 PEM 并推导规范 OpenSSH SHA-256 公钥指纹。
//
// 本函数为 ADR-018 INV-F1 极窄无状态辅助：供 LayerMigrate（transform）在 <key>.pub 缺失或失配时委派调用，
// 在不向 LayerMigrate 扩张明文白名单的前提下完成加密私钥指纹补算，确保口令与私钥明文零逃逸。
func DeriveEncryptedPrivateKeyFingerprint(
	privKeyPEM []byte,
	//xops:borrowed
	passphrase *secret.SecretBox,
) (inventory.KeyFingerprint, error) {
	var zero inventory.KeyFingerprint
	if len(privKeyPEM) == 0 {
		return zero, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "private_key_pem"))
	}
	if len(privKeyPEM) > MaxPrivateKeyPEMBytes {
		return zero, domi18n.EF(
			ports.ErrLimitExceeded,
			domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "private_key_pem"),
			domi18n.Int("size", len(privKeyPEM)),
			domi18n.Int("limit", MaxPrivateKeyPEMBytes),
		)
	}
	if !passphrase.IsValid() {
		return zero, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretBox)
	}

	var fpStr string
	err := passphrase.Use(func(pw []byte) error {
		signer, parseErr := ssh.ParsePrivateKeyWithPassphrase(privKeyPEM, pw)
		if parseErr != nil {
			return classifyPrivateKeyDecryptError(parseErr)
		}
		fpStr = ssh.FingerprintSHA256(signer.PublicKey())
		return nil
	})
	if err != nil {
		return zero, err
	}
	return inventory.ParseKeyFingerprint(fpStr)
}

// classifyPrivateKeyDecryptError 将 x/crypto/ssh 解密错误归一为不泄露任何密钥/口令片段的结构化哨兵错误。
func classifyPrivateKeyDecryptError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, x509.IncorrectPasswordError) {
		return ports.ErrAuthFailed
	}
	var missingErr *ssh.PassphraseMissingError
	if errors.As(err, &missingErr) {
		return ports.ErrAuthFailed
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "incorrect passphrase") ||
		strings.Contains(msg, "decryption password incorrect") ||
		strings.Contains(msg, "cannot decode encrypted private keys") {
		return ports.ErrAuthFailed
	}
	return domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "private_key_pem"))
}
