package legacyvault

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"log/slog"
	"unsafe"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"
)

var leakedLegacyBytes []byte

type credentialW struct {
	CredentialBlob *byte
}

type dbusSecret struct {
	Value []byte
}

type legacyAEADHolder struct {
	aead cipher.AEAD
}

// okLegacyVaultCrypto 验证 LayerMigrateVault 合法消费全局密码学原语（argon2/hkdf/aes/gcm），
// 返回 hkdf.Key error 槽零误报。
func okLegacyVaultCrypto(box *secret.SecretBox, salt, nonce []byte) ([]byte, error) {
	var sealed []byte
	err := box.Use(func(plain []byte) error {
		kek1 := argon2.IDKey(plain, salt, 3, 64*1024, 1, 32)
		defer clear(kek1)
		b1, err := aes.NewCipher(kek1)
		if err != nil {
			return err
		}
		if _, err = cipher.NewGCM(b1); err != nil {
			return err
		}

		kek2, err := hkdf.Key(sha256.New, plain, salt, "XOps/encrypted-file/v1/key-file-wrap", 32)
		if err != nil {
			return err
		}
		defer clear(kek2)
		b2, err := aes.NewCipher(kek2)
		if err != nil {
			return err
		}
		gcm, err := cipher.NewGCM(b2)
		if err != nil {
			return err
		}
		sealed = gcm.Seal(nil, nonce, plain, nil)
		return nil
	})
	return sealed, err
}

// badLegacyVaultNoNarrowVaultHooks 验证 sinks_narrow_vault.go 与 LayerHostVault 私有 AEAD 钩子
// 零向 LayerMigrateVault 扩张，且明文/派生密钥泄漏一律拦截。
func badLegacyVaultNoNarrowVaultHooks(
	ctx context.Context,
	box *secret.SecretBox,
	proc *windows.LazyProc,
	pp ports.ProcessPort,
	salt, key, nonce []byte,
) ssh.AuthMethod {
	var holder legacyAEADHolder
	holder.aead, _ = chacha20poly1305.NewX(key)

	_ = box.Use(func(plain []byte) error {
		kek, err := hkdf.Key(sha256.New, plain, salt, "info", 32)
		if err != nil {
			return err
		}
		slog.Info("legacy-kek-leak", "k", kek) // want "禁止将明文机密.*传入日志汇点"
		leakedLegacyBytes = kek                // want "禁止将明文机密逃逸至外层变量"

		var cred credentialW
		cred.CredentialBlob = &plain[0]                         // want "禁止将明文机密存入结构体或非字节切片容器字面量"
		_, _, _ = proc.Call(uintptr(unsafe.Pointer(&plain[0]))) // want "禁止将明文机密传入未经授权的外部调用或未知汇点"

		var ds dbusSecret
		ds.Value = plain // want "禁止将明文机密存入结构体或非字节切片容器字面量"

		_, _ = pp.Run(ctx, ports.ProcessSpec{Command: "pass"}, bytes.NewReader(plain)) // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
		_ = holder.aead.Seal(nil, nonce, plain, nil)                                   // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
		return nil
	})

	return ssh.PasswordCallback(func() (string, error) {
		var pw string
		err := box.Use(func(plain []byte) error {
			pw = string(plain) // want "禁止将明文机密逃逸至外层变量"
			return nil
		})
		return pw, err
	})
}
