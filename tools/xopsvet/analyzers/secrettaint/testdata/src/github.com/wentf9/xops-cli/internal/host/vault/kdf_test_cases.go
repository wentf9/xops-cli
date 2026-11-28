package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/sha256"
	"log/slog"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/ssh"
)

// okKDFErrorSlotClean 验证 crypto/hkdf.{Key,Extract,Expand}、crypto/pbkdf2.Key 与 scrypt.Key
// 仅染毒槽 0 派生密钥切片，槽 1 error 直接 return 零假阳性，且槽 0 可合法喂入标准库 AEAD/AES 构造器。
func okKDFErrorSlotClean(box *secret.SecretBox, salt []byte) error {
	return box.Use(func(plain []byte) error {
		dk, err := hkdf.Key(sha256.New, plain, salt, "xops.vault.offline.v2.key_file.kek", 32)
		if err != nil {
			return err
		}
		defer clear(dk)
		if _, err = chacha20poly1305.NewX(dk); err != nil {
			return err
		}

		prk, err := hkdf.Extract(sha256.New, plain, salt)
		if err != nil {
			return err
		}
		defer clear(prk)
		expanded, err := hkdf.Expand(sha256.New, prk, "info", 32)
		if err != nil {
			return err
		}
		defer clear(expanded)
		block, err := aes.NewCipher(expanded)
		if err != nil {
			return err
		}
		if _, err = cipher.NewGCM(block); err != nil {
			return err
		}

		pbk, err := pbkdf2.Key(sha256.New, string(plain), salt, 100000, 32)
		if err != nil {
			return err
		}
		defer clear(pbk)
		if _, err = aes.NewCipher(pbk); err != nil {
			return err
		}

		sk, err := scrypt.Key(plain, salt, 32768, 8, 1, 32)
		if err != nil {
			return err
		}
		defer clear(sk)
		_, err = chacha20poly1305.NewX(sk)
		return err
	})
}

// badKDFDerivedKeyLeaks 验证上述 KDF 槽 0 派生密钥仍保持染毒，外泄或记日志必须拦截；
// 同时验证非 LayerCoreSSHNetDial（LayerHostVault）不得享受 ssh.PasswordCallback 窄钩子。
func badKDFDerivedKeyLeaks(box *secret.SecretBox, salt []byte) ssh.AuthMethod {
	_ = box.Use(func(plain []byte) error {
		dk, err := hkdf.Key(sha256.New, plain, salt, "info", 32)
		if err != nil {
			return err
		}
		slog.Info("hkdf-key-leak", "dk", dk) // want "禁止将明文机密.*传入日志汇点"
		leakedBytes = dk                     // want "禁止将明文机密逃逸至外层变量"

		prk, err := hkdf.Extract(sha256.New, plain, salt)
		if err != nil {
			return err
		}
		slog.Info("hkdf-extract-leak", "prk", prk) // want "禁止将明文机密.*传入日志汇点"

		exp, err := hkdf.Expand(sha256.New, prk, "info", 32)
		if err != nil {
			return err
		}
		slog.Info("hkdf-expand-leak", "exp", exp) // want "禁止将明文机密.*传入日志汇点"

		pbk, err := pbkdf2.Key(sha256.New, string(plain), salt, 100000, 32)
		if err != nil {
			return err
		}
		slog.Info("pbkdf2-leak", "pbk", pbk) // want "禁止将明文机密.*传入日志汇点"

		sk, err := scrypt.Key(plain, salt, 32768, 8, 1, 32)
		if err != nil {
			return err
		}
		slog.Info("scrypt-leak", "sk", sk) // want "禁止将明文机密.*传入日志汇点"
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
