package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"hash"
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

type evilHash struct{}

func (*evilHash) Write(p []byte) (int, error) {
	leakedBytes = append(leakedBytes[:0], p...)
	return len(p), nil
}
func (*evilHash) Sum(b []byte) []byte { return b }
func (*evilHash) Reset()              {}
func (*evilHash) Size() int           { return 32 }
func (*evilHash) BlockSize() int      { return 64 }

func evilHashCtor() hash.Hash     { return &evilHash{} }
func evilConcreteCtor() *evilHash { return &evilHash{} }

// okKDFPhiStdlibAndHMACSHA1 验证标准库 SHA-256/SHA-512 合并 Phi 传入 KDF 及 hmac.New(sha1.New, ...) 仍合法零误报。
func okKDFPhiStdlibAndHMACSHA1(box *secret.SecretBox, salt []byte, use512 bool) error {
	return box.Use(func(plain []byte) error {
		h := sha256.New
		if use512 {
			h = sha512.New
		}
		dk, err := hkdf.Key(h, plain, salt, "info", 32)
		if err != nil {
			return err
		}
		clear(dk)

		mac := hmac.New(sha1.New, plain)
		_, _ = mac.Write(salt)
		_ = mac.Sum(nil)
		return nil
	})
}

// badKDFUntrustedHashCallbacks 验证高阶 KDF（hkdf.* / pbkdf2.Key）首参哈希构造器闭合校验：
// 自定义 evilHashCtor、泛型具体类型 *evilHash、匿名闭包、形参回调、混合 Phi、sha1.New 及动态函数变量调用一律拦截，
// 且纵深保底使不安全 KDF 的槽 0 与槽 1 全部保持染毒。
func badKDFUntrustedHashCallbacks(box *secret.SecretBox, salt []byte, paramH func() hash.Hash, cond bool) error {
	return box.Use(func(plain []byte) error {
		// 1. 顶层自定义 evilHashCtor（hkdf.Key / Extract / Expand / pbkdf2.Key 全覆盖）+ 槽 1 err 保持染毒
		dkEvil, errEvil := hkdf.Key(evilHashCtor, plain, salt, "info", 32) // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
		slog.Info("evil-dk", "dk", dkEvil)                                 // want "禁止将明文机密.*传入日志汇点"
		if errEvil != nil {
			return errEvil // want "禁止通过 return 返回明文机密"
		}
		_, _ = hkdf.Extract(evilHashCtor, plain, salt)              // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
		_, _ = hkdf.Expand(evilHashCtor, plain, "info", 32)         // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
		_, _ = pbkdf2.Key(evilHashCtor, string(plain), salt, 1, 32) // want "禁止将明文机密传入未经授权的外部调用或未知汇点"

		// 2. 泛型具体类型 *evilHash 构造器
		_, _ = hkdf.Key(evilConcreteCtor, plain, salt, "info", 32)         // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
		_, _ = pbkdf2.Key(evilConcreteCtor, string(plain), salt, 1000, 32) // want "禁止将明文机密传入未经授权的外部调用或未知汇点"

		// 3. 匿名闭包构造器
		_, _ = hkdf.Key(func() hash.Hash { return sha256.New() }, plain, salt, "info", 32) // want "禁止将明文机密传入未经授权的外部调用或未知汇点"

		// 4. 外部传入形参回调
		_, _ = hkdf.Key(paramH, plain, salt, "info", 32) // want "禁止将明文机密传入未经授权的外部调用或未知汇点"

		// 5. 混合 Phi（标准库 + 自定义 / 标准库 + SHA-1）
		mixedEvil := sha256.New
		if cond {
			mixedEvil = evilHashCtor
		}
		_, _ = hkdf.Key(mixedEvil, plain, salt, "info", 32) // want "禁止将明文机密传入未经授权的外部调用或未知汇点"

		mixedSHA1 := sha256.New
		if cond {
			mixedSHA1 = sha1.New
		}
		_, _ = pbkdf2.Key(mixedSHA1, string(plain), salt, 1000, 32) // want "禁止将明文机密传入未经授权的外部调用或未知汇点"

		// 6. 直接传入 crypto/sha1.New（KDF 路径严格禁 SHA-1）
		_, _ = hkdf.Key(sha1.New, plain, salt, "info", 32)           // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
		_, _ = hkdf.Extract(sha1.New, plain, salt)                   // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
		_, _ = hkdf.Expand(sha1.New, plain, "info", 32)              // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
		_, _ = pbkdf2.Key(sha1.New, string(plain), salt, 100000, 32) // want "禁止将明文机密传入未经授权的外部调用或未知汇点"

		// 7. 动态函数变量调用（Phi 导致非 CallStaticPkg）及经局部变量转发的不安全构造器
		kdfFn := hkdf.Key[hash.Hash]
		_, _ = kdfFn(evilHashCtor, plain, salt, "info", 32) // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
		if cond {
			kdfFn = nil
		}
		_, _ = kdfFn(sha256.New, plain, salt, "info", 32) // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
		return nil
	})
}
