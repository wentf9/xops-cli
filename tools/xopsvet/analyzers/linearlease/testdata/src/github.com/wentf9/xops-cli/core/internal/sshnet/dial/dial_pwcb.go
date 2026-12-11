package dial

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/crypto/ssh"
)

var globalPWLeasePtr *string

func escapePWLeasePtr(p *string) {
	globalPWLeasePtr = p
}

// okDialPWLeasePaths 验证 linearlease 对称放行生产文件 ssh.PasswordCallback 的 1/2/3 层嵌套与具名返回。
func okDialPWLeasePaths(ctx context.Context, vault ports.SecretVault, inter ports.InteractionPort, ref string, useVault bool) ssh.AuthMethod {
	_ = ssh.PasswordCallback(func() (string, error) {
		var pw string
		err := inter.PromptSecret(ctx, "password", func(box *secret.SecretBox) error {
			return box.Use(func(plain []byte) error {
				pw = string(plain)
				return nil
			})
		})
		if err != nil {
			return "", err
		}
		return pw, nil
	})
	return ssh.PasswordCallback(func() (pw string, err error) {
		if useVault {
			err = vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
				return box.Use(func(plain []byte) error {
					func() {
						pw = string(plain)
					}()
					return nil
				})
			})
		} else {
			err = inter.PromptSecret(ctx, "password", func(box *secret.SecretBox) error {
				return box.Use(func(plain []byte) error {
					pw = string(plain)
					return nil
				})
			})
		}
		if err != nil {
			return "", err
		}
		return pw, nil
	})
}

// badDialPWLeaseLeaks 验证 linearlease 对称复审 pwFn 拦截全局/外层/channel/非同步闭包/中间层/槽 1 逃逸及非机密借用。
func badDialPWLeaseLeaks(ctx context.Context, vault ports.SecretVault, ref string, ch chan string) (ssh.AuthMethod, string) {
	var outerStr string
	m := ssh.PasswordCallback(func() (string, error) {
		var pw string
		_ = vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
			err := box.Use(func(plain []byte) error {
				pw = string(plain)
				return nil
			})
			globalStr = pw // want "禁止将 //xops:borrowed 借用变量逃逸至外层变量或具名返回值"
			return err
		})
		globalStr = pw       // want "禁止将 //xops:borrowed 借用变量逃逸至外层变量或具名返回值"
		outerStr = pw        // want "禁止将 //xops:borrowed 借用变量逃逸至外层变量或具名返回值"
		ch <- pw             // want "禁止将 //xops:borrowed 借用变量发送至 channel"
		nonSyncSink(func() { // want "禁止在非同步子闭包中捕获 //xops:borrowed 借用变量"
			_ = pw
		})
		return pw, kiErrStr(pw) // want "禁止通过 return 返回 //xops:borrowed 借用变量"
	})
	_ = ssh.PasswordCallback(func() (pw string, err error) { // want "禁止通过 return 返回 //xops:borrowed 借用变量"
		defer func() {
			if err == nil {
				err = kiErrStr(pw) // want "禁止将 //xops:borrowed 借用变量逃逸至外层变量或具名返回值"
			}
		}()
		_ = vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
			return box.Use(func(plain []byte) error {
				pw = string(plain)
				return nil
			})
		})
		return pw, nil // want "禁止通过 return 返回 //xops:borrowed 借用变量"
	})
	_ = ssh.PasswordCallback(func() (string, error) {
		var pw string
		_ = withNonSecretString(func(s string) error {
			pw = s // want "禁止将 //xops:borrowed 借用变量逃逸至外层变量或具名返回值"
			return nil
		})
		return pw, nil
	})
	_ = ssh.PasswordCallback(func() (string, error) {
		var pw string
		escapePWLeasePtr(&pw)
		_ = vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
			return box.Use(func(plain []byte) error {
				pw = string(plain) // want "禁止将 //xops:borrowed 借用变量逃逸至外层变量或具名返回值"
				return nil
			})
		})
		return pw, nil
	})
	_ = vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
		_ = ssh.PasswordCallback(func() (string, error) { // want "禁止将捕获了 //xops:borrowed 变量的闭包传入非同步调用|禁止在非同步子闭包中捕获 //xops:borrowed 借用变量"
			var pw string
			_ = box.Use(func(plain []byte) error {
				pw = string(plain)
				return nil
			})
			return pw, nil
		})
		return nil
	})
	return m, outerStr
}
