package dial

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/crypto/ssh"
)

// badWhiteboxDialPWLeaseDenied 验证白盒 *_test.go 文件严禁享受 ssh.PasswordCallback 窄模式豁免。
func badWhiteboxDialPWLeaseDenied(ctx context.Context, vault ports.SecretVault, ref string) ssh.AuthMethod {
	return ssh.PasswordCallback(func() (string, error) {
		var pw string
		err := vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
			return box.Use(func(plain []byte) error {
				pw = string(plain) // want "禁止将 //xops:borrowed 借用变量逃逸至外层变量或具名返回值"
				return nil
			})
		})
		return pw, err
	})
}
