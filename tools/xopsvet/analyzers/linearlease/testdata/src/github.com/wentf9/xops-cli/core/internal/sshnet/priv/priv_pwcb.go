package priv

import (
	"github.com/wentf9/xops-cli/core/domain/secret"
	"golang.org/x/crypto/ssh"
)

func badPrivPWLeaseDenied(box *secret.SecretBox) ssh.AuthMethod {
	return ssh.PasswordCallback(func() (string, error) {
		var pw string
		err := box.Use(func(plain []byte) error {
			pw = string(plain) // want "禁止将 //xops:borrowed 借用变量逃逸至外层变量或具名返回值"
			return nil
		})
		return pw, err
	})
}
