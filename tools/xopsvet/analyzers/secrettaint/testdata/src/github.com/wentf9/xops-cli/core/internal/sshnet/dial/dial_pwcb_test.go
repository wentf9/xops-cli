package dial

import (
	"github.com/wentf9/xops-cli/core/domain/secret"
	"golang.org/x/crypto/ssh"
)

// badWhiteboxDialPWCallbackDenied 验证 ssh.PasswordCallback 窄消费钩子仅限非外置测试生产文件，
// 包内白盒 *_test.go 文件严禁享受放行。
func badWhiteboxDialPWCallbackDenied(box *secret.SecretBox) ssh.AuthMethod {
	return ssh.PasswordCallback(func() (string, error) {
		var pw string
		err := box.Use(func(plain []byte) error {
			pw = string(plain) // want "禁止将明文机密逃逸至外层变量"
			return nil
		})
		return pw, err
	})
}
