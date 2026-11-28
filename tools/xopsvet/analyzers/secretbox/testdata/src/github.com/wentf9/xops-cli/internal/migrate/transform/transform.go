package transform

import "github.com/wentf9/xops-cli/core/domain/secret"

func badMigrateTransformUse(box *secret.SecretBox) error {
	return box.Use(func(plain []byte) error { // want "禁止在白名单.*调用或引用 SecretBox.Use"
		_ = len(plain)
		return nil
	})
}
