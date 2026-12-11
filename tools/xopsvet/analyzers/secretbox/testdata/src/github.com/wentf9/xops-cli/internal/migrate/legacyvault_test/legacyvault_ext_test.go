package legacyvault_test

import (
	"testing"

	"github.com/wentf9/xops-cli/core/domain/secret"
)

func TestExternalLegacyVaultCannotUsePlaintext(t *testing.T) {
	_ = secret.WithBytes([]byte("pw"), func(box *secret.SecretBox) error {
		return box.Use(func(plain []byte) error { // want "禁止在白名单.*调用或引用 SecretBox.Use"
			_ = len(plain)
			return nil
		})
	})
}
