//go:build darwin

package vault

import (
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/keychain"
)

func NewPlatformOSKeychain(_ ports.EnvPort, _ ports.Entropy) (ports.SecretVault, error) {
	return keychain.NewStore(), nil
}
