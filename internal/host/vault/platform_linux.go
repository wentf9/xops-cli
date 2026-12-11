//go:build linux

package vault

import (
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/secretservice"
)

func NewPlatformOSKeychain(env ports.EnvPort, entropy ports.Entropy) (ports.SecretVault, error) {
	return secretservice.NewStore(secretservice.Spec{
		Env:                env,
		Entropy:            entropy,
		AllowPlainFallback: true,
	})
}
