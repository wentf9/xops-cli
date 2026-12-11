//go:build linux

package legacyvault

import "github.com/wentf9/xops-cli/internal/host/vault/secretservice"

func NewPlatformLegacyKeychainReader(spec KeychainBridgeSpec) (LegacyKeychainReader, error) {
	return secretservice.NewStore(secretservice.Spec{
		Env:                spec.Linux.Env,
		Entropy:            spec.Linux.Entropy,
		BusAddress:         spec.Linux.BusAddress,
		AllowPlainFallback: spec.Linux.AllowPlainFallback,
	})
}
