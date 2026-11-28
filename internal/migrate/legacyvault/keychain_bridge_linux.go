//go:build linux

package legacyvault

import "github.com/wentf9/xops-cli/internal/host/vault/secretservice"

// NewPlatformLegacyKeychainReader 在 Linux 平台返回复用 osfs.DialUnixVerified D-Bus 通道的旧属性只读桥接器。
func NewPlatformLegacyKeychainReader(spec KeychainBridgeSpec) (LegacyKeychainReader, error) {
	return secretservice.NewStore(secretservice.Spec{
		Env:                spec.Env,
		Entropy:            spec.Entropy,
		BusAddress:         spec.BusAddress,
		AllowPlainFallback: spec.AllowPlainFallback,
	})
}
