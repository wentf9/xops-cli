//go:build windows

package legacyvault

import "github.com/wentf9/xops-cli/internal/host/vault/wincred"

func NewPlatformLegacyKeychainReader(_ KeychainBridgeSpec) (LegacyKeychainReader, error) {
	return wincred.NewStore(), nil
}
