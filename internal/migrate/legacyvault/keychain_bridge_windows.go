//go:build windows

package legacyvault

import "github.com/wentf9/xops-cli/internal/host/vault/wincred"

// NewPlatformLegacyKeychainReader 在 Windows 平台返回仅读旧 TargetName（"xops:<store>/<item>"）的只读桥接器。
func NewPlatformLegacyKeychainReader(_ KeychainBridgeSpec) (LegacyKeychainReader, error) {
	return wincred.NewStore(), nil
}
