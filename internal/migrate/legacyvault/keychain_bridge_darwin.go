//go:build darwin

package legacyvault

import (
	"context"

	"github.com/wentf9/xops-cli/internal/host/vault/keychain"
)

// NewPlatformLegacyKeychainReader 在 macOS 平台返回仅读旧槽位（service="xops:<store>", account="<item>"）的只读桥接器。
func NewPlatformLegacyKeychainReader(_ KeychainBridgeSpec) (LegacyKeychainReader, error) {
	return keychain.NewStore(), nil
}

// VerifyMacOSLegacySlot 在 macOS 平台以无交互只读模式核验旧 Keychain 槽位状态，严禁原地修改或覆盖条目。
func VerifyMacOSLegacySlot(ctx context.Context, store, item string) (MacOSLegacySlotResult, error) {
	return VerifyMacOSLegacySlotWithProber(ctx, keychain.NewStore(), store, item)
}
