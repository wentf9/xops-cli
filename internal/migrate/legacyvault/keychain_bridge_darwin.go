//go:build darwin

package legacyvault

import (
	"context"

	"github.com/wentf9/xops-cli/internal/host/vault/keychain"
)

func NewPlatformLegacyKeychainReader(_ KeychainBridgeSpec) (LegacyKeychainReader, error) {
	return keychain.NewStore(), nil
}

func VerifyMacOSLegacySlot(ctx context.Context, store, item string) (MacOSLegacySlotResult, error) {
	return VerifyMacOSLegacySlotWithProber(ctx, keychain.NewStore(), store, item)
}
