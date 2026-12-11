//go:build !darwin

package legacyvault

import (
	"context"

	"github.com/wentf9/xops-cli/core/ports"
)

func VerifyMacOSLegacySlot(ctx context.Context, store, item string) (MacOSLegacySlotResult, error) {
	if err := checkLegacyKeychainArgs(ctx, store, item); err != nil {
		return MacOSLegacySlotResult{}, err
	}
	return MacOSLegacySlotResult{}, ports.ErrUnsupported
}
