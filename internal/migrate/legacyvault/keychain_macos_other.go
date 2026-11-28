//go:build !darwin

package legacyvault

import (
	"context"

	"github.com/wentf9/xops-cli/core/ports"
)

// VerifyMacOSLegacySlot 在非 macOS 平台上先校验基础参数，再失败关闭返回 ports.ErrUnsupported。
func VerifyMacOSLegacySlot(ctx context.Context, store, item string) (MacOSLegacySlotResult, error) {
	if err := checkLegacyKeychainArgs(ctx, store, item); err != nil {
		return MacOSLegacySlotResult{}, err
	}
	return MacOSLegacySlotResult{}, ports.ErrUnsupported
}
