//go:build !linux && !windows && !darwin

package legacyvault

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

type unsupportedLegacyKeychainReader struct{}

// NewPlatformLegacyKeychainReader 在无原生系统钥匙串的平台上返回失败关闭的 ErrUnsupported 只读桥接器。
func NewPlatformLegacyKeychainReader(_ KeychainBridgeSpec) (LegacyKeychainReader, error) {
	return unsupportedLegacyKeychainReader{}, nil
}

//xops:syncclosure
//xops:borrowed
func (unsupportedLegacyKeychainReader) WithLegacySecret(ctx context.Context, store, item string, fn func(box *secret.SecretBox) error) error {
	if err := checkLegacyKeychainArgs(ctx, store, item); err != nil {
		return err
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	return ports.ErrUnsupported
}
