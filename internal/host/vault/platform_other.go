//go:build !windows && !darwin && !linux

package vault

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

type unsupportedOSKeychain struct{}

func NewPlatformOSKeychain(_ ports.EnvPort, _ ports.Entropy) (ports.SecretVault, error) {
	return unsupportedOSKeychain{}, nil
}

func (unsupportedOSKeychain) ProbeAvailable(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return ports.ErrUnsupported
}

//xops:syncclosure
//xops:borrowed
func (unsupportedOSKeychain) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	if !ref.IsValid() {
		return ports.ErrInvalidArgument
	}
	return ports.ErrUnsupported
}

func (unsupportedOSKeychain) PutAndVerify(ctx context.Context, ref secret.Ref, box *secret.SecretBox) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if !ref.IsValid() || !box.IsValid() {
		return ports.ErrInvalidArgument
	}
	return ports.ErrUnsupported
}

func (unsupportedOSKeychain) Delete(ctx context.Context, ref secret.Ref) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if !ref.IsValid() {
		return ports.ErrInvalidArgument
	}
	return ports.ErrUnsupported
}
