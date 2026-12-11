package vault

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

type disabledVault struct{}

var _ ports.SecretVault = disabledVault{}

func NewDisabledVault() ports.SecretVault {
	return disabledVault{}
}

//xops:syncclosure
//xops:borrowed
func (disabledVault) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !ref.IsValid() {
		return ports.ErrInvalidArgument
	}
	return ports.ErrUnsupported
}

func (disabledVault) PutAndVerify(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !ref.IsValid() || !box.IsValid() {
		return ports.ErrInvalidArgument
	}
	return ports.ErrUnsupported
}

func (disabledVault) Delete(ctx context.Context, ref secret.Ref) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !ref.IsValid() {
		return ports.ErrInvalidArgument
	}
	return ports.ErrUnsupported
}
