package vault

import (
	"context"
	"errors"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type vaultUnwrapper interface {
	unwrapVault() ports.SecretVault
}

//xops:opaque
//xops:failclosed
type ReadOnlyVault struct {
	inner ports.SecretVault
	valid bool
}

func NewReadOnlyVault(inner ports.SecretVault) (*ReadOnlyVault, error) {
	if inner == nil {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "ReadOnlyVault.inner"))
	}
	if ro, ok := inner.(*ReadOnlyVault); ok {
		if !ro.valid || ro.inner == nil {
			return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "ReadOnlyVault"))
		}
		return ro, nil
	}
	return &ReadOnlyVault{inner: inner, valid: true}, nil
}

//xops:syncclosure
//xops:borrowed
func (r *ReadOnlyVault) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	if fn == nil {
		if ctx == nil {
			return ports.ErrNilContext
		}
		return ports.ErrNilCallback
	}
	if err := r.checkBase(ctx, ref); err != nil {
		return err
	}
	return r.inner.WithSecret(ctx, ref, func(box *secret.SecretBox) error { return fn(box) })
}

func (r *ReadOnlyVault) PutAndVerify(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	if err := r.checkBase(ctx, ref); err != nil {
		return err
	}
	if !box.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretBox)
	}
	return domi18n.EF(
		ports.ErrPermissionDenied,
		domi18n.KeyCommonStateForbidden,
		domi18n.Str("action", "write"),
		domi18n.Str("state", "read_only"),
	)
}

func (r *ReadOnlyVault) Delete(ctx context.Context, ref secret.Ref) error {
	if err := r.checkBase(ctx, ref); err != nil {
		return err
	}
	return domi18n.EF(
		ports.ErrPermissionDenied,
		domi18n.KeyCommonStateForbidden,
		domi18n.Str("action", "delete"),
		domi18n.Str("state", "read_only"),
	)
}

func (r *ReadOnlyVault) Close() error {
	if r == nil || !r.valid || r.inner == nil {
		return nil
	}
	seen := make(map[ports.SecretVault]struct{}, 1)
	return errors.Join(appendCloseBackend(nil, seen, r.inner)...)
}

func (r *ReadOnlyVault) unwrapVault() ports.SecretVault {
	if r == nil || !r.valid {
		return nil
	}
	return r.inner
}

func (r *ReadOnlyVault) checkBase(ctx context.Context, ref secret.Ref) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil || !r.valid || r.inner == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "ReadOnlyVault"))
	}
	if !ref.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretRef)
	}
	return nil
}
