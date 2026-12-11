//go:build linux

package secretservice

import (
	"context"
	"errors"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

//xops:syncclosure
//xops:borrowed
func (s *Store) WithLegacySecret(ctx context.Context, store, item string, fn func(box *secret.SecretBox) error) error {
	if err := s.checkLegacyArgs(ctx, store, item); err != nil {
		return err
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	raw, err := s.readRawByAttrs(ctx, LegacyAttributes(store, item))
	if err != nil {
		if errors.Is(err, ports.ErrSecretNotFound) {
			return domi18n.WrapSentinel(ports.ErrNotFound, err)
		}
		return err
	}
	defer clear(raw)
	return secret.WithBytes(raw, func(box *secret.SecretBox) error { return fn(box) })
}

func (s *Store) checkLegacyArgs(ctx context.Context, store, item string) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || !s.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "secretservice.Store"))
	}
	if !isValidLegacyKey(store, item) {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretRef)
	}
	return nil
}
