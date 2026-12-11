// Package keychain 实现基于 macOS Security.framework 的无 CGO 本机钥匙串凭据库适配器。
package keychain

import (
	"context"
	"errors"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	servicePrefix    = "xops:"
	probeServiceName = "xops:__probe__"
	probeAccountName = "__availability__"
)

type availabilityProber interface {
	ProbeAvailable() error
}

type Backend interface {
	Read(service, account string) ([]byte, error)
	Write(service, account string, box *secret.SecretBox) error
	Delete(service, account string) error
}

//xops:opaque
//xops:failclosed
type Store struct {
	backend Backend
	valid   bool
}

func NewStore() *Store {
	return &Store{backend: newPlatformBackend(), valid: true}
}

func NewStoreWithBackend(backend Backend) (*Store, error) {
	if backend == nil {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "keychain.Backend"))
	}
	return &Store{backend: backend, valid: true}, nil
}

func ServiceAccount(ref secret.Ref) (service, account string) {
	if !ref.IsValid() {
		return "", ""
	}
	return servicePrefix + ref.Store(), ref.Item()
}

func (s *Store) ProbeAvailable(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || !s.valid || s.backend == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "keychain.Store"))
	}
	if prober, ok := s.backend.(availabilityProber); ok {
		return prober.ProbeAvailable()
	}
	var err error
	if prober, ok := s.backend.(readOnlyProber); ok {
		err = prober.ProbeReadOnly(probeServiceName, probeAccountName)
	} else {
		var raw []byte
		raw, err = s.backend.Read(probeServiceName, probeAccountName)
		clear(raw)
	}
	if err == nil || errors.Is(err, ports.ErrSecretNotFound) {
		return nil
	}
	return err
}

//xops:syncclosure
//xops:borrowed
func (s *Store) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	if err := s.checkArgs(ctx, ref); err != nil {
		return err
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	svc, acct := ServiceAccount(ref)
	raw, err := s.backend.Read(svc, acct)
	if err != nil {
		return err
	}
	defer clear(raw)
	return secret.WithBytes(raw, func(box *secret.SecretBox) error { return fn(box) })
}

func (s *Store) PutAndVerify(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	if err := s.checkArgs(ctx, ref); err != nil {
		return err
	}
	if !box.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretBox)
	}
	svc, acct := ServiceAccount(ref)
	if err := s.backend.Write(svc, acct, box); err != nil {
		return err
	}
	verifyErr := s.WithSecret(ctx, ref, func(got *secret.SecretBox) error {
		if !got.Equal(box) {
			return ports.ErrSecretVerifyFailed
		}
		return nil
	})
	if verifyErr != nil && !errors.Is(verifyErr, ports.ErrSecretVerifyFailed) && ctx.Err() == nil {
		return domi18n.WrapSentinel(ports.ErrSecretVerifyFailed, verifyErr)
	}
	return verifyErr
}

func (s *Store) Delete(ctx context.Context, ref secret.Ref) error {
	if err := s.checkArgs(ctx, ref); err != nil {
		return err
	}
	svc, acct := ServiceAccount(ref)
	return s.backend.Delete(svc, acct)
}

func (s *Store) checkArgs(ctx context.Context, ref secret.Ref) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || !s.valid || s.backend == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "keychain.Store"))
	}
	if !ref.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretRef)
	}
	return nil
}
