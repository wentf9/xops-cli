// Package wincred 实现基于 Windows Credential Manager（Advapi32）的本机凭据库适配器。
package wincred

import (
	"context"
	"errors"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	targetPrefix    = "xops:"
	probeTargetName = "xops:__probe__:__availability__"
)

type Backend interface {
	Read(target string) ([]byte, error)
	Write(target, user string, box *secret.SecretBox) error
	Delete(target string) error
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
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "wincred.Backend"))
	}
	return &Store{backend: backend, valid: true}, nil
}

func TargetName(ref secret.Ref) string {
	if !ref.IsValid() {
		return ""
	}
	return targetPrefix + ref.Store() + ":" + ref.Item()
}

func (s *Store) ProbeAvailable(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || !s.valid || s.backend == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "wincred.Store"))
	}
	raw, err := s.backend.Read(probeTargetName)
	clear(raw)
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
	raw, err := s.backend.Read(TargetName(ref))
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
	target := TargetName(ref)
	if err := s.backend.Write(target, ref.Item(), box); err != nil {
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
	return s.backend.Delete(TargetName(ref))
}

func (s *Store) checkArgs(ctx context.Context, ref secret.Ref) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || !s.valid || s.backend == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "wincred.Store"))
	}
	if !ref.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretRef)
	}
	return nil
}
