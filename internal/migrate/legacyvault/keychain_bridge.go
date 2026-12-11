package legacyvault

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/keychain"
	"github.com/wentf9/xops-cli/internal/host/vault/secretservice"
	"github.com/wentf9/xops-cli/internal/host/vault/wincred"
	"github.com/wentf9/xops-cli/internal/i18n"
)

var (
	_ LegacyKeychainReader  = (*secretservice.Store)(nil)
	_ LegacyKeychainReader  = (*wincred.Store)(nil)
	_ LegacyKeychainReader  = (*keychain.Store)(nil)
	_ MacOSLegacySlotProber = (*keychain.Store)(nil)
)

type LegacyKeychainReader interface {
	//xops:syncclosure
	//xops:borrowed
	WithLegacySecret(ctx context.Context, store, item string, fn func(box *secret.SecretBox) error) error
}

type MacOSLegacySlotProber interface {
	VerifyLegacySlot(ctx context.Context, store, item string) (keychain.LegacySlotStatus, error)
}

type LinuxSecretServiceSpec struct {
	Env                ports.EnvPort
	Entropy            ports.Entropy
	BusAddress         string
	AllowPlainFallback bool
}

type KeychainBridgeSpec struct {
	Linux LinuxSecretServiceSpec
}

type MacOSLegacySlotStatus = keychain.LegacySlotStatus

const (
	MacOSLegacySlotInvalid               = keychain.LegacySlotStatusInvalid
	MacOSLegacySlotFound                 = keychain.LegacySlotStatusFound
	MacOSLegacySlotNotFound              = keychain.LegacySlotStatusNotFound
	MacOSLegacySlotAuthFailed            = keychain.LegacySlotStatusAuthFailed
	MacOSLegacySlotInteractionNotAllowed = keychain.LegacySlotStatusInteractionNotAllowed
)

type MacOSLegacySlotResult struct {
	Store    string
	Item     string
	Service  string
	Account  string
	Status   MacOSLegacySlotStatus
	OSStatus int32
}

//xops:syncclosure
//xops:borrowed
func ReadLegacyKeychainSecret(
	ctx context.Context,
	reader LegacyKeychainReader,
	store, item string,
	fn func(box *secret.SecretBox) error,
) error {
	if err := checkLegacyKeychainArgs(ctx, store, item); err != nil {
		return err
	}
	if reader == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "LegacyKeychainReader"))
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	return reader.WithLegacySecret(ctx, store, item, func(box *secret.SecretBox) error { return fn(box) })
}

//xops:syncclosure
//xops:borrowed
func ReadPlatformLegacyKeychainSecret(
	ctx context.Context,
	spec KeychainBridgeSpec,
	store, item string,
	fn func(box *secret.SecretBox) error,
) error {
	if err := checkLegacyKeychainArgs(ctx, store, item); err != nil {
		return err
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	reader, err := NewPlatformLegacyKeychainReader(spec)
	if err != nil {
		return err
	}
	return reader.WithLegacySecret(ctx, store, item, func(box *secret.SecretBox) error { return fn(box) })
}

func VerifyMacOSLegacySlotWithProber(
	ctx context.Context,
	prober MacOSLegacySlotProber,
	store, item string,
) (MacOSLegacySlotResult, error) {
	if err := checkLegacyKeychainArgs(ctx, store, item); err != nil {
		return MacOSLegacySlotResult{}, err
	}
	if prober == nil {
		return MacOSLegacySlotResult{}, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "MacOSLegacySlotProber"))
	}
	status, err := prober.VerifyLegacySlot(ctx, store, item)
	if err != nil {
		return MacOSLegacySlotResult{}, err
	}
	service, account := keychain.LegacyServiceAccount(store, item)
	return MacOSLegacySlotResult{
		Store:    store,
		Item:     item,
		Service:  service,
		Account:  account,
		Status:   status,
		OSStatus: mapLegacySlotOSStatus(status),
	}, nil
}

func mapLegacySlotOSStatus(status MacOSLegacySlotStatus) int32 {
	switch status {
	case MacOSLegacySlotFound:
		return keychain.ErrSecSuccess
	case MacOSLegacySlotNotFound:
		return keychain.ErrSecItemNotFound
	case MacOSLegacySlotAuthFailed:
		return keychain.ErrSecAuthFailed
	case MacOSLegacySlotInteractionNotAllowed:
		return keychain.ErrSecInteractionNotAllowed
	default:
		return -1
	}
}

func checkLegacyKeychainArgs(ctx context.Context, store, item string) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if store == "" || item == "" || strings.ContainsRune(store, 0) || strings.ContainsRune(item, 0) {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretRef)
	}
	return nil
}
