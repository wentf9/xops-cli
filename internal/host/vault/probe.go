package vault

import (
	"context"
	"errors"
	"time"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

const DefaultKeychainProbeTimeout = 2 * time.Second

type KeychainProber interface {
	ProbeAvailable(ctx context.Context) error
}

func ProbeOSKeychainAvailable(ctx context.Context, v ports.SecretVault) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	unwrapped := unwrapVaultBackend(v)
	if unwrapped == nil {
		return ports.ErrUnsupported
	}
	probeCtx, cancel := withBoundedProbeTimeout(ctx, DefaultKeychainProbeTimeout)
	defer cancel()
	if prober, ok := unwrapped.(KeychainProber); ok {
		return prober.ProbeAvailable(probeCtx)
	}
	ref, err := secret.NewRef("os_keychain", "__probe__")
	if err != nil {
		return err
	}
	probeErr := unwrapped.WithSecret(probeCtx, ref, func(*secret.SecretBox) error { return nil })
	if probeErr == nil || errors.Is(probeErr, ports.ErrSecretNotFound) {
		return nil
	}
	return probeErr
}

func withBoundedProbeTimeout(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	if dl, hasDL := ctx.Deadline(); hasDL && time.Until(dl) <= limit {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, limit)
}
