package sim

import (
	"context"
	"crypto/subtle"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

func (v *SimVault) SetUnlockMode(mode ports.VaultUnlockMode) {
	if !mode.IsValid() {
		return
	}
	v.withLock(func() { v.unlockMode = algebraic.Some(mode) })
}

func (v *SimVault) SetNonInteractive(nonInteractive bool) {
	v.withLock(func() { v.nonInteractive = nonInteractive })
}

func (v *SimVault) SetPromptTimeout(timeout algebraic.Option[algebraic.Duration]) {
	if d, ok := timeout.Get(); ok && !d.IsPositive() {
		return
	}
	v.withLock(func() { v.promptTimeout = timeout })
}

func (v *SimVault) effectiveUnlockModeLocked() ports.VaultUnlockMode {
	return v.unlockMode.OrElse(ports.VaultUnlockModePassphrase)
}

func (v *SimVault) Init(
	ctx context.Context,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	if err := v.check(ctx, "vault.init"); err != nil {
		return err
	}
	mode := withLockRet(&v.simBase, ports.VaultUnlockModeInvalid, v.effectiveUnlockModeLocked)
	if mode == ports.VaultUnlockModeKeyFile {
		if pass != nil {
			return ports.ErrInvalidArgument
		}
		return withLockRet(&v.simBase, ErrSimNotInitialized, func() error {
			if v.vaultInited {
				return ports.ErrAlreadyExists
			}
			v.vaultInited, v.locked, v.key = true, false, v.wrappedKey
			return nil
		})
	}
	if pass == nil || !pass.IsValid() {
		return ports.ErrInvalidArgument
	}
	sum, err := hashSecretBox(pass)
	if err != nil {
		return err
	}
	return withLockRet(&v.simBase, ErrSimNotInitialized, func() error {
		if v.vaultInited {
			return ports.ErrAlreadyExists
		}
		v.vaultInited, v.locked, v.masterHash, v.key = true, false, sum, v.wrappedKey
		return nil
	})
}

func (v *SimVault) Unlock(
	ctx context.Context,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	if err := v.check(ctx, "vault.unlock"); err != nil {
		return err
	}
	mode := withLockRet(&v.simBase, ports.VaultUnlockModeInvalid, v.effectiveUnlockModeLocked)
	if mode == ports.VaultUnlockModeKeyFile {
		if pass != nil {
			return ports.ErrInvalidArgument
		}
		return withLockRet(&v.simBase, ErrSimNotInitialized, func() error {
			if !v.vaultInited {
				return ports.ErrNotFound
			}
			v.locked, v.key = false, v.wrappedKey
			return nil
		})
	}
	if pass == nil || !pass.IsValid() {
		return ports.ErrInvalidArgument
	}
	sum, err := hashSecretBox(pass)
	if err != nil {
		return err
	}
	return withLockRet(&v.simBase, ErrSimNotInitialized, func() error {
		if !v.vaultInited {
			return ports.ErrNotFound
		}
		if subtle.ConstantTimeCompare(v.masterHash[:], sum[:]) != 1 {
			return ports.ErrAuthFailed
		}
		v.locked, v.key = false, v.wrappedKey
		return nil
	})
}

func (v *SimVault) Lock(ctx context.Context) error {
	if err := v.check(ctx, "vault.lock"); err != nil {
		return err
	}
	return withLockRet(&v.simBase, ErrSimNotInitialized, func() error {
		if !v.vaultInited {
			return ports.ErrNotFound
		}
		v.locked = true
		clear(v.key[:])
		return nil
	})
}

func (v *SimVault) Status(ctx context.Context) (out ports.VaultStatus, err error) {
	if err = v.check(ctx, "vault.status"); err != nil {
		return out, err
	}
	var spec ports.VaultStatusSpec
	v.withLock(func() {
		state := ports.VaultStateUnlocked
		switch {
		case !v.vaultInited:
			state = ports.VaultStateUninitialized
		case v.locked:
			state = ports.VaultStateLocked
		}
		spec = ports.VaultStatusSpec{
			State:          state,
			KnownStores:    []string{"sim-aes256gcm"},
			Detail:         "sim-vault",
			UnlockMode:     v.unlockMode,
			NonInteractive: v.nonInteractive,
			PromptTimeout:  v.promptTimeout,
		}
	})
	return ports.NewVaultStatus(spec)
}
