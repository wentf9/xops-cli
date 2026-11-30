package sim

import (
	"context"
	"crypto/subtle"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// SetUnlockMode 设置 SimVault 的解锁方式投影（VaultUnlockModePassphrase / VaultUnlockModeKeyFile）；
// 传入无效零值则忽略以维持原状态。
func (v *SimVault) SetUnlockMode(mode ports.VaultUnlockMode) {
	if !mode.IsValid() {
		return
	}
	v.withLock(func() { v.unlockMode = algebraic.Some(mode) })
}

// SetNonInteractive 设置 SimVault 在 Status 中回传的 NonInteractive 策略位。
func (v *SimVault) SetNonInteractive(nonInteractive bool) {
	v.withLock(func() { v.nonInteractive = nonInteractive })
}

// SetPromptTimeout 设置 SimVault 在 Status 中回传的可选交互式口令提示超时。
func (v *SimVault) SetPromptTimeout(timeout algebraic.Option[algebraic.Duration]) {
	if d, ok := timeout.Get(); ok && !d.IsPositive() {
		return
	}
	v.withLock(func() { v.promptTimeout = timeout })
}

func (v *SimVault) effectiveUnlockModeLocked() ports.VaultUnlockMode {
	return v.unlockMode.OrElse(ports.VaultUnlockModePassphrase)
}

// Init 初始化凭据库：passphrase 模式要求有效借用 SecretBox，key_file 模式要求 pass == nil（混配返 ErrInvalidArgument）；
// 已初始化返回 ErrAlreadyExists。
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

// Unlock 解锁凭据库：passphrase 模式核验借用主口令 SecretBox（失配返 ErrAuthFailed），
// key_file 模式要求 pass == nil（混配返 ErrInvalidArgument）；未初始化返回 ErrNotFound。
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

// Lock 锁定凭据库并清零活跃密钥（实现 ports.VaultControlPort）；未初始化返回 ErrNotFound。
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

// Status 返回当前凭据库生命周期状态与控制策略快照（实现 ports.VaultControlPort）。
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
