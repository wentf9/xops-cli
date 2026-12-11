package offline

import (
	"context"
	"io"
	"slices"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func validateBaseSpec(spec Spec) error {
	if spec.ScopedFS == nil || !spec.RootDir.IsValid() || spec.Entropy == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "ScopedFS/RootDir/Entropy"))
	}
	if spec.UnlockIdleTTL < 0 {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostValueMustBeNonNegative, i18n.Str("field", "UnlockIdleTTL"))
	}
	if spec.PromptTimeout < 0 {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostValueMustBeNonNegative, i18n.Str("field", "PromptTimeout"))
	}
	if spec.UnlockTimeout < 0 {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostValueMustBeNonNegative, i18n.Str("field", "UnlockTimeout"))
	}
	if spec.UnlockIdleTTL > 0 && spec.Clock == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "Clock"))
	}
	return nil
}

func validateUnlockSpec(spec Spec) (UnlockMode, helper.Argon2idParams, ports.ScopedRootFS, error) {
	var zeroParams helper.Argon2idParams
	mode := spec.UnlockMode
	if mode == UnlockModeUnset {
		mode = UnlockModePassphrase
	}
	if spec.SessionCache != nil && (spec.NonInteractive || mode != UnlockModePassphrase) {
		return UnlockModeUnset, zeroParams, nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "SessionCache"))
	}
	switch mode {
	case UnlockModePassphrase:
		params, err := validatePassphraseSpec(spec)
		if err != nil {
			return UnlockModeUnset, zeroParams, nil, err
		}
		return mode, params, nil, nil
	case UnlockModeKeyFile:
		kfFS, err := validateKeyFileSpec(spec)
		if err != nil {
			return UnlockModeUnset, zeroParams, nil, err
		}
		return mode, zeroParams, kfFS, nil
	default:
		return UnlockModeUnset, zeroParams, nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "UnlockMode"))
	}
}

func validatePassphraseSpec(spec Spec) (helper.Argon2idParams, error) {
	var zeroParams helper.Argon2idParams
	if !spec.KeyFile.IsZero() {
		return zeroParams, errPassphraseKeyFileMix()
	}
	params := spec.KDFParams
	if !params.IsValid() {
		params = helper.DefaultArgon2idParams()
	}
	if spec.KDFProcess != nil && !spec.KDFSpec.IsValid() {
		return zeroParams, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "KDFSpec"))
	}
	return params, nil
}

func validateKeyFileSpec(spec Spec) (ports.ScopedRootFS, error) {
	if !spec.KeyFile.IsValid() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "KeyFile"))
	}
	if spec.KDFParams.IsValid() {
		return nil, errPassphraseKeyFileMix()
	}
	if spec.KDFProcess != nil && !spec.KDFSpec.IsValid() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "KDFSpec"))
	}
	if spec.KeyFile.ScopedFS != nil {
		return spec.KeyFile.ScopedFS, nil
	}
	return spec.ScopedFS, nil
}

func (v *Vault) UnlockMode() UnlockMode {
	if v == nil || !v.valid {
		return UnlockModeUnset
	}
	v.mu.Lock()
	mode := v.unlockMode
	v.mu.Unlock()
	return mode
}

func (v *Vault) ReadOnly() bool {
	if v == nil || !v.valid {
		return true
	}
	return v.readOnly
}

func (v *Vault) NonInteractive() bool {
	if v == nil || !v.valid {
		return true
	}
	return v.nonInteractive
}

func (v *Vault) UnlockIdleTTL() time.Duration {
	if v == nil || !v.valid {
		return 0
	}
	return v.unlockIdleTTL
}

func (v *Vault) PromptTimeout() time.Duration {
	if v == nil || !v.valid {
		return 0
	}
	return v.promptTimeout
}

func (v *Vault) UnlockTimeout() time.Duration {
	if v == nil || !v.valid {
		return 0
	}
	return v.unlockTimeout
}

func (v *Vault) snapshotStoreNames() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return slices.Clone(v.storeNames)
}

func (v *Vault) invalidateAEADIfState(staleGen uint64, staleDEKKeyID string) {
	v.mu.Lock()
	if v.generation == staleGen && (staleDEKKeyID == "" || v.dekKeyID == staleDEKKeyID) {
		v.aead, v.generation, v.dekKeyID, v.lastActive = nil, 0, "", time.Time{}
	}
	v.mu.Unlock()
}

func (v *Vault) snapshotKDFParams() helper.Argon2idParams {
	v.mu.Lock()
	p := v.kdfParams
	v.mu.Unlock()
	if !p.IsValid() {
		return helper.DefaultArgon2idParams()
	}
	return p
}

func (v *Vault) buildVaultStatus(state ports.VaultState, stores []string) (ports.VaultStatus, error) {
	var promptTimeout algebraic.Option[algebraic.Duration]
	if v.promptTimeout > 0 {
		promptTimeout = algebraic.Some(algebraic.FromStdDuration(v.promptTimeout))
	}
	return ports.NewVaultStatus(ports.VaultStatusSpec{
		State:          state,
		KnownStores:    stores,
		Detail:         "offline-xchacha20poly1305",
		UnlockMode:     algebraic.Some(v.portUnlockMode()),
		NonInteractive: v.nonInteractive,
		PromptTimeout:  promptTimeout,
	})
}

func (v *Vault) portUnlockMode() ports.VaultUnlockMode {
	return unlockModeToPort(v.UnlockMode())
}

func unlockModeToPort(mode UnlockMode) ports.VaultUnlockMode {
	switch mode {
	case UnlockModePassphrase:
		return ports.VaultUnlockModePassphrase
	case UnlockModeKeyFile:
		return ports.VaultUnlockModeKeyFile
	default:
		return ports.VaultUnlockModeInvalid
	}
}

func kdfToPortUnlockMode(kdf string) ports.VaultUnlockMode {
	switch kdf {
	case kdfArgon2id:
		return ports.VaultUnlockModePassphrase
	case kdfHKDFSHA256:
		return ports.VaultUnlockModeKeyFile
	default:
		return ports.VaultUnlockModeInvalid
	}
}

func (v *Vault) fillRandom(bufs ...[]byte) error {
	for _, b := range bufs {
		if _, err := io.ReadFull(v.entropy, b); err != nil {
			return domi18n.WrapSentinel(ports.ErrEntropyShortRead, err)
		}
	}
	return nil
}

func (v *Vault) checkControlArgs(ctx context.Context, pass *secret.SecretBox, needPass bool) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if v == nil || !v.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "offline.Vault"))
	}
	if needPass && !pass.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretBox)
	}
	return nil
}

func (v *Vault) checkSecretArgs(ctx context.Context, ref secret.Ref) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if v == nil || !v.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "offline.Vault"))
	}
	if !ref.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretRef)
	}
	return nil
}
