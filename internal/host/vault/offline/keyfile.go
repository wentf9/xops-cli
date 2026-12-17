package offline

import (
	"context"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

func (v *Vault) InitWithKeyFile(ctx context.Context) error {
	if err := v.checkControlArgs(ctx, nil, false); err != nil {
		return err
	}
	if v.UnlockMode() != UnlockModeKeyFile {
		return errPassphraseKeyFileMix()
	}
	if v.readOnly {
		return errReadOnlyAction("init")
	}
	ctx, cancel := v.withUnlockTimeout(ctx)
	defer cancel()
	if err := v.fs.EnsureRoot(v.rootDir, vaultDirPerm); err != nil {
		return err
	}
	salt := make([]byte, hkdfSaltBytes)
	dek := make([]byte, vaultDEKBytes)
	wrapNonce := make([]byte, vaultNonceBytes)
	defer clear(dek)
	if err := v.fillRandom(salt, dek, wrapNonce); err != nil {
		return err
	}
	dekKeyID, err := v.generateDEKKeyID()
	if err != nil {
		return err
	}
	var kekAEAD cipher.AEAD
	if err := v.withVerifiedKeyFile(func(keyBox *secret.SecretBox) error {
		var dErr error
		kekAEAD, dErr = deriveHKDFKEKAEAD(salt, keyBox)
		return dErr
	}); err != nil {
		return err
	}
	wrappedDEK := kekAEAD.Seal(nil, wrapNonce, dek, []byte(dekAAD))
	dataAEAD, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return err
	}
	initMeta := parsedVaultMeta{
		kdf:        kdfHKDFSHA256,
		salt:       salt,
		wrapNonce:  wrapNonce,
		wrappedDEK: wrappedDEK,
		stores:     v.snapshotStoreNames(),
		generation: 0,
		dekKeyID:   dekKeyID,
	}
	metaBytes, err := encodeVaultMeta(initMeta)
	if err != nil {
		return err
	}
	if err := v.writeMetaExclusiveThen(ctx, metaBytes, func(ports.LockedFile) error {
		v.mu.Lock()
		v.aead = dataAEAD
		v.generation = 0
		v.dekKeyID = dekKeyID
		v.itemsDir = initMeta.activeItemsDir()
		v.metaFingerprint = initMeta.wrapFingerprint()
		v.explicitlyLocked = false
		v.touchActivityLocked()
		v.mu.Unlock()
		return nil
	}); err != nil {
		return err
	}
	return nil
}

func (v *Vault) UnlockWithKeyFile(ctx context.Context) error {
	if err := v.checkControlArgs(ctx, nil, false); err != nil {
		return err
	}
	if v.UnlockMode() != UnlockModeKeyFile {
		return errPassphraseKeyFileMix()
	}
	_, _, err := v.unlockKeyFile(ctx, true)
	return err
}

func (v *Vault) unlockKeyFile(ctx context.Context, clearExplicitLock bool) (cipher.AEAD, vaultSession, error) {
	ctx, cancel := v.withUnlockTimeout(ctx)
	defer cancel()
	meta, epoch, err := v.loadMetaWithEpoch(ctx)
	if err != nil {
		return nil, vaultSession{}, err
	}
	if meta.kdf != kdfHKDFSHA256 {
		return nil, vaultSession{}, errKDFModeMismatch(kdfHKDFSHA256, meta.kdf)
	}
	var kekAEAD cipher.AEAD
	if err := v.withVerifiedKeyFile(func(keyBox *secret.SecretBox) error {
		var dErr error
		kekAEAD, dErr = deriveHKDFKEKAEAD(meta.salt, keyBox)
		return dErr
	}); err != nil {
		return nil, vaultSession{}, err
	}
	dek, err := kekAEAD.Open(nil, meta.wrapNonce, meta.wrappedDEK, []byte(dekAAD))
	if err != nil {
		return nil, vaultSession{}, ports.ErrAuthFailed
	}
	defer clear(dek)
	dataAEAD, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return nil, vaultSession{}, err
	}
	sess := meta.session()
	if err := v.verifyDiskMetaAndEpochUnchangedThen(ctx, meta, epoch, func() error {
		v.mu.Lock()
		defer v.mu.Unlock()
		if !clearExplicitLock && v.explicitlyLocked {
			return ports.ErrVaultLocked
		}
		v.aead = dataAEAD
		v.generation = sess.gen
		v.dekKeyID = sess.dekKeyID
		v.itemsDir = sess.itemsDir
		v.metaFingerprint = sess.metaFingerprint
		v.explicitlyLocked = false
		sess.lockGen = v.lockGen
		v.storeNames = slices.Clone(meta.stores)
		v.touchActivityLocked()
		return nil
	}); err != nil {
		return nil, vaultSession{}, err
	}
	return dataAEAD, sess, nil
}

//xops:syncclosure
//xops:borrowed
func (v *Vault) withVerifiedKeyFile(fn func(keyBox *secret.SecretBox) error) error {
	v.mu.Lock()
	kfFS, kfDir, kfName := v.keyFileFS, v.keyFileDir, v.keyFileName
	v.mu.Unlock()
	if kfFS == nil || !kfDir.IsValid() || !kfName.IsValid() {
		return ports.ErrInvalidArgument
	}
	limits, err := ports.NewReadLimits(keyFileMaxBytes)
	if err != nil {
		return err
	}
	return osfs.ReadVerifiedPrivateFile(kfFS, kfDir, kfName, limits, func(keyBox *secret.SecretBox) error {
		if !keyBox.IsValid() || keyBox.Len() != KeyFileBytes {
			return domi18n.EF(
				ports.ErrInvalidArgument,
				domi18n.KeyCommonMismatch,
				domi18n.Str("field", "key_file_bytes"),
				domi18n.Str("expected", "32"),
				domi18n.Int("actual", keyBox.Len()),
			)
		}
		return fn(keyBox)
	})
}

func deriveHKDFKEKAEAD(
	salt []byte,
	//xops:borrowed
	keyBox *secret.SecretBox,
) (cipher.AEAD, error) {
	if !keyBox.IsValid() || keyBox.Len() != KeyFileBytes {
		return nil, domi18n.EF(
			ports.ErrInvalidArgument,
			domi18n.KeyCommonMismatch,
			domi18n.Str("field", "key_file_bytes"),
			domi18n.Str("expected", "32"),
			domi18n.Int("actual", keyBox.Len()),
		)
	}
	var aead cipher.AEAD
	err := keyBox.Use(func(plain []byte) error {
		if len(plain) != KeyFileBytes {
			return ports.ErrInvalidArgument
		}
		dk, kErr := hkdf.Key(sha256.New, plain, salt, hkdfInfoKeyFileKEK, vaultDEKBytes)
		if kErr != nil {
			return kErr
		}
		defer clear(dk)
		var aErr error
		aead, aErr = chacha20poly1305.NewX(dk)
		return aErr
	})
	return aead, err
}

func (v *Vault) deriveKEKAEAD(
	ctx context.Context,
	params helper.Argon2idParams,
	salt [vaultSaltBytes]byte,
	//xops:borrowed
	pass *secret.SecretBox,
) (cipher.AEAD, error) {
	if v.kdfProc != nil {
		dk, err := helper.DeriveArgon2idSubprocess(ctx, v.kdfProc, v.kdfSpec, params, salt, pass)
		if err != nil {
			return nil, err
		}
		defer clear(dk[:])
		return chacha20poly1305.NewX(dk[:])
	}
	var aead cipher.AEAD
	err := pass.Use(func(plain []byte) error {
		dk := argon2.IDKey(plain, salt[:], params.TimeCost(), params.MemoryKiB(), params.Threads(), vaultDEKBytes)
		defer clear(dk)
		var aErr error
		aead, aErr = chacha20poly1305.NewX(dk)
		return aErr
	})
	return aead, err
}

func (v *Vault) withUnlockTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if v.unlockTimeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, v.unlockTimeout)
}

func (v *Vault) isIdleExpiredLocked() bool {
	if v.unlockIdleTTL <= 0 || v.clock == nil || v.lastActive.IsZero() {
		return false
	}
	return v.clock.Since(v.lastActive) >= v.unlockIdleTTL
}

func (v *Vault) touchActivityLocked() {
	if v.clock != nil {
		v.lastActive = v.clock.Now()
	}
}

func errPassphraseKeyFileMix() error {
	return domi18n.EF(
		ports.ErrInvalidArgument,
		domi18n.KeyCommonMutuallyExclusive,
		domi18n.Str("first", string(UnlockModePassphrase)),
		domi18n.Str("second", string(UnlockModeKeyFile)),
	)
}

func errKDFModeMismatch(expected, actual string) error {
	return domi18n.EF(
		ports.ErrInvalidArgument,
		domi18n.KeyCommonMismatch,
		domi18n.Str("field", "kdf"),
		domi18n.BoundStr("expected", expected),
		domi18n.BoundStr("actual", actual),
	)
}

func errReadOnlyAction(action string) error {
	return domi18n.EF(
		ports.ErrPermissionDenied,
		domi18n.KeyCommonStateForbidden,
		domi18n.Str("action", action),
		domi18n.Str("state", "read_only"),
	)
}
