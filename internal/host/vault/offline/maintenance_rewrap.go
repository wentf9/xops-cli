package offline

import (
	"bytes"
	"context"
	"crypto/cipher"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (v *Vault) Rewrap(
	ctx context.Context,
	req ports.VaultRewrapRequest,
	//xops:borrowed
	currentPass *secret.SecretBox,
	//xops:borrowed
	newPass *secret.SecretBox,
) (ports.VaultRewrapReport, error) {
	var zero ports.VaultRewrapReport
	if err := v.checkControlArgs(ctx, nil, false); err != nil {
		return zero, err
	}
	if !req.IsValid() {
		return zero, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "VaultRewrapRequest"))
	}
	if v.readOnly {
		return zero, errReadOnlyAction("rewrap")
	}
	ctx, cancel := v.withUnlockTimeout(ctx)
	defer cancel()

	md, err := metaDest()
	if err != nil {
		return zero, err
	}
	var report ports.VaultRewrapReport
	err = v.withMetaLockedWithFile(ctx, md, ports.LockExclusive, func(root ports.RootHandle, lf ports.LockedFile) error {
		var (
			nextEpoch uint64
			rErr      error
		)
		report, nextEpoch, rErr = v.rewrapLocked(ctx, root, lf, md, req, currentPass, newPass)
		if rErr != nil {
			return v.evictAfterMaintErr(ctx, nextEpoch, rErr)
		}
		return v.evictSessionCacheCleanup(ctx, nextEpoch)
	})
	if err != nil {
		return zero, err
	}
	return report, nil
}

func (v *Vault) rewrapLocked(ctx context.Context, root ports.RootHandle, lf ports.LockedFile, md pathalg.LocalRootedDest, req ports.VaultRewrapRequest,
	//xops:borrowed
	currentPass *secret.SecretBox,
	//xops:borrowed
	newPass *secret.SecretBox,
) (ports.VaultRewrapReport, uint64, error) {
	var zero ports.VaultRewrapReport
	meta, _, err := readMetaInRootLocked(root, md)
	if err != nil {
		return zero, 0, err
	}
	prevMode := kdfToPortUnlockMode(meta.kdf)
	oldKEK, err := v.deriveCurrentKEKAEAD(ctx, meta, currentPass)
	if err != nil {
		return zero, 0, err
	}
	dek, err := oldKEK.Open(nil, meta.wrapNonce, meta.wrappedDEK, []byte(dekAAD))
	if err != nil {
		return zero, 0, ports.ErrAuthFailed
	}
	defer clear(dek)

	switch req.TargetUnlockMode() {
	case ports.VaultUnlockModePassphrase:
		return v.rewrapToPassphraseLocked(ctx, root, lf, md, meta, prevMode, req, dek, newPass)
	case ports.VaultUnlockModeKeyFile:
		return v.rewrapToKeyFileLocked(root, lf, md, meta, prevMode, req, dek, newPass)
	default:
		return zero, 0, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "TargetUnlockMode"))
	}
}

func (v *Vault) rewrapToPassphraseLocked(
	ctx context.Context,
	root ports.RootHandle,
	lf ports.LockedFile,
	md pathalg.LocalRootedDest,
	meta parsedVaultMeta,
	prevMode ports.VaultUnlockMode,
	req ports.VaultRewrapRequest,
	dek []byte,
	//xops:borrowed
	newPass *secret.SecretBox,
) (ports.VaultRewrapReport, uint64, error) {
	var zero ports.VaultRewrapReport
	if !newPass.IsValid() {
		return zero, 0, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretBox)
	}
	params, err := v.resolveRewrapArgon2Params(meta, req)
	if err != nil {
		return zero, 0, err
	}
	var newSalt [vaultSaltBytes]byte
	newWrapNonce := make([]byte, vaultNonceBytes)
	if err := v.fillRandom(newSalt[:], newWrapNonce); err != nil {
		return zero, 0, err
	}
	newKEK, err := v.deriveKEKAEAD(ctx, params, newSalt, newPass)
	if err != nil {
		return zero, 0, err
	}
	nextMeta := parsedVaultMeta{
		kdf: kdfArgon2id, params: params, salt: newSalt[:], wrapNonce: newWrapNonce,
		wrappedDEK: newKEK.Seal(nil, newWrapNonce, dek, []byte(dekAAD)),
		stores:     meta.stores, generation: meta.generation, dekKeyID: meta.dekKeyID,
		itemsDir: meta.itemsDir,
	}
	metaBytes, err := encodeVaultMeta(nextMeta)
	if err != nil {
		return zero, 0, err
	}
	nextEpoch, err := bumpSessionEpochLocked(lf)
	if err != nil {
		return zero, 0, err
	}
	if err := writeAtomicBytes(root, md, metaBytes); err != nil {
		return zero, nextEpoch, err
	}
	oldSess := meta.session()
	v.mu.Lock()
	v.unlockMode, v.kdfParams = UnlockModePassphrase, params
	v.keyFileFS, v.keyFileDir, v.keyFileName = nil, algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest]()
	if v.aead != nil && v.generation == oldSess.gen && v.dekKeyID == oldSess.dekKeyID && v.itemsDir == oldSess.itemsDir && v.metaFingerprint == oldSess.metaFingerprint {
		v.metaFingerprint = nextMeta.wrapFingerprint()
	}
	v.mu.Unlock()

	kdfPortParams, err := ports.NewVaultKDFParams(ports.VaultKDFParamsSpec{
		Time: params.TimeCost(), MemoryKiB: params.MemoryKiB(), Threads: params.Threads(),
	})
	if err != nil {
		return zero, nextEpoch, err
	}
	rep, repErr := ports.NewVaultRewrapReport(ports.VaultRewrapReportSpec{
		PreviousUnlockMode: prevMode, UnlockMode: ports.VaultUnlockModePassphrase,
		KDF: kdfArgon2id, KDFParams: algebraic.Some(kdfPortParams), Generation: meta.generation,
	})
	return rep, nextEpoch, repErr
}

func (v *Vault) rewrapToKeyFileLocked(
	root ports.RootHandle,
	lf ports.LockedFile,
	md pathalg.LocalRootedDest,
	meta parsedVaultMeta,
	prevMode ports.VaultUnlockMode,
	req ports.VaultRewrapRequest,
	dek []byte,
	//xops:borrowed
	newPass *secret.SecretBox,
) (ports.VaultRewrapReport, uint64, error) {
	var zero ports.VaultRewrapReport
	if newPass != nil {
		return zero, 0, errPassphraseKeyFileMix()
	}
	newSalt, newWrapNonce := make([]byte, hkdfSaltBytes), make([]byte, vaultNonceBytes)
	if err := v.fillRandom(newSalt, newWrapNonce); err != nil {
		return zero, 0, err
	}
	newDir, hasNewDir := req.NewKeyFileDir().Get()
	newDest, _ := req.NewKeyFileDest().Get()
	newKEK, reportedKeyPath, createdNewFile, err := v.prepareTargetKeyFileKEK(prevMode, hasNewDir, newDir, newDest, newSalt)
	if err != nil {
		return zero, 0, err
	}
	committed := false
	metaWriteAttempted := false
	var targetMetaRaw []byte
	var targetMetaFP [32]byte
	defer func() {
		if committed || !createdNewFile {
			return
		}
		if metaWriteAttempted {
			removeKeyFileIfMetaUncommitted(v.fs, root, md, newDir, newDest, targetMetaRaw, targetMetaFP)
			return
		}
		_ = v.fs.WithRoot(newDir, func(kfRoot ports.RootHandle) error { return kfRoot.Remove(newDest) })
	}()
	nextMeta := parsedVaultMeta{
		kdf: kdfHKDFSHA256, salt: newSalt, wrapNonce: newWrapNonce,
		wrappedDEK: newKEK.Seal(nil, newWrapNonce, dek, []byte(dekAAD)),
		stores:     meta.stores, generation: meta.generation, dekKeyID: meta.dekKeyID,
		itemsDir: meta.itemsDir,
	}
	metaBytes, err := encodeVaultMeta(nextMeta)
	if err != nil {
		return zero, 0, err
	}
	nextEpoch, err := bumpSessionEpochLocked(lf)
	if err != nil {
		return zero, 0, err
	}
	targetMetaRaw = metaBytes
	targetMetaFP = nextMeta.wrapFingerprint()
	metaWriteAttempted = true
	if err := writeAtomicBytes(root, md, metaBytes); err != nil {
		return zero, nextEpoch, err
	}
	committed = true
	oldSess := meta.session()
	v.mu.Lock()
	v.unlockMode = UnlockModeKeyFile
	if hasNewDir {
		v.keyFileFS, v.keyFileDir, v.keyFileName = v.fs, newDir, newDest
	}
	if v.aead != nil && v.generation == oldSess.gen && v.dekKeyID == oldSess.dekKeyID && v.itemsDir == oldSess.itemsDir && v.metaFingerprint == oldSess.metaFingerprint {
		v.metaFingerprint = targetMetaFP
	}
	v.mu.Unlock()
	rep, repErr := ports.NewVaultRewrapReport(ports.VaultRewrapReportSpec{
		PreviousUnlockMode: prevMode, UnlockMode: ports.VaultUnlockModeKeyFile,
		KDF: kdfHKDFSHA256, Generation: meta.generation, KeyFilePath: reportedKeyPath,
	})
	return rep, nextEpoch, repErr
}

func removeKeyFileIfMetaUncommitted(
	fsPort ports.ScopedRootFS,
	root ports.RootHandle,
	md pathalg.LocalRootedDest,
	newDir pathalg.LocalDir,
	newDest pathalg.LocalRootedDest,
	targetMetaRaw []byte,
	targetMetaFP [32]byte,
) {
	diskMeta, diskRaw, err := readMetaInRootLocked(root, md)
	if err != nil {
		// Fail-safe: cannot prove vault.meta.json remained uncommitted; retain newly created key file.
		return
	}
	if bytes.Equal(diskRaw, targetMetaRaw) || diskMeta.wrapFingerprint() == targetMetaFP {
		return
	}
	_ = fsPort.WithRoot(newDir, func(kfRoot ports.RootHandle) error { return kfRoot.Remove(newDest) })
}

func (v *Vault) prepareTargetKeyFileKEK(prevMode ports.VaultUnlockMode, hasNewDir bool, newDir pathalg.LocalDir, newDest pathalg.LocalRootedDest, newSalt []byte) (cipher.AEAD, string, bool, error) {
	if hasNewDir {
		kek, created, err := v.provisionKeyFileAndDeriveKEK(newDir, newDest, newSalt)
		return kek, joinLocalDirDestString(newDir, newDest), created, err
	}
	if prevMode != ports.VaultUnlockModeKeyFile {
		return nil, "", false, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "NewKeyFileDir"))
	}
	var kek cipher.AEAD
	err := v.withVerifiedKeyFile(func(keyBox *secret.SecretBox) error {
		var dErr error
		kek, dErr = deriveHKDFKEKAEAD(newSalt, keyBox)
		return dErr
	})
	return kek, "", false, err
}

func (v *Vault) resolveRewrapArgon2Params(meta parsedVaultMeta, req ports.VaultRewrapRequest) (helper.Argon2idParams, error) {
	if kp, ok := req.KDFParams().Get(); ok {
		return helper.NewArgon2idParams(kp.Time(), kp.MemoryKiB(), kp.Threads())
	}
	if meta.params.IsValid() {
		return meta.params, nil
	}
	return v.snapshotKDFParams(), nil
}

func (v *Vault) provisionKeyFileAndDeriveKEK(
	keyDir pathalg.LocalDir,
	keyDest pathalg.LocalRootedDest,
	salt []byte,
) (cipher.AEAD, bool, error) {
	if err := v.fs.EnsureRoot(keyDir, vaultDirPerm); err != nil {
		return nil, false, err
	}
	keyBytes := make([]byte, KeyFileBytes)
	defer clear(keyBytes)
	if err := v.fillRandom(keyBytes); err != nil {
		return nil, false, err
	}
	if err := v.fs.WithRoot(keyDir, func(kfRoot ports.RootHandle) error {
		if parent, hasParent := keyDest.Parent(); hasParent {
			if mErr := kfRoot.MkdirAll(parent, vaultDirPerm); mErr != nil {
				return mErr
			}
		}
		return kfRoot.CreateExclusive(keyDest, vaultFilePerm, func(w io.Writer) error {
			_, wErr := w.Write(keyBytes)
			return wErr
		})
	}); err != nil {
		return nil, false, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = v.fs.WithRoot(keyDir, func(kfRoot ports.RootHandle) error { return kfRoot.Remove(keyDest) })
		}
	}()
	if tightener, hasT := v.fs.(ports.PermissionTightener); hasT {
		if err := tightener.TightenOwnerOnly(keyDir, algebraic.Some(keyDest)); err != nil {
			return nil, false, err
		}
	}
	limits, err := ports.NewReadLimits(keyFileMaxBytes)
	if err != nil {
		return nil, false, err
	}
	var kekAEAD cipher.AEAD
	if err := osfs.ReadVerifiedPrivateFile(v.fs, keyDir, keyDest, limits, func(keyBox *secret.SecretBox) error {
		var dErr error
		kekAEAD, dErr = deriveHKDFKEKAEAD(salt, keyBox)
		return dErr
	}); err != nil {
		return nil, false, err
	}
	ok = true
	return kekAEAD, true, nil
}
