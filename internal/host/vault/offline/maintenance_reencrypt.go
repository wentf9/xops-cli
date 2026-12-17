package offline

import (
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"math"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/crypto/chacha20poly1305"
)

func (v *Vault) Reencrypt(
	ctx context.Context,
	req ports.VaultReencryptRequest,
	//xops:borrowed
	pass *secret.SecretBox,
) (ports.VaultReencryptReport, error) {
	var zero ports.VaultReencryptReport
	if err := v.checkControlArgs(ctx, nil, false); err != nil {
		return zero, err
	}
	if !req.IsValid() {
		return zero, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "VaultReencryptRequest"))
	}
	if !req.DryRun() && v.readOnly {
		return zero, errReadOnlyAction("reencrypt")
	}
	ctx, cancel := v.withUnlockTimeout(ctx)
	defer cancel()

	md, err := metaDest()
	if err != nil {
		return zero, err
	}
	lockMode := ports.LockExclusive
	if req.DryRun() {
		lockMode = ports.LockShared
	}
	var report ports.VaultReencryptReport
	err = v.withMetaLockedWithFile(ctx, md, lockMode, func(root ports.RootHandle, lf ports.LockedFile) error {
		var (
			nextEpoch uint64
			rErr      error
		)
		report, nextEpoch, rErr = v.reencryptLocked(ctx, root, lf, md, req, pass)
		if rErr != nil {
			return v.evictAfterMaintErr(ctx, nextEpoch, rErr)
		}
		if !req.DryRun() {
			return v.evictSessionCacheCleanup(ctx, nextEpoch)
		}
		return nil
	})
	if err != nil {
		return zero, err
	}
	return report, nil
}

func (v *Vault) reencryptLocked(ctx context.Context, root ports.RootHandle, lf ports.LockedFile, md pathalg.LocalRootedDest, req ports.VaultReencryptRequest,
	//xops:borrowed
	pass *secret.SecretBox,
) (ports.VaultReencryptReport, uint64, error) {
	var zero ports.VaultReencryptReport
	meta, _, err := readMetaInRootLocked(root, md)
	if err != nil {
		return zero, 0, err
	}
	if err := validateReencryptMeta(meta, req); err != nil {
		return zero, 0, err
	}
	kekAEAD, err := v.deriveCurrentKEKAEAD(ctx, meta, pass)
	if err != nil {
		return zero, 0, err
	}
	oldDEK, err := kekAEAD.Open(nil, meta.wrapNonce, meta.wrappedDEK, []byte(dekAAD))
	if err != nil {
		return zero, 0, ports.ErrAuthFailed
	}
	defer clear(oldDEK)

	oldAEAD, err := chacha20poly1305.NewX(oldDEK)
	if err != nil {
		return zero, 0, err
	}
	oldDirDest, files, err := listActiveItemFiles(root, meta.activeItemsDir())
	if err != nil {
		return zero, 0, err
	}
	if req.DryRun() {
		if err := verifyItemsDecryptable(root, oldDirDest, files, oldAEAD, meta.generation); err != nil {
			return zero, 0, err
		}
		rep, repErr := ports.NewVaultReencryptReport(ports.VaultReencryptReportSpec{
			PreviousGeneration: meta.generation, NewGeneration: meta.generation,
			DEKKeyID: meta.dekKeyID, ReencryptedItems: uint64(len(files)), DryRun: true,
		})
		return rep, 0, repErr
	}
	return v.commitReencryptLocked(root, lf, md, meta, kekAEAD, oldAEAD, oldDirDest, files)
}

func (v *Vault) commitReencryptLocked(
	root ports.RootHandle,
	lf ports.LockedFile,
	md pathalg.LocalRootedDest,
	meta parsedVaultMeta,
	kekAEAD, oldAEAD cipher.AEAD,
	oldDirDest pathalg.LocalRootedDest,
	files []string,
) (ports.VaultReencryptReport, uint64, error) {
	var zero ports.VaultReencryptReport
	nextGen := meta.generation + 1
	newDEK, newWrapNonce, newDEKKeyID, stageDir, limits, err := v.prepareReencryptMaterials(root)
	if err != nil {
		return zero, 0, err
	}
	defer clear(newDEK)
	committed := false
	defer func() {
		if !committed {
			_, _, _, _ = removeDirTreeInRoot(root, stageDir, 0)
		}
	}()
	newAEAD, err := chacha20poly1305.NewX(newDEK)
	if err != nil {
		return zero, 0, err
	}
	for _, f := range files {
		ref, plain, nonce, dErr := v.readDecryptAndNonce(root, oldDirDest, f, limits, oldAEAD, meta.generation)
		if dErr != nil {
			return zero, 0, dErr
		}
		ct := newAEAD.Seal(nil, nonce, plain, itemAAD(nextGen, ref))
		clear(plain)
		if wErr := writeReencryptedItem(root, stageDir, ref, nonce, ct); wErr != nil {
			return zero, 0, wErr
		}
	}
	if err := verifyItemsDecryptable(root, stageDir, files, newAEAD, nextGen); err != nil {
		return zero, 0, err
	}
	newWrappedDEK := kekAEAD.Seal(nil, newWrapNonce, newDEK, []byte(dekAAD))
	nextMeta := parsedVaultMeta{
		kdf: meta.kdf, params: meta.params, salt: meta.salt, wrapNonce: newWrapNonce,
		wrappedDEK: newWrappedDEK, stores: meta.stores, generation: nextGen, dekKeyID: newDEKKeyID,
	}
	nextEpoch, err := bumpSessionEpochLocked(lf)
	if err != nil {
		return zero, 0, err
	}
	if err := commitStagedReencrypt(root, md, stageDir, oldDirDest, nextMeta); err != nil {
		return zero, nextEpoch, err
	}
	committed = true
	v.mu.Lock()
	v.aead, v.generation, v.dekKeyID, v.itemsDir, v.metaFingerprint, v.explicitlyLocked = newAEAD, nextGen, newDEKKeyID, nextMeta.activeItemsDir(), nextMeta.wrapFingerprint(), false
	v.touchActivityLocked()
	v.mu.Unlock()
	rep, repErr := ports.NewVaultReencryptReport(ports.VaultReencryptReportSpec{
		PreviousGeneration: meta.generation, NewGeneration: nextGen,
		DEKKeyID: newDEKKeyID, ReencryptedItems: uint64(len(files)),
	})
	return rep, nextEpoch, repErr
}

func (v *Vault) prepareReencryptMaterials(root ports.RootHandle) (newDEK, newWrapNonce []byte, newDEKKeyID string, stageDir pathalg.LocalRootedDest, limits ports.ReadLimits, err error) {
	newDEK, newWrapNonce = make([]byte, vaultDEKBytes), make([]byte, vaultNonceBytes)
	if err = v.fillRandom(newDEK, newWrapNonce); err != nil {
		clear(newDEK)
		return nil, nil, "", stageDir, limits, err
	}
	if newDEKKeyID, err = v.generateDEKKeyID(); err != nil {
		clear(newDEK)
		return nil, nil, "", stageDir, limits, err
	}
	if stageDir, err = v.prepareReencryptStageDir(root); err != nil {
		clear(newDEK)
		return nil, nil, "", stageDir, limits, err
	}
	if limits, err = ports.NewReadLimits(vaultItemMaxBytes); err != nil {
		clear(newDEK)
		_, _, _, _ = removeDirTreeInRoot(root, stageDir, 0)
		return nil, nil, "", algebraic.Zero[pathalg.LocalRootedDest](), limits, err
	}
	return newDEK, newWrapNonce, newDEKKeyID, stageDir, limits, nil
}

func commitStagedReencrypt(
	root ports.RootHandle,
	md, stageDir, oldDirDest pathalg.LocalRootedDest,
	nextMeta parsedVaultMeta,
) error {
	nextMetaBytes, err := encodeVaultMeta(nextMeta)
	if err != nil {
		return err
	}
	return finalizeReencryptDiskCommit(root, md, stageDir, oldDirDest, nextMeta.generation, nextMetaBytes)
}

func (v *Vault) readDecryptAndNonce(
	root ports.RootHandle,
	oldDir pathalg.LocalRootedDest,
	fileName string,
	limits ports.ReadLimits,
	oldAEAD cipher.AEAD,
	oldGen uint64,
) (secret.Ref, []byte, []byte, error) {
	var zeroRef secret.Ref
	srcDest, err := oldDir.JoinComponent(fileName)
	if err != nil {
		return zeroRef, nil, nil, err
	}
	raw, err := root.ReadAllBounded(srcDest, limits)
	if err != nil {
		return zeroRef, nil, nil, err
	}
	ref, _, err := decodeVaultItemAnyRef(raw)
	if err != nil {
		return zeroRef, nil, nil, err
	}
	plain, err := decryptItem(oldAEAD, oldGen, ref, raw)
	if err != nil {
		return zeroRef, nil, nil, err
	}
	nonce := make([]byte, vaultNonceBytes)
	if err := v.fillRandom(nonce); err != nil {
		clear(plain)
		return zeroRef, nil, nil, err
	}
	return ref, plain, nonce, nil
}

func writeReencryptedItem(root ports.RootHandle, stageDir pathalg.LocalRootedDest, ref secret.Ref, nonce, ct []byte) error {
	encoded, err := encodeVaultItem(ref, nonce, ct)
	if err != nil {
		return err
	}
	dstDest, err := stageDir.JoinComponent(itemFileNameForRef(ref))
	if err != nil {
		return err
	}
	return writeAtomicBytes(root, dstDest, encoded)
}

func validateReencryptMeta(meta parsedVaultMeta, req ports.VaultReencryptRequest) error {
	if exp, ok := req.ExpectedGeneration().Get(); ok && exp != meta.generation {
		return ports.ErrRevisionConflict
	}
	if !req.DryRun() && meta.generation == math.MaxUint64 {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "generation"))
	}
	return nil
}

func (v *Vault) prepareReencryptStageDir(root ports.RootHandle) (pathalg.LocalRootedDest, error) {
	var zero pathalg.LocalRootedDest
	var txBytes [8]byte
	if err := v.fillRandom(txBytes[:]); err != nil {
		return zero, err
	}
	stageDest, err := pathalg.ParseLocalRootedDest(reencryptStagePrefix + hex.EncodeToString(txBytes[:]))
	if err != nil {
		return zero, err
	}
	if err := root.MkdirAll(stageDest, vaultDirPerm); err != nil {
		return zero, err
	}
	return stageDest, nil
}

func listActiveItemFiles(root ports.RootHandle, activeDir string) (pathalg.LocalRootedDest, []string, error) {
	var zero pathalg.LocalRootedDest
	dirDest, err := pathalg.ParseLocalRootedDest(activeDir)
	if err != nil {
		return zero, nil, err
	}
	entries, err := root.ReadDir(algebraic.Some(dirDest))
	if errors.Is(err, ports.ErrNotFound) {
		return dirDest, nil, nil
	}
	if err != nil {
		return zero, nil, err
	}
	var files []string
	for _, e := range entries {
		name := e.Name()
		if e.IsRegular() && strings.HasSuffix(name, ".enc") && !isLockFileName(name) {
			files = append(files, name)
		}
	}
	return dirDest, files, nil
}

func verifyItemsDecryptable(root ports.RootHandle, dirDest pathalg.LocalRootedDest, files []string, aead cipher.AEAD, gen uint64) error {
	limits, err := ports.NewReadLimits(vaultItemMaxBytes)
	if err != nil {
		return err
	}
	for _, f := range files {
		if err := verifySingleItemDecryptable(root, dirDest, f, limits, aead, gen); err != nil {
			return err
		}
	}
	return nil
}

func verifySingleItemDecryptable(root ports.RootHandle, dirDest pathalg.LocalRootedDest, fileName string, limits ports.ReadLimits, aead cipher.AEAD, gen uint64) error {
	itemDest, err := dirDest.JoinComponent(fileName)
	if err != nil {
		return err
	}
	raw, err := root.ReadAllBounded(itemDest, limits)
	if err != nil {
		return err
	}
	ref, _, err := decodeVaultItemAnyRef(raw)
	if err != nil {
		return err
	}
	if itemFileNameForRef(ref) != fileName {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "ref"))
	}
	plain, err := decryptItem(aead, gen, ref, raw)
	if err != nil {
		return err
	}
	clear(plain)
	return nil
}

func finalizeReencryptDiskCommit(root ports.RootHandle, md, stageDir, oldDirDest pathalg.LocalRootedDest, nextGen uint64, nextMetaBytes []byte) error {
	nextDirName := itemsDirNameForGen(nextGen)
	nextDirDest, err := pathalg.ParseLocalRootedDest(nextDirName)
	if err != nil {
		return err
	}
	if _, sErr := root.Lstat(nextDirDest); sErr == nil {
		if _, _, _, rmErr := removeDirTreeInRoot(root, nextDirDest, 0); rmErr != nil {
			return rmErr
		}
	}
	if err := root.Rename(stageDir, nextDirDest); err != nil {
		return err
	}
	if err := writeAtomicBytes(root, md, nextMetaBytes); err != nil {
		rollbackReencryptTargetIfUncommitted(root, md, nextDirDest, nextGen, nextDirName, nextMetaBytes)
		return err
	}
	_, _, _, _ = removeDirTreeInRoot(root, oldDirDest, 0)
	return nil
}

func rollbackReencryptTargetIfUncommitted(
	root ports.RootHandle,
	md, nextDirDest pathalg.LocalRootedDest,
	nextGen uint64,
	nextDirName string,
	nextMetaBytes []byte,
) {
	meta, raw, err := readMetaInRootLocked(root, md)
	if err != nil {
		// Fail-safe: cannot prove vault.meta.json remained uncommitted; retain nextDirDest.
		return
	}
	if meta.generation == nextGen || meta.activeItemsDir() == nextDirName || bytes.Equal(raw, nextMetaBytes) {
		return
	}
	_, _, _, _ = removeDirTreeInRoot(root, nextDirDest, 0)
}
