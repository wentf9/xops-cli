package offline

import (
	"context"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"io"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func writeAndVerifyLocked(
	//xops:borrowed
	root ports.RootHandle,
	itemDest pathalg.LocalRootedDest,
	aead cipher.AEAD,
	gen uint64,
	ref secret.Ref,
	encoded []byte,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	limits, err := ports.NewReadLimits(vaultItemMaxBytes)
	if err != nil {
		return err
	}
	prevRaw, prevErr := root.ReadAllBounded(itemDest, limits)
	hadPrev := prevErr == nil
	if prevErr != nil && !errors.Is(prevErr, ports.ErrNotFound) {
		return prevErr
	}
	if err := writeAtomicBytes(root, itemDest, encoded); err != nil {
		return err
	}
	readBack, err := root.ReadAllBounded(itemDest, limits)
	if err != nil {
		rollbackItem(root, itemDest, hadPrev, prevRaw)
		return domi18n.WrapSentinel(ports.ErrSecretVerifyFailed, err)
	}
	plain, err := decryptItem(aead, gen, ref, readBack)
	if err != nil {
		rollbackItem(root, itemDest, hadPrev, prevRaw)
		return domi18n.WrapSentinel(ports.ErrSecretVerifyFailed, err)
	}
	defer clear(plain)
	verifyErr := secret.WithBytes(plain, func(got *secret.SecretBox) error {
		if !got.Equal(box) {
			return ports.ErrSecretVerifyFailed
		}
		return nil
	})
	if verifyErr != nil {
		rollbackItem(root, itemDest, hadPrev, prevRaw)
		return verifyErr
	}
	return nil
}

func rollbackItem(root ports.RootHandle, itemDest pathalg.LocalRootedDest, hadPrev bool, prevRaw []byte) {
	if hadPrev {
		_ = writeAtomicBytes(root, itemDest, prevRaw)
		return
	}
	_ = root.Remove(itemDest)
}

func writeAtomicBytes(root ports.RootHandle, dest pathalg.LocalRootedDest, data []byte) error {
	return root.AtomicReplace(dest, vaultFilePerm, func(w io.Writer) error {
		n, err := w.Write(data)
		if err == nil && n != len(data) {
			return io.ErrShortWrite
		}
		return err
	})
}

func decryptItem(aead cipher.AEAD, gen uint64, ref secret.Ref, raw []byte) ([]byte, error) {
	item, err := decodeVaultItem(raw, ref)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, item.nonce, item.ciphertext, itemAAD(gen, ref))
	if err != nil {
		return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineAEADFailed)
	}
	return plain, nil
}

func readMetaInRootLocked(root ports.RootHandle, md pathalg.LocalRootedDest) (parsedVaultMeta, []byte, error) {
	limits, err := ports.NewReadLimits(vaultMetaMaxBytes)
	if err != nil {
		return parsedVaultMeta{}, nil, err
	}
	raw, err := root.ReadAllBounded(md, limits)
	if err != nil {
		return parsedVaultMeta{}, nil, err
	}
	meta, err := decodeVaultMeta(raw)
	if err != nil {
		return parsedVaultMeta{}, nil, err
	}
	return meta, raw, nil
}

func (v *Vault) verifyDiskGenerationLocked(root ports.RootHandle, md pathalg.LocalRootedDest, memGen uint64, memDEKKeyID string) error {
	meta, _, err := readMetaInRootLocked(root, md)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			v.invalidateAEADIfState(memGen, memDEKKeyID)
			return domi18n.WrapSentinel(ports.ErrVaultLocked, err)
		}
		return err
	}
	if meta.generation != memGen {
		v.invalidateAEADIfState(memGen, memDEKKeyID)
		return domi18n.EF(ports.ErrVaultLocked, domi18n.KeyCommonMismatch, domi18n.Str("field", "generation"), domi18n.Uint64("expected", memGen), domi18n.Uint64("actual", meta.generation))
	}
	if memDEKKeyID != "" && meta.dekKeyID != memDEKKeyID {
		v.invalidateAEADIfState(memGen, memDEKKeyID)
		return domi18n.EF(ports.ErrVaultLocked, domi18n.KeyCommonMismatch, domi18n.Str("field", "dek_key_id"), domi18n.BoundStr("expected", memDEKKeyID), domi18n.BoundStr("actual", meta.dekKeyID))
	}
	return nil
}

func (v *Vault) generateDEKKeyID() (string, error) {
	var raw [8]byte
	if err := v.fillRandom(raw[:]); err != nil {
		return "", err
	}
	return "dek-" + hex.EncodeToString(raw[:]), nil
}

func (v *Vault) writeMetaExclusive(ctx context.Context, metaBytes []byte) error {
	return v.writeMetaExclusiveThen(ctx, metaBytes, nil)
}

//xops:syncclosure
func (v *Vault) writeMetaExclusiveThen(ctx context.Context, metaBytes []byte, postWrite func() error) error {
	md, err := metaDest()
	if err != nil {
		return err
	}
	return v.fs.WithRoot(v.rootDir, func(root ports.RootHandle) error {
		return osfs.WithSidecarLock(ctx, root, md, ports.LockExclusive, vaultFilePerm, func(ports.LockedFile) error {
			if _, sErr := root.Stat(md); sErr == nil {
				return ports.ErrAlreadyExists
			} else if !errors.Is(sErr, ports.ErrNotFound) {
				return sErr
			}
			if err := writeAtomicBytes(root, md, metaBytes); err != nil {
				return err
			}
			if postWrite != nil {
				if pErr := postWrite(); pErr != nil {
					_ = root.Remove(md)
					return pErr
				}
			}
			return nil
		})
	})
}

func (v *Vault) loadMeta(ctx context.Context) (parsedVaultMeta, error) {
	md, err := metaDest()
	if err != nil {
		return parsedVaultMeta{}, err
	}
	var meta parsedVaultMeta
	err = v.withMetaLocked(ctx, md, ports.LockShared, func(root ports.RootHandle) error {
		var rErr error
		meta, _, rErr = readMetaInRootLocked(root, md)
		return rErr
	})
	return meta, err
}

//xops:syncclosure
//xops:borrowed
func (v *Vault) withCheckedMetaShared(ctx context.Context, memGen uint64, memDEKKeyID string, fn func(root ports.RootHandle) error) error {
	md, err := metaDest()
	if err != nil {
		return err
	}
	return v.fs.WithRoot(v.rootDir, func(root ports.RootHandle) error {
		return osfs.WithSidecarLock(ctx, root, md, ports.LockShared, vaultFilePerm, func(ports.LockedFile) error {
			if gErr := v.verifyDiskGenerationLocked(root, md, memGen, memDEKKeyID); gErr != nil {
				return gErr
			}
			return fn(root)
		})
	})
}

func (v *Vault) readItemRawChecked(ctx context.Context, ref secret.Ref, memGen uint64, memDEKKeyID string) ([]byte, error) {
	_, itemDest, err := itemDestForRefGen(memGen, ref)
	if err != nil {
		return nil, err
	}
	limits, err := ports.NewReadLimits(vaultItemMaxBytes)
	if err != nil {
		return nil, err
	}
	var raw []byte
	err = v.withCheckedMetaShared(ctx, memGen, memDEKKeyID, func(root ports.RootHandle) error {
		if _, sErr := root.Stat(itemDest); errors.Is(sErr, ports.ErrNotFound) {
			return ports.ErrSecretNotFound
		} else if sErr != nil {
			return sErr
		}
		return osfs.WithSidecarLock(ctx, root, itemDest, ports.LockShared, vaultFilePerm, func(ports.LockedFile) error {
			var rErr error
			raw, rErr = root.ReadAllBounded(itemDest, limits)
			if errors.Is(rErr, ports.ErrNotFound) {
				return ports.ErrSecretNotFound
			}
			return rErr
		})
	})
	return raw, err
}

func (v *Vault) putItemChecked(ctx context.Context, ref secret.Ref, memGen uint64, memDEKKeyID string, aead cipher.AEAD, encoded []byte,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	dirDest, itemDest, err := itemDestForRefGen(memGen, ref)
	if err != nil {
		return err
	}
	return v.withCheckedMetaShared(ctx, memGen, memDEKKeyID, func(root ports.RootHandle) error {
		if mErr := root.MkdirAll(dirDest, vaultDirPerm); mErr != nil {
			return mErr
		}
		return osfs.WithSidecarLock(ctx, root, itemDest, ports.LockExclusive, vaultFilePerm, func(ports.LockedFile) error {
			return writeAndVerifyLocked(root, itemDest, aead, memGen, ref, encoded, box)
		})
	})
}

func (v *Vault) deleteItemChecked(ctx context.Context, ref secret.Ref, memGen uint64, memDEKKeyID string) error {
	_, itemDest, err := itemDestForRefGen(memGen, ref)
	if err != nil {
		return err
	}
	return v.withCheckedMetaShared(ctx, memGen, memDEKKeyID, func(root ports.RootHandle) error {
		if _, sErr := root.Stat(itemDest); errors.Is(sErr, ports.ErrNotFound) {
			return ports.ErrSecretNotFound
		} else if sErr != nil {
			return sErr
		}
		return osfs.WithSidecarLock(ctx, root, itemDest, ports.LockExclusive, vaultFilePerm, func(ports.LockedFile) error {
			if rmErr := root.Remove(itemDest); errors.Is(rmErr, ports.ErrNotFound) {
				return ports.ErrSecretNotFound
			} else {
				return rmErr
			}
		})
	})
}
