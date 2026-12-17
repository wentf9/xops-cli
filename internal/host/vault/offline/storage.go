package offline

import (
	"context"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/crypto/chacha20poly1305"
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

func (v *Vault) verifyDiskGenerationLocked(root ports.RootHandle, md pathalg.LocalRootedDest, sess vaultSession) error {
	meta, _, err := readMetaInRootLocked(root, md)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			v.invalidateAEADIfState(sess)
			return domi18n.WrapSentinel(ports.ErrVaultLocked, err)
		}
		return err
	}
	if meta.generation != sess.gen {
		v.invalidateAEADIfState(sess)
		return domi18n.EF(ports.ErrVaultLocked, domi18n.KeyCommonMismatch, domi18n.Str("field", "generation"), domi18n.Uint64("expected", sess.gen), domi18n.Uint64("actual", meta.generation))
	}
	if meta.dekKeyID != sess.dekKeyID {
		v.invalidateAEADIfState(sess)
		return domi18n.EF(ports.ErrVaultLocked, domi18n.KeyCommonMismatch, domi18n.Str("field", "dek_key_id"), domi18n.BoundStr("expected", sess.dekKeyID), domi18n.BoundStr("actual", meta.dekKeyID))
	}
	if meta.activeItemsDir() != sess.itemsDir {
		v.invalidateAEADIfState(sess)
		return domi18n.EF(
			ports.ErrVaultLocked,
			domi18n.KeyCommonMismatch,
			domi18n.Str("field", "items_dir"),
			domi18n.BoundStr("expected", sess.itemsDir),
			domi18n.BoundStr("actual", meta.activeItemsDir()),
		)
	}
	if gotFP := meta.wrapFingerprint(); gotFP != sess.metaFingerprint {
		v.invalidateAEADIfState(sess)
		return domi18n.EF(
			ports.ErrVaultLocked,
			domi18n.KeyCommonMismatch,
			domi18n.Str("field", "wrapped_dek"),
			domi18n.BoundStr("expected", hex.EncodeToString(sess.metaFingerprint[:8])),
			domi18n.BoundStr("actual", hex.EncodeToString(gotFP[:8])),
		)
	}
	return nil
}

const (
	sessionEpochMagic = "XOPSVE01"
	sessionEpochBytes = len(sessionEpochMagic) + 8
)

func readSessionEpochLocked(lf ports.LockedFile) (uint64, error) {
	if lf == nil {
		return 0, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "LockedFile"))
	}
	if _, err := lf.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	var buf [sessionEpochBytes]byte
	n, err := io.ReadFull(lf, buf[:])
	// A brand-new 0-byte lock file legitimately starts at epoch 0; partial writes or corrupt magic
	// must fail closed instead of resetting the session epoch barrier back to 0.
	if errors.Is(err, io.EOF) {
		return 0, nil
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "session_epoch"))
	}
	if err != nil {
		return 0, err
	}
	if n != sessionEpochBytes || string(buf[:len(sessionEpochMagic)]) != sessionEpochMagic {
		return 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "session_epoch"))
	}
	return binary.BigEndian.Uint64(buf[len(sessionEpochMagic):]), nil
}

func bumpSessionEpochLocked(lf ports.LockedFile) (uint64, error) {
	if lf == nil {
		return 0, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "LockedFile"))
	}
	cur, err := readSessionEpochLocked(lf)
	if err != nil {
		return 0, err
	}
	if cur == math.MaxUint64 {
		return 0, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "session_epoch"))
	}
	next := cur + 1
	var buf [sessionEpochBytes]byte
	copy(buf[:len(sessionEpochMagic)], sessionEpochMagic)
	binary.BigEndian.PutUint64(buf[len(sessionEpochMagic):], next)
	if _, err := lf.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	if err := writeAllLockedFile(lf, buf[:]); err != nil {
		return 0, epochBumpError{err: err}
	}
	if err := lf.Truncate(int64(len(buf))); err != nil {
		return 0, epochBumpError{err: err}
	}
	if err := lf.Sync(); err != nil {
		return 0, epochBumpError{err: err}
	}
	return next, nil
}

// epochBumpError marks errors after bumpSessionEpochLocked began modifying the lock file
// so maintenance error paths still evict Agent RAM against a partially/fully bumped epoch.
type epochBumpError struct{ err error }

func (e epochBumpError) Error() string { return e.err.Error() }
func (e epochBumpError) Unwrap() error { return e.err }

func writeAllLockedFile(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

//xops:syncclosure
//xops:borrowed
func (v *Vault) verifyDiskMetaAndEpochUnchangedThen(
	ctx context.Context,
	expected parsedVaultMeta,
	expectedEpoch uint64,
	onMatch func() error,
) error {
	md, err := metaDest()
	if err != nil {
		return err
	}
	return v.withMetaLockedWithFile(ctx, md, ports.LockShared, func(root ports.RootHandle, lf ports.LockedFile) error {
		curMeta, _, rErr := readMetaInRootLocked(root, md)
		if rErr != nil {
			return rErr
		}
		curEpoch, eErr := readSessionEpochLocked(lf)
		if eErr != nil {
			return eErr
		}
		if !curMeta.matchesMetaIdentity(expected) || curEpoch != expectedEpoch {
			v.invalidateAEADIfState(expected.session())
			return domi18n.WrapSentinel(ports.ErrVaultLocked, ports.ErrRevisionConflict)
		}
		if onMatch != nil {
			return onMatch()
		}
		return nil
	})
}

func (v *Vault) verifyAndCachePassphraseUnlock(
	ctx context.Context,
	expected parsedVaultMeta,
	expectedEpoch uint64,
	dek []byte,
) error {
	dataAEAD, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return err
	}
	sess := expected.session()
	return v.verifyDiskMetaAndEpochUnchangedThen(ctx, expected, expectedEpoch, func() error {
		if err := v.storeSessionCache(ctx, expected, expectedEpoch, dek); err != nil {
			return err
		}
		v.mu.Lock()
		v.aead = dataAEAD
		v.generation, v.dekKeyID, v.itemsDir, v.metaFingerprint = sess.gen, sess.dekKeyID, sess.itemsDir, sess.metaFingerprint
		v.explicitlyLocked, v.storeNames = false, slices.Clone(expected.stores)
		v.touchActivityLocked()
		v.mu.Unlock()
		return nil
	})
}

func (v *Vault) generateTxHex() (string, error) {
	var raw [8]byte
	if err := v.fillRandom(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func (v *Vault) generateDEKKeyID() (string, error) {
	txHex, err := v.generateTxHex()
	if err != nil {
		return "", err
	}
	return "dek-" + txHex, nil
}

//xops:syncclosure
//xops:borrowed
func (v *Vault) writeMetaExclusiveThen(ctx context.Context, metaBytes []byte, postWrite func(lf ports.LockedFile) error) error {
	md, err := metaDest()
	if err != nil {
		return err
	}
	return v.fs.WithRoot(v.rootDir, func(root ports.RootHandle) error {
		return osfs.WithSidecarLock(ctx, root, md, ports.LockExclusive, vaultFilePerm, func(lf ports.LockedFile) error {
			if _, sErr := root.Stat(md); sErr == nil {
				return ports.ErrAlreadyExists
			} else if !errors.Is(sErr, ports.ErrNotFound) {
				return sErr
			}
			if err := writeAtomicBytes(root, md, metaBytes); err != nil {
				return err
			}
			if postWrite != nil {
				if pErr := postWrite(lf); pErr != nil {
					_ = root.Remove(md)
					return pErr
				}
			}
			return nil
		})
	})
}

func (v *Vault) loadMetaWithEpoch(ctx context.Context) (parsedVaultMeta, uint64, error) {
	md, err := metaDest()
	if err != nil {
		return parsedVaultMeta{}, 0, err
	}
	var (
		meta  parsedVaultMeta
		epoch uint64
	)
	err = v.withMetaLockedWithFile(ctx, md, ports.LockShared, func(root ports.RootHandle, lf ports.LockedFile) error {
		var rErr error
		meta, _, rErr = readMetaInRootLocked(root, md)
		if rErr != nil {
			return rErr
		}
		epoch, rErr = readSessionEpochLocked(lf)
		return rErr
	})
	return meta, epoch, err
}

//xops:syncclosure
//xops:borrowed
func (v *Vault) withCheckedMetaShared(ctx context.Context, sess vaultSession, fn func(root ports.RootHandle) error) error {
	md, err := metaDest()
	if err != nil {
		return err
	}
	return v.fs.WithRoot(v.rootDir, func(root ports.RootHandle) error {
		return osfs.WithSidecarLock(ctx, root, md, ports.LockShared, vaultFilePerm, func(ports.LockedFile) error {
			// Guard against same-process currentSession() -> Vault.Lock() -> withCheckedMetaShared()
			// races while preserving the strict vault.meta.json.lock -> v.mu lock order.
			v.mu.Lock()
			revoked := v.explicitlyLocked || v.lockGen != sess.lockGen
			v.mu.Unlock()
			if revoked {
				return ports.ErrVaultLocked
			}
			if gErr := v.verifyDiskGenerationLocked(root, md, sess); gErr != nil {
				return gErr
			}
			return fn(root)
		})
	})
}

func (v *Vault) readItemRawChecked(ctx context.Context, ref secret.Ref, sess vaultSession) ([]byte, error) {
	_, itemDest, err := itemDestForRefDir(sess.itemsDir, ref)
	if err != nil {
		return nil, err
	}
	limits, err := ports.NewReadLimits(vaultItemMaxBytes)
	if err != nil {
		return nil, err
	}
	var raw []byte
	err = v.withCheckedMetaShared(ctx, sess, func(root ports.RootHandle) error {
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

func (v *Vault) putItemChecked(ctx context.Context, ref secret.Ref, sess vaultSession, aead cipher.AEAD, encoded []byte,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	dirDest, itemDest, err := itemDestForRefDir(sess.itemsDir, ref)
	if err != nil {
		return err
	}
	return v.withCheckedMetaShared(ctx, sess, func(root ports.RootHandle) error {
		if mErr := root.MkdirAll(dirDest, vaultDirPerm); mErr != nil {
			return mErr
		}
		return osfs.WithSidecarLock(ctx, root, itemDest, ports.LockExclusive, vaultFilePerm, func(ports.LockedFile) error {
			return writeAndVerifyLocked(root, itemDest, aead, sess.gen, ref, encoded, box)
		})
	})
}

func (v *Vault) deleteItemChecked(ctx context.Context, ref secret.Ref, sess vaultSession) error {
	_, itemDest, err := itemDestForRefDir(sess.itemsDir, ref)
	if err != nil {
		return err
	}
	return v.withCheckedMetaShared(ctx, sess, func(root ports.RootHandle) error {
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
