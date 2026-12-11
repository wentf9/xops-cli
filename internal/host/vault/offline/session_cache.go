package offline

import (
	"context"
	"crypto/cipher"
	"errors"
	"io"
	"slices"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/crypto/chacha20poly1305"
)

var _ io.Closer = (*Vault)(nil)

type SessionKey struct {
	VaultID    [32]byte
	Generation uint64
	DEKKeyID   string
}

type DEKSessionCache interface {
	Store(ctx context.Context, key SessionKey, dek []byte, stores []string, idleTTL time.Duration) error
	Fetch(ctx context.Context, key SessionKey) (dek []byte, stores []string, ok bool, err error)
	Status(ctx context.Context, key SessionKey) (unlocked bool, err error)
	Evict(ctx context.Context, vaultID [32]byte) error
}

func (v *Vault) HasSessionCache() bool {
	return v != nil && v.valid && v.sessionCacheActive()
}

func (v *Vault) sessionCacheActive() bool {
	return v.sessionCache != nil && !v.nonInteractive && v.UnlockMode() == UnlockModePassphrase
}

func isSessionCacheUnavailableErr(err error) bool {
	return errors.Is(err, ports.ErrNotFound) || errors.Is(err, osfs.ErrControlPathTooLong)
}

// Close 仅清零本进程内存中的解锁句柄，不驱逐跨进程会话缓存。
func (v *Vault) Close() error {
	if v == nil || !v.valid {
		return nil
	}
	v.mu.Lock()
	v.aead, v.generation, v.dekKeyID, v.lastActive = nil, 0, "", time.Time{}
	v.mu.Unlock()
	return nil
}

func (v *Vault) storeSessionCache(ctx context.Context, generation uint64, dekKeyID string, dek []byte, stores []string) error {
	if !v.sessionCacheActive() {
		return nil
	}
	key := SessionKey{VaultID: v.vaultID, Generation: generation, DEKKeyID: dekKeyID}
	return v.sessionCache.Store(ctx, key, dek, stores, v.unlockIdleTTL)
}

func (v *Vault) evictSessionCache(ctx context.Context) error {
	if v.sessionCache == nil {
		return nil
	}
	if err := v.sessionCache.Evict(ctx, v.vaultID); err != nil && !isSessionCacheUnavailableErr(err) {
		return err
	}
	return nil
}

func (v *Vault) statusFromSessionCache(ctx context.Context, meta parsedVaultMeta) (bool, error) {
	if !v.sessionCacheActive() || meta.kdf != kdfArgon2id {
		return false, nil
	}
	key := SessionKey{VaultID: v.vaultID, Generation: meta.generation, DEKKeyID: meta.dekKeyID}
	unlocked, err := v.sessionCache.Status(ctx, key)
	if isSessionCacheUnavailableErr(err) {
		return false, nil
	}
	return unlocked, err
}

func (v *Vault) autoUnlockFromSessionCache(ctx context.Context) (cipher.AEAD, uint64, string, error) {
	if !v.sessionCacheActive() {
		return nil, 0, "", ports.ErrVaultLocked
	}
	ctx, cancel := v.withUnlockTimeout(ctx)
	defer cancel()
	meta, err := v.loadMeta(ctx)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return nil, 0, "", domi18n.WrapSentinel(ports.ErrVaultLocked, err)
		}
		return nil, 0, "", err
	}
	if meta.kdf != kdfArgon2id {
		return nil, 0, "", errKDFModeMismatch(kdfArgon2id, meta.kdf)
	}
	key := SessionKey{VaultID: v.vaultID, Generation: meta.generation, DEKKeyID: meta.dekKeyID}
	dek, cachedStores, ok, err := v.sessionCache.Fetch(ctx, key)
	defer clear(dek)
	if err != nil {
		if isSessionCacheUnavailableErr(err) {
			return nil, 0, "", ports.ErrVaultLocked
		}
		return nil, 0, "", err
	}
	if !ok || len(dek) != vaultDEKBytes {
		return nil, 0, "", ports.ErrVaultLocked
	}
	dataAEAD, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return nil, 0, "", err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.explicitlyLocked || v.nonInteractive || v.unlockMode != UnlockModePassphrase {
		return nil, 0, "", ports.ErrVaultLocked
	}
	v.aead, v.generation, v.dekKeyID, v.explicitlyLocked = dataAEAD, meta.generation, meta.dekKeyID, false
	v.storeNames = slices.Clone(meta.stores)
	if len(cachedStores) > 0 {
		v.storeNames = slices.Clone(cachedStores)
	}
	v.touchActivityLocked()
	return dataAEAD, meta.generation, meta.dekKeyID, nil
}
