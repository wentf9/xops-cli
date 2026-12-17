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
	"github.com/wentf9/xops-cli/internal/host/sys"
	"golang.org/x/crypto/chacha20poly1305"
)

var _ io.Closer = (*Vault)(nil)

type SessionKey struct {
	VaultID    [32]byte
	Generation uint64
	DEKKeyID   string
	Epoch      uint64
}

type DEKSessionEvictor interface {
	Evict(ctx context.Context, vaultID [32]byte) error
}

type DEKSessionEpochEvictor interface {
	DEKSessionEvictor
	EvictAtEpoch(ctx context.Context, vaultID [32]byte, minEpoch uint64) error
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

func (v *Vault) activeSessionEvictor() DEKSessionEvictor {
	if v.sessionCache != nil {
		return v.sessionCache
	}
	return v.sessionEvictor
}

func isSessionCacheReadUnavailableErr(err error) bool {
	return errors.Is(err, ports.ErrNotFound) ||
		errors.Is(err, osfs.ErrControlPathTooLong) ||
		errors.Is(err, ports.ErrClosed) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF)
}

func isSessionCacheAbsentForEvictErr(err error) bool {
	// vaultagent.Transport wraps ECONNRESET/WSAECONNRESET in ports.ErrNotFound for
	// EnsureStarted spawning; never treat a connection reset as clean daemon absence.
	if sys.IsConnResetErr(err) {
		return false
	}
	return errors.Is(err, ports.ErrNotFound) ||
		errors.Is(err, osfs.ErrControlPathTooLong)
}

// Close 仅清零本进程内存中的解锁句柄，不驱逐跨进程会话缓存。
func (v *Vault) Close() error {
	if v == nil || !v.valid {
		return nil
	}
	v.mu.Lock()
	v.clearSessionLocked(false)
	v.mu.Unlock()
	return nil
}

func (v *Vault) sessionCacheKey(meta parsedVaultMeta, epoch uint64) SessionKey {
	return SessionKey{
		VaultID:    v.vaultID,
		Generation: meta.generation,
		DEKKeyID:   meta.sessionCacheDEKKeyID(epoch),
		Epoch:      epoch,
	}
}

func (v *Vault) storeSessionCache(ctx context.Context, meta parsedVaultMeta, epoch uint64, dek []byte) error {
	if !v.sessionCacheActive() {
		return nil
	}
	return v.sessionCache.Store(ctx, v.sessionCacheKey(meta, epoch), dek, meta.stores, v.unlockIdleTTL)
}

// nonNotFoundError prevents fail-closed eviction errors from matching ports.ErrNotFound
// (e.g. a direct DEKSessionEvictor returning transport-wrapped ECONNRESET/WSAECONNRESET)
// while keeping the original error text and all other wrapped sentinels/types.
// Intentionally omits Unwrap so errors.Is cannot bypass the ports.ErrNotFound mask.
type nonNotFoundError struct {
	err error
}

func (e nonNotFoundError) Error() string { return e.err.Error() }

func (e nonNotFoundError) Is(target error) bool {
	if target == ports.ErrNotFound {
		return false
	}
	return errors.Is(e.err, target)
}

func (e nonNotFoundError) As(target any) bool {
	return errors.As(e.err, target)
}

func (v *Vault) evictSessionCacheEpoch(ctx context.Context, minEpoch uint64) error {
	ev := v.activeSessionEvictor()
	if ev == nil {
		return nil
	}
	var err error
	if ee, ok := ev.(DEKSessionEpochEvictor); ok && minEpoch > 0 {
		err = ee.EvictAtEpoch(ctx, v.vaultID, minEpoch)
	} else {
		err = ev.Evict(ctx, v.vaultID)
	}
	if err != nil && !isSessionCacheAbsentForEvictErr(err) {
		if errors.Is(err, ports.ErrNotFound) {
			return nonNotFoundError{err: err}
		}
		return err
	}
	return nil
}

const cleanupEvictTimeout = 5 * time.Second

func (v *Vault) evictSessionCacheCleanup(ctx context.Context, minEpoch uint64) error {
	if ctx == nil {
		return v.evictSessionCacheEpoch(ctx, minEpoch)
	}
	evCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupEvictTimeout)
	defer cancel()
	return v.evictSessionCacheEpoch(evCtx, minEpoch)
}

func (v *Vault) evictAfterMaintErr(ctx context.Context, nextEpoch uint64, err error) error {
	if nextEpoch > 0 {
		return errors.Join(err, v.evictSessionCacheCleanup(ctx, nextEpoch))
	}
	if be, ok := errors.AsType[epochBumpError](err); ok {
		return errors.Join(be.err, v.evictSessionCacheCleanup(ctx, 0))
	}
	return err
}

func (v *Vault) statusFromSessionCache(ctx context.Context, meta parsedVaultMeta, epoch uint64) (bool, error) {
	if !v.sessionCacheActive() || meta.kdf != kdfArgon2id {
		return false, nil
	}
	unlocked, err := v.sessionCache.Status(ctx, v.sessionCacheKey(meta, epoch))
	if isSessionCacheReadUnavailableErr(err) {
		return false, nil
	}
	return unlocked, err
}

func (v *Vault) autoUnlockFromSessionCache(ctx context.Context) (cipher.AEAD, vaultSession, error) {
	if !v.sessionCacheActive() {
		return nil, vaultSession{}, ports.ErrVaultLocked
	}
	ctx, cancel := v.withUnlockTimeout(ctx)
	defer cancel()
	meta, epoch, err := v.loadMetaWithEpoch(ctx)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return nil, vaultSession{}, domi18n.WrapSentinel(ports.ErrVaultLocked, err)
		}
		return nil, vaultSession{}, err
	}
	if meta.kdf != kdfArgon2id {
		return nil, vaultSession{}, errKDFModeMismatch(kdfArgon2id, meta.kdf)
	}
	dek, cachedStores, ok, err := v.sessionCache.Fetch(ctx, v.sessionCacheKey(meta, epoch))
	defer clear(dek)
	if err != nil {
		if isSessionCacheReadUnavailableErr(err) {
			return nil, vaultSession{}, ports.ErrVaultLocked
		}
		return nil, vaultSession{}, err
	}
	if !ok || len(dek) != vaultDEKBytes {
		return nil, vaultSession{}, ports.ErrVaultLocked
	}
	dataAEAD, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return nil, vaultSession{}, err
	}
	sess := meta.session()
	// Re-verify disk metadata and session epoch under LockShared so concurrent Lock/Reencrypt/Rewrap/Restore
	// cannot race between Fetch and installing the in-memory AEAD handle.
	if err := v.verifyDiskMetaAndEpochUnchangedThen(ctx, meta, epoch, func() error {
		v.mu.Lock()
		defer v.mu.Unlock()
		if v.explicitlyLocked || v.nonInteractive || v.unlockMode != UnlockModePassphrase {
			return ports.ErrVaultLocked
		}
		v.aead, v.generation, v.dekKeyID, v.itemsDir, v.metaFingerprint, v.explicitlyLocked = dataAEAD, sess.gen, sess.dekKeyID, sess.itemsDir, sess.metaFingerprint, false
		sess.lockGen = v.lockGen
		v.storeNames = slices.Clone(meta.stores)
		if len(cachedStores) > 0 {
			v.storeNames = slices.Clone(cachedStores)
		}
		v.touchActivityLocked()
		return nil
	}); err != nil {
		return nil, vaultSession{}, err
	}
	return dataAEAD, sess, nil
}
