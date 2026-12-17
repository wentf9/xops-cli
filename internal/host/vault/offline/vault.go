package offline

import (
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/crypto/chacha20poly1305"
)

type Spec struct {
	ScopedFS       ports.ScopedRootFS
	RootDir        pathalg.LocalDir
	Entropy        ports.Entropy
	Clock          ports.Clock
	KDFParams      helper.Argon2idParams
	KDFProcess     ports.ProcessPort
	KDFSpec        ports.ProcessSpec
	StoreNames     []string
	UnlockMode     UnlockMode
	KeyFile        KeyFileSpec
	ReadOnly       bool
	NonInteractive bool
	UnlockIdleTTL  time.Duration
	PromptTimeout  time.Duration
	UnlockTimeout  time.Duration
	SessionCache   DEKSessionCache
	SessionEvictor DEKSessionEvictor
}

//xops:opaque
//xops:failclosed
type Vault struct {
	fs             ports.ScopedRootFS
	rootDir        pathalg.LocalDir
	vaultID        [32]byte
	entropy        io.Reader
	clock          ports.Clock
	kdfParams      helper.Argon2idParams
	kdfProc        ports.ProcessPort
	kdfSpec        ports.ProcessSpec
	unlockMode     UnlockMode
	keyFileFS      ports.ScopedRootFS
	keyFileDir     pathalg.LocalDir
	keyFileName    pathalg.LocalRootedDest
	readOnly       bool
	nonInteractive bool
	unlockIdleTTL  time.Duration
	promptTimeout  time.Duration
	unlockTimeout  time.Duration
	sessionCache   DEKSessionCache
	sessionEvictor DEKSessionEvictor
	storeNames     []string

	mu               sync.Mutex
	aead             cipher.AEAD
	generation       uint64
	dekKeyID         string
	itemsDir         string
	metaFingerprint  [32]byte
	lastActive       time.Time
	explicitlyLocked bool
	lockGen          uint64
	valid            bool
}

type vaultSession struct {
	gen             uint64
	dekKeyID        string
	itemsDir        string
	metaFingerprint [32]byte
	lockGen         uint64
}

func NewVault(spec Spec) (*Vault, error) {
	if err := validateBaseSpec(spec); err != nil {
		return nil, err
	}
	mode, params, keyFileFS, err := validateUnlockSpec(spec)
	if err != nil {
		return nil, err
	}
	stores := slices.Clone(spec.StoreNames)
	if len(stores) == 0 {
		stores = []string{defaultStoreName}
	}
	return &Vault{
		fs:             spec.ScopedFS,
		rootDir:        spec.RootDir,
		vaultID:        sha256.Sum256([]byte(spec.RootDir.String())),
		entropy:        spec.Entropy,
		clock:          spec.Clock,
		kdfParams:      params,
		kdfProc:        spec.KDFProcess,
		kdfSpec:        spec.KDFSpec,
		unlockMode:     mode,
		keyFileFS:      keyFileFS,
		keyFileDir:     spec.KeyFile.RootDir,
		keyFileName:    spec.KeyFile.FileName,
		readOnly:       spec.ReadOnly,
		nonInteractive: spec.NonInteractive,
		unlockIdleTTL:  spec.UnlockIdleTTL,
		promptTimeout:  spec.PromptTimeout,
		unlockTimeout:  spec.UnlockTimeout,
		sessionCache:   spec.SessionCache,
		sessionEvictor: spec.SessionEvictor,
		storeNames:     stores,
		valid:          true,
	}, nil
}

func (v *Vault) Init(
	ctx context.Context,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	if v != nil && v.valid && v.UnlockMode() == UnlockModeKeyFile {
		return v.initViaKeyFile(ctx, pass)
	}
	if err := v.checkControlArgs(ctx, pass, true); err != nil {
		return err
	}
	if v.UnlockMode() != UnlockModePassphrase {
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
	var salt [vaultSaltBytes]byte
	dek := make([]byte, vaultDEKBytes)
	wrapNonce := make([]byte, vaultNonceBytes)
	defer clear(dek)
	if err := v.fillRandom(salt[:], dek, wrapNonce); err != nil {
		return err
	}
	dekKeyID, err := v.generateDEKKeyID()
	if err != nil {
		return err
	}
	kdfParams := v.snapshotKDFParams()
	kekAEAD, err := v.deriveKEKAEAD(ctx, kdfParams, salt, pass)
	if err != nil {
		return err
	}
	wrappedDEK := kekAEAD.Seal(nil, wrapNonce, dek, []byte(dekAAD))
	dataAEAD, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return err
	}
	stores := v.snapshotStoreNames()
	initMeta := parsedVaultMeta{
		kdf:        kdfArgon2id,
		params:     kdfParams,
		salt:       salt[:],
		wrapNonce:  wrapNonce,
		wrappedDEK: wrappedDEK,
		stores:     stores,
		generation: 0,
		dekKeyID:   dekKeyID,
	}
	metaBytes, err := encodeVaultMeta(initMeta)
	if err != nil {
		return err
	}
	if err := v.writeMetaExclusiveThen(ctx, metaBytes, func(lf ports.LockedFile) error {
		epoch, eErr := readSessionEpochLocked(lf)
		if eErr != nil {
			return eErr
		}
		if sErr := v.storeSessionCache(ctx, initMeta, epoch, dek); sErr != nil {
			// Advance epoch before evicting so a buffered opStore frame cannot resurrect
			// the failed Init's DEK; on bump failure keep minEpoch=0 without advancing past
			// the persisted epoch, and preserve bErr alongside cleanup eviction.
			evictEpoch := uint64(0)
			nextEpoch, bErr := bumpSessionEpochLocked(lf)
			if bErr == nil {
				evictEpoch = nextEpoch
			}
			return errors.Join(sErr, bErr, v.evictSessionCacheCleanup(ctx, evictEpoch))
		}
		v.mu.Lock()
		v.aead, v.generation, v.dekKeyID, v.itemsDir, v.metaFingerprint, v.explicitlyLocked = dataAEAD, 0, dekKeyID, initMeta.activeItemsDir(), initMeta.wrapFingerprint(), false
		v.touchActivityLocked()
		v.mu.Unlock()
		return nil
	}); err != nil {
		return err
	}
	return nil
}

func (v *Vault) initViaKeyFile(
	ctx context.Context,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	if err := v.checkControlArgs(ctx, nil, false); err != nil {
		return err
	}
	if pass != nil {
		return errPassphraseKeyFileMix()
	}
	if v.readOnly {
		return errReadOnlyAction("init")
	}
	return v.InitWithKeyFile(ctx)
}

func (v *Vault) Unlock(
	ctx context.Context,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	if v != nil && v.valid && v.UnlockMode() == UnlockModeKeyFile {
		if err := v.checkControlArgs(ctx, nil, false); err != nil {
			return err
		}
		if pass != nil {
			return errPassphraseKeyFileMix()
		}
		_, _, err := v.unlockKeyFile(ctx, true)
		return err
	}
	if err := v.checkControlArgs(ctx, pass, true); err != nil {
		return err
	}
	ctx, cancel := v.withUnlockTimeout(ctx)
	defer cancel()
	meta, epoch, err := v.loadMetaWithEpoch(ctx)
	if err != nil {
		return err
	}
	if meta.kdf != kdfArgon2id {
		return errKDFModeMismatch(kdfArgon2id, meta.kdf)
	}
	var salt16 [vaultSaltBytes]byte
	copy(salt16[:], meta.salt)
	kekAEAD, err := v.deriveKEKAEAD(ctx, meta.params, salt16, pass)
	if err != nil {
		return err
	}
	dek, err := kekAEAD.Open(nil, meta.wrapNonce, meta.wrappedDEK, []byte(dekAAD))
	if err != nil {
		return ports.ErrAuthFailed
	}
	defer clear(dek)
	return v.verifyAndCachePassphraseUnlock(ctx, meta, epoch, dek)
}

func (v *Vault) clearSessionLocked(explicit bool) {
	if v.aead != nil || explicit {
		v.lockGen++
	}
	v.aead, v.generation, v.dekKeyID, v.itemsDir, v.metaFingerprint, v.lastActive = nil, 0, "", "", [32]byte{}, time.Time{}
	if explicit {
		v.explicitlyLocked = true
	}
}

func (v *Vault) Lock(ctx context.Context) error {
	if err := v.checkControlArgs(ctx, nil, false); err != nil {
		return err
	}
	v.mu.Lock()
	wasUnlocked := v.aead != nil && !v.isIdleExpiredLocked()
	v.clearSessionLocked(true)
	v.mu.Unlock()
	md, err := metaDest()
	if err != nil {
		return err
	}
	// Serialize Lock against in-flight verifyAndCachePassphraseUnlock (LockShared) via LockExclusive
	// on vault.meta.json.lock, advance the monotonic session epoch, and evict Agent before releasing.
	entered := false
	lockErr := v.withMetaLockedWithFile(ctx, md, ports.LockExclusive, func(root ports.RootHandle, lf ports.LockedFile) error {
		entered = true
		v.mu.Lock()
		v.clearSessionLocked(true)
		v.mu.Unlock()
		nextEpoch, bErr := bumpSessionEpochLocked(lf)
		if bErr != nil {
			// Best-effort evict even when bumping the persisted epoch fails so a live Agent
			// does not retain an un-evicted DEK alongside a corrupted/unwritable lock file.
			return errors.Join(bErr, v.evictSessionCacheCleanup(ctx, 0))
		}
		if evErr := v.evictSessionCacheCleanup(ctx, nextEpoch); evErr != nil {
			return evErr
		}
		if !wasUnlocked {
			if _, _, rErr := readMetaInRootLocked(root, md); rErr != nil {
				return rErr
			}
		}
		return nil
	})
	if !entered && errors.Is(lockErr, ports.ErrNotFound) {
		if evErr := v.evictSessionCacheCleanup(ctx, 0); evErr != nil {
			return evErr
		}
		if wasUnlocked {
			return nil
		}
		return lockErr
	}
	return lockErr
}

func (v *Vault) Status(ctx context.Context) (ports.VaultStatus, error) {
	var zero ports.VaultStatus
	if err := v.checkControlArgs(ctx, nil, false); err != nil {
		return zero, err
	}
	v.mu.Lock()
	if v.aead != nil && v.isIdleExpiredLocked() {
		v.clearSessionLocked(false)
	}
	unlocked := v.aead != nil
	stores := slices.Clone(v.storeNames)
	mode := v.unlockMode
	explicitlyLocked := v.explicitlyLocked
	v.mu.Unlock()
	if unlocked {
		return v.buildVaultStatus(ports.VaultStateUnlocked, stores)
	}
	meta, epoch, err := v.loadMetaWithEpoch(ctx)
	if errors.Is(err, ports.ErrNotFound) {
		return v.buildVaultStatus(ports.VaultStateUninitialized, stores)
	}
	if err != nil {
		return zero, err
	}
	if !v.nonInteractive && mode == UnlockModePassphrase && !explicitlyLocked && v.sessionCache != nil {
		cachedUnlocked, cErr := v.statusFromSessionCache(ctx, meta, epoch)
		if cErr != nil {
			return zero, cErr
		}
		if cachedUnlocked {
			return v.buildVaultStatus(ports.VaultStateUnlocked, meta.stores)
		}
	}
	return v.buildVaultStatus(ports.VaultStateLocked, meta.stores)
}

//xops:syncclosure
//xops:borrowed
func (v *Vault) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	if err := v.checkSecretArgs(ctx, ref); err != nil {
		return err
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	aead, sess, err := v.currentSession(ctx)
	if err != nil {
		return err
	}
	raw, err := v.readItemRawChecked(ctx, ref, sess)
	if err != nil {
		return err
	}
	plain, err := decryptItem(aead, sess.gen, ref, raw)
	if err != nil {
		return err
	}
	defer clear(plain)
	return secret.WithBytes(plain, func(box *secret.SecretBox) error { return fn(box) })
}

func (v *Vault) PutAndVerify(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	if err := v.checkSecretArgs(ctx, ref); err != nil {
		return err
	}
	if !box.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretBox)
	}
	if v.readOnly {
		return errReadOnlyAction("write")
	}
	encoded, aead, sess, err := v.sealItem(ctx, ref, box)
	if err != nil {
		return err
	}
	return v.putItemChecked(ctx, ref, sess, aead, encoded, box)
}

// Delete 仅删除密文条目；严禁删除可复用的 <item>.enc.lock 旁路锁文件，否则 Unix 上会导致多进程 flock 锁不同 inode 破坏互斥。
func (v *Vault) Delete(ctx context.Context, ref secret.Ref) error {
	if err := v.checkSecretArgs(ctx, ref); err != nil {
		return err
	}
	if v.readOnly {
		return errReadOnlyAction("delete")
	}
	_, sess, err := v.currentSession(ctx)
	if err != nil {
		return err
	}
	return v.deleteItemChecked(ctx, ref, sess)
}

func (v *Vault) sealItem(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) ([]byte, cipher.AEAD, vaultSession, error) {
	aead, sess, err := v.currentSession(ctx)
	if err != nil {
		return nil, nil, vaultSession{}, err
	}
	nonce := make([]byte, vaultNonceBytes)
	if err := v.fillRandom(nonce); err != nil {
		return nil, nil, vaultSession{}, err
	}
	aad := itemAAD(sess.gen, ref)
	var ct []byte
	err = box.Use(func(plain []byte) error {
		ct = aead.Seal(nil, nonce, plain, aad)
		return nil
	})
	if err != nil {
		return nil, nil, vaultSession{}, err
	}
	encoded, err := encodeVaultItem(ref, nonce, ct)
	return encoded, aead, sess, err
}

func (v *Vault) currentSession(ctx context.Context) (cipher.AEAD, vaultSession, error) {
	v.mu.Lock()
	if v.aead != nil && v.isIdleExpiredLocked() {
		v.clearSessionLocked(false)
	}
	if v.aead != nil {
		v.touchActivityLocked()
		aead := v.aead
		sess := vaultSession{
			gen:             v.generation,
			dekKeyID:        v.dekKeyID,
			itemsDir:        v.itemsDir,
			metaFingerprint: v.metaFingerprint,
			lockGen:         v.lockGen,
		}
		v.mu.Unlock()
		return aead, sess, nil
	}
	mode := v.unlockMode
	explicitlyLocked := v.explicitlyLocked
	v.mu.Unlock()

	if explicitlyLocked {
		return nil, vaultSession{}, ports.ErrVaultLocked
	}
	switch mode {
	case UnlockModeKeyFile:
		aead, sess, err := v.unlockKeyFile(ctx, false)
		if err != nil {
			if errors.Is(err, ports.ErrNotFound) {
				return nil, vaultSession{}, domi18n.WrapSentinel(ports.ErrVaultLocked, err)
			}
			return nil, vaultSession{}, err
		}
		return aead, sess, nil
	case UnlockModePassphrase:
		if !v.nonInteractive && v.sessionCache != nil {
			return v.autoUnlockFromSessionCache(ctx)
		}
		return nil, vaultSession{}, ports.ErrVaultLocked
	default:
		return nil, vaultSession{}, ports.ErrVaultLocked
	}
}
