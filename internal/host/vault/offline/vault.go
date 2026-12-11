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
	storeNames     []string

	mu               sync.Mutex
	aead             cipher.AEAD
	generation       uint64
	dekKeyID         string
	lastActive       time.Time
	explicitlyLocked bool
	valid            bool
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
	metaBytes, err := encodeVaultMeta(parsedVaultMeta{
		kdf:        kdfArgon2id,
		params:     kdfParams,
		salt:       salt[:],
		wrapNonce:  wrapNonce,
		wrappedDEK: wrappedDEK,
		stores:     stores,
		generation: 0,
		dekKeyID:   dekKeyID,
	})
	if err != nil {
		return err
	}
	if err := v.writeMetaExclusiveThen(ctx, metaBytes, func() error {
		return v.storeSessionCache(ctx, 0, dekKeyID, dek, stores)
	}); err != nil {
		return err
	}
	v.mu.Lock()
	v.aead, v.generation, v.dekKeyID, v.explicitlyLocked = dataAEAD, 0, dekKeyID, false
	v.touchActivityLocked()
	v.mu.Unlock()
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
		_, _, _, err := v.unlockKeyFile(ctx, true)
		return err
	}
	if err := v.checkControlArgs(ctx, pass, true); err != nil {
		return err
	}
	ctx, cancel := v.withUnlockTimeout(ctx)
	defer cancel()
	meta, err := v.loadMeta(ctx)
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
	dataAEAD, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return err
	}
	if err := v.storeSessionCache(ctx, meta.generation, meta.dekKeyID, dek, meta.stores); err != nil {
		return err
	}
	v.mu.Lock()
	v.aead, v.generation, v.dekKeyID, v.explicitlyLocked, v.storeNames = dataAEAD, meta.generation, meta.dekKeyID, false, slices.Clone(meta.stores)
	v.touchActivityLocked()
	v.mu.Unlock()
	return nil
}

func (v *Vault) Lock(ctx context.Context) error {
	if err := v.checkControlArgs(ctx, nil, false); err != nil {
		return err
	}
	v.mu.Lock()
	wasUnlocked := v.aead != nil && !v.isIdleExpiredLocked()
	v.aead, v.generation, v.dekKeyID, v.lastActive, v.explicitlyLocked = nil, 0, "", time.Time{}, true
	v.mu.Unlock()
	if err := v.evictSessionCache(ctx); err != nil {
		return err
	}
	if wasUnlocked {
		return nil
	}
	if _, err := v.loadMeta(ctx); err != nil {
		return err
	}
	return nil
}

func (v *Vault) Status(ctx context.Context) (ports.VaultStatus, error) {
	var zero ports.VaultStatus
	if err := v.checkControlArgs(ctx, nil, false); err != nil {
		return zero, err
	}
	v.mu.Lock()
	if v.aead != nil && v.isIdleExpiredLocked() {
		v.aead, v.generation, v.dekKeyID, v.lastActive = nil, 0, "", time.Time{}
	}
	unlocked := v.aead != nil
	stores := slices.Clone(v.storeNames)
	mode := v.unlockMode
	explicitlyLocked := v.explicitlyLocked
	v.mu.Unlock()
	if unlocked {
		return v.buildVaultStatus(ports.VaultStateUnlocked, stores)
	}
	meta, err := v.loadMeta(ctx)
	if errors.Is(err, ports.ErrNotFound) {
		return v.buildVaultStatus(ports.VaultStateUninitialized, stores)
	}
	if err != nil {
		return zero, err
	}
	if !v.nonInteractive && mode == UnlockModePassphrase && !explicitlyLocked && v.sessionCache != nil {
		cachedUnlocked, cErr := v.statusFromSessionCache(ctx, meta)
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
	aead, gen, dekKeyID, err := v.currentAEADWithGen(ctx)
	if err != nil {
		return err
	}
	raw, err := v.readItemRawChecked(ctx, ref, gen, dekKeyID)
	if err != nil {
		return err
	}
	plain, err := decryptItem(aead, gen, ref, raw)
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
	encoded, aead, gen, dekKeyID, err := v.sealItem(ctx, ref, box)
	if err != nil {
		return err
	}
	return v.putItemChecked(ctx, ref, gen, dekKeyID, aead, encoded, box)
}

// Delete 仅删除密文条目；严禁删除可复用的 <item>.enc.lock 旁路锁文件，否则 Unix 上会导致多进程 flock 锁不同 inode 破坏互斥。
func (v *Vault) Delete(ctx context.Context, ref secret.Ref) error {
	if err := v.checkSecretArgs(ctx, ref); err != nil {
		return err
	}
	if v.readOnly {
		return errReadOnlyAction("delete")
	}
	_, gen, dekKeyID, err := v.currentAEADWithGen(ctx)
	if err != nil {
		return err
	}
	return v.deleteItemChecked(ctx, ref, gen, dekKeyID)
}

func (v *Vault) sealItem(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) ([]byte, cipher.AEAD, uint64, string, error) {
	aead, gen, dekKeyID, err := v.currentAEADWithGen(ctx)
	if err != nil {
		return nil, nil, 0, "", err
	}
	nonce := make([]byte, vaultNonceBytes)
	if err := v.fillRandom(nonce); err != nil {
		return nil, nil, 0, "", err
	}
	aad := itemAAD(gen, ref)
	var ct []byte
	err = box.Use(func(plain []byte) error {
		ct = aead.Seal(nil, nonce, plain, aad)
		return nil
	})
	if err != nil {
		return nil, nil, 0, "", err
	}
	encoded, err := encodeVaultItem(ref, nonce, ct)
	return encoded, aead, gen, dekKeyID, err
}

func (v *Vault) currentAEADWithGen(ctx context.Context) (cipher.AEAD, uint64, string, error) {
	v.mu.Lock()
	if v.aead != nil && v.isIdleExpiredLocked() {
		v.aead, v.generation, v.dekKeyID, v.lastActive = nil, 0, "", time.Time{}
	}
	if v.aead != nil {
		v.touchActivityLocked()
		aead, gen, dekID := v.aead, v.generation, v.dekKeyID
		v.mu.Unlock()
		return aead, gen, dekID, nil
	}
	mode := v.unlockMode
	explicitlyLocked := v.explicitlyLocked
	v.mu.Unlock()

	if explicitlyLocked {
		return nil, 0, "", ports.ErrVaultLocked
	}
	switch mode {
	case UnlockModeKeyFile:
		aead, gen, dekID, err := v.unlockKeyFile(ctx, false)
		if err != nil {
			if errors.Is(err, ports.ErrNotFound) {
				return nil, 0, "", domi18n.WrapSentinel(ports.ErrVaultLocked, err)
			}
			return nil, 0, "", err
		}
		return aead, gen, dekID, nil
	case UnlockModePassphrase:
		if !v.nonInteractive && v.sessionCache != nil {
			return v.autoUnlockFromSessionCache(ctx)
		}
		return nil, 0, "", ports.ErrVaultLocked
	default:
		return nil, 0, "", ports.ErrVaultLocked
	}
}
