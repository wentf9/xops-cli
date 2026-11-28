package offline

import (
	"context"
	"crypto/cipher"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/crypto/chacha20poly1305"
)

// Spec 是构造离线加密 dirfd 凭据库 Vault 的显式入参规格（非持久化 DTO）。
type Spec struct {
	ScopedFS       ports.ScopedRootFS
	RootDir        pathalg.LocalDir
	Entropy        ports.Entropy
	Clock          ports.Clock           // 当 UnlockIdleTTL > 0 时必填；严禁使用裸 time.Now
	KDFParams      helper.Argon2idParams // 仅 passphrase 模式有效：为零值时自动采用安全默认参数 DefaultArgon2idParams()
	KDFProcess     ports.ProcessPort     // 仅 passphrase 模式有效：非 nil 时通过隔离 KDF 子进程执行 Argon2id
	KDFSpec        ports.ProcessSpec     // 当 KDFProcess 非 nil 时必填
	StoreNames     []string              // 可选：向 VaultStatus.KnownStores 声明的受管存储名（默认 ["offline"]）
	UnlockMode     UnlockMode            // 可选：省略时默认 UnlockModePassphrase；支持 UnlockModeKeyFile
	KeyFile        KeyFileSpec           // 仅 UnlockModeKeyFile 必填，严禁与 passphrase 混配
	ReadOnly       bool                  // 为 true 时无条件阻断 Init/InitWithKeyFile/PutAndVerify/Delete
	NonInteractive bool                  // 声明运行期禁止交互式终端提示
	UnlockIdleTTL  time.Duration         // > 0 时超期访问自动 Lock() 清零内存 AEAD（禁负值）
	PromptTimeout  time.Duration         // 可选：交互式口令输入超时预算（禁负值）
	UnlockTimeout  time.Duration         // 可选：解锁操作上下文超时上限（禁负值）
}

// Vault 同时实现 ports.SecretVault 与 ports.VaultControlPort，提供基于 *os.Root 沙箱与旁路锁的
// Argon2id / HKDF-SHA-256 + XChaCha20-Poly1305 离线加密凭据库；零值恒无效并严格失败关闭。
//
//xops:opaque
//xops:failclosed
type Vault struct {
	fs             ports.ScopedRootFS
	rootDir        pathalg.LocalDir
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
	storeNames     []string

	mu               sync.Mutex
	aead             cipher.AEAD
	lastActive       time.Time
	explicitlyLocked bool
	valid            bool
}

// NewVault 校验沙箱 FS、根目录、熵源、时钟、解锁模式及超时参数并构造离线加密凭据库实例。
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
		storeNames:     stores,
		valid:          true,
	}, nil
}

// Init 初始化离线凭据库并立即进入已解锁态；若凭据库已存在则返回 ports.ErrAlreadyExists，只读实例返回 ports.ErrPermissionDenied：
//   - passphrase 模式强制要求有效借用主口令 pass；
//   - key_file 模式仅接受 pass==nil 并自动委派 InitWithKeyFile（传入非空口令拒绝混配）。
func (v *Vault) Init(
	ctx context.Context,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	if v != nil && v.valid && v.unlockMode == UnlockModeKeyFile {
		return v.initViaKeyFile(ctx, pass)
	}
	if err := v.checkControlArgs(ctx, pass, true); err != nil {
		return err
	}
	if v.unlockMode != UnlockModePassphrase {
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
	kekAEAD, err := v.deriveKEKAEAD(ctx, v.kdfParams, salt, pass)
	if err != nil {
		return err
	}
	wrappedDEK := kekAEAD.Seal(nil, wrapNonce, dek, []byte(dekAAD))
	dataAEAD, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return err
	}
	metaBytes, err := encodeVaultMeta(parsedVaultMeta{
		kdf:        kdfArgon2id,
		params:     v.kdfParams,
		salt:       salt[:],
		wrapNonce:  wrapNonce,
		wrappedDEK: wrappedDEK,
		stores:     v.snapshotStoreNames(),
	})
	if err != nil {
		return err
	}
	if err := v.writeMetaExclusive(ctx, metaBytes); err != nil {
		return err
	}
	v.mu.Lock()
	v.aead = dataAEAD
	v.explicitlyLocked = false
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

// Unlock 读取元数据并解锁离线凭据库：
//   - passphrase 模式使用借用的主口令派生 KEK 解包 DEK；
//   - key_file 模式仅接受 pass==nil 并委托 UnlockWithKeyFile 自动读取校验 32 字节密钥文件（传入非空口令拒绝混配）；
//
// 未初始化返回 ports.ErrNotFound，口令或密钥失配返回 ports.ErrAuthFailed。
func (v *Vault) Unlock(
	ctx context.Context,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	if v != nil && v.valid && v.unlockMode == UnlockModeKeyFile {
		if err := v.checkControlArgs(ctx, nil, false); err != nil {
			return err
		}
		if pass != nil {
			return errPassphraseKeyFileMix()
		}
		_, err := v.unlockKeyFile(ctx, true)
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
	v.mu.Lock()
	v.aead = dataAEAD
	v.explicitlyLocked = false
	v.storeNames = slices.Clone(meta.stores)
	v.touchActivityLocked()
	v.mu.Unlock()
	return nil
}

// Lock 无条件清空内存中的 AEAD 解锁句柄并进入显式锁定态；若本就处于未解锁态且磁盘尚未初始化则返回 ports.ErrNotFound。
func (v *Vault) Lock(ctx context.Context) error {
	if err := v.checkControlArgs(ctx, nil, false); err != nil {
		return err
	}
	v.mu.Lock()
	wasUnlocked := v.aead != nil && !v.isIdleExpiredLocked()
	v.aead = nil
	v.lastActive = time.Time{}
	v.explicitlyLocked = true
	v.mu.Unlock()
	if wasUnlocked {
		return nil
	}
	if _, err := v.loadMeta(ctx); err != nil {
		return err
	}
	return nil
}

// Status 查询离线凭据库当前生命周期状态（Uninitialized / Locked / Unlocked）、已知存储清单及
// 解锁/交互控制面策略（UnlockMode / NonInteractive / PromptTimeout）；
// 若已超过 UnlockIdleTTL 则先确定性清空内存 AEAD 并报告 VaultStateLocked。
func (v *Vault) Status(ctx context.Context) (ports.VaultStatus, error) {
	var zero ports.VaultStatus
	if err := v.checkControlArgs(ctx, nil, false); err != nil {
		return zero, err
	}
	v.mu.Lock()
	if v.aead != nil && v.isIdleExpiredLocked() {
		v.aead = nil
		v.lastActive = time.Time{}
	}
	unlocked := v.aead != nil
	stores := slices.Clone(v.storeNames)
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
	return v.buildVaultStatus(ports.VaultStateLocked, meta.stores)
}

// WithSecret 解密指定凭据条目并在同步闭包内借出 *secret.SecretBox，退出前无条件清零底层明文。
//
//xops:syncclosure
//xops:borrowed
func (v *Vault) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	if err := v.checkSecretArgs(ctx, ref); err != nil {
		return err
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	aead, err := v.currentAEAD(ctx)
	if err != nil {
		return err
	}
	raw, err := v.readItemRaw(ctx, ref)
	if err != nil {
		return err
	}
	plain, err := decryptItem(aead, ref, raw)
	if err != nil {
		return err
	}
	defer clear(plain)
	return secret.WithBytes(plain, func(box *secret.SecretBox) error { return fn(box) })
}

// PutAndVerify 在旁路独占锁保护下以 XChaCha20-Poly1305 原子加密落盘，随后重读文件解密并执行
// 常量时间 SecretBox.Equal 回读校验；若校验失败则自动回滚旧密文或清除新建文件（INV-F3）。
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
	encoded, aead, err := v.sealItem(ctx, ref, box)
	if err != nil {
		return err
	}
	dirDest, itemDest, err := itemDestForRef(ref)
	if err != nil {
		return err
	}
	return v.fs.WithRoot(v.rootDir, func(root ports.RootHandle) error {
		if err := root.MkdirAll(dirDest, vaultDirPerm); err != nil {
			return err
		}
		return osfs.WithSidecarLock(ctx, root, itemDest, ports.LockExclusive, vaultFilePerm, func(ports.LockedFile) error {
			return writeAndVerifyLocked(root, itemDest, aead, ref, encoded, box)
		})
	})
}

// Delete 在旁路独占锁保护下删除指定凭据密文条目；条目缺失返回 ports.ErrSecretNotFound。
// 注意：严禁删除可复用的 <item>.enc.lock 旁路锁文件，否则在 Unix 上会破坏多进程 flock inode 互斥语义。
func (v *Vault) Delete(ctx context.Context, ref secret.Ref) error {
	if err := v.checkSecretArgs(ctx, ref); err != nil {
		return err
	}
	if v.readOnly {
		return errReadOnlyAction("delete")
	}
	if _, err := v.currentAEAD(ctx); err != nil {
		return err
	}
	_, itemDest, err := itemDestForRef(ref)
	if err != nil {
		return err
	}
	return v.fs.WithRoot(v.rootDir, func(root ports.RootHandle) error {
		if _, sErr := root.Stat(itemDest); errors.Is(sErr, ports.ErrNotFound) {
			return ports.ErrSecretNotFound
		} else if sErr != nil {
			return sErr
		}
		return osfs.WithSidecarLock(ctx, root, itemDest, ports.LockExclusive, vaultFilePerm, func(ports.LockedFile) error {
			rmErr := root.Remove(itemDest)
			if errors.Is(rmErr, ports.ErrNotFound) {
				return ports.ErrSecretNotFound
			}
			return rmErr
		})
	})
}

func (v *Vault) sealItem(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) ([]byte, cipher.AEAD, error) {
	aead, err := v.currentAEAD(ctx)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, vaultNonceBytes)
	if err := v.fillRandom(nonce); err != nil {
		return nil, nil, err
	}
	aad := []byte(itemAADPrefix + ref.String())
	var ct []byte
	err = box.Use(func(plain []byte) error {
		ct = aead.Seal(nil, nonce, plain, aad)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	encoded, err := encodeVaultItem(ref, nonce, ct)
	return encoded, aead, err
}

func (v *Vault) currentAEAD(ctx context.Context) (cipher.AEAD, error) {
	v.mu.Lock()
	if v.aead != nil && v.isIdleExpiredLocked() {
		v.aead = nil
		v.lastActive = time.Time{}
	}
	if v.aead != nil {
		v.touchActivityLocked()
		aead := v.aead
		v.mu.Unlock()
		return aead, nil
	}
	shouldAutoUnlock := v.unlockMode == UnlockModeKeyFile && !v.explicitlyLocked
	v.mu.Unlock()

	if !shouldAutoUnlock {
		return nil, ports.ErrVaultLocked
	}
	aead, err := v.unlockKeyFile(ctx, false)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return nil, domi18n.WrapSentinel(ports.ErrVaultLocked, err)
		}
		return nil, err
	}
	return aead, nil
}
