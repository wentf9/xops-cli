package legacyvault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"strconv"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/crypto/argon2"
)

// KeyFileSpec 描述旧离线凭据库 WrapKeyFile 模式下待读取密钥文件的沙箱根与相对文件名。
type KeyFileSpec struct {
	ScopedFS ports.ScopedRootFS      // 可选：为 nil 时复用 OfflineReadRequest.ScopedFS
	RootDir  pathalg.LocalDir        // 密钥文件所在父目录（经 ScopedRootFS 打开）
	FileName pathalg.LocalRootedDest // 密钥文件相对名（经 osfs.ReadVerifiedPrivateFile 句柄级权限校验）
}

// OfflineVaultInfo 表示旧离线凭据库免解密元数据探查结果（仅读 CURRENT 与 vault.meta）。
type OfflineVaultInfo struct {
	StoreID    string
	Suite      WrapSuite
	VaultID    [16]byte
	Revision   uint64
	Generation uint64
	MetaHash   [32]byte
}

// OfflineReadRequest 定义旧离线凭据库无锁只读验签快照读取的显式入参。
type OfflineReadRequest struct {
	ScopedFS        ports.ScopedRootFS // 必填：旧离线库沙箱文件系统端口（全程仅读、零写、零加锁）
	VaultDir        pathalg.LocalDir   // 必填：旧离线库根目录路径（如 ~/.xops/credentials）
	Clock           ports.Clock        // 必填：确定性时钟端口，用于比对条目 ExpiresAt（禁裸 time.Now）
	ExpectedStoreID string             // 可选：非空时强校验 vault.meta.StoreID 与预期一致
	KeyFile         KeyFileSpec        // WrapKeyFile 模式必填；WrapPassword 模式必须留空
	IncludeExpired  bool               // 默认 false 跳过已过期条目记入 SkippedExpired；为 true 时一并回调
}

// LegacySecretMeta 描述旧离线凭据库单条解密凭据的非敏感元数据。
type LegacySecretMeta struct {
	StoreID    string
	ItemID     string
	VaultID    [16]byte
	Revision   uint64
	Generation uint64
	ExpiresAt  algebraic.Option[time.Time]
	Expired    bool
}

// LegacySkippedItem 记录因超过 ExpiresAt 而被默认跳过的旧离线凭据条目摘要（零明文）。
type LegacySkippedItem struct {
	StoreID   string
	ItemID    string
	ExpiresAt time.Time
}

// OfflineReadSummary 汇总一次旧离线凭据库无锁只读快照的验签与统计结果。
type OfflineReadSummary struct {
	StoreID                string
	Suite                  WrapSuite
	VaultID                [16]byte
	Revision               uint64
	Generation             uint64
	MetaHash               [32]byte
	CommitManifestVerified bool
	CommitManifestItems    uint64
	TotalItems             int
	DeliveredItems         int
	SkippedExpired         []LegacySkippedItem
}

// LegacySecretFunc 是旧离线凭据库快照流式枚举的同步回调类型；
// box 仅在单次回调作用域内有效且严禁逃逸，meta 为可自由保存的纯公开元数据。
//
//xops:syncclosure
type LegacySecretFunc func(
	meta LegacySecretMeta,
	//xops:borrowed
	box *secret.SecretBox,
) error

type legacyPublication struct {
	currentRaw []byte
	current    CurrentPointer
	metaRaw    []byte
	meta       VaultMeta
	revDir     pathalg.LocalRootedDest
}

type legacyItemPlan struct {
	itemID   string
	filename string
}

// InspectOfflineVault 以 100% 只读零写副作用读取并验签旧离线库的 CURRENT 与 vault.meta 头部，
// 供迁移前探测解锁模式（WrapPassword / WrapKeyFile）与 StoreID，绝不创建 .lock 文件。
func InspectOfflineVault(ctx context.Context, scopedFS ports.ScopedRootFS, vaultDir pathalg.LocalDir) (OfflineVaultInfo, error) {
	if err := checkReadBase(ctx, scopedFS, vaultDir); err != nil {
		return OfflineVaultInfo{}, err
	}
	var pub legacyPublication
	err := scopedFS.WithRoot(vaultDir, func(root ports.RootHandle) error {
		var loadErr error
		pub, loadErr = loadPublicationReadOnly(root)
		return loadErr
	})
	if err != nil {
		return OfflineVaultInfo{}, err
	}
	return OfflineVaultInfo{
		StoreID:    pub.meta.StoreID,
		Suite:      pub.meta.Suite,
		VaultID:    pub.current.VaultID,
		Revision:   pub.current.Revision,
		Generation: pub.current.Generation,
		MetaHash:   pub.current.MetaHash,
	}, nil
}

// ReadOfflineSnapshot 以 100% 只读无锁快照方式读取、验签并逐条解密旧版离线凭据库：
//   - 全程仅通过 ports.ScopedRootFS 只读接口与 osfs.ReadVerifiedPrivateFile 访问磁盘，严禁调用 WithSidecarLock；
//   - 依次校验 CURRENT(XOPSCURR) -> MetaHash -> vault.meta(XOPSMETA) -> 解包 DEK -> 可选 commit/state+XOPSMANF -> items/*.enc；
//   - 按 ItemID 字典序逐条流式解密并在 secret.WithBytes 内借出 *secret.SecretBox 给 onSecret，回调退出即清零；
//   - 扫描结束后复查 CURRENT 未发生并发变更，确保无锁快照一致性。
//
//xops:syncclosure
func ReadOfflineSnapshot(
	ctx context.Context,
	req OfflineReadRequest,
	//xops:borrowed
	passphrase *secret.SecretBox,
	onSecret LegacySecretFunc,
) (OfflineReadSummary, error) {
	if err := validateOfflineReadRequest(ctx, req); err != nil {
		return OfflineReadSummary{}, err
	}
	if onSecret == nil {
		return OfflineReadSummary{}, ports.ErrNilCallback
	}
	var summary OfflineReadSummary
	err := req.ScopedFS.WithRoot(req.VaultDir, func(root ports.RootHandle) error {
		var runErr error
		summary, runErr = readOfflineSnapshotInRoot(ctx, root, req, passphrase, func(meta LegacySecretMeta, box *secret.SecretBox) error {
			return onSecret(meta, box)
		})
		return runErr
	})
	if err != nil {
		return OfflineReadSummary{}, err
	}
	return summary, nil
}

//xops:syncclosure
func readOfflineSnapshotInRoot(
	ctx context.Context,
	root ports.RootHandle,
	req OfflineReadRequest,
	//xops:borrowed
	passphrase *secret.SecretBox,
	onSecret LegacySecretFunc,
) (OfflineReadSummary, error) {
	pub, err := loadPublicationReadOnly(root)
	if err != nil {
		return OfflineReadSummary{}, err
	}
	if req.ExpectedStoreID != "" && pub.meta.StoreID != req.ExpectedStoreID {
		return OfflineReadSummary{}, domi18n.EF(
			ports.ErrCorruptData,
			domi18n.KeyCommonMismatch,
			domi18n.Str("field", "store_id"),
			domi18n.BoundStr("expected", req.ExpectedStoreID),
			domi18n.BoundStr("actual", pub.meta.StoreID),
		)
	}
	dek, err := unwrapLegacyDEK(req, pub, passphrase)
	if err != nil {
		return OfflineReadSummary{}, err
	}
	defer clear(dek)
	dataAEAD, err := newAES256GCM(dek)
	if err != nil {
		return OfflineReadSummary{}, err
	}
	commitOK, commitItems, err := verifyOptionalCommitManifest(root, pub.revDir, pub.current, pub.meta, dek)
	if err != nil {
		return OfflineReadSummary{}, err
	}
	summary := OfflineReadSummary{
		StoreID:                pub.meta.StoreID,
		Suite:                  pub.meta.Suite,
		VaultID:                pub.current.VaultID,
		Revision:               pub.current.Revision,
		Generation:             pub.current.Generation,
		MetaHash:               pub.current.MetaHash,
		CommitManifestVerified: commitOK,
		CommitManifestItems:    commitItems,
	}
	if err := streamActiveItems(ctx, root, pub, dataAEAD, req, &summary, onSecret); err != nil {
		return OfflineReadSummary{}, err
	}
	if err := verifyCurrentUnchanged(root, pub.currentRaw); err != nil {
		return OfflineReadSummary{}, err
	}
	return summary, nil
}

func loadPublicationReadOnly(root ports.RootHandle) (legacyPublication, error) {
	curDest, err := pathalg.ParseLocalRootedDest("CURRENT")
	if err != nil {
		return legacyPublication{}, err
	}
	curLimits, err := ports.NewReadLimits(LegacyCurrentBytes)
	if err != nil {
		return legacyPublication{}, err
	}
	curRaw, err := root.ReadAllBounded(curDest, curLimits)
	if err != nil {
		return legacyPublication{}, err
	}
	cur, err := ParseCurrent(curRaw)
	if err != nil {
		return legacyPublication{}, err
	}
	revDir, err := pathalg.LocalRootedDestFromComponents("revisions", strconv.FormatUint(cur.Revision, 10))
	if err != nil {
		return legacyPublication{}, err
	}
	metaDest, err := revDir.JoinComponent("vault.meta")
	if err != nil {
		return legacyPublication{}, err
	}
	metaLimits, err := ports.NewReadLimits(LegacyMaxMetaBytes)
	if err != nil {
		return legacyPublication{}, err
	}
	metaRaw, err := root.ReadAllBounded(metaDest, metaLimits)
	if err != nil {
		return legacyPublication{}, err
	}
	meta, err := ParseMeta(metaRaw)
	if err != nil {
		return legacyPublication{}, err
	}
	if !cur.Matches(metaRaw, meta) {
		return legacyPublication{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "meta_hash"))
	}
	return legacyPublication{
		currentRaw: curRaw,
		current:    cur,
		metaRaw:    metaRaw,
		meta:       meta,
		revDir:     revDir,
	}, nil
}

func unwrapLegacyDEK(
	req OfflineReadRequest,
	pub legacyPublication,
	//xops:borrowed
	passphrase *secret.SecretBox,
) ([]byte, error) {
	var kekAEAD cipher.AEAD
	var err error
	switch pub.meta.Suite {
	case WrapSuiteKeyFile:
		kekAEAD, err = deriveKeyFileWrappingAEAD(req, pub.meta, passphrase)
	case WrapSuitePassword:
		kekAEAD, err = derivePasswordWrappingAEAD(req, pub.meta, passphrase)
	default:
		return nil, i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultOfflineUnsupportedFmt)
	}
	if err != nil {
		return nil, err
	}
	header, payload, err := splitContainer(pub.metaRaw, legacyMetaMagic, LegacyMaxMetaBytes)
	if err != nil {
		return nil, err
	}
	dek, err := kekAEAD.Open(nil, pub.meta.Nonce[:], payload, header)
	if err != nil {
		return nil, i18n.EF(ports.ErrAuthFailed, i18n.KeyHostVaultOfflineAEADFailed)
	}
	if len(dek) != legacyDEKBytes {
		clear(dek)
		return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "dek"))
	}
	return dek, nil
}

func deriveKeyFileWrappingAEAD(
	req OfflineReadRequest,
	meta VaultMeta,
	//xops:borrowed
	passphrase *secret.SecretBox,
) (cipher.AEAD, error) {
	if passphrase != nil {
		return nil, domi18n.EF(
			ports.ErrInvalidArgument,
			domi18n.KeyCommonMutuallyExclusive,
			domi18n.Str("first", "passphrase"),
			domi18n.Str("second", "key_file"),
		)
	}
	if !req.KeyFile.RootDir.IsValid() || !req.KeyFile.FileName.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "key_file"))
	}
	keyFS := req.KeyFile.ScopedFS
	if keyFS == nil {
		keyFS = req.ScopedFS
	}
	limits, err := ports.NewReadLimits(LegacyKeyFileBytes)
	if err != nil {
		return nil, err
	}
	info := buildKeyFileWrapInfo(meta.VaultID, meta.StoreID)
	var kekAEAD cipher.AEAD
	err = osfs.ReadVerifiedPrivateFile(keyFS, req.KeyFile.RootDir, req.KeyFile.FileName, limits, func(keyBox *secret.SecretBox) error {
		if !keyBox.IsValid() || keyBox.Len() != LegacyKeyFileBytes {
			return domi18n.EF(
				ports.ErrInvalidArgument,
				domi18n.KeyCommonMismatch,
				domi18n.Str("field", "key_file_bytes"),
				domi18n.Str("expected", "32"),
				domi18n.Int("actual", keyBox.Len()),
			)
		}
		return keyBox.Use(func(plain []byte) error {
			wk, kErr := hkdf.Key(sha256.New, plain, meta.Salt, string(info), legacyDEKBytes)
			if kErr != nil {
				return kErr
			}
			defer clear(wk)
			var aErr error
			kekAEAD, aErr = newAES256GCM(wk)
			return aErr
		})
	})
	return kekAEAD, err
}

func derivePasswordWrappingAEAD(
	req OfflineReadRequest,
	meta VaultMeta,
	//xops:borrowed
	passphrase *secret.SecretBox,
) (cipher.AEAD, error) {
	if req.KeyFile.RootDir.IsValid() || req.KeyFile.FileName.IsValid() {
		return nil, domi18n.EF(
			ports.ErrInvalidArgument,
			domi18n.KeyCommonMutuallyExclusive,
			domi18n.Str("first", "passphrase"),
			domi18n.Str("second", "key_file"),
		)
	}
	if !passphrase.IsValid() || passphrase.Len() == 0 {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretBox)
	}
	var kekAEAD cipher.AEAD
	err := passphrase.Use(func(plain []byte) error {
		wk := argon2.IDKey(plain, meta.Salt, LegacyArgon2Time, LegacyArgon2MemoryKiB, LegacyArgon2Threads, legacyDEKBytes)
		defer clear(wk)
		var aErr error
		kekAEAD, aErr = newAES256GCM(wk)
		return aErr
	})
	return kekAEAD, err
}

func buildKeyFileWrapInfo(vaultID [16]byte, storeID string) []byte {
	info := appendLP(nil, legacyKeyFileWrapInfo)
	info = append(info, vaultID[:]...)
	return appendLP(info, storeID)
}

func newAES256GCM(key []byte) (cipher.AEAD, error) {
	if len(key) != legacyDEKBytes {
		return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "aes_key"))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func checkReadBase(ctx context.Context, scopedFS ports.ScopedRootFS, vaultDir pathalg.LocalDir) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if scopedFS == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "ScopedFS"))
	}
	if !vaultDir.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "VaultDir"))
	}
	return nil
}

func validateOfflineReadRequest(ctx context.Context, req OfflineReadRequest) error {
	if err := checkReadBase(ctx, req.ScopedFS, req.VaultDir); err != nil {
		return err
	}
	if req.Clock == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "Clock"))
	}
	if req.ExpectedStoreID != "" {
		if err := ValidateLegacyIdentifier(req.ExpectedStoreID); err != nil {
			return domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
		}
	}
	return nil
}
