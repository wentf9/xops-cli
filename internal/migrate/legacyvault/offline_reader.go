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

type KeyFileSpec struct {
	ScopedFS ports.ScopedRootFS
	RootDir  pathalg.LocalDir
	FileName pathalg.LocalRootedDest
}

type OfflineVaultInfo struct {
	StoreID    string
	Suite      WrapSuite
	VaultID    [16]byte
	Revision   uint64
	Generation uint64
	MetaHash   [32]byte
}

type OfflineReadRequest struct {
	ScopedFS        ports.ScopedRootFS
	VaultDir        pathalg.LocalDir
	Clock           ports.Clock
	ExpectedStoreID string
	KeyFile         KeyFileSpec
	IncludeExpired  bool
}

type LegacySecretMeta struct {
	StoreID    string
	ItemID     string
	VaultID    [16]byte
	Revision   uint64
	Generation uint64
	ExpiresAt  algebraic.Option[time.Time]
	Expired    bool
}

type LegacySkippedItem struct {
	StoreID   string
	ItemID    string
	ExpiresAt time.Time
}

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
