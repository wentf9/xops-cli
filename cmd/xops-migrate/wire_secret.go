package main

import (
	"context"
	"errors"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

const maxPubKeyReadBytes int64 = 64 * 1024

// encryptedKeyFPCacheKey 是单次迁移会话内公开公钥指纹缓存的复合索引键（零明文）。
type encryptedKeyFPCacheKey struct {
	identityID string
	keyPath    string
	storeID    string
	itemID     string
}

// buildLegacyPassphraseProvider 构造解锁旧版离线凭据库的同步作用域口令回调（零常驻明文）。
func (rt *cliRuntime) buildLegacyPassphraseProvider(
	explicit apply.PassphraseProvider,
	ui ports.InteractionPort,
	interactive bool,
) apply.PassphraseProvider {
	if explicit != nil {
		return explicit
	}
	if !interactive || ui == nil || !ui.CanInteract() {
		return nil
	}
	return func(ctx context.Context, storeName string, use apply.PassphraseUseFunc) error {
		req, err := newStoreSecretPromptRequest(i18n.KeyMigrateWizardPromptPassphrase, storeName)
		if err != nil {
			return err
		}
		return ui.PromptSecret(ctx, req, func(box *secret.SecretBox) error {
			return use(box)
		})
	}
}

// buildTargetPassphraseProvider 构造初始化新版 v2 离线凭据库的同步作用域口令回调：
// 交互模式下使用专属新口令提示与二次输入确认，并在嵌套作用域内经 SecretBox.Equal 常量时间比对（零 SecretBox.Use、零明文逃逸）。
func (rt *cliRuntime) buildTargetPassphraseProvider(
	explicit apply.PassphraseProvider,
	ui ports.InteractionPort,
	interactive bool,
) apply.PassphraseProvider {
	if explicit != nil {
		return explicit
	}
	if !interactive || ui == nil || !ui.CanInteract() {
		return nil
	}
	return func(ctx context.Context, storeName string, use apply.PassphraseUseFunc) error {
		promptReq, err := newStoreSecretPromptRequest(i18n.KeyMigrateWizardPromptNewPassphrase, storeName)
		if err != nil {
			return err
		}
		confirmReq, err := newStoreSecretPromptRequest(i18n.KeyMigrateWizardConfirmNewPassphrase, storeName)
		if err != nil {
			return err
		}
		return ui.PromptSecret(ctx, promptReq, func(first *secret.SecretBox) error {
			matched, cErr := confirmNewPassphrase(ctx, ui, confirmReq, first)
			if cErr != nil {
				return cErr
			}
			if !matched {
				return i18n.EF(ports.ErrInvalidArgument, i18n.KeyMigrateWizardPassphraseMismatch)
			}
			return use(first)
		})
	}
}

func newStoreSecretPromptRequest(msgID domi18n.MessageID, storeName string) (ports.SecretPromptRequest, error) {
	bodyMsg := i18n.NewMessage(msgID, i18n.BoundStr("store", storeName))
	return ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Prompt:      bodyMsg.Canonical(),
		BodyMessage: algebraic.Some(bodyMsg),
	})
}

func confirmNewPassphrase(
	ctx context.Context,
	ui ports.InteractionPort,
	confirmReq ports.SecretPromptRequest,
	//xops:borrowed
	first *secret.SecretBox,
) (bool, error) {
	matched := false
	err := ui.PromptSecret(ctx, confirmReq, func(second *secret.SecretBox) error {
		matched = first.Equal(second)
		return nil
	})
	return matched, err
}

// buildPubKeyReader 构造只读 "<key_path>.pub" 公钥读取回调，全程经 ScopedRootFS 读取，零写副作用。
func buildPubKeyReader(
	scopedFS ports.ScopedRootFS,
	sourceDir, homeDir pathalg.LocalDir,
) func(ctx context.Context, keyPath string) ([]byte, error) {
	return func(ctx context.Context, keyPath string) ([]byte, error) {
		trimmed := strings.TrimSpace(keyPath)
		if trimmed == "" {
			return nil, ports.ErrNotFound
		}
		dir, file, err := apply.SplitScopedFilePath(trimmed+".pub", sourceDir, homeDir)
		if err != nil {
			return nil, err
		}
		return readScopedRegularFileBounded(ctx, scopedFS, dir, file, maxPubKeyReadBytes, joinLocalDirDest(dir, file))
	}
}

// buildEncryptedKeyFingerprintResolver 构造 INV-F1 加密私钥指纹只读补算回调：
//   - 在单次会话内按 (identityID, keyPath, passphraseRef) 缓存已推导出的公开 inventory.KeyFingerprint（零明文缓存），
//     避免 TTY 向导多轮重跑重复弹窗索要旧主口令并重复计算 64MiB Argon2id；
//   - 从旧离线库或旧系统钥匙串只读借出口令并在 legacyvault.DeriveEncryptedPrivateKeyFingerprint 内完成指纹推导（零明文逃逸）；
//   - 遇到取消或非「口令错误」类硬错误时如实向上传播并触发可选 onFatalErr 钩子，绝不静默吞错。
func (rt *cliRuntime) buildEncryptedKeyFingerprintResolver(
	legacyCfg legacyschema.LegacyConfig,
	scopedFS ports.ScopedRootFS,
	sourceDir, homeDir pathalg.LocalDir,
	passProvider apply.PassphraseProvider,
	includeExpired bool,
	onFatalErr func(error),
) func(ctx context.Context, identityID, keyPath string, passphraseRef legacyschema.LegacySecretRef) (inventory.KeyFingerprint, bool, error) {
	fpCache := make(map[encryptedKeyFPCacheKey]inventory.KeyFingerprint)
	return func(ctx context.Context, identityID, keyPath string, passphraseRef legacyschema.LegacySecretRef) (inventory.KeyFingerprint, bool, error) {
		var zero inventory.KeyFingerprint
		if !passphraseRef.IsComplete() || strings.TrimSpace(keyPath) == "" {
			return zero, false, nil
		}
		cacheKey := encryptedKeyFPCacheKey{
			identityID: identityID,
			keyPath:    strings.TrimSpace(keyPath),
			storeID:    passphraseRef.StoreID,
			itemID:     passphraseRef.ItemID,
		}
		if cached, hit := fpCache[cacheKey]; hit && cached.IsValid() {
			return cached, true, nil
		}
		fp, ok, err := rt.resolveUncachedEncryptedKeyFingerprint(ctx, legacyCfg, scopedFS, sourceDir, homeDir, passProvider, includeExpired, keyPath, passphraseRef)
		if err != nil {
			if onFatalErr != nil {
				onFatalErr(err)
			}
			return zero, false, err
		}
		if ok && fp.IsValid() {
			fpCache[cacheKey] = fp
			return fp, true, nil
		}
		return zero, false, nil
	}
}

func (rt *cliRuntime) resolveUncachedEncryptedKeyFingerprint(
	ctx context.Context,
	legacyCfg legacyschema.LegacyConfig,
	scopedFS ports.ScopedRootFS,
	sourceDir, homeDir pathalg.LocalDir,
	passProvider apply.PassphraseProvider,
	includeExpired bool,
	keyPath string,
	passphraseRef legacyschema.LegacySecretRef,
) (inventory.KeyFingerprint, bool, error) {
	var zero inventory.KeyFingerprint
	pemBytes, err := readPrivateKeyPEMBounded(ctx, scopedFS, keyPath, sourceDir, homeDir)
	if err != nil {
		if isFingerprintCancelError(err) {
			return zero, false, err
		}
		return zero, false, nil
	}
	defer clear(pemBytes)
	storeCfg, ok := legacyCfg.Credential.Stores[passphraseRef.StoreID]
	if !ok {
		return zero, false, nil
	}
	switch storeCfg.Type {
	case legacyschema.StoreTypeEncryptedFile:
		return rt.deriveFPFromLegacyOffline(ctx, pemBytes, passphraseRef, storeCfg, scopedFS, sourceDir, homeDir, passProvider, includeExpired)
	case legacyschema.StoreTypeSystem:
		return rt.deriveFPFromLegacyKeychain(ctx, pemBytes, passphraseRef)
	default:
		return zero, false, nil
	}
}

func readPrivateKeyPEMBounded(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	keyPath string,
	sourceDir, homeDir pathalg.LocalDir,
) ([]byte, error) {
	dir, file, err := apply.SplitScopedFilePath(keyPath, sourceDir, homeDir)
	if err != nil {
		return nil, err
	}
	return readScopedRegularFileBounded(ctx, scopedFS, dir, file, legacyvault.MaxPrivateKeyPEMBytes, joinLocalDirDest(dir, file))
}

func (rt *cliRuntime) deriveFPFromLegacyOffline(
	ctx context.Context,
	pemBytes []byte,
	ref legacyschema.LegacySecretRef,
	storeCfg legacyschema.LegacyStoreConfig,
	scopedFS ports.ScopedRootFS,
	sourceDir, homeDir pathalg.LocalDir,
	passProvider apply.PassphraseProvider,
	includeExpired bool,
) (inventory.KeyFingerprint, bool, error) {
	var zero inventory.KeyFingerprint
	vaultDirRaw := strings.TrimSpace(storeCfg.Path)
	if vaultDirRaw == "" {
		vaultDirRaw = apply.DefaultLegacyVaultDirName
	}
	vaultDir, err := resolveDirPath(vaultDirRaw, sourceDir, homeDir)
	if err != nil {
		return zero, false, nil
	}
	info, err := legacyvault.InspectOfflineVault(ctx, scopedFS, vaultDir)
	if err != nil {
		if isFingerprintCancelError(err) {
			return zero, false, err
		}
		return zero, false, nil
	}
	readReq := legacyvault.OfflineReadRequest{
		ScopedFS:        scopedFS,
		VaultDir:        vaultDir,
		Clock:           rt.clock(),
		ExpectedStoreID: ref.StoreID,
		IncludeExpired:  includeExpired,
	}
	return deriveFPFromOfflineSuite(ctx, pemBytes, ref, storeCfg, info.Suite, readReq, sourceDir, homeDir, passProvider)
}

func deriveFPFromOfflineSuite(
	ctx context.Context,
	pemBytes []byte,
	ref legacyschema.LegacySecretRef,
	storeCfg legacyschema.LegacyStoreConfig,
	suite legacyvault.WrapSuite,
	readReq legacyvault.OfflineReadRequest,
	sourceDir, homeDir pathalg.LocalDir,
	passProvider apply.PassphraseProvider,
) (inventory.KeyFingerprint, bool, error) {
	var derived inventory.KeyFingerprint
	var found bool
	switch suite {
	case legacyvault.WrapSuiteKeyFile:
		kfDir, kfDest, err := apply.SplitScopedFilePath(storeCfg.KeyFile, sourceDir, homeDir)
		if err != nil {
			return derived, false, nil
		}
		readReq.KeyFile = legacyvault.KeyFileSpec{ScopedFS: readReq.ScopedFS, RootDir: kfDir, FileName: kfDest}
		if _, rErr := legacyvault.ReadOfflineSnapshot(ctx, readReq, nil, func(meta legacyvault.LegacySecretMeta, box *secret.SecretBox) error {
			return captureDerivedFingerprint(meta.ItemID, ref.ItemID, pemBytes, box, &derived, &found)
		}); rErr != nil && isFingerprintCancelError(rErr) {
			return zeroVal[inventory.KeyFingerprint](), false, rErr
		}
	case legacyvault.WrapSuitePassword:
		if passProvider == nil {
			return derived, false, nil
		}
		pErr := passProvider(ctx, ref.StoreID, func(pass *secret.SecretBox) error {
			_, rErr := legacyvault.ReadOfflineSnapshot(ctx, readReq, pass, func(meta legacyvault.LegacySecretMeta, box *secret.SecretBox) error {
				return captureDerivedFingerprint(meta.ItemID, ref.ItemID, pemBytes, box, &derived, &found)
			})
			return rErr
		})
		if pErr != nil {
			// 口令校验错误可安全降级为缺失指纹交由后续向导/参数处置；取消与非口令类硬错误必须如实向上传播。
			if errors.Is(pErr, ports.ErrAuthFailed) {
				return zeroVal[inventory.KeyFingerprint](), false, nil
			}
			return zeroVal[inventory.KeyFingerprint](), false, pErr
		}
	}
	return derived, found && derived.IsValid(), nil
}

func isFingerprintCancelError(err error) bool {
	return errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, wizard.ErrCanceled) ||
		errors.Is(err, ports.ErrInteractionCanceled)
}

func captureDerivedFingerprint(
	gotItemID, wantItemID string,
	pemBytes []byte,
	//xops:borrowed
	box *secret.SecretBox,
	dst *inventory.KeyFingerprint,
	found *bool,
) error {
	if gotItemID != wantItemID {
		return nil
	}
	fp, err := legacyvault.DeriveEncryptedPrivateKeyFingerprint(pemBytes, box)
	if err != nil || !fp.IsValid() {
		return nil
	}
	*dst = fp
	*found = true
	return nil
}

func (rt *cliRuntime) deriveFPFromLegacyKeychain(
	ctx context.Context,
	pemBytes []byte,
	ref legacyschema.LegacySecretRef,
) (inventory.KeyFingerprint, bool, error) {
	reader := rt.deps.LegacyKeychainReader
	if reader == nil {
		var err error
		reader, err = legacyvault.NewPlatformLegacyKeychainReader(legacyvault.KeychainBridgeSpec{
			Env:                rt.env,
			Entropy:            rt.entropy(),
			AllowPlainFallback: true,
		})
		if err != nil {
			return zeroVal[inventory.KeyFingerprint](), false, nil
		}
	}
	var derived inventory.KeyFingerprint
	var found bool
	if err := legacyvault.ReadLegacyKeychainSecret(ctx, reader, ref.StoreID, ref.ItemID, func(box *secret.SecretBox) error {
		return captureDerivedFingerprint(ref.ItemID, ref.ItemID, pemBytes, box, &derived, &found)
	}); err != nil && isFingerprintCancelError(err) {
		return zeroVal[inventory.KeyFingerprint](), false, err
	}
	return derived, found, nil
}
