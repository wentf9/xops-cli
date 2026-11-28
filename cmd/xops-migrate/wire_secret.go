package main

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
)

const maxPubKeyReadBytes int64 = 64 * 1024

// buildPassphraseProvider 构造惰性借出口令 *secret.SecretBox 的同步作用域回调（零常驻明文）。
func (rt *cliRuntime) buildPassphraseProvider(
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
		bodyMsg := i18n.NewMessage(i18n.KeyMigrateWizardPromptPassphrase, i18n.BoundStr("store", storeName))
		req, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
			Prompt:      bodyMsg.Canonical(),
			BodyMessage: algebraic.Some(bodyMsg),
		})
		if err != nil {
			return err
		}
		return ui.PromptSecret(ctx, req, func(box *secret.SecretBox) error {
			return use(box)
		})
	}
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
// 从旧离线库或旧系统钥匙串只读借出口令并在 legacyvault.DeriveEncryptedPrivateKeyFingerprint 内完成指纹推导（零明文逃逸）。
func (rt *cliRuntime) buildEncryptedKeyFingerprintResolver(
	legacyCfg legacyschema.LegacyConfig,
	scopedFS ports.ScopedRootFS,
	sourceDir, homeDir pathalg.LocalDir,
	passProvider apply.PassphraseProvider,
	includeExpired bool,
) func(ctx context.Context, identityID, keyPath string, passphraseRef legacyschema.LegacySecretRef) (inventory.KeyFingerprint, bool, error) {
	return func(ctx context.Context, _, keyPath string, passphraseRef legacyschema.LegacySecretRef) (inventory.KeyFingerprint, bool, error) {
		var zero inventory.KeyFingerprint
		if !passphraseRef.IsComplete() || strings.TrimSpace(keyPath) == "" {
			return zero, false, nil
		}
		pemBytes, err := readPrivateKeyPEMBounded(ctx, scopedFS, keyPath, sourceDir, homeDir)
		if err != nil {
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
		_, _ = legacyvault.ReadOfflineSnapshot(ctx, readReq, nil, func(meta legacyvault.LegacySecretMeta, box *secret.SecretBox) error {
			return captureDerivedFingerprint(meta.ItemID, ref.ItemID, pemBytes, box, &derived, &found)
		})
	case legacyvault.WrapSuitePassword:
		if passProvider == nil {
			return derived, false, nil
		}
		_ = passProvider(ctx, ref.StoreID, func(pass *secret.SecretBox) error {
			_, rErr := legacyvault.ReadOfflineSnapshot(ctx, readReq, pass, func(meta legacyvault.LegacySecretMeta, box *secret.SecretBox) error {
				return captureDerivedFingerprint(meta.ItemID, ref.ItemID, pemBytes, box, &derived, &found)
			})
			return rErr
		})
	}
	return derived, found && derived.IsValid(), nil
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
	_ = legacyvault.ReadLegacyKeychainSecret(ctx, reader, ref.StoreID, ref.ItemID, func(box *secret.SecretBox) error {
		return captureDerivedFingerprint(ref.ItemID, ref.ItemID, pemBytes, box, &derived, &found)
	})
	return derived, found, nil
}
