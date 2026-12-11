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

type encryptedKeyFPCacheKey struct {
	identityID string
	keyPath    string
	storeID    string
	itemID     string
}

func (rt *cliRuntime) buildLegacyPassphraseProvider(
	explicit apply.PassphraseProvider,
	ui ports.InteractionPort,
	allowPrompt bool,
) apply.PassphraseProvider {
	if explicit != nil {
		return explicit
	}
	if !allowPrompt || ui == nil || !ui.CanInteract() {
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

func (rt *cliRuntime) buildTargetPassphraseProvider(
	explicit apply.PassphraseProvider,
	ui ports.InteractionPort,
	allowPrompt bool,
) apply.PassphraseProvider {
	if explicit != nil {
		return explicit
	}
	if !allowPrompt || ui == nil || !ui.CanInteract() {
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
			return algebraic.Zero[inventory.KeyFingerprint](), false, rErr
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
			if errors.Is(pErr, ports.ErrAuthFailed) {
				return algebraic.Zero[inventory.KeyFingerprint](), false, nil
			}
			return algebraic.Zero[inventory.KeyFingerprint](), false, pErr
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
			Linux: legacyvault.LinuxSecretServiceSpec{
				Env:                rt.env,
				Entropy:            rt.entropy(),
				AllowPlainFallback: true,
			},
		})
		if err != nil {
			return algebraic.Zero[inventory.KeyFingerprint](), false, nil
		}
	}
	var derived inventory.KeyFingerprint
	var found bool
	if err := legacyvault.ReadLegacyKeychainSecret(ctx, reader, ref.StoreID, ref.ItemID, func(box *secret.SecretBox) error {
		return captureDerivedFingerprint(ref.ItemID, ref.ItemID, pemBytes, box, &derived, &found)
	}); err != nil && isFingerprintCancelError(err) {
		return algebraic.Zero[inventory.KeyFingerprint](), false, err
	}
	return derived, found, nil
}
