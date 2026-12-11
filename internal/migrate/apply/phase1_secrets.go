package apply

import (
	"context"
	"errors"
	"maps"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/keychain"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

type legacyvaultReaderHolder struct {
	reader legacyvault.LegacyKeychainReader
	ready  bool
}

func (s *applyState) migrateAllSecrets(ctx context.Context) error {
	if len(s.env.req.Plan.SecretMigrations) == 0 {
		return nil
	}
	offlineGroups := make(map[string][]transform.SecretMigrationTask)
	var nonOffline []transform.SecretMigrationTask
	for _, task := range s.env.req.Plan.SecretMigrations {
		if task.LegacyStoreType == legacyschema.StoreTypeEncryptedFile {
			offlineGroups[task.LegacyStore] = append(offlineGroups[task.LegacyStore], task)
			continue
		}
		nonOffline = append(nonOffline, task)
	}
	for _, storeName := range slices.Sorted(maps.Keys(offlineGroups)) {
		if err := s.migrateLegacyOfflineStore(ctx, storeName, offlineGroups[storeName]); err != nil {
			return err
		}
	}
	for _, task := range nonOffline {
		if err := s.migrateNonOfflineTask(ctx, task); err != nil {
			return err
		}
	}
	return nil
}

func (s *applyState) migrateLegacyOfflineStore(
	ctx context.Context,
	legacyStore string,
	tasks []transform.SecretMigrationTask,
) error {
	storeCfg, ok := s.env.req.LegacyConfig.Credential.Stores[legacyStore]
	if !ok {
		return phase1StoreErr(legacyStore, tasks[0].LegacyItem, i18n.EF(ports.ErrSecretNotFound, i18n.KeyHostVaultStoreNotRegistered, i18n.BoundStr("name", legacyStore)))
	}
	legacyDir, err := resolveDirUnderBase(storeCfg.Path, DefaultLegacyVaultDirName, s.env.req.SourceDir, s.env.homeDir)
	if err != nil {
		return phase1StoreErr(legacyStore, tasks[0].LegacyItem, err)
	}
	info, err := legacyvault.InspectOfflineVault(ctx, s.env.req.ScopedFS, legacyDir)
	if err != nil {
		return phase1StoreErr(legacyStore, tasks[0].LegacyItem, err)
	}
	readReq := legacyvault.OfflineReadRequest{
		ScopedFS:        s.env.req.ScopedFS,
		VaultDir:        legacyDir,
		Clock:           s.env.clock,
		ExpectedStoreID: legacyStore,
		IncludeExpired:  s.env.req.IncludeExpired,
	}
	expectedByItem := make(map[string][]transform.SecretMigrationTask, len(tasks))
	for _, task := range tasks {
		expectedByItem[task.LegacyItem] = append(expectedByItem[task.LegacyItem], task)
	}
	migrated := make(map[string]bool, len(tasks))
	summary, err := s.streamOfflineSnapshot(ctx, legacyStore, storeCfg, info, readReq, expectedByItem, migrated)
	if err != nil {
		return err
	}
	s.recordSkippedExpired(summary.SkippedExpired)
	return s.verifyAllOfflineTasksMigrated(legacyStore, tasks, migrated, summary.SkippedExpired)
}

func (s *applyState) streamOfflineSnapshot(
	ctx context.Context,
	legacyStore string,
	storeCfg legacyschema.LegacyStoreConfig,
	info legacyvault.OfflineVaultInfo,
	readReq legacyvault.OfflineReadRequest,
	expectedByItem map[string][]transform.SecretMigrationTask,
	migrated map[string]bool,
) (legacyvault.OfflineReadSummary, error) {
	switch info.Suite {
	case legacyvault.WrapSuiteKeyFile:
		kfDir, kfDest, err := SplitScopedFilePath(storeCfg.KeyFile, s.env.req.SourceDir, s.env.homeDir)
		if err != nil {
			return legacyvault.OfflineReadSummary{}, phase1StoreErr(legacyStore, DefaultVaultKeyFileName, i18n.Wrap(err, i18n.KeyMigrateVaultKeyFileFailed, i18n.BoundStr("store", legacyStore)))
		}
		readReq.KeyFile = legacyvault.KeyFileSpec{ScopedFS: s.env.req.ScopedFS, RootDir: kfDir, FileName: kfDest}
		summary, err := legacyvault.ReadOfflineSnapshot(ctx, readReq, nil, func(meta legacyvault.LegacySecretMeta, box *secret.SecretBox) error {
			return s.deliverOfflineSecret(ctx, meta.ItemID, expectedByItem, migrated, box)
		})
		if err != nil {
			return legacyvault.OfflineReadSummary{}, wrapOfflineReadErr(legacyStore, err)
		}
		return summary, nil
	case legacyvault.WrapSuitePassword:
		if s.env.req.LegacyPassphraseProvider == nil {
			return legacyvault.OfflineReadSummary{}, phase1StoreErr(legacyStore, "*", i18n.EF(ports.ErrVaultLocked, i18n.KeyMigrateVaultPassphraseRequired, i18n.BoundStr("store", legacyStore)))
		}
		var summary legacyvault.OfflineReadSummary
		err := s.env.req.LegacyPassphraseProvider(ctx, legacyStore, func(pass *secret.SecretBox) error {
			var rErr error
			summary, rErr = legacyvault.ReadOfflineSnapshot(ctx, readReq, pass, func(meta legacyvault.LegacySecretMeta, box *secret.SecretBox) error {
				return s.deliverOfflineSecret(ctx, meta.ItemID, expectedByItem, migrated, box)
			})
			return rErr
		})
		if err != nil {
			return legacyvault.OfflineReadSummary{}, wrapOfflineReadErr(legacyStore, err)
		}
		return summary, nil
	default:
		return legacyvault.OfflineReadSummary{}, phase1StoreErr(legacyStore, "*", i18n.EF(ports.ErrUnsupported, i18n.KeyMigrateVaultUnsupportedWrap, i18n.BoundStr("mode", info.Suite.String())))
	}
}

func (s *applyState) deliverOfflineSecret(
	ctx context.Context,
	itemID string,
	expectedByItem map[string][]transform.SecretMigrationTask,
	migrated map[string]bool,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	matched := expectedByItem[itemID]
	if len(matched) == 0 {
		return nil
	}
	for _, task := range matched {
		if err := s.writeTaskSecret(ctx, task, box); err != nil {
			return err
		}
		migrated[secretTaskKey(task)] = true
	}
	return nil
}

func (s *applyState) verifyAllOfflineTasksMigrated(
	legacyStore string,
	tasks []transform.SecretMigrationTask,
	migrated map[string]bool,
	skipped []legacyvault.LegacySkippedItem,
) error {
	skippedByItem := make(map[string]time.Time, len(skipped))
	for _, sk := range skipped {
		if sk.StoreID == legacyStore {
			skippedByItem[sk.ItemID] = sk.ExpiresAt
		}
	}
	for _, task := range tasks {
		if migrated[secretTaskKey(task)] {
			continue
		}
		if expAt, wasSkipped := skippedByItem[task.LegacyItem]; wasSkipped {
			cause := i18n.EF(ports.ErrSecretNotFound, i18n.KeyMigrateVaultExpiredSkipped,
				i18n.BoundStr("store", task.LegacyStore),
				i18n.BoundStr("item", task.LegacyItem),
				i18n.BoundStr("expired_at", expAt.UTC().Format(time.RFC3339)),
			)
			return phase1StoreErr(task.LegacyStore, task.LegacyItem, cause)
		}
		cause := i18n.EF(ports.ErrSecretNotFound, i18n.KeyMigrateVaultItemNotFound,
			i18n.BoundStr("store", task.LegacyStore),
			i18n.BoundStr("item", task.LegacyItem),
		)
		return phase1StoreErr(task.LegacyStore, task.LegacyItem, cause)
	}
	return nil
}

func (s *applyState) migrateNonOfflineTask(ctx context.Context, task transform.SecretMigrationTask) error {
	switch task.LegacyStoreType {
	case legacyschema.StoreTypeSystem:
		return s.migrateLegacySystemTask(ctx, task)
	case legacyschema.StoreTypePass:
		return s.migrateLegacyPassTask(ctx, task)
	case legacyschema.StoreTypeHelper:
		if strings.EqualFold(strings.TrimSpace(task.TargetStoreKind), "external_helper") {
			return nil
		}
		return s.migrateLegacyHelperV1Task(ctx, task)
	default:
		return phase1StoreErr(
			task.LegacyStore,
			task.LegacyItem,
			i18n.EF(ports.ErrUnsupported, i18n.KeyHostYAMLVaultStoreInvalid, i18n.BoundStr("name", task.LegacyStore), i18n.BoundStr("kind", string(task.LegacyStoreType))),
		)
	}
}

func (s *applyState) migrateLegacySystemTask(ctx context.Context, task transform.SecretMigrationTask) error {
	isMacOSMode := runtime.GOOS == "darwin" || s.env.req.MacOSProber != nil
	isSameSlot := strings.EqualFold(strings.TrimSpace(task.TargetStoreKind), "os_keychain") &&
		task.LegacyStore == task.TargetStore && task.LegacyItem == task.TargetItem
	if isMacOSMode && isSameSlot {
		return s.verifyMacOSSameSlot(ctx, task)
	}
	reader, err := s.resolveLegacyKeychainReader()
	if err != nil {
		return phase1StoreErr(task.LegacyStore, task.LegacyItem, err)
	}
	err = legacyvault.ReadLegacyKeychainSecret(ctx, reader, task.LegacyStore, task.LegacyItem, func(box *secret.SecretBox) error {
		return s.writeTaskSecret(ctx, task, box)
	})
	if err != nil {
		if errors.Is(err, ErrPhase1Failed) {
			return err
		}
		if osStatus, isCDHash := classifyMacOSCDHashError(err, isMacOSMode); isCDHash {
			return s.recordMacOSCDHashDenied(task, osStatus, err)
		}
		return phase1StoreErr(
			task.LegacyStore,
			task.LegacyItem,
			i18n.Wrap(err, i18n.KeyMigrateVaultKeychainReadFailed, i18n.BoundStr("store", task.LegacyStore), i18n.BoundStr("item", task.LegacyItem)),
		)
	}
	return nil
}

// verifyMacOSSameSlot 对 macOS 同槽位钥匙串仅只读核验、严禁 PutAndVerify 原地覆盖，避免破坏 CDHash ACL 与旧版共存。
func (s *applyState) verifyMacOSSameSlot(ctx context.Context, task transform.SecretMigrationTask) error {
	var slotRes legacyvault.MacOSLegacySlotResult
	var err error
	if s.env.req.MacOSProber != nil {
		slotRes, err = legacyvault.VerifyMacOSLegacySlotWithProber(ctx, s.env.req.MacOSProber, task.LegacyStore, task.LegacyItem)
	} else {
		slotRes, err = legacyvault.VerifyMacOSLegacySlot(ctx, task.LegacyStore, task.LegacyItem)
	}
	if err != nil {
		return phase1StoreErr(task.LegacyStore, task.LegacyItem, err)
	}
	switch slotRes.Status {
	case legacyvault.MacOSLegacySlotFound:
		s.result.VerifiedSameSlotSecrets++
		s.verifiedSameSlot[secretRefKey(task.TargetStore, task.TargetItem)] = true
		s.result.Diagnostics = append(s.result.Diagnostics, ApplyDiagnostic{
			Phase:    ApplyPhasePhase1,
			Code:     string(i18n.KeyMigrateApplyMacOSVerifyOnly),
			Store:    task.TargetStore,
			Item:     task.TargetItem,
			OSStatus: slotRes.OSStatus,
			Message: i18n.NewMessage(
				i18n.KeyMigrateApplyMacOSVerifyOnly,
				i18n.BoundStr("store", task.TargetStore),
				i18n.BoundStr("item", task.TargetItem),
			),
		})
		return nil
	case legacyvault.MacOSLegacySlotAuthFailed, legacyvault.MacOSLegacySlotInteractionNotAllowed:
		return s.recordMacOSCDHashDenied(task, slotRes.OSStatus, nil)
	case legacyvault.MacOSLegacySlotNotFound:
		cause := i18n.EF(
			ports.ErrSecretNotFound,
			i18n.KeyMigrateVaultItemNotFound,
			i18n.BoundStr("store", task.LegacyStore),
			i18n.BoundStr("item", task.LegacyItem),
		)
		return phase1StoreErr(task.LegacyStore, task.LegacyItem, cause)
	default:
		return phase1StoreErr(
			task.LegacyStore,
			task.LegacyItem,
			i18n.EF(ports.ErrUnsupported, i18n.KeyMigrateVaultKeychainReadFailed, i18n.BoundStr("store", task.LegacyStore), i18n.BoundStr("item", task.LegacyItem)),
		)
	}
}

func classifyMacOSCDHashError(err error, isMacOSMode bool) (int32, bool) {
	if !isMacOSMode && !errors.Is(err, ports.ErrVaultLocked) {
		return 0, false
	}
	switch {
	case errors.Is(err, ports.ErrAuthFailed):
		return keychain.ErrSecAuthFailed, true
	case errors.Is(err, ports.ErrInteractionUnavailable):
		return keychain.ErrSecInteractionNotAllowed, true
	default:
		return 0, false
	}
}

func (s *applyState) recordMacOSCDHashDenied(task transform.SecretMigrationTask, osStatus int32, origErr error) error {
	msg := i18n.NewMessage(
		i18n.KeyMigrateVaultMacOSCDHashDenied,
		i18n.BoundStr("store", task.LegacyStore),
		i18n.BoundStr("item", task.LegacyItem),
		i18n.Int("status", int(osStatus)),
	)
	s.result.Diagnostics = append(s.result.Diagnostics, ApplyDiagnostic{
		Phase:    ApplyPhasePhase1,
		Code:     string(i18n.KeyMigrateVaultMacOSCDHashDenied),
		Store:    task.LegacyStore,
		Item:     task.LegacyItem,
		OSStatus: osStatus,
		Message:  msg,
	})
	var cause error
	if origErr != nil {
		cause = i18n.WrapS(
			ports.ErrPermissionDenied,
			origErr,
			i18n.KeyMigrateVaultMacOSCDHashDenied,
			i18n.BoundStr("store", task.LegacyStore),
			i18n.BoundStr("item", task.LegacyItem),
			i18n.Int("status", int(osStatus)),
		)
	} else {
		cause = i18n.EF(
			ports.ErrPermissionDenied,
			i18n.KeyMigrateVaultMacOSCDHashDenied,
			i18n.BoundStr("store", task.LegacyStore),
			i18n.BoundStr("item", task.LegacyItem),
			i18n.Int("status", int(osStatus)),
		)
	}
	return phase1StoreErr(task.LegacyStore, task.LegacyItem, cause)
}

func (s *applyState) resolveLegacyKeychainReader() (legacyvault.LegacyKeychainReader, error) {
	if s.legacyReader.ready {
		return s.legacyReader.reader, nil
	}
	if s.env.req.LegacyKeychainReader != nil {
		s.legacyReader.reader = s.env.req.LegacyKeychainReader
		s.legacyReader.ready = true
		return s.legacyReader.reader, nil
	}
	r, err := legacyvault.NewPlatformLegacyKeychainReader(legacyvault.KeychainBridgeSpec{
		Linux: legacyvault.LinuxSecretServiceSpec{
			Env:                s.env.req.Env,
			Entropy:            s.env.entropy,
			AllowPlainFallback: true,
		},
	})
	if err != nil {
		return nil, err
	}
	s.legacyReader.reader = r
	s.legacyReader.ready = true
	return r, nil
}

func (s *applyState) migrateLegacyPassTask(ctx context.Context, task transform.SecretMigrationTask) error {
	if s.env.req.Process == nil {
		return phase1StoreErr(
			task.LegacyStore,
			task.LegacyItem,
			i18n.EF(ports.ErrPermissionDenied, i18n.KeyMigrateVaultExternalDenied, i18n.BoundStr("store", task.LegacyStore), i18n.Str("kind", "pass")),
		)
	}
	storeCfg, ok := s.env.req.LegacyConfig.Credential.Stores[task.LegacyStore]
	if !ok {
		return phase1StoreErr(task.LegacyStore, task.LegacyItem, i18n.EF(ports.ErrSecretNotFound, i18n.KeyHostVaultStoreNotRegistered, i18n.BoundStr("name", task.LegacyStore)))
	}
	err := legacyvault.ReadLegacyPassSecret(ctx, s.env.req.Process, legacyvault.LegacyPassReadRequest{
		StoreID:        task.LegacyStore,
		ItemID:         task.LegacyItem,
		Prefix:         storeCfg.Prefix,
		Command:        storeCfg.Command,
		Args:           storeCfg.Args,
		Timeout:        storeCfg.Timeout,
		NonInteractive: storeCfg.NonInteractive,
	}, func(box *secret.SecretBox) error {
		return s.writeTaskSecret(ctx, task, box)
	})
	if err != nil {
		if errors.Is(err, ErrPhase1Failed) {
			return err
		}
		return phase1StoreErr(
			task.LegacyStore,
			task.LegacyItem,
			i18n.Wrap(err, i18n.KeyMigrateVaultExternalReadFailed, i18n.BoundStr("store", task.LegacyStore), i18n.BoundStr("item", task.LegacyItem), i18n.Str("kind", "pass")),
		)
	}
	return nil
}

func (s *applyState) migrateLegacyHelperV1Task(ctx context.Context, task transform.SecretMigrationTask) error {
	if s.env.req.Process == nil {
		return phase1StoreErr(
			task.LegacyStore,
			task.LegacyItem,
			i18n.EF(ports.ErrPermissionDenied, i18n.KeyMigrateVaultExternalDenied, i18n.BoundStr("store", task.LegacyStore), i18n.Str("kind", "helper")),
		)
	}
	storeCfg, ok := s.env.req.LegacyConfig.Credential.Stores[task.LegacyStore]
	if !ok {
		return phase1StoreErr(task.LegacyStore, task.LegacyItem, i18n.EF(ports.ErrSecretNotFound, i18n.KeyHostVaultStoreNotRegistered, i18n.BoundStr("name", task.LegacyStore)))
	}
	delivered := false
	meta, err := legacyvault.ReadLegacyHelperV1Secret(ctx, s.env.req.Process, legacyvault.LegacyHelperV1ReadRequest{
		StoreID:        task.LegacyStore,
		ItemID:         task.LegacyItem,
		Command:        storeCfg.Command,
		Args:           storeCfg.Args,
		Timeout:        storeCfg.Timeout,
		NonInteractive: storeCfg.NonInteractive,
		Expiry: algebraic.Some(legacyvault.ExpiryPolicy{
			Clock:          s.env.clock,
			IncludeExpired: s.env.req.IncludeExpired,
		}),
	}, func(box *secret.SecretBox) error {
		delivered = true
		return s.writeTaskSecret(ctx, task, box)
	})
	if err != nil {
		if errors.Is(err, ErrPhase1Failed) {
			return err
		}
		return phase1StoreErr(
			task.LegacyStore,
			task.LegacyItem,
			i18n.Wrap(err, i18n.KeyMigrateVaultExternalReadFailed, i18n.BoundStr("store", task.LegacyStore), i18n.BoundStr("item", task.LegacyItem), i18n.Str("kind", "helper")),
		)
	}
	if !delivered {
		return s.handleUndeliveredHelperSecret(task, meta)
	}
	return nil
}

func (s *applyState) handleUndeliveredHelperSecret(task transform.SecretMigrationTask, meta legacyvault.LegacyHelperV1Meta) error {
	if meta.Expired && !s.env.req.IncludeExpired {
		expAt := meta.ExpiresAt.OrElse(time.Time{})
		s.recordSkippedExpired([]legacyvault.LegacySkippedItem{{
			StoreID:   task.LegacyStore,
			ItemID:    task.LegacyItem,
			ExpiresAt: expAt,
		}})
		cause := i18n.EF(ports.ErrSecretNotFound, i18n.KeyMigrateVaultExpiredSkipped,
			i18n.BoundStr("store", task.LegacyStore),
			i18n.BoundStr("item", task.LegacyItem),
			i18n.BoundStr("expired_at", expAt.UTC().Format(time.RFC3339)),
		)
		return phase1StoreErr(task.LegacyStore, task.LegacyItem, cause)
	}
	return phase1StoreErr(
		task.LegacyStore,
		task.LegacyItem,
		i18n.EF(ports.ErrSecretNotFound, i18n.KeyMigrateVaultItemNotFound, i18n.BoundStr("store", task.LegacyStore), i18n.BoundStr("item", task.LegacyItem)),
	)
}

func (s *applyState) writeTaskSecret(
	ctx context.Context,
	task transform.SecretMigrationTask,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	targetRef, err := secret.NewRef(task.TargetStore, task.TargetItem)
	if err != nil {
		return phase1StoreErr(task.TargetStore, task.TargetItem, err)
	}
	targetVault, err := s.ensureTargetVaultForWrite(ctx, task.TargetStore)
	if err != nil {
		return phase1StoreErr(task.TargetStore, task.TargetItem, err)
	}
	if err := targetVault.PutAndVerify(ctx, targetRef, box); err != nil {
		if errors.Is(err, ports.ErrSecretVerifyFailed) {
			vErr := i18n.WrapS(ErrVerifyMismatch, err, i18n.KeyMigrateApplyVerifyMismatch, i18n.BoundStr("store", task.TargetStore), i18n.BoundStr("item", task.TargetItem))
			return phase1StoreErr(task.TargetStore, task.TargetItem, vErr)
		}
		return phase1StoreErr(task.TargetStore, task.TargetItem, err)
	}
	s.result.MigratedSecrets++
	return nil
}

func (s *applyState) recordSkippedExpired(items []legacyvault.LegacySkippedItem) {
	for _, it := range items {
		s.result.SkippedExpired = append(s.result.SkippedExpired, it)
		s.result.Diagnostics = append(s.result.Diagnostics, ApplyDiagnostic{
			Phase: ApplyPhasePhase1,
			Code:  string(i18n.KeyMigrateVaultExpiredSkipped),
			Store: it.StoreID,
			Item:  it.ItemID,
			Message: i18n.NewMessage(
				i18n.KeyMigrateVaultExpiredSkipped,
				i18n.BoundStr("store", it.StoreID),
				i18n.BoundStr("item", it.ItemID),
				i18n.BoundStr("expired_at", it.ExpiresAt.UTC().Format(time.RFC3339)),
			),
		})
	}
}

func wrapOfflineReadErr(legacyStore string, err error) error {
	if errors.Is(err, ErrPhase1Failed) {
		return err
	}
	return phase1StoreErr(legacyStore, "*", err)
}

func secretTaskKey(t transform.SecretMigrationTask) string {
	return t.LegacyStore + "\x00" + t.LegacyItem + "\x00" + t.TargetStore + "\x00" + t.TargetItem
}

func secretRefKey(storeName, itemName string) string {
	return storeName + "\x00" + itemName
}
