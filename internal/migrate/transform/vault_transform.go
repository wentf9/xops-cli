package transform

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

type vaultTransformState struct {
	vaultDTO        *yamlcodec.VaultConfigDTO
	knownStores     []string
	legacyToTarget  map[string]string
	legacyStoreType map[string]legacyschema.LegacyStoreType
	targetStoreKind map[string]string
	blockedStores   map[string]bool
	rehomedStores   map[string]bool
	remapper        *remapState
	rep             *reportBuilder
	tasks           []SecretMigrationTask
	offlineCount    int
	keyFileCount    int
}

func transformVault(
	legacy legacyschema.LegacyCredentialConfig,
	opts ConfigTransformOptions,
	remapper *remapState,
	rep *reportBuilder,
) *vaultTransformState {
	st := &vaultTransformState{
		legacyToTarget:  make(map[string]string, len(legacy.Stores)),
		legacyStoreType: make(map[string]legacyschema.LegacyStoreType, len(legacy.Stores)),
		targetStoreKind: make(map[string]string, len(legacy.Stores)),
		blockedStores:   make(map[string]bool),
		rehomedStores:   make(map[string]bool),
		remapper:        remapper,
		rep:             rep,
	}
	if len(legacy.Stores) == 0 && legacy.DefaultStore == "" && legacy.RememberPrompted == "" {
		return st
	}

	storesDTO := make(map[string]yamlcodec.VaultStoreDTO, len(legacy.Stores))
	orderedNames := xformutil.OrderLegacyStores(legacy.Stores, legacy.DefaultStore)

	// 第一遍：转换原生支持后端及显式保留为 v2 的 external_helper，建立可用重入库目标集合。
	var pendingLegacy []string
	for _, oldName := range orderedNames {
		sc := legacy.Stores[oldName]
		st.legacyStoreType[oldName] = sc.Type
		st.recordIgnoredStoreFields(oldName, sc)
		switch sc.Type {
		case legacyschema.StoreTypeEncryptedFile:
			newName := remapper.storeMap[oldName]
			storesDTO[newName] = st.convertOfflineStore(newName, sc, opts)
			st.registerStoreMapping(oldName, newName, "offline_aead")
		case legacyschema.StoreTypeSystem:
			newName := remapper.storeMap[oldName]
			storesDTO[newName] = yamlcodec.VaultStoreDTO{Kind: "os_keychain", ReadOnly: sc.ReadOnly}
			st.registerStoreMapping(oldName, newName, "os_keychain")
		case legacyschema.StoreTypeNone:
			newName := remapper.storeMap[oldName]
			storesDTO[newName] = yamlcodec.VaultStoreDTO{Kind: "none"}
			st.registerStoreMapping(oldName, newName, "none")
		case legacyschema.StoreTypeHelper:
			// 支持同时组合 RehomeLegacyStoresTarget 与 KeepHelpersAsV2：helper 保留为 v2 external_helper，pass 迁入目标库。
			if opts.KeepHelpersAsV2 {
				st.convertKeptHelperStore(oldName, sc, storesDTO)
			} else {
				pendingLegacy = append(pendingLegacy, oldName)
			}
		case legacyschema.StoreTypePass:
			pendingLegacy = append(pendingLegacy, oldName)
		}
	}

	// 第二遍：处置 pass 与待迁出 helper v1 存储（迁入指定目标 v2 store 或阻断）。
	for _, oldName := range pendingLegacy {
		st.handleRehomeOrBlockStore(oldName, legacy.Stores[oldName], opts, storesDTO)
	}

	vaultDTO := &yamlcodec.VaultConfigDTO{RememberPrompted: legacy.RememberPrompted}
	if len(storesDTO) > 0 {
		vaultDTO.Stores = storesDTO
		st.knownStores = slices.Sorted(maps.Keys(storesDTO))
	}
	st.resolveDefaultStore(legacy.DefaultStore, vaultDTO)
	st.vaultDTO = vaultDTO
	return st
}

func (s *vaultTransformState) registerStoreMapping(oldName, newName, v2Kind string) {
	s.legacyToTarget[oldName] = newName
	s.targetStoreKind[newName] = v2Kind
}

func (s *vaultTransformState) recordIgnoredStoreFields(oldName string, sc legacyschema.LegacyStoreConfig) {
	sec := "credential.stores." + oldName
	if ttl, ok := sc.CacheTTL.Get(); ok {
		s.rep.add(SeverityWarning, IncompatIgnoredField, sec+".cache_ttl", i18n.NewMessage(
			i18n.KeyMigrateTransformIgnoredCacheTTL,
			i18n.BoundStr("store", oldName),
			i18n.BoundStr("value", ttl.String()),
		))
	}
	if sc.Type == legacyschema.StoreTypeEncryptedFile || sc.Type == legacyschema.StoreTypeSystem {
		if _, hasTO := sc.Timeout.Get(); hasTO {
			s.rep.add(SeverityWarning, IncompatIgnoredField, sec+".timeout", i18n.NewMessage(
				i18n.KeyMigrateTransformIgnoredUnknownField,
				i18n.Str("field", "timeout"),
				i18n.BoundStr("section", sec),
			))
		}
	}
}

func (s *vaultTransformState) convertOfflineStore(
	newName string,
	sc legacyschema.LegacyStoreConfig,
	opts ConfigTransformOptions,
) yamlcodec.VaultStoreDTO {
	path := xformutil.ChooseOfflinePath(newName, sc.Path, opts.TargetOfflineVaultDir, s.offlineCount)
	s.offlineCount++
	dto := yamlcodec.VaultStoreDTO{
		Kind:           "offline_aead",
		Path:           path,
		ReadOnly:       sc.ReadOnly,
		NonInteractive: sc.NonInteractive,
		UnlockIdleTTL:  xformutil.PositiveDurationPtr(sc.UnlockIdleTTL),
		PromptTimeout:  xformutil.PositiveDurationPtr(sc.PromptTimeout),
		UnlockTimeout:  xformutil.PositiveDurationPtr(sc.UnlockTimeout),
	}
	if sc.Unlock == legacyschema.UnlockModeKeyFile {
		dto.Unlock = "key_file"
		dto.KeyFile = xformutil.DeriveDistinctKeyPath(opts.TargetVaultKeyPath, newName, sc.KeyFile, s.keyFileCount)
		s.keyFileCount++
	} else {
		dto.Unlock = "passphrase"
	}
	return dto
}

func (s *vaultTransformState) convertKeptHelperStore(
	oldName string,
	sc legacyschema.LegacyStoreConfig,
	storesDTO map[string]yamlcodec.VaultStoreDTO,
) {
	path := "credential.stores." + oldName
	if strings.TrimSpace(sc.Command) == "" {
		s.blockedStores[oldName] = true
		s.addLegacyStoreFinding(SeverityBlocking, path, oldName, sc.Type)
		return
	}
	newName := s.remapper.storeMap[oldName]
	storesDTO[newName] = yamlcodec.VaultStoreDTO{
		Kind:     "external_helper",
		Command:  sc.Command,
		Args:     slices.Clone(sc.Args),
		Timeout:  xformutil.PositiveDurationPtr(sc.Timeout),
		ReadOnly: sc.ReadOnly,
	}
	s.registerStoreMapping(oldName, newName, "external_helper")
	s.addLegacyStoreFinding(SeverityWarning, path, oldName, sc.Type)
}

func (s *vaultTransformState) handleRehomeOrBlockStore(
	oldName string,
	sc legacyschema.LegacyStoreConfig,
	opts ConfigTransformOptions,
	storesDTO map[string]yamlcodec.VaultStoreDTO,
) {
	path := "credential.stores." + oldName
	targetName := s.resolveRehomeTarget(opts.RehomeLegacyStoresTarget, opts.TargetOfflineVaultDir, storesDTO)
	if targetName == "" {
		s.blockedStores[oldName] = true
		s.addLegacyStoreFinding(SeverityBlocking, path, oldName, sc.Type)
		return
	}
	s.legacyToTarget[oldName] = targetName
	s.rehomedStores[oldName] = true
	s.addLegacyStoreFinding(SeverityWarning, path, oldName, sc.Type)
}

func (s *vaultTransformState) resolvePreallocTargetStore(legacyStore string) (targetStore string, nativeSame, ok bool) {
	if target, mapped := s.legacyToTarget[legacyStore]; mapped {
		return target, !s.rehomedStores[legacyStore], true
	}
	if s.blockedStores[legacyStore] {
		fallback := s.remapper.storeMap[legacyStore]
		if fallback == "" {
			fallback = legacyStore
		}
		return fallback, true, true
	}
	return "", false, false
}

func (s *vaultTransformState) addLegacyStoreFinding(sev Severity, path, storeName string, kind legacyschema.LegacyStoreType) {
	s.rep.add(sev, IncompatLegacyStore, path, i18n.NewMessage(
		i18n.KeyMigrateTransformLegacyStoreRehome,
		i18n.BoundStr("store", storeName),
		i18n.BoundStr("kind", string(kind)),
	))
}

func (s *vaultTransformState) resolveRehomeTarget(
	rawTarget, targetOfflineDir string,
	storesDTO map[string]yamlcodec.VaultStoreDTO,
) string {
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" {
		return ""
	}
	if mapped, ok := s.legacyToTarget[trimmed]; ok {
		if s.targetStoreKind[mapped] != "none" {
			return mapped
		}
		return ""
	}
	if dto, exists := storesDTO[trimmed]; exists {
		if dto.Kind != "none" {
			return trimmed
		}
		return ""
	}
	if xformutil.ValidateSecretSegment(trimmed) != nil {
		return ""
	}
	// 当旧配置不含兼容目标库（例如仅配置了 pass 存储）且调用方指定了合法新存储名时，合成默认 offline_aead 目标库。
	path := xformutil.ChooseOfflinePath(trimmed, "", targetOfflineDir, s.offlineCount)
	s.offlineCount++
	storesDTO[trimmed] = yamlcodec.VaultStoreDTO{Kind: "offline_aead", Path: path, Unlock: "passphrase"}
	s.targetStoreKind[trimmed] = "offline_aead"
	return trimmed
}

func (s *vaultTransformState) resolveDefaultStore(rawDefault string, vaultDTO *yamlcodec.VaultConfigDTO) {
	if rawDefault == "" {
		return
	}
	if target, ok := s.legacyToTarget[rawDefault]; ok {
		vaultDTO.DefaultStore = target
		return
	}
	if s.blockedStores[rawDefault] {
		return
	}
	s.rep.add(SeverityBlocking, IncompatInvalidReference, "credential.default_store", i18n.NewMessage(
		i18n.KeyMigrateTransformInvalidRef,
		i18n.Str("entity", "credential.default_store"),
		i18n.Str("kind", "secret_store"),
		i18n.BoundStr("target", rawDefault),
	))
}

// resolveSecretRef 将旧凭据引用联动重写至目标 v2 槽位并登记 SecretMigrationTask（去重有序）。
func (s *vaultTransformState) resolveSecretRef(
	ref *legacyschema.LegacySecretRef,
	purpose SecretPurpose,
	ownerPath string,
) (*yamlcodec.SecretRefDTO, error) {
	if ref == nil || ref.IsEmpty() {
		return nil, nil
	}
	if !ref.IsComplete() {
		s.rep.add(SeverityBlocking, IncompatInvalidReference, ownerPath, i18n.NewMessage(
			domi18n.KeyCommonFieldInvalid,
			i18n.Str("field", "secret_ref"),
			i18n.BoundStr("value", ref.String()),
		))
		return nil, nil
	}
	targetStore, mapped := s.legacyToTarget[ref.StoreID]
	if !mapped {
		return s.resolveUnmappedStoreRef(ref, purpose, ownerPath)
	}
	return s.recordSecretTask(ref, targetStore, s.targetStoreKind[targetStore], purpose, ownerPath)
}

func (s *vaultTransformState) resolveUnmappedStoreRef(
	ref *legacyschema.LegacySecretRef,
	purpose SecretPurpose,
	ownerPath string,
) (*yamlcodec.SecretRefDTO, error) {
	if s.blockedStores[ref.StoreID] {
		fallbackStore := s.remapper.storeMap[ref.StoreID]
		if fallbackStore == "" {
			fallbackStore = ref.StoreID
		}
		return s.recordSecretTask(ref, fallbackStore, "", purpose, ownerPath)
	}
	s.rep.add(SeverityBlocking, IncompatInvalidReference, ownerPath, i18n.NewMessage(
		i18n.KeyMigrateTransformInvalidRef,
		i18n.BoundStr("entity", ownerPath),
		i18n.Str("kind", "secret_store"),
		i18n.BoundStr("target", ref.StoreID),
	))
	return nil, nil
}

func (s *vaultTransformState) recordSecretTask(
	ref *legacyschema.LegacySecretRef,
	targetStore, targetKind string,
	purpose SecretPurpose,
	ownerPath string,
) (*yamlcodec.SecretRefDTO, error) {
	targetItem, err := s.remapper.remapSecretItem(ref.StoreID, ref.ItemID, targetStore, ownerPath)
	if err != nil {
		return nil, err
	}
	s.tasks = append(s.tasks, SecretMigrationTask{
		LegacyStore:     ref.StoreID,
		LegacyItem:      ref.ItemID,
		LegacyStoreType: s.legacyStoreType[ref.StoreID],
		TargetStore:     targetStore,
		TargetItem:      targetItem,
		TargetStoreKind: targetKind,
		Purpose:         purpose,
		OwnerPath:       ownerPath,
	})
	return &yamlcodec.SecretRefDTO{Store: targetStore, Item: targetItem}, nil
}

func (s *vaultTransformState) sortedDedupTasks() []SecretMigrationTask {
	if len(s.tasks) == 0 {
		return nil
	}
	out := slices.Clone(s.tasks)
	slices.SortFunc(out, func(a, b SecretMigrationTask) int {
		return cmp.Or(
			cmp.Compare(a.LegacyStore, b.LegacyStore),
			cmp.Compare(a.LegacyItem, b.LegacyItem),
			cmp.Compare(a.TargetStore, b.TargetStore),
			cmp.Compare(a.TargetItem, b.TargetItem),
			cmp.Compare(a.Purpose, b.Purpose),
			cmp.Compare(a.OwnerPath, b.OwnerPath),
		)
	})
	return slices.CompactFunc(out, func(a, b SecretMigrationTask) bool {
		return a.LegacyStore == b.LegacyStore && a.LegacyItem == b.LegacyItem &&
			a.TargetStore == b.TargetStore && a.TargetItem == b.TargetItem
	})
}
