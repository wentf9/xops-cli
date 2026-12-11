package store

import (
	"context"
	"io"
	"maps"
	"math"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	defaultOfflineVaultStoreName = "offline"
	offlineVaultStoreKind        = "offline_aead"
	noneVaultStoreKind           = "none"
	unlockModePassphraseText     = "passphrase"
	unlockModeKeyFileText        = "key_file"
)

func (s *YAMLInventoryStore) SyncVaultUnlockMode(
	ctx context.Context,
	storeName string,
	mode ports.VaultUnlockMode,
	keyFilePath string,
) error {
	if err := checkCtxReady(ctx, s != nil && s.valid, "YAMLInventoryStore"); err != nil {
		return err
	}
	targetStore, cleanKeyFile, err := validateVaultUnlockSyncArgs(storeName, mode, keyFilePath)
	if err != nil {
		return err
	}
	if err := s.fs.EnsureRoot(s.rootDir, storeDirPerm); err != nil {
		return err
	}
	return s.fs.WithRoot(s.rootDir, func(root ports.RootHandle) error {
		if parent, hasParent := s.configDest.Parent(); hasParent {
			if mErr := root.MkdirAll(parent, storeDirPerm); mErr != nil {
				return mErr
			}
		}
		return osfs.WithSidecarLock(ctx, root, s.configDest, ports.LockExclusive, storeFilePerm, func(ports.LockedFile) error {
			return s.syncVaultUnlockModeLocked(root, targetStore, mode, cleanKeyFile)
		})
	})
}

func validateVaultUnlockSyncArgs(storeName string, mode ports.VaultUnlockMode, keyFilePath string) (string, string, error) {
	if !mode.IsValid() {
		return "", "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "unlock_mode"))
	}
	targetStore := strings.TrimSpace(storeName)
	if targetStore == "" {
		targetStore = defaultOfflineVaultStoreName
	}
	cleanKeyFile := strings.TrimSpace(keyFilePath)
	switch mode {
	case ports.VaultUnlockModePassphrase:
		if cleanKeyFile != "" {
			return "", "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "key_file"))
		}
	case ports.VaultUnlockModeKeyFile:
		if cleanKeyFile == "" {
			return "", "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "key_file"))
		}
	default:
		return "", "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "unlock_mode"))
	}
	return targetStore, cleanKeyFile, nil
}

func (s *YAMLInventoryStore) syncVaultUnlockModeLocked(
	root ports.RootHandle,
	storeName string,
	mode ports.VaultUnlockMode,
	keyFilePath string,
) error {
	st, err := s.readCurrentLocked(root)
	if err != nil {
		return err
	}
	if st.doc.Revision == math.MaxUint64 {
		return i18n.EF(ports.ErrInvalidRevision, i18n.KeyHostStoreRevisionOverflow)
	}
	nextVault, err := applyVaultUnlockModeToDTO(st.doc.Vault, storeName, mode, keyFilePath)
	if err != nil {
		return err
	}
	nextDoc := buildVaultSyncedConfigDoc(st.doc, nextVault)
	encoded, err := EncodeConfigDocumentYAML(nextDoc)
	if err != nil {
		return err
	}
	return root.AtomicReplace(s.configDest, storeFilePerm, func(w io.Writer) error {
		return writeAll(w, encoded)
	})
}

func (s *YAMLInventoryStore) SyncVaultDefaultStore(ctx context.Context, storeName string) error {
	if err := checkCtxReady(ctx, s != nil && s.valid, "YAMLInventoryStore"); err != nil {
		return err
	}
	target, err := validateVaultDefaultStoreArg(storeName)
	if err != nil {
		return err
	}
	if err := s.fs.EnsureRoot(s.rootDir, storeDirPerm); err != nil {
		return err
	}
	return s.fs.WithRoot(s.rootDir, func(root ports.RootHandle) error {
		if parent, hasParent := s.configDest.Parent(); hasParent {
			if mErr := root.MkdirAll(parent, storeDirPerm); mErr != nil {
				return mErr
			}
		}
		return osfs.WithSidecarLock(ctx, root, s.configDest, ports.LockExclusive, storeFilePerm, func(ports.LockedFile) error {
			return s.syncVaultDefaultStoreLocked(root, target)
		})
	})
}

func validateVaultDefaultStoreArg(storeName string) (string, error) {
	target := strings.TrimSpace(storeName)
	if target == "" {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "default_store"))
	}
	if _, err := secret.NewRef(target, "item"); err != nil {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "default_store"))
	}
	return target, nil
}

func (s *YAMLInventoryStore) syncVaultDefaultStoreLocked(root ports.RootHandle, target string) error {
	st, err := s.readCurrentLocked(root)
	if err != nil {
		return err
	}
	if st.doc.Revision == math.MaxUint64 {
		return i18n.EF(ports.ErrInvalidRevision, i18n.KeyHostStoreRevisionOverflow)
	}
	nextVault, changed, err := applyVaultDefaultStoreToDTO(st.doc.Vault, st.exists, target)
	if err != nil || !changed {
		return err
	}
	encoded, err := EncodeConfigDocumentYAML(buildVaultSyncedConfigDoc(st.doc, nextVault))
	if err != nil {
		return err
	}
	return root.AtomicReplace(s.configDest, storeFilePerm, func(w io.Writer) error {
		return writeAll(w, encoded)
	})
}

func buildVaultSyncedConfigDoc(cur ConfigDocument, nextVault *VaultConfigDTO) ConfigDocument {
	return ConfigDocument{
		Version:    SchemaVersionV2,
		Revision:   cur.Revision + 1,
		Vault:      nextVault,
		Policy:     cur.Policy,
		DNS:        cur.DNS,
		AdHocRules: cur.AdHocRules,
		Options:    cur.Options,
		Execution:  cur.Execution,
		MCP:        cur.MCP,
		Inventory:  cur.Inventory,
	}
}

func applyVaultDefaultStoreToDTO(cur *VaultConfigDTO, exists bool, target string) (*VaultConfigDTO, bool, error) {
	next := cloneVaultConfigDTO(cur)
	if next == nil {
		next = &VaultConfigDTO{}
	}
	if cur == nil || len(cur.Stores) == 0 {
		if target != defaultOfflineVaultStoreName && target != osKeychainStoreName {
			return nil, false, ports.ErrNotFound
		}
		next.Stores = map[string]VaultStoreDTO{
			defaultOfflineVaultStoreName: {Kind: offlineVaultStoreKind},
			osKeychainStoreName:          {Kind: osKeychainStoreName},
		}
		next.DefaultStore = target
		return next, true, nil
	}
	entry, ok := next.Stores[target]
	if !ok {
		return nil, false, ports.ErrNotFound
	}
	if strings.EqualFold(strings.TrimSpace(entry.Kind), noneVaultStoreKind) {
		return nil, false, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "vault.stores."+target+".kind"))
	}
	if exists && cur.DefaultStore == target {
		return nil, false, nil
	}
	next.DefaultStore = target
	return next, true, nil
}

func applyVaultUnlockModeToDTO(
	cur *VaultConfigDTO,
	storeName string,
	mode ports.VaultUnlockMode,
	keyFilePath string,
) (*VaultConfigDTO, error) {
	next := &VaultConfigDTO{}
	if cur != nil {
		next.DefaultStore = cur.DefaultStore
		next.RememberPrompted = cur.RememberPrompted
		if len(cur.Stores) > 0 {
			next.Stores = maps.Clone(cur.Stores)
		}
	}
	if next.Stores == nil {
		next.Stores = make(map[string]VaultStoreDTO, 2)
	}
	entry, exists := next.Stores[storeName]
	if !exists {
		if storeName != defaultOfflineVaultStoreName {
			return nil, ports.ErrNotFound
		}
		if cur == nil || len(cur.Stores) == 0 {
			next.Stores["os_keychain"] = VaultStoreDTO{Kind: "os_keychain"}
		}
		entry = VaultStoreDTO{Kind: offlineVaultStoreKind}
		if next.DefaultStore == "" {
			next.DefaultStore = storeName
		}
	} else if entry.Kind != offlineVaultStoreKind {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "vault.stores."+storeName+".kind"))
	}
	switch mode {
	case ports.VaultUnlockModePassphrase:
		entry.Unlock = unlockModePassphraseText
		entry.KeyFile = ""
	case ports.VaultUnlockModeKeyFile:
		entry.Unlock = unlockModeKeyFileText
		entry.KeyFile = keyFilePath
	default:
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "unlock_mode"))
	}
	next.Stores[storeName] = entry
	return next, nil
}
