package store

import (
	"context"
	"io"
	"maps"
	"math"
	"strings"

	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	defaultOfflineVaultStoreName = "offline"
	offlineVaultStoreKind        = "offline_aead"
	unlockModePassphraseText     = "passphrase"
	unlockModeKeyFileText        = "key_file"
)

// SyncVaultUnlockMode 实现 engine.VaultUnlockConfigSyncer：在旁路独占锁 <config>.lock 保护下
// 读取当前 YAML vNext 配置文档，更新指定离线凭据库（缺失且为隐式默认 "offline" 时自动物化）的
// unlock 与 key_file 字段（切回 passphrase 时清空 key_file），保留文档其余全部配置段并递增修订号原子落盘。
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
	nextDoc := ConfigDocument{
		Version:    SchemaVersionV2,
		Revision:   st.doc.Revision + 1,
		Vault:      nextVault,
		Policy:     st.doc.Policy,
		DNS:        st.doc.DNS,
		AdHocRules: st.doc.AdHocRules,
		Options:    st.doc.Options,
		Execution:  st.doc.Execution,
		MCP:        st.doc.MCP,
		Inventory:  st.doc.Inventory,
	}
	encoded, err := EncodeConfigDocumentYAML(nextDoc)
	if err != nil {
		return err
	}
	return root.AtomicReplace(s.configDest, storeFilePerm, func(w io.Writer) error {
		return writeAll(w, encoded)
	})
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
		// 原始配置未显式声明 vault.stores 时，运行期默认同时挂载 offline 与 os_keychain；
		// 显式落盘 offline 时须同步保留隐式 os_keychain，防止下次启动阻断 default_store: os_keychain 或 os_keychain/... 引用。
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
