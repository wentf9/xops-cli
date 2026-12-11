package store

import (
	"context"
	"io"
	"maps"
	"math"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const osKeychainStoreName = "os_keychain"

type InitConfigOptions struct {
	Vault *VaultConfigDTO
	Force bool
}

type InitConfigResult struct {
	Revision     uint64
	DefaultStore string
	StoreKind    string
	Overwritten  bool
}

func (s *YAMLInventoryStore) InitConfig(ctx context.Context, opts InitConfigOptions) (InitConfigResult, error) {
	if err := checkCtxReady(ctx, s != nil && s.valid, "YAMLInventoryStore"); err != nil {
		return InitConfigResult{}, err
	}
	if opts.Vault == nil || len(opts.Vault.Stores) == 0 || opts.Vault.DefaultStore == "" {
		return InitConfigResult{}, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "vault"))
	}
	if err := s.fs.EnsureRoot(s.rootDir, storeDirPerm); err != nil {
		return InitConfigResult{}, err
	}
	var res InitConfigResult
	err := s.fs.WithRoot(s.rootDir, func(root ports.RootHandle) error {
		if parent, hasParent := s.configDest.Parent(); hasParent {
			if mErr := root.MkdirAll(parent, storeDirPerm); mErr != nil {
				return mErr
			}
		}
		return osfs.WithSidecarLock(ctx, root, s.configDest, ports.LockExclusive, storeFilePerm, func(ports.LockedFile) error {
			var iErr error
			res, iErr = s.initConfigLocked(root, opts)
			return iErr
		})
	})
	return res, err
}

func (s *YAMLInventoryStore) initConfigLocked(root ports.RootHandle, opts InitConfigOptions) (InitConfigResult, error) {
	exists, err := checkLstatRegular(root, s.configDest)
	if err != nil {
		return InitConfigResult{}, err
	}
	if exists && !opts.Force {
		return InitConfigResult{}, ports.ErrAlreadyExists
	}
	nextRev := uint64(1)
	if exists {
		if st, rErr := s.readCurrentLocked(root); rErr == nil && st.doc.Revision < math.MaxUint64 {
			nextRev = st.doc.Revision + 1
		}
	}
	vaultCopy := cloneVaultConfigDTO(opts.Vault)
	doc := ConfigDocument{
		Version:  SchemaVersionV2,
		Revision: nextRev,
		Vault:    vaultCopy,
	}
	encoded, err := EncodeConfigDocumentYAML(doc)
	if err != nil {
		return InitConfigResult{}, err
	}
	if !exists {
		err = root.CreateExclusive(s.configDest, storeFilePerm, func(w io.Writer) error {
			return writeAll(w, encoded)
		})
	} else {
		err = root.AtomicReplace(s.configDest, storeFilePerm, func(w io.Writer) error {
			return writeAll(w, encoded)
		})
	}
	if err != nil {
		return InitConfigResult{}, err
	}
	return InitConfigResult{
		Revision:     nextRev,
		DefaultStore: vaultCopy.DefaultStore,
		StoreKind:    vaultCopy.Stores[vaultCopy.DefaultStore].Kind,
		Overwritten:  exists,
	}, nil
}

func cloneVaultConfigDTO(in *VaultConfigDTO) *VaultConfigDTO {
	if in == nil {
		return nil
	}
	out := &VaultConfigDTO{
		DefaultStore:     in.DefaultStore,
		RememberPrompted: in.RememberPrompted,
	}
	if len(in.Stores) > 0 {
		out.Stores = make(map[string]VaultStoreDTO, len(in.Stores))
		for k, v := range in.Stores {
			out.Stores[k] = cloneVaultStoreDTO(v)
		}
	}
	return out
}

func cloneVaultStoreDTO(in VaultStoreDTO) VaultStoreDTO {
	out := in
	if in.Args != nil {
		out.Args = slices.Clone(in.Args)
	}
	out.Timeout = cloneDurationPtr(in.Timeout)
	out.UnlockIdleTTL = cloneDurationPtr(in.UnlockIdleTTL)
	out.PromptTimeout = cloneDurationPtr(in.PromptTimeout)
	out.UnlockTimeout = cloneDurationPtr(in.UnlockTimeout)
	return out
}

func cloneDurationPtr(d *algebraic.Duration) *algebraic.Duration {
	if d == nil {
		return nil
	}
	cp := *d
	return &cp
}

func materializeInitialVaultForGraph(base *VaultConfigDTO, g inventory.Graph) *VaultConfigDTO {
	out := cloneVaultConfigDTO(base)
	if out == nil {
		return nil
	}
	if out.Stores == nil {
		out.Stores = make(map[string]VaultStoreDTO, 2)
	} else {
		out.Stores = maps.Clone(out.Stores)
	}
	for _, sr := range g.AllSecretReferences() {
		storeName := sr.Ref.Store()
		if _, exists := out.Stores[storeName]; exists {
			continue
		}
		switch storeName {
		case defaultOfflineVaultStoreName:
			out.Stores[defaultOfflineVaultStoreName] = VaultStoreDTO{Kind: offlineVaultStoreKind}
		case osKeychainStoreName:
			out.Stores[osKeychainStoreName] = VaultStoreDTO{Kind: osKeychainStoreName}
		}
	}
	return out
}
