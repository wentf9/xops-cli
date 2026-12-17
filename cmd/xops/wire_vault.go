package main

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	defaultVaultDirName         = "vault"
	defaultOfflineKeyFileName   = "vault.key"
	defaultOfflineStoreName     = "offline"
	defaultOSKeychainStoreName  = "os_keychain"
	defaultOfflineStoreKind     = "offline_aead"
	defaultOSKeychainStoreKind  = "os_keychain"
	defaultOfflineUnlockIdleTTL = 15 * time.Minute
	defaultMCPKeyFileIdleTTL    = 5 * time.Minute
	defaultOfflinePromptTimeout = 2 * time.Minute
	defaultOfflineUnlockTimeout = 30 * time.Second
)

type initialVaultPlan struct {
	Vault             *store.VaultConfigDTO
	DefaultStore      string
	StoreKind         string
	KeychainAvailable bool
	FallbackUsed      bool
}

type wiredVault struct {
	Router               *vault.RouterVault
	Control              ports.VaultControlPort
	ControlRouter        ports.VaultControlRouter
	RequireExplicitStore bool
	DefaultStore         string
	KnownStores          []string
	KeyFilePaths         []string
	VaultDirs            []engine.VaultDirSpec
}

type vaultWireDeps struct {
	ScopedFS          ports.ScopedRootFS
	StateDir          pathalg.LocalDir
	HomeDir           pathalg.LocalDir
	Clock             ports.Clock
	Env               ports.EnvPort
	Entropy           ports.Entropy
	Proc              ports.ProcessPort
	Mode              runtimeMode
	KDFSelfExecutable string
	SessionCache      offline.DEKSessionCache
	NewOSKeychain     func(ports.EnvPort, ports.Entropy) (ports.SecretVault, error)
	ProbeOSKeychain   func(context.Context, ports.SecretVault) error
}

func resolveVaultClock(deps vaultWireDeps) ports.Clock {
	if deps.Clock != nil {
		return deps.Clock
	}
	return sys.NewSystemClock()
}

func createOSKeychainVault(deps vaultWireDeps) (ports.SecretVault, error) {
	if deps.NewOSKeychain != nil {
		return deps.NewOSKeychain(deps.Env, deps.Entropy)
	}
	return vault.NewPlatformOSKeychain(deps.Env, deps.Entropy)
}

func probeOSKeychainVault(ctx context.Context, v ports.SecretVault, deps vaultWireDeps) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if deps.ProbeOSKeychain != nil {
		return deps.ProbeOSKeychain(ctx, v)
	}
	return vault.ProbeOSKeychainAvailable(ctx, v)
}

func initialVaultConfigForDefaultStore(defaultStore string) *store.VaultConfigDTO {
	if strings.TrimSpace(defaultStore) == defaultOSKeychainStoreName {
		return &store.VaultConfigDTO{
			DefaultStore: defaultOSKeychainStoreName,
			Stores: map[string]store.VaultStoreDTO{
				defaultOSKeychainStoreName: {Kind: defaultOSKeychainStoreKind},
			},
		}
	}
	return &store.VaultConfigDTO{
		DefaultStore: defaultOfflineStoreName,
		Stores: map[string]store.VaultStoreDTO{
			defaultOfflineStoreName: {Kind: defaultOfflineStoreKind},
		},
	}
}

func offlineVaultConfigDTO(unlockMode, keyFile string) *store.VaultConfigDTO {
	entry := store.VaultStoreDTO{
		Kind:   defaultOfflineStoreKind,
		Unlock: strings.TrimSpace(unlockMode),
	}
	if entry.Unlock == string(offline.UnlockModeKeyFile) {
		entry.KeyFile = strings.TrimSpace(keyFile)
	}
	return &store.VaultConfigDTO{
		DefaultStore: defaultOfflineStoreName,
		Stores: map[string]store.VaultStoreDTO{
			defaultOfflineStoreName: entry,
		},
	}
}

func resolveInitialVaultPlan(ctx context.Context, requestedStore string, deps vaultWireDeps) (initialVaultPlan, error) {
	mode := strings.ToLower(strings.TrimSpace(requestedStore))
	switch mode {
	case "", "auto":
		kcAvail, err := probePlatformOSKeychainAvailable(ctx, deps)
		if err != nil {
			return initialVaultPlan{}, err
		}
		if kcAvail {
			return initialVaultPlan{
				Vault:             initialVaultConfigForDefaultStore(defaultOSKeychainStoreName),
				DefaultStore:      defaultOSKeychainStoreName,
				StoreKind:         defaultOSKeychainStoreKind,
				KeychainAvailable: true,
				FallbackUsed:      false,
			}, nil
		}
		return initialVaultPlan{
			Vault:             initialVaultConfigForDefaultStore(defaultOfflineStoreName),
			DefaultStore:      defaultOfflineStoreName,
			StoreKind:         defaultOfflineStoreKind,
			KeychainAvailable: false,
			FallbackUsed:      true,
		}, nil
	case defaultOSKeychainStoreName:
		kcAvail, err := probePlatformOSKeychainAvailable(ctx, deps)
		if err != nil {
			return initialVaultPlan{}, err
		}
		return initialVaultPlan{
			Vault:             initialVaultConfigForDefaultStore(defaultOSKeychainStoreName),
			DefaultStore:      defaultOSKeychainStoreName,
			StoreKind:         defaultOSKeychainStoreKind,
			KeychainAvailable: kcAvail,
			FallbackUsed:      false,
		}, nil
	case defaultOfflineStoreName:
		return initialVaultPlan{
			Vault:             initialVaultConfigForDefaultStore(defaultOfflineStoreName),
			DefaultStore:      defaultOfflineStoreName,
			StoreKind:         defaultOfflineStoreKind,
			KeychainAvailable: false,
			FallbackUsed:      false,
		}, nil
	default:
		return initialVaultPlan{}, i18n.E(i18n.KeyCmdVaultUnknownDefault, i18n.BoundStr("store", requestedStore))
	}
}

func probePlatformOSKeychainAvailable(ctx context.Context, deps vaultWireDeps) (bool, error) {
	kc, err := createOSKeychainVault(deps)
	if err != nil {
		return false, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompPlatformKeychainVault)))
	}
	return probeOSKeychainVault(ctx, kc, deps) == nil, nil
}

func loadVaultControl(ctx context.Context, deps vaultWireDeps) (wiredVault, func(), error) {
	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: deps.ScopedFS,
		RootDir:  deps.StateDir,
	})
	if err != nil {
		return wiredVault{}, nil, err
	}
	doc, _, err := invStore.LoadDocument(ctx)
	if err != nil {
		return wiredVault{}, nil, err
	}
	wv, err := buildVaultAdapters(ctx, doc.Vault, doc.Inventory.KnownStores, deps)
	if err != nil {
		return wiredVault{}, nil, err
	}
	cleanup := func() {
		if wv.Router != nil {
			_ = wv.Router.Close()
		}
	}
	return wv, cleanup, nil
}

func buildVaultAdapters(
	ctx context.Context,
	cfg *store.VaultConfigDTO,
	invKnownStores []string,
	deps vaultWireDeps,
) (wiredVault, error) {
	if cfg == nil || len(cfg.Stores) == 0 {
		defaultName := ""
		if cfg != nil {
			defaultName = strings.TrimSpace(cfg.DefaultStore)
		}
		return buildDefaultVaultAdapters(ctx, defaultName, invKnownStores, deps)
	}
	return buildConfiguredVaultAdapters(ctx, cfg, invKnownStores, deps)
}

func buildDefaultVaultAdapters(ctx context.Context, defaultName string, invKnownStores []string, deps vaultWireDeps) (wiredVault, error) {
	vaultDir, err := deps.StateDir.JoinComponent(defaultVaultDirName)
	if err != nil {
		return wiredVault{}, i18n.Wrap(err, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetDefaultVaultDir)))
	}
	isMCP := deps.Mode == runtimeModeMCP
	idleTTL := defaultOfflineUnlockIdleTTL
	if isMCP {
		idleTTL = 0
	}
	kdfProc, kdfSpec := resolveOfflineKDFHelper(deps)
	offVault, err := offline.NewVault(offline.Spec{
		ScopedFS:       deps.ScopedFS,
		RootDir:        vaultDir,
		Entropy:        deps.Entropy,
		Clock:          resolveVaultClock(deps),
		KDFProcess:     kdfProc,
		KDFSpec:        kdfSpec,
		StoreNames:     []string{defaultOfflineStoreName},
		ReadOnly:       isMCP,
		NonInteractive: isMCP,
		UnlockIdleTTL:  idleTTL,
		PromptTimeout:  defaultOfflinePromptTimeout,
		UnlockTimeout:  defaultOfflineUnlockTimeout,
		SessionCache:   resolveOfflineSessionCache(deps, offline.UnlockModePassphrase, isMCP),
		SessionEvictor: resolveOfflineSessionEvictor(deps),
	})
	if err != nil {
		return wiredVault{}, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompDefaultOfflineVault)))
	}
	osKeychain, err := createOSKeychainVault(deps)
	if err != nil {
		_ = offVault.Close()
		return wiredVault{}, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompPlatformKeychainVault)))
	}
	stores := map[string]vault.RouterStoreEntry{
		defaultOfflineStoreName:    {Vault: offVault},
		defaultOSKeychainStoreName: {Vault: osKeychain},
	}
	resolvedDefault := defaultOfflineStoreName
	if defaultName != "" {
		if _, ok := stores[defaultName]; !ok {
			closeBuiltVaults(stores)
			return wiredVault{}, i18n.E(i18n.KeyCmdVaultUnknownDefault, i18n.BoundStr("store", defaultName))
		}
		resolvedDefault = defaultName
	} else if probeOSKeychainVault(ctx, osKeychain, deps) == nil {
		resolvedDefault = defaultOSKeychainStoreName
	}
	router, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:   stores,
		Default:  &vault.DefaultStoreByName{Name: resolvedDefault},
		ReadOnly: isMCP,
	})
	if err != nil {
		closeBuiltVaults(stores)
		return wiredVault{}, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompRouterVault)))
	}
	ctrlRouter, err := vault.NewControlRouter(vault.ControlRouterSpec{
		Controls: map[string]ports.VaultControlPort{defaultOfflineStoreName: offVault},
	})
	if err != nil {
		_ = router.Close()
		return wiredVault{}, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompVaultControlRouter)))
	}
	var primaryCtrl ports.VaultControlPort = offVault
	requireExplicit := false
	if resolvedDefault == defaultOSKeychainStoreName {
		primaryCtrl = nil
		requireExplicit = true
	}
	return wiredVault{
		Router:               router,
		Control:              primaryCtrl,
		ControlRouter:        ctrlRouter,
		RequireExplicitStore: requireExplicit,
		DefaultStore:         resolvedDefault,
		KnownStores:          mergeStoreNames(router.KnownStores(), invKnownStores),
		VaultDirs:            []engine.VaultDirSpec{{StoreName: defaultOfflineStoreName, Dir: vaultDir}},
	}, nil
}

func buildConfiguredVaultAdapters(
	ctx context.Context,
	cfg *store.VaultConfigDTO,
	invKnownStores []string,
	deps vaultWireDeps,
) (wiredVault, error) {
	stores := make(map[string]vault.RouterStoreEntry, len(cfg.Stores))
	controls := make(map[string]ports.VaultControlPort)
	var keyFilePaths []string
	var vaultDirs []engine.VaultDirSpec

	for _, name := range slices.Sorted(maps.Keys(cfg.Stores)) {
		dto := cfg.Stores[name]
		backend, ctrl, keyFilePath, vaultDir, hasDir, err := instantiateVaultStoreWithDir(name, dto, deps)
		if err != nil {
			closeBuiltVaults(stores)
			return wiredVault{}, err
		}
		stores[name] = vault.RouterStoreEntry{Vault: backend, ReadOnly: dto.ReadOnly}
		if ctrl != nil {
			controls[name] = ctrl
		}
		if keyFilePath != "" {
			keyFilePaths = append(keyFilePaths, keyFilePath)
		}
		if hasDir {
			vaultDirs = append(vaultDirs, engine.VaultDirSpec{StoreName: name, Dir: vaultDir})
		}
	}

	defaultStoreName, selectedCtrl, requireExplicit, err := selectConfiguredVaultDefaults(ctx, cfg.DefaultStore, stores, controls, deps)
	if err != nil {
		closeBuiltVaults(stores)
		return wiredVault{}, err
	}
	var defSpec vault.DefaultStoreSpec
	if defaultStoreName != "" {
		defSpec = &vault.DefaultStoreByName{Name: defaultStoreName}
	}
	router, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:   stores,
		Default:  defSpec,
		ReadOnly: deps.Mode == runtimeModeMCP,
	})
	if err != nil {
		closeBuiltVaults(stores)
		return wiredVault{}, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompConfiguredRouterVault)))
	}
	ctrlRouter, err := buildControlRouterIfAny(controls)
	if err != nil {
		_ = router.Close()
		return wiredVault{}, err
	}
	return wiredVault{
		Router:               router,
		Control:              selectedCtrl,
		ControlRouter:        ctrlRouter,
		RequireExplicitStore: requireExplicit,
		DefaultStore:         defaultStoreName,
		KnownStores:          mergeStoreNames(router.KnownStores(), invKnownStores),
		KeyFilePaths:         keyFilePaths,
		VaultDirs:            vaultDirs,
	}, nil
}

func buildControlRouterIfAny(controls map[string]ports.VaultControlPort) (ports.VaultControlRouter, error) {
	if len(controls) == 0 {
		return nil, nil
	}
	ctrlRouter, err := vault.NewControlRouter(vault.ControlRouterSpec{Controls: controls})
	if err != nil {
		return nil, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompVaultControlRouter)))
	}
	return ctrlRouter, nil
}

func selectConfiguredVaultDefaults(
	ctx context.Context,
	rawDefault string,
	stores map[string]vault.RouterStoreEntry,
	controls map[string]ports.VaultControlPort,
	deps vaultWireDeps,
) (string, ports.VaultControlPort, bool, error) {
	if trimmed := strings.TrimSpace(rawDefault); trimmed != "" {
		if _, ok := stores[trimmed]; !ok {
			return "", nil, false, i18n.E(i18n.KeyCmdVaultUnknownDefault, i18n.BoundStr("store", trimmed))
		}
		ctrl := controls[trimmed]
		return trimmed, ctrl, ctrl == nil && len(controls) > 0, nil
	}
	if len(stores) == 1 {
		for onlyName := range stores {
			return onlyName, controls[onlyName], false, nil
		}
	}
	if kc, ok := stores[defaultOSKeychainStoreName]; ok {
		if _, hasOff := stores[defaultOfflineStoreName]; !hasOff || probeOSKeychainVault(ctx, kc.Vault, deps) == nil {
			ctrl := controls[defaultOSKeychainStoreName]
			return defaultOSKeychainStoreName, ctrl, ctrl == nil && len(controls) > 0, nil
		}
	}
	if _, ok := stores[defaultOfflineStoreName]; ok {
		ctrl := controls[defaultOfflineStoreName]
		return defaultOfflineStoreName, ctrl, ctrl == nil && len(controls) > 0, nil
	}
	return "", nil, false, nil
}

func closeBuiltVaults(stores map[string]vault.RouterStoreEntry) {
	if len(stores) == 0 {
		return
	}
	if r, err := vault.NewRouterVault(vault.RouterSpec{Stores: stores}); err == nil {
		_ = r.Close()
	}
}

func mergeStoreNames(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	for _, s := range a {
		if t := strings.TrimSpace(s); t != "" {
			seen[t] = struct{}{}
		}
	}
	for _, s := range b {
		if t := strings.TrimSpace(s); t != "" {
			seen[t] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(seen))
}
