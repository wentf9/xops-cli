package cmdwire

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
	defaultVaultDirName        = "vault"
	defaultOfflineStoreName    = "offline"
	defaultOSKeychainStoreName = "os_keychain"
	// DefaultMCPKeyFileIdleTTL 在 MCP 模式下为未显式配置 unlock_idle_ttl 的 key_file 离线库提供默认有界 TTL。
	DefaultMCPKeyFileIdleTTL = 5 * time.Minute
)

// WiredVault 聚合已装配的多后端凭据路由器、主控制器、控制器路由、默认存储名、离线库目录及关键密钥文件路径集合。
type WiredVault struct {
	Router               *vault.RouterVault
	Control              ports.VaultControlPort
	ControlRouter        ports.VaultControlRouter
	RequireExplicitStore bool
	DefaultStore         string
	KnownStores          []string
	KeyFilePaths         []string
	VaultDirs            []engine.VaultDirSpec
}

// VaultWireDeps 封装凭据库多后端装配所需的宿主端口、可选 KDF 自派发测试覆写与平台钥匙串工厂。
type VaultWireDeps struct {
	ScopedFS          ports.ScopedRootFS
	StateDir          pathalg.LocalDir
	HomeDir           pathalg.LocalDir
	Clock             ports.Clock
	Env               ports.EnvPort
	Entropy           ports.Entropy
	Proc              ports.ProcessPort
	Mode              RuntimeMode
	KDFSelfExecutable string // 可选：非空时显式覆盖隔离 KDF 子进程可执行路径（供测试注入）
	NewOSKeychain     func(ports.EnvPort, ports.Entropy) (ports.SecretVault, error)
}

func resolveVaultClock(deps VaultWireDeps) ports.Clock {
	if deps.Clock != nil {
		return deps.Clock
	}
	return sys.NewSystemClock()
}

func createOSKeychainVault(deps VaultWireDeps) (ports.SecretVault, error) {
	if deps.NewOSKeychain != nil {
		return deps.NewOSKeychain(deps.Env, deps.Entropy)
	}
	return vault.NewPlatformOSKeychain(deps.Env, deps.Entropy)
}

// BuildVaultAdapters 依据 ConfigDocument.Vault 装配多后端 RouterVault 与按存储名隔离的 VaultControlRouter。
func BuildVaultAdapters(
	cfg *store.VaultConfigDTO,
	invKnownStores []string,
	deps VaultWireDeps,
) (WiredVault, error) {
	if cfg == nil || len(cfg.Stores) == 0 {
		defaultName := ""
		if cfg != nil {
			defaultName = strings.TrimSpace(cfg.DefaultStore)
		}
		return BuildDefaultVaultAdapters(defaultName, invKnownStores, deps)
	}
	return BuildConfiguredVaultAdapters(cfg, invKnownStores, deps)
}

// BuildDefaultVaultAdapters 在未显式配置 stores 时装配默认 offline + 平台原生 os_keychain 凭据路由。
func BuildDefaultVaultAdapters(defaultName string, invKnownStores []string, deps VaultWireDeps) (WiredVault, error) {
	vaultDir, err := deps.StateDir.JoinComponent(defaultVaultDirName)
	if err != nil {
		return WiredVault{}, i18n.Wrap(err, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetDefaultVaultDir)))
	}
	isMCP := deps.Mode == RuntimeModeMCP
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
	})
	if err != nil {
		return WiredVault{}, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompDefaultOfflineVault)))
	}
	osKeychain, err := createOSKeychainVault(deps)
	if err != nil {
		_ = offVault.Lock(context.Background())
		return WiredVault{}, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompPlatformKeychainVault)))
	}
	stores := map[string]ports.SecretVault{
		defaultOfflineStoreName:    offVault,
		defaultOSKeychainStoreName: osKeychain,
	}
	resolvedDefault := defaultOfflineStoreName
	if defaultName != "" {
		if _, ok := stores[defaultName]; !ok {
			closeBuiltVaults(stores)
			return WiredVault{}, i18n.E(i18n.KeyCmdVaultUnknownDefault, i18n.BoundStr("store", defaultName))
		}
		resolvedDefault = defaultName
	}
	router, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:           stores,
		DefaultStoreName: resolvedDefault,
		ReadOnly:         isMCP,
	})
	if err != nil {
		closeBuiltVaults(stores)
		return WiredVault{}, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompRouterVault)))
	}
	ctrlRouter, err := vault.NewControlRouter(vault.ControlRouterSpec{
		Controls: map[string]ports.VaultControlPort{defaultOfflineStoreName: offVault},
	})
	if err != nil {
		_ = router.Close()
		return WiredVault{}, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompVaultControlRouter)))
	}
	var primaryCtrl ports.VaultControlPort = offVault
	requireExplicit := false
	if resolvedDefault == defaultOSKeychainStoreName {
		primaryCtrl = nil
		requireExplicit = true
	}
	return WiredVault{
		Router:               router,
		Control:              primaryCtrl,
		ControlRouter:        ctrlRouter,
		RequireExplicitStore: requireExplicit,
		DefaultStore:         resolvedDefault,
		KnownStores:          mergeStoreNames(router.KnownStores(), invKnownStores),
		VaultDirs:            []engine.VaultDirSpec{{StoreName: defaultOfflineStoreName, Dir: vaultDir}},
	}, nil
}

// BuildConfiguredVaultAdapters 按持久化 vault.stores 显式声明逐项实例化并组装路由器与控制器路由。
func BuildConfiguredVaultAdapters(
	cfg *store.VaultConfigDTO,
	invKnownStores []string,
	deps VaultWireDeps,
) (WiredVault, error) {
	stores := make(map[string]ports.SecretVault, len(cfg.Stores))
	readOnlyStores := make(map[string]bool)
	controls := make(map[string]ports.VaultControlPort)
	var keyFilePaths []string
	var vaultDirs []engine.VaultDirSpec

	for _, name := range slices.Sorted(maps.Keys(cfg.Stores)) {
		dto := cfg.Stores[name]
		backend, ctrl, keyFilePath, vaultDir, hasDir, err := instantiateVaultStoreWithDir(name, dto, deps)
		if err != nil {
			closeBuiltVaults(stores)
			return WiredVault{}, err
		}
		stores[name] = backend
		if dto.ReadOnly {
			readOnlyStores[name] = true
		}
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

	defaultStoreName, selectedCtrl, requireExplicit, err := selectConfiguredVaultDefaults(cfg.DefaultStore, stores, controls)
	if err != nil {
		closeBuiltVaults(stores)
		return WiredVault{}, err
	}
	router, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:           stores,
		DefaultStoreName: defaultStoreName,
		ReadOnlyStores:   readOnlyStores,
		ReadOnly:         deps.Mode == RuntimeModeMCP,
	})
	if err != nil {
		closeBuiltVaults(stores)
		return WiredVault{}, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompConfiguredRouterVault)))
	}
	ctrlRouter, err := buildControlRouterIfAny(controls)
	if err != nil {
		_ = router.Close()
		return WiredVault{}, err
	}
	return WiredVault{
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
	rawDefault string,
	stores map[string]ports.SecretVault,
	controls map[string]ports.VaultControlPort,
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
	if _, ok := stores[defaultOfflineStoreName]; ok {
		return defaultOfflineStoreName, nil, false, nil
	}
	return "", nil, false, nil
}

func closeBuiltVaults(stores map[string]ports.SecretVault) {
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
