package main

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	defaultVaultDirName        = "vault"
	defaultOfflineStoreName    = "offline"
	defaultOSKeychainStoreName = "os_keychain"
	// defaultMCPKeyFileIdleTTL 在 MCP 模式下为未显式配置 unlock_idle_ttl 的 key_file 离线库提供有界默认 TTL，
	// 确保闲置后自动清零内存 AEAD（ADR-018 §3.1）。
	defaultMCPKeyFileIdleTTL = 5 * time.Minute
)

type wiredVault struct {
	router        *vault.RouterVault
	control       ports.VaultControlPort
	controlRouter ports.VaultControlRouter
	knownStores   []string
	keyFilePaths  []string
}

type vaultWireDeps struct {
	scopedFS      ports.ScopedRootFS
	stateDir      pathalg.LocalDir
	homeDir       pathalg.LocalDir
	clock         ports.Clock
	env           ports.EnvPort
	entropy       ports.Entropy
	proc          ports.ProcessPort
	mode          runtimeMode
	newOSKeychain func(ports.EnvPort, ports.Entropy) (ports.SecretVault, error)
}

func resolveVaultClock(deps vaultWireDeps) ports.Clock {
	if deps.clock != nil {
		return deps.clock
	}
	return sys.NewSystemClock()
}

func createOSKeychainVault(deps vaultWireDeps) (ports.SecretVault, error) {
	if deps.newOSKeychain != nil {
		return deps.newOSKeychain(deps.env, deps.entropy)
	}
	return vault.NewPlatformOSKeychain(deps.env, deps.entropy)
}

// disabledVault 对应 YAML vNext vault.stores.<name>.kind="none" 的显式禁用存储槽位，
// 零副作用且全部读写操作严格失败关闭返回 ports.ErrUnsupported。
type disabledVault struct{}

var _ ports.SecretVault = disabledVault{}

//xops:syncclosure
//xops:borrowed
func (disabledVault) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	if !ref.IsValid() {
		return ports.ErrInvalidArgument
	}
	return ports.ErrUnsupported
}

func (disabledVault) PutAndVerify(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if !ref.IsValid() || !box.IsValid() {
		return ports.ErrInvalidArgument
	}
	return ports.ErrUnsupported
}

func (disabledVault) Delete(ctx context.Context, ref secret.Ref) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if !ref.IsValid() {
		return ports.ErrInvalidArgument
	}
	return ports.ErrUnsupported
}

// buildVaultAdapters 依据 ConfigDocument.Vault 装配多后端 RouterVault（offline_aead、os_keychain、
// external_helper、none）、按存储名隔离的 VaultControlRouter 与主 VaultControlPort：
//   - 未配置 stores 时自动装配默认 offline + 平台原生 os_keychain，并严格校验显式 vault.default_store；
//   - 对 offline_aead 透传 Clock、UnlockMode、经 ScopedRootFS 拆解的 KeyFileSpec、ReadOnly、NonInteractive 与三类时长参数；
//   - MCP 模式下强制启用路由器全局只读（RouterSpec.ReadOnly=true），并对未设 unlock_idle_ttl 的 key_file 离线库注入 5 分钟有界 TTL。
func buildVaultAdapters(
	cfg *store.VaultConfigDTO,
	invKnownStores []string,
	deps vaultWireDeps,
) (wiredVault, error) {
	if cfg == nil || len(cfg.Stores) == 0 {
		defaultName := ""
		if cfg != nil {
			defaultName = strings.TrimSpace(cfg.DefaultStore)
		}
		return buildDefaultVaultAdapters(defaultName, invKnownStores, deps)
	}
	return buildConfiguredVaultAdapters(cfg, invKnownStores, deps)
}

func buildDefaultVaultAdapters(defaultName string, invKnownStores []string, deps vaultWireDeps) (wiredVault, error) {
	vaultDir, err := deps.stateDir.JoinComponent(defaultVaultDirName)
	if err != nil {
		return wiredVault{}, i18n.Wrap(err, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetDefaultVaultDir)))
	}
	isMCP := deps.mode == runtimeModeMCP
	offVault, err := offline.NewVault(offline.Spec{
		ScopedFS:       deps.scopedFS,
		RootDir:        vaultDir,
		Entropy:        deps.entropy,
		Clock:          resolveVaultClock(deps),
		StoreNames:     []string{defaultOfflineStoreName},
		ReadOnly:       isMCP,
		NonInteractive: isMCP,
	})
	if err != nil {
		return wiredVault{}, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompDefaultOfflineVault)))
	}
	osKeychain, err := createOSKeychainVault(deps)
	if err != nil {
		_ = offVault.Lock(context.Background())
		return wiredVault{}, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompPlatformKeychainVault)))
	}
	stores := map[string]ports.SecretVault{
		defaultOfflineStoreName:    offVault,
		defaultOSKeychainStoreName: osKeychain,
	}
	defaultBackend := ports.SecretVault(offVault)
	if defaultName != "" {
		selected, ok := stores[defaultName]
		if !ok {
			closeBuiltVaults(stores)
			return wiredVault{}, i18n.E(i18n.KeyCmdVaultUnknownDefault, i18n.BoundStr("store", defaultName))
		}
		defaultBackend = selected
	}
	router, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:       stores,
		DefaultStore: defaultBackend,
		ReadOnly:     isMCP,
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
	return wiredVault{
		router:        router,
		control:       offVault,
		controlRouter: ctrlRouter,
		knownStores:   mergeStoreNames(router.KnownStores(), invKnownStores),
	}, nil
}

func buildConfiguredVaultAdapters(
	cfg *store.VaultConfigDTO,
	invKnownStores []string,
	deps vaultWireDeps,
) (wiredVault, error) {
	stores := make(map[string]ports.SecretVault, len(cfg.Stores))
	readOnlyStores := make(map[string]bool)
	controls := make(map[string]ports.VaultControlPort)
	var keyFilePaths []string
	var firstControl ports.VaultControlPort

	for _, name := range slices.Sorted(maps.Keys(cfg.Stores)) {
		dto := cfg.Stores[name]
		backend, ctrl, keyFilePath, err := instantiateVaultStore(name, dto, deps)
		if err != nil {
			closeBuiltVaults(stores)
			return wiredVault{}, err
		}
		stores[name] = backend
		if dto.ReadOnly {
			readOnlyStores[name] = true
		}
		if ctrl != nil {
			controls[name] = ctrl
			if firstControl == nil {
				firstControl = ctrl
			}
		}
		if keyFilePath != "" {
			keyFilePaths = append(keyFilePaths, keyFilePath)
		}
	}

	defaultBackend, selectedCtrl, err := selectDefaultVaultBackendChecked(cfg.DefaultStore, stores, firstControl)
	if err != nil {
		closeBuiltVaults(stores)
		return wiredVault{}, err
	}
	router, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:         stores,
		DefaultStore:   defaultBackend,
		ReadOnlyStores: readOnlyStores,
		ReadOnly:       deps.mode == runtimeModeMCP,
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
		router:        router,
		control:       selectedCtrl,
		controlRouter: ctrlRouter,
		knownStores:   mergeStoreNames(router.KnownStores(), invKnownStores),
		keyFilePaths:  keyFilePaths,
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

func instantiateVaultStore(
	name string,
	dto store.VaultStoreDTO,
	deps vaultWireDeps,
) (ports.SecretVault, ports.VaultControlPort, string, error) {
	switch dto.Kind {
	case "offline_aead":
		return instantiateOfflineVaultStore(name, dto, deps)
	case "os_keychain":
		v, err := createOSKeychainVault(deps)
		if err != nil {
			return nil, nil, "", i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompOSKeychainVault, i18n.BoundStr("name", name))))
		}
		return v, nil, "", nil
	case "external_helper":
		var timeoutOpt algebraic.Option[algebraic.Duration]
		if dto.Timeout != nil {
			timeoutOpt = algebraic.Some(*dto.Timeout)
		}
		v, err := helper.NewHelperVault(helper.HelperSpec{
			Process: deps.proc,
			Command: dto.Command,
			Args:    dto.Args,
			Timeout: timeoutOpt,
		})
		if err != nil {
			return nil, nil, "", i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompExternalHelperVault, i18n.BoundStr("name", name))))
		}
		return v, nil, "", nil
	case "none":
		return disabledVault{}, nil, "", nil
	default:
		return nil, nil, "", i18n.E(i18n.KeyCmdVaultUnsupportedKind, i18n.BoundStr("name", name), i18n.BoundStr("kind", dto.Kind))
	}
}

func instantiateOfflineVaultStore(
	name string,
	dto store.VaultStoreDTO,
	deps vaultWireDeps,
) (ports.SecretVault, ports.VaultControlPort, string, error) {
	dir, err := resolveVaultDir(dto.Path, deps.stateDir, deps.homeDir)
	if err != nil {
		return nil, nil, "", i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetVaultStore, i18n.BoundStr("name", name))), i18n.BoundStr("path", dto.Path))
	}
	unlockMode, keyFileSpec, keyFilePath, err := resolveOfflineUnlockSpec(name, dto, deps)
	if err != nil {
		return nil, nil, "", err
	}
	isMCP := deps.mode == runtimeModeMCP
	idleTTL := optionalDurationStd(dto.UnlockIdleTTL)
	if isMCP && unlockMode == offline.UnlockModeKeyFile && idleTTL == 0 {
		idleTTL = defaultMCPKeyFileIdleTTL
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:       deps.scopedFS,
		RootDir:        dir,
		Entropy:        deps.entropy,
		Clock:          resolveVaultClock(deps),
		StoreNames:     []string{name},
		UnlockMode:     unlockMode,
		KeyFile:        keyFileSpec,
		ReadOnly:       dto.ReadOnly || isMCP,
		NonInteractive: dto.NonInteractive || isMCP,
		UnlockIdleTTL:  idleTTL,
		PromptTimeout:  optionalDurationStd(dto.PromptTimeout),
		UnlockTimeout:  optionalDurationStd(dto.UnlockTimeout),
	})
	if err != nil {
		return nil, nil, "", i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompOfflineAEADVault, i18n.BoundStr("name", name))))
	}
	return v, v, keyFilePath, nil
}

func resolveOfflineUnlockSpec(
	name string,
	dto store.VaultStoreDTO,
	deps vaultWireDeps,
) (offline.UnlockMode, offline.KeyFileSpec, string, error) {
	rawUnlock := strings.ToLower(strings.TrimSpace(dto.Unlock))
	if rawUnlock == "" {
		return offline.UnlockModePassphrase, offline.KeyFileSpec{}, "", nil
	}
	mode, err := offline.ParseUnlockMode(rawUnlock)
	if err != nil {
		return offline.UnlockModeUnset, offline.KeyFileSpec{}, "", i18n.Wrap(
			err,
			i18n.KeyCmdConfigInvalidValue,
			i18n.BoundStr("field", "vault.stores."+name+".unlock"),
			i18n.BoundStr("value", dto.Unlock),
		)
	}
	if mode != offline.UnlockModeKeyFile {
		return mode, offline.KeyFileSpec{}, "", nil
	}
	kfDir, kfDest, err := splitScopedFilePath(dto.KeyFile, deps.stateDir, deps.homeDir)
	if err != nil {
		return offline.UnlockModeUnset, offline.KeyFileSpec{}, "", i18n.Wrap(
			err,
			i18n.KeyCmdInvalidDirPath,
			i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetVaultKeyFile, i18n.BoundStr("name", name))),
			i18n.BoundStr("path", dto.KeyFile),
		)
	}
	spec := offline.KeyFileSpec{
		ScopedFS: deps.scopedFS,
		RootDir:  kfDir,
		FileName: kfDest,
	}
	return mode, spec, joinLocalDirDestString(kfDir, kfDest), nil
}

func optionalDurationStd(d *algebraic.Duration) time.Duration {
	if d == nil {
		return 0
	}
	return d.Std()
}

func selectDefaultVaultBackendChecked(
	defaultName string,
	stores map[string]ports.SecretVault,
	fallbackCtrl ports.VaultControlPort,
) (ports.SecretVault, ports.VaultControlPort, error) {
	var def ports.SecretVault
	if trimmed := strings.TrimSpace(defaultName); trimmed != "" {
		selected, ok := stores[trimmed]
		if !ok {
			return nil, nil, i18n.E(i18n.KeyCmdVaultUnknownDefault, i18n.BoundStr("store", trimmed))
		}
		def = selected
	} else if off, ok := stores[defaultOfflineStoreName]; ok {
		def = off
	} else if len(stores) == 1 {
		for _, b := range stores {
			def = b
		}
	}
	ctrl := fallbackCtrl
	if def != nil {
		if c, ok := def.(ports.VaultControlPort); ok {
			ctrl = c
		}
	}
	return def, ctrl, nil
}

func resolveVaultDir(raw string, stateDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return stateDir.JoinComponent(defaultVaultDirName)
	}
	return resolveLocalDirPath(trimmed, stateDir, homeDir)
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
