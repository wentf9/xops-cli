package main

import (
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/pathwire"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const kdfHelperFlag = "--kdf-helper"

func instantiateVaultStore(
	name string,
	dto store.VaultStoreDTO,
	deps vaultWireDeps,
) (ports.SecretVault, ports.VaultControlPort, string, error) {
	backend, ctrl, keyFilePath, _, _, err := instantiateVaultStoreWithDir(name, dto, deps)
	return backend, ctrl, keyFilePath, err
}

func instantiateOfflineVault(
	name string,
	dto store.VaultStoreDTO,
	deps vaultWireDeps,
) (*offline.Vault, string, error) {
	v, keyFilePath, _, err := instantiateOfflineVaultStore(name, dto, deps)
	return v, keyFilePath, err
}

func instantiateVaultStoreWithDir(
	name string,
	dto store.VaultStoreDTO,
	deps vaultWireDeps,
) (ports.SecretVault, ports.VaultControlPort, string, pathalg.LocalDir, bool, error) {
	var zeroDir pathalg.LocalDir
	switch dto.Kind {
	case "offline_aead":
		v, keyFilePath, dir, err := instantiateOfflineVaultStore(name, dto, deps)
		if err != nil {
			return nil, nil, "", zeroDir, false, err
		}
		return v, v, keyFilePath, dir, true, nil
	case "os_keychain":
		v, err := createOSKeychainVault(deps)
		if err != nil {
			return nil, nil, "", zeroDir, false, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompOSKeychainVault, i18n.BoundStr("name", name))))
		}
		return v, nil, "", zeroDir, false, nil
	case "external_helper":
		var timeoutOpt algebraic.Option[algebraic.Duration]
		if dto.Timeout != nil {
			timeoutOpt = algebraic.Some(*dto.Timeout)
		}
		v, err := helper.NewHelperVault(helper.HelperSpec{
			Process: deps.Proc,
			Command: dto.Command,
			Args:    dto.Args,
			Timeout: timeoutOpt,
		})
		if err != nil {
			return nil, nil, "", zeroDir, false, i18n.Wrap(
				err,
				i18n.KeyCmdInitComponentFailed,
				i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompExternalHelperVault, i18n.BoundStr("name", name))),
			)
		}
		return v, nil, "", zeroDir, false, nil
	case "none":
		return vault.NewDisabledVault(), nil, "", zeroDir, false, nil
	default:
		return nil, nil, "", zeroDir, false, i18n.E(i18n.KeyCmdVaultUnsupportedKind, i18n.BoundStr("name", name), i18n.BoundStr("kind", dto.Kind))
	}
}

func instantiateOfflineVaultStore(
	name string,
	dto store.VaultStoreDTO,
	deps vaultWireDeps,
) (*offline.Vault, string, pathalg.LocalDir, error) {
	var zeroDir pathalg.LocalDir
	dir, err := resolveVaultDir(dto.Path, deps.StateDir, deps.HomeDir)
	if err != nil {
		return nil, "", zeroDir, i18n.Wrap(
			err,
			i18n.KeyCmdInvalidDirPath,
			i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetVaultStore, i18n.BoundStr("name", name))),
			i18n.BoundStr("path", dto.Path),
		)
	}
	unlockMode, keyFileSpec, keyFilePath, err := resolveOfflineUnlockSpec(name, dto, deps)
	if err != nil {
		return nil, "", zeroDir, err
	}
	isMCP := deps.Mode == runtimeModeMCP
	idleTTL := resolveOfflineIdleTTL(isMCP, unlockMode, dto.UnlockIdleTTL)
	promptTimeout := optionalDurationStd(dto.PromptTimeout)
	if promptTimeout == 0 {
		promptTimeout = defaultOfflinePromptTimeout
	}
	unlockTimeout := optionalDurationStd(dto.UnlockTimeout)
	if unlockTimeout == 0 {
		unlockTimeout = defaultOfflineUnlockTimeout
	}
	kdfProc, kdfSpec := resolveOfflineKDFHelper(deps)
	nonInteractive := dto.NonInteractive || isMCP
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:       deps.ScopedFS,
		RootDir:        dir,
		Entropy:        deps.Entropy,
		Clock:          resolveVaultClock(deps),
		KDFProcess:     kdfProc,
		KDFSpec:        kdfSpec,
		StoreNames:     []string{name},
		UnlockMode:     unlockMode,
		KeyFile:        keyFileSpec,
		ReadOnly:       dto.ReadOnly || isMCP,
		NonInteractive: nonInteractive,
		UnlockIdleTTL:  idleTTL,
		PromptTimeout:  promptTimeout,
		UnlockTimeout:  unlockTimeout,
		SessionCache:   resolveOfflineSessionCache(deps, unlockMode, nonInteractive),
		SessionEvictor: resolveOfflineSessionEvictor(deps),
	})
	if err != nil {
		return nil, "", zeroDir, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompOfflineAEADVault, i18n.BoundStr("name", name))))
	}
	return v, keyFilePath, dir, nil
}

// resolveOfflineSessionCache 仅向 CLI 交互式口令离线库挂载会话代理，MCP、non_interactive 与 key_file 严格隔离。
func resolveOfflineSessionCache(
	deps vaultWireDeps,
	unlockMode offline.UnlockMode,
	nonInteractive bool,
) offline.DEKSessionCache {
	if deps.Mode != runtimeModeCLI || nonInteractive || unlockMode != offline.UnlockModePassphrase {
		return nil
	}
	return deps.SessionCache
}

// resolveOfflineSessionEvictor 在 CLI 模式下为 non_interactive 与 key_file 离线库提供只写驱逐句柄，
// 使 Lock/Reencrypt/Rewrap/Restore 能主动清零旧口令代理缓存并推进 epoch 屏障，同时严格禁止读取/写入 DEK，MCP 保持完全隔离。
func resolveOfflineSessionEvictor(deps vaultWireDeps) offline.DEKSessionEvictor {
	if deps.Mode != runtimeModeCLI || deps.SessionCache == nil {
		return nil
	}
	return deps.SessionCache
}

// resolveOfflineKDFHelper 在 go test 测试二进制（*.test）未提供覆写时回退进程内 KDF，因测试二进制不分发 --kdf-helper。
func resolveOfflineKDFHelper(deps vaultWireDeps) (ports.ProcessPort, ports.ProcessSpec) {
	if deps.Proc == nil {
		return nil, algebraic.Zero[ports.ProcessSpec]()
	}
	exe := strings.TrimSpace(deps.KDFSelfExecutable)
	if exe == "" {
		resolved, err := sys.ResolveSelfExecutable()
		if err != nil || sys.IsGoTestExecutable(resolved) {
			return nil, algebraic.Zero[ports.ProcessSpec]()
		}
		exe = resolved
	}
	spec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        exe,
		Args:           []string{kdfHelperFlag},
		MaxOutputBytes: algebraic.Some(uint64(256)),
	})
	if err != nil {
		return nil, algebraic.Zero[ports.ProcessSpec]()
	}
	return deps.Proc, spec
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
	kfDir, kfDest, err := pathwire.SplitScopedFilePath(dto.KeyFile, deps.StateDir, deps.HomeDir)
	if err != nil {
		return offline.UnlockModeUnset, offline.KeyFileSpec{}, "", i18n.Wrap(
			err,
			i18n.KeyCmdInvalidDirPath,
			i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetVaultKeyFile, i18n.BoundStr("name", name))),
			i18n.BoundStr("path", dto.KeyFile),
		)
	}
	spec := offline.KeyFileSpec{
		ScopedFS: deps.ScopedFS,
		RootDir:  kfDir,
		FileName: kfDest,
	}
	return mode, spec, pathwire.JoinLocalDirDestString(kfDir, kfDest), nil
}

// resolveOfflineIdleTTL 确保持久 MCP 进程启动期解锁的口令库在进程生命周期内不空闲自锁，同时保留 MCP key_file 与 CLI TTL。
func resolveOfflineIdleTTL(isMCP bool, unlockMode offline.UnlockMode, configured *algebraic.Duration) time.Duration {
	if isMCP && unlockMode == offline.UnlockModePassphrase {
		return 0
	}
	if ttl := optionalDurationStd(configured); ttl != 0 {
		return ttl
	}
	if isMCP && unlockMode == offline.UnlockModeKeyFile {
		return defaultMCPKeyFileIdleTTL
	}
	return defaultOfflineUnlockIdleTTL
}

func optionalDurationStd(d *algebraic.Duration) time.Duration {
	if d == nil {
		return 0
	}
	return d.Std()
}

func resolveVaultDir(raw string, stateDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return stateDir.JoinComponent(defaultVaultDirName)
	}
	return resolveLocalDirPath(trimmed, stateDir, homeDir)
}
