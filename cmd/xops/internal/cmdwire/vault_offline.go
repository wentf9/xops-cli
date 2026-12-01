package cmdwire

import (
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const kdfHelperFlag = "--kdf-helper"

// InstantiateVaultStore 按存储后端类型实例化单个 Vault 适配器（offline_aead / os_keychain / external_helper / none）。
func InstantiateVaultStore(
	name string,
	dto store.VaultStoreDTO,
	deps VaultWireDeps,
) (ports.SecretVault, ports.VaultControlPort, string, error) {
	backend, ctrl, keyFilePath, _, _, err := instantiateVaultStoreWithDir(name, dto, deps)
	return backend, ctrl, keyFilePath, err
}

func instantiateVaultStoreWithDir(
	name string,
	dto store.VaultStoreDTO,
	deps VaultWireDeps,
) (ports.SecretVault, ports.VaultControlPort, string, pathalg.LocalDir, bool, error) {
	var zeroDir pathalg.LocalDir
	switch dto.Kind {
	case "offline_aead":
		backend, ctrl, keyFilePath, dir, err := instantiateOfflineVaultStore(name, dto, deps)
		return backend, ctrl, keyFilePath, dir, err == nil, err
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
			return nil, nil, "", zeroDir, false, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompExternalHelperVault, i18n.BoundStr("name", name))))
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
	deps VaultWireDeps,
) (ports.SecretVault, ports.VaultControlPort, string, pathalg.LocalDir, error) {
	var zeroDir pathalg.LocalDir
	dir, err := resolveVaultDir(dto.Path, deps.StateDir, deps.HomeDir)
	if err != nil {
		return nil, nil, "", zeroDir, i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetVaultStore, i18n.BoundStr("name", name))), i18n.BoundStr("path", dto.Path))
	}
	unlockMode, keyFileSpec, keyFilePath, err := resolveOfflineUnlockSpec(name, dto, deps)
	if err != nil {
		return nil, nil, "", zeroDir, err
	}
	isMCP := deps.Mode == RuntimeModeMCP
	idleTTL := optionalDurationStd(dto.UnlockIdleTTL)
	if isMCP && unlockMode == offline.UnlockModeKeyFile && idleTTL == 0 {
		idleTTL = DefaultMCPKeyFileIdleTTL
	}
	kdfProc, kdfSpec := resolveOfflineKDFHelper(deps)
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
		NonInteractive: dto.NonInteractive || isMCP,
		UnlockIdleTTL:  idleTTL,
		PromptTimeout:  optionalDurationStd(dto.PromptTimeout),
		UnlockTimeout:  optionalDurationStd(dto.UnlockTimeout),
	})
	if err != nil {
		return nil, nil, "", zeroDir, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompOfflineAEADVault, i18n.BoundStr("name", name))))
	}
	return v, v, keyFilePath, dir, nil
}

// resolveOfflineKDFHelper 为离线凭据库构造隔离 KDF 子进程规格（[selfExe, "--kdf-helper"]）；
// 若 Proc 为空或当前进程为 go test 测试二进制（*.test / *.test.exe）且未显式提供测试覆写，则回退进程内 KDF。
func resolveOfflineKDFHelper(deps VaultWireDeps) (ports.ProcessPort, ports.ProcessSpec) {
	if deps.Proc == nil {
		return nil, zeroVal[ports.ProcessSpec]()
	}
	exe := strings.TrimSpace(deps.KDFSelfExecutable)
	if exe == "" {
		resolved, err := sys.ResolveSelfExecutable()
		if err != nil || sys.IsGoTestExecutable(resolved) {
			return nil, zeroVal[ports.ProcessSpec]()
		}
		exe = resolved
	}
	spec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        exe,
		Args:           []string{kdfHelperFlag},
		MaxOutputBytes: algebraic.Some(uint64(256)),
	})
	if err != nil {
		return nil, zeroVal[ports.ProcessSpec]()
	}
	return deps.Proc, spec
}

func resolveOfflineUnlockSpec(
	name string,
	dto store.VaultStoreDTO,
	deps VaultWireDeps,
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
	kfDir, kfDest, err := SplitScopedFilePath(dto.KeyFile, deps.StateDir, deps.HomeDir)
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
	return mode, spec, JoinLocalDirDestString(kfDir, kfDest), nil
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
	return ResolveLocalDirPath(trimmed, stateDir, homeDir)
}
