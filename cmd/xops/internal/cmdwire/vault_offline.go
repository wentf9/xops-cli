package cmdwire

import (
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/vault"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// InstantiateVaultStore 按存储后端类型实例化单个 Vault 适配器（offline_aead / os_keychain / external_helper / none）。
func InstantiateVaultStore(
	name string,
	dto store.VaultStoreDTO,
	deps VaultWireDeps,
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
			Process: deps.Proc,
			Command: dto.Command,
			Args:    dto.Args,
			Timeout: timeoutOpt,
		})
		if err != nil {
			return nil, nil, "", i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompExternalHelperVault, i18n.BoundStr("name", name))))
		}
		return v, nil, "", nil
	case "none":
		return vault.NewDisabledVault(), nil, "", nil
	default:
		return nil, nil, "", i18n.E(i18n.KeyCmdVaultUnsupportedKind, i18n.BoundStr("name", name), i18n.BoundStr("kind", dto.Kind))
	}
}

func instantiateOfflineVaultStore(
	name string,
	dto store.VaultStoreDTO,
	deps VaultWireDeps,
) (ports.SecretVault, ports.VaultControlPort, string, error) {
	dir, err := resolveVaultDir(dto.Path, deps.StateDir, deps.HomeDir)
	if err != nil {
		return nil, nil, "", i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetVaultStore, i18n.BoundStr("name", name))), i18n.BoundStr("path", dto.Path))
	}
	unlockMode, keyFileSpec, keyFilePath, err := resolveOfflineUnlockSpec(name, dto, deps)
	if err != nil {
		return nil, nil, "", err
	}
	isMCP := deps.Mode == RuntimeModeMCP
	idleTTL := optionalDurationStd(dto.UnlockIdleTTL)
	if isMCP && unlockMode == offline.UnlockModeKeyFile && idleTTL == 0 {
		idleTTL = DefaultMCPKeyFileIdleTTL
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:       deps.ScopedFS,
		RootDir:        dir,
		Entropy:        deps.Entropy,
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
