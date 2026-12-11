package main

import (
	"context"
	"io"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/host/pathwire"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const initRollbackTimeout = 5 * time.Second

type initSessionCacheBuilder func(stateDir pathalg.LocalDir, entropy ports.Entropy) (offline.DEKSessionCache, func() error, error)

type initRunSpec struct {
	Req               cli.ConfigInitRequest
	Deps              vaultWireDeps
	Localizer         *i18n.Localizer
	PromptOut         io.Writer
	PromptStyler      termstyle.Styler
	Interaction       ports.InteractionPort
	CanInteract       bool
	BuildSessionCache initSessionCacheBuilder
}

type newOfflineInitState struct {
	offVault            *offline.Vault
	closeSessionCache   func() error
	vaultDir            pathalg.LocalDir
	kfDir               pathalg.LocalDir
	kfDest              pathalg.LocalRootedDest
	configKeyFile       string
	resolvedKeyFilePath string
	vaultCreated        bool
	keyFileCreated      bool
	sessionUnlocked     bool
}

func (s *newOfflineInitState) cleanup(ctx context.Context, scopedFS ports.ScopedRootFS, committed bool) {
	if s.offVault != nil {
		if !committed && s.vaultCreated {
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), initRollbackTimeout)
			defer cancel()
			_ = s.offVault.Lock(rbCtx)
			removeVaultMeta(scopedFS, s.vaultDir)
		} else {
			_ = s.offVault.Close()
		}
	}
	if !committed && s.keyFileCreated {
		removeKeyFile(scopedFS, s.kfDir, s.kfDest)
	}
	if s.closeSessionCache != nil {
		_ = s.closeSessionCache()
	}
}

func runInitWire(ctx context.Context, spec initRunSpec) (cli.ConfigInitResult, error) {
	if ctx == nil {
		return cli.ConfigInitResult{}, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return cli.ConfigInitResult{}, err
	}
	normReq, err := normalizeInitRequest(spec.Req)
	if err != nil {
		return cli.ConfigInitResult{}, err
	}
	spec.Req = normReq
	if spec.Deps.Clock == nil {
		spec.Deps.Clock = sys.NewSystemClock()
	}

	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: spec.Deps.ScopedFS,
		RootDir:  spec.Deps.StateDir,
	})
	if err != nil {
		return cli.ConfigInitResult{}, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompInventoryStore)))
	}
	cfgExists, err := invStore.StatConfig(ctx)
	if err != nil {
		return cli.ConfigInitResult{}, mapInitErr(err)
	}
	if cfgExists && !normReq.Force {
		return cli.ConfigInitResult{}, mapInitErr(ports.ErrAlreadyExists)
	}

	plan, err := resolveInitialVaultPlan(ctx, normReq.Store, spec.Deps)
	if err != nil {
		return cli.ConfigInitResult{}, mapInitErr(err)
	}
	cfgDest, _ := pathalg.ParseLocalRootedDest("config.yaml")
	cfgPath := pathwire.JoinLocalDirDestString(spec.Deps.StateDir, cfgDest)

	if plan.DefaultStore == defaultOSKeychainStoreName {
		return writeOSKeychainInitConfig(ctx, invStore, cfgPath, normReq.Force, plan)
	}
	return initOfflineVaultAndConfig(ctx, invStore, cfgPath, cfgExists, plan, spec)
}

func normalizeInitRequest(req cli.ConfigInitRequest) (cli.ConfigInitRequest, error) {
	out := req
	out.Store = strings.ToLower(strings.TrimSpace(req.Store))
	out.UnlockMode = strings.ToLower(strings.TrimSpace(req.UnlockMode))
	out.KeyFile = strings.TrimSpace(req.KeyFile)
	if out.KeyFile != "" && out.UnlockMode == "" {
		out.UnlockMode = string(offline.UnlockModeKeyFile)
	}
	switch out.UnlockMode {
	case "", string(offline.UnlockModePassphrase), string(offline.UnlockModeKeyFile):
	default:
		return cli.ConfigInitRequest{}, i18n.EF(engine.ErrInvalidRequest, i18n.KeyCLIInvalidFlagValueEnum,
			i18n.Str("flag", "--unlock"), i18n.Str("allowed", "passphrase|key_file"), i18n.BoundStr("value", out.UnlockMode))
	}
	if out.UnlockMode == string(offline.UnlockModePassphrase) && out.KeyFile != "" {
		return cli.ConfigInitRequest{}, i18n.EF(engine.ErrInvalidRequest, i18n.KeyCLIConfigInitFlagConflict,
			i18n.Str("flag", "--key-file"), i18n.Str("other", "--unlock passphrase"))
	}
	return out, nil
}

func writeOSKeychainInitConfig(
	ctx context.Context,
	invStore *store.YAMLInventoryStore,
	cfgPath string,
	force bool,
	plan initialVaultPlan,
) (cli.ConfigInitResult, error) {
	res, err := invStore.InitConfig(ctx, store.InitConfigOptions{Vault: plan.Vault, Force: force})
	if err != nil {
		return cli.ConfigInitResult{}, mapInitErr(err)
	}
	return cli.ConfigInitResult{
		OK: true, Path: cfgPath, Revision: res.Revision,
		DefaultStore: res.DefaultStore, StoreKind: res.StoreKind,
		KeychainAvailable: plan.KeychainAvailable, FallbackUsed: plan.FallbackUsed, Overwritten: res.Overwritten,
	}, nil
}

func initOfflineVaultAndConfig(
	ctx context.Context,
	invStore *store.YAMLInventoryStore,
	cfgPath string,
	cfgExists bool,
	plan initialVaultPlan,
	spec initRunSpec,
) (cli.ConfigInitResult, error) {
	vaultDir, err := spec.Deps.StateDir.JoinComponent(defaultVaultDirName)
	if err != nil {
		return cli.ConfigInitResult{}, i18n.Wrap(err, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetDefaultVaultDir)))
	}
	existingMode, exists, err := inspectExistingOfflineVault(ctx, vaultDir, spec.Deps)
	if err != nil {
		return cli.ConfigInitResult{}, mapInitErr(err)
	}
	if exists {
		return initConfigForExistingOfflineVault(ctx, invStore, cfgPath, cfgExists, existingMode, plan, spec)
	}
	return initNewOfflineVaultAndConfig(ctx, invStore, vaultDir, cfgPath, plan, spec)
}

func initConfigForExistingOfflineVault(
	ctx context.Context,
	invStore *store.YAMLInventoryStore,
	cfgPath string,
	cfgExists bool,
	existingMode string,
	plan initialVaultPlan,
	spec initRunSpec,
) (cli.ConfigInitResult, error) {
	if spec.Req.UnlockMode != "" && spec.Req.UnlockMode != existingMode {
		return cli.ConfigInitResult{}, i18n.EF(
			engine.ErrInvalidRequest, i18n.KeyCmdInitVaultModeConflict,
			i18n.Str("existing", existingMode), i18n.Str("requested", spec.Req.UnlockMode),
		)
	}
	configKeyFile, resolvedKeyFilePath := "", ""
	if existingMode == string(offline.UnlockModeKeyFile) {
		configKeyFile = resolveExistingKeyFileConfig(ctx, invStore, cfgExists, spec.Req.KeyFile)
		kfDir, kfDest, err := splitInitKeyFilePath(configKeyFile, spec.Deps.StateDir, spec.Deps.HomeDir)
		if err != nil {
			return cli.ConfigInitResult{}, err
		}
		if err := verifyExistingKeyFile(spec.Deps.ScopedFS, kfDir, kfDest); err != nil {
			return cli.ConfigInitResult{}, mapInitErr(err)
		}
		resolvedKeyFilePath = pathwire.JoinLocalDirDestString(kfDir, kfDest)
	}
	vaultDTO := offlineVaultConfigDTO(existingMode, configKeyFile)
	res, err := invStore.InitConfig(ctx, store.InitConfigOptions{Vault: vaultDTO, Force: spec.Req.Force})
	if err != nil {
		return cli.ConfigInitResult{}, mapInitErr(err)
	}
	return cli.ConfigInitResult{
		OK: true, Path: cfgPath, Revision: res.Revision,
		DefaultStore: res.DefaultStore, StoreKind: res.StoreKind,
		UnlockMode: existingMode, KeyFilePath: resolvedKeyFilePath,
		KeychainAvailable: plan.KeychainAvailable, FallbackUsed: plan.FallbackUsed,
		Overwritten: res.Overwritten, VaultAlreadyInitialized: true,
	}, nil
}

func resolveExistingKeyFileConfig(ctx context.Context, invStore *store.YAMLInventoryStore, cfgExists bool, requested string) string {
	if requested != "" {
		return requested
	}
	if cfgExists {
		if doc, _, err := invStore.LoadDocument(ctx); err == nil && doc.Vault != nil {
			if prev := strings.TrimSpace(doc.Vault.Stores[defaultOfflineStoreName].KeyFile); prev != "" {
				return prev
			}
		}
	}
	return defaultOfflineKeyFileName
}

func initNewOfflineVaultAndConfig(
	ctx context.Context,
	invStore *store.YAMLInventoryStore,
	vaultDir pathalg.LocalDir,
	cfgPath string,
	plan initialVaultPlan,
	spec initRunSpec,
) (cli.ConfigInitResult, error) {
	unlockMode, err := resolveNewOfflineUnlockMode(ctx, plan.FallbackUsed, spec)
	if err != nil {
		return cli.ConfigInitResult{}, mapInitErr(err)
	}
	state := newOfflineInitState{vaultDir: vaultDir}
	committed := false
	defer func() { state.cleanup(ctx, spec.Deps.ScopedFS, committed) }()

	if err := initializeNewOfflineVaultState(ctx, unlockMode, spec, &state); err != nil {
		return cli.ConfigInitResult{}, mapInitErr(err)
	}
	vaultDTO := offlineVaultConfigDTO(unlockMode, state.configKeyFile)
	res, err := invStore.InitConfig(ctx, store.InitConfigOptions{Vault: vaultDTO, Force: spec.Req.Force})
	if err != nil {
		return cli.ConfigInitResult{}, mapInitErr(err)
	}
	committed = true
	return cli.ConfigInitResult{
		OK: true, Path: cfgPath, Revision: res.Revision,
		DefaultStore: res.DefaultStore, StoreKind: res.StoreKind,
		UnlockMode: unlockMode, KeyFilePath: state.resolvedKeyFilePath,
		KeychainAvailable: plan.KeychainAvailable, FallbackUsed: plan.FallbackUsed,
		Overwritten: res.Overwritten, VaultInitialized: true,
		KeyFileCreated: state.keyFileCreated, SessionUnlocked: state.sessionUnlocked,
	}, nil
}

func resolveNewOfflineUnlockMode(ctx context.Context, fallbackUsed bool, spec initRunSpec) (string, error) {
	if spec.Req.UnlockMode != "" {
		return spec.Req.UnlockMode, nil
	}
	if !spec.CanInteract || spec.Interaction == nil {
		return "", i18n.EF(engine.ErrInteractionUnavailable, i18n.KeyCmdInitOfflineNonInteractiveNeedFlag)
	}
	promptOut := spec.PromptOut
	if promptOut == nil {
		promptOut = io.Discard
	}
	return promptInitUnlockMode(ctx, spec.Interaction, promptOut, spec.Localizer, spec.PromptStyler, fallbackUsed)
}

func initializeNewOfflineVaultState(ctx context.Context, unlockMode string, spec initRunSpec, state *newOfflineInitState) error {
	switch unlockMode {
	case string(offline.UnlockModePassphrase):
		return initializeNewPassphraseState(ctx, spec, state)
	case string(offline.UnlockModeKeyFile):
		return initializeNewKeyFileState(ctx, spec, state)
	default:
		return i18n.EF(engine.ErrInvalidRequest, i18n.KeyCLIInvalidFlagValueEnum,
			i18n.Str("flag", "--unlock"), i18n.Str("allowed", "passphrase|key_file"), i18n.BoundStr("value", unlockMode))
	}
}

func initializeNewPassphraseState(ctx context.Context, spec initRunSpec, state *newOfflineInitState) error {
	if !spec.CanInteract || spec.Interaction == nil {
		return i18n.EF(engine.ErrInteractionUnavailable, i18n.KeyCmdInitOfflineNonInteractiveNeedFlag)
	}
	deps := spec.Deps
	if deps.SessionCache == nil && deps.Mode == runtimeModeCLI && spec.BuildSessionCache != nil {
		sc, closeSC, err := spec.BuildSessionCache(deps.StateDir, deps.Entropy)
		if err != nil {
			return err
		}
		deps.SessionCache, state.closeSessionCache = sc, closeSC
	}
	v, err := initPassphraseOfflineVault(ctx, spec.Interaction, deps)
	if err != nil {
		return err
	}
	state.offVault, state.vaultCreated, state.sessionUnlocked = v, true, v.HasSessionCache()
	return nil
}

func initializeNewKeyFileState(ctx context.Context, spec initRunSpec, state *newOfflineInitState) error {
	cfgKey := spec.Req.KeyFile
	if cfgKey == "" {
		cfgKey = defaultOfflineKeyFileName
	}
	kfDir, kfDest, err := splitInitKeyFilePath(cfgKey, spec.Deps.StateDir, spec.Deps.HomeDir)
	if err != nil {
		return err
	}
	state.configKeyFile, state.kfDir, state.kfDest = cfgKey, kfDir, kfDest
	state.resolvedKeyFilePath = pathwire.JoinLocalDirDestString(kfDir, kfDest)
	created, err := ensureKeyFileProvisioned(spec.Deps.ScopedFS, spec.Deps.Entropy, kfDir, kfDest)
	if err != nil {
		return err
	}
	state.keyFileCreated = created
	v, err := initKeyFileOfflineVault(ctx, cfgKey, spec.Deps)
	if err != nil {
		return err
	}
	state.offVault, state.vaultCreated = v, true
	return nil
}
