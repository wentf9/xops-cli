package apply

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
)

type resolvedApplyEnv struct {
	req      ApplyRequest
	homeDir  pathalg.LocalDir
	entropy  ports.Entropy
	clock    ports.Clock
	opener   TargetVaultOpener
	customOp bool
}

type applyState struct {
	env              resolvedApplyEnv
	openedVaults     map[string]TargetVaultHandle
	verifiedSameSlot map[string]bool
	legacyReader     legacyvaultReaderHolder
	result           ApplyResult
}

// Apply 执行两阶段原子迁移与落盘后同源引擎级 Dry-Load 自检：
//   - 入口严格检查 !Plan.Report.HasBlocking()、路径物理隔离、MCP 沙箱互斥预检与防覆盖保护；
//   - 阶段 1 初始化目标 v2 凭据仓（key_file 模式生成全新 32B vault.key；passphrase 模式空仓亦强制 Init）并逐条迁移与常量时间回读校验；
//     阶段 1 任意失败立即中止并清零已打开 Vault 句柄，绝不进入阶段 2，绝不写出 config.yaml；
//   - 阶段 2 原子写出 config.yaml（0o600）与可选只读拷贝 known_hosts（拒软链）；
//   - 阶段 3 回读磁盘 config.yaml 跑通全图拓扑、57 项选项、Guardrail Glob、MCP 沙箱互斥、私钥安全自检、ValidateSecretStores 与凭据核验。
func Apply(ctx context.Context, req ApplyRequest) (res ApplyResult, retErr error) {
	if err := validateApplyBase(ctx, req); err != nil {
		return ApplyResult{}, err
	}
	encodedYAML, err := req.Plan.EncodeConfigYAML()
	if err != nil {
		return ApplyResult{}, i18n.WrapS(ErrApplyFailed, err, i18n.KeyMigrateApplyFailed)
	}
	env := buildResolvedApplyEnv(req)
	if err := validatePathIsolation(env); err != nil {
		return ApplyResult{}, err
	}
	if err := validateMCPSandboxExclusion(env.req.Plan.Document, env.req.TargetDir, env.homeDir, nil); err != nil {
		return ApplyResult{}, err
	}
	if !req.Overwrite {
		if err := precheckTargetNotExists(env); err != nil {
			return ApplyResult{}, err
		}
	}

	st := &applyState{
		env:              env,
		openedVaults:     make(map[string]TargetVaultHandle),
		verifiedSameSlot: make(map[string]bool),
	}
	defer func() {
		if closeErr := st.closeAllVaults(); closeErr != nil && retErr == nil {
			retErr = i18n.WrapS(ErrApplyFailed, closeErr, i18n.KeyMigrateApplyFailed)
		}
	}()

	notifyProgress(req.OnProgress, "phase1", req.TargetDir.String())
	if err := st.runPhase1(ctx); err != nil {
		return st.result, err
	}

	notifyProgress(req.OnProgress, "phase2", req.TargetDir.String())
	if err := st.runPhase2(ctx, encodedYAML); err != nil {
		return st.result, err
	}

	notifyProgress(req.OnProgress, "dry_load", st.result.ConfigPath)
	if err := st.runDryLoadSelfCheck(ctx); err != nil {
		return st.result, err
	}
	return st.result, nil
}

func validateApplyBase(ctx context.Context, req ApplyRequest) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if req.Plan.Report.HasBlocking() {
		return req.Plan.Report.BlockingError()
	}
	if req.Plan.Document.Version != yamlcodec.SchemaVersionV2 {
		return i18n.WrapS(ErrApplyFailed, i18n.E(i18n.KeyHostYAMLInvalidVersion, i18n.Int("version", req.Plan.Document.Version)), i18n.KeyMigrateApplyFailed)
	}
	if req.ScopedFS == nil {
		return i18n.WrapS(ErrApplyFailed, i18n.EF(ports.ErrInvalidArgument, i18n.KeyMigrateSchemaNilFS), i18n.KeyMigrateApplyFailed)
	}
	if !req.SourceDir.IsValid() || !req.SourceDir.IsAbs() {
		return i18n.WrapS(ErrApplyFailed, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "SourceDir")), i18n.KeyMigrateApplyFailed)
	}
	if !req.TargetDir.IsValid() || !req.TargetDir.IsAbs() {
		return i18n.WrapS(ErrApplyFailed, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "TargetDir")), i18n.KeyMigrateApplyFailed)
	}
	return nil
}

func buildResolvedApplyEnv(req ApplyRequest) resolvedApplyEnv {
	entropy := req.Entropy
	if entropy == nil {
		entropy = sys.NewCryptoEntropy()
	}
	clock := req.Clock
	if clock == nil {
		clock = sys.NewSystemClock()
	}
	opener := req.TargetVaultOpener
	customOp := opener != nil
	if opener == nil {
		opener = defaultTargetVaultOpener
	}
	return resolvedApplyEnv{
		req:      req,
		homeDir:  resolveHomeDir(req.HomeDir, req.Env),
		entropy:  entropy,
		clock:    clock,
		opener:   opener,
		customOp: customOp,
	}
}

// validatePathIsolation 强制确保任何目标离线库目录与目标密钥文件均不与旧离线库目录或旧密钥文件重叠，
// 保障 ADR-018 §5.4 全程零修改旧资产与密钥材料零共享不变量。
func validatePathIsolation(env resolvedApplyEnv) error {
	legacyDirs, legacyKeys, err := collectLegacyOfflinePaths(env)
	if err != nil {
		return i18n.WrapS(ErrApplyFailed, err, i18n.KeyMigrateApplyFailed)
	}
	vaultCfg := env.req.Plan.Document.Vault
	if vaultCfg == nil || len(vaultCfg.Stores) == 0 {
		return nil
	}
	var seenTargetDirs, seenTargetKeys []string
	for _, storeName := range slices.Sorted(maps.Keys(vaultCfg.Stores)) {
		dto := vaultCfg.Stores[storeName]
		if !isOfflineStoreKind(dto.Kind) {
			continue
		}
		if err := checkSingleTargetOfflineIsolation(env, storeName, dto, legacyDirs, legacyKeys, &seenTargetDirs, &seenTargetKeys); err != nil {
			return err
		}
	}
	return nil
}

func collectLegacyOfflinePaths(env resolvedApplyEnv) ([]string, []string, error) {
	var dirs, keys []string
	for _, name := range slices.Sorted(maps.Keys(env.req.LegacyConfig.Credential.Stores)) {
		sc := env.req.LegacyConfig.Credential.Stores[name]
		if sc.Type != legacyschema.StoreTypeEncryptedFile {
			continue
		}
		vDir, err := resolveDirUnderBase(sc.Path, DefaultLegacyVaultDirName, env.req.SourceDir, env.homeDir)
		if err != nil {
			return nil, nil, err
		}
		dirs = append(dirs, vDir.String())
		if sc.Unlock == legacyschema.UnlockModeKeyFile && strings.TrimSpace(sc.KeyFile) != "" {
			kfDir, kfDest, err := SplitScopedFilePath(sc.KeyFile, env.req.SourceDir, env.homeDir)
			if err != nil {
				return nil, nil, err
			}
			keys = append(keys, joinLocalDirDestString(kfDir, kfDest))
		}
	}
	return dirs, keys, nil
}

func checkSingleTargetOfflineIsolation(
	env resolvedApplyEnv,
	storeName string,
	dto yamlcodec.VaultStoreDTO,
	legacyDirs, legacyKeys []string,
	seenDirs, seenKeys *[]string,
) error {
	targetDir, err := resolveDirUnderBase(dto.Path, DefaultVaultDirName, env.req.TargetDir, env.homeDir)
	if err != nil {
		return phase1StoreErr(storeName, DefaultVaultDirName, err)
	}
	tDirStr := targetDir.String()
	if err := ensureDirIsolated(storeName, tDirStr, legacyDirs, *seenDirs); err != nil {
		return err
	}
	*seenDirs = append(*seenDirs, tDirStr)

	if !isKeyFileUnlock(dto.Unlock) {
		return nil
	}
	kfDir, kfDest, err := SplitScopedFilePath(dto.KeyFile, env.req.TargetDir, env.homeDir)
	if err != nil {
		return phase1KeyFileErr(storeName, dto.KeyFile, err)
	}
	kfStr := joinLocalDirDestString(kfDir, kfDest)
	if err := ensureKeyFileIsolated(storeName, kfStr, legacyKeys, *seenKeys); err != nil {
		return err
	}
	*seenKeys = append(*seenKeys, kfStr)
	return nil
}

func ensureDirIsolated(storeName, candidate string, groups ...[]string) error {
	for _, group := range groups {
		for _, other := range group {
			overlap, err := pathsOverlap(candidate, other)
			if err != nil {
				return phase1StoreErr(storeName, DefaultVaultDirName, err)
			}
			if overlap {
				return phase1StoreErr(storeName, DefaultVaultDirName, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "vault_dir")))
			}
		}
	}
	return nil
}

func ensureKeyFileIsolated(storeName, candidate string, groups ...[]string) error {
	for _, group := range groups {
		for _, other := range group {
			same, err := samePhysicalPath(candidate, other)
			if err != nil {
				return phase1KeyFileErr(storeName, candidate, err)
			}
			if same {
				return phase1KeyFileErr(storeName, candidate, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "key_file")))
			}
		}
	}
	return nil
}

// precheckTargetNotExists 在 Overwrite==false 时提前经 ScopedRootFS Lstat 检查
// 目标 config.yaml、全部目标 offline_aead 仓目录与全部目标 vault.key 均不存在；任一存在立即返 ErrTargetExists（零写入）。
func precheckTargetNotExists(env resolvedApplyEnv) error {
	cfgDest, err := pathalg.ParseLocalRootedDest(TargetConfigFileName)
	if err != nil {
		return i18n.WrapS(ErrApplyFailed, err, i18n.KeyMigrateApplyFailed)
	}
	if err := assertNotExistsInDir(env.req.ScopedFS, env.req.TargetDir, cfgDest); err != nil {
		return err
	}
	vaultCfg := env.req.Plan.Document.Vault
	if vaultCfg == nil || len(vaultCfg.Stores) == 0 {
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(vaultCfg.Stores)) {
		dto := vaultCfg.Stores[name]
		if !isOfflineStoreKind(dto.Kind) {
			continue
		}
		if err := precheckOfflineStoreNotExists(env, dto); err != nil {
			return err
		}
	}
	return nil
}

func precheckOfflineStoreNotExists(env resolvedApplyEnv, dto yamlcodec.VaultStoreDTO) error {
	vDir, err := resolveDirUnderBase(dto.Path, DefaultVaultDirName, env.req.TargetDir, env.homeDir)
	if err != nil {
		return i18n.WrapS(ErrApplyFailed, err, i18n.KeyMigrateApplyFailed)
	}
	if err := assertDirNotExists(env.req.ScopedFS, vDir); err != nil {
		return err
	}
	if isKeyFileUnlock(dto.Unlock) {
		kfDir, kfDest, err := SplitScopedFilePath(dto.KeyFile, env.req.TargetDir, env.homeDir)
		if err != nil {
			return i18n.WrapS(ErrApplyFailed, err, i18n.KeyMigrateApplyFailed)
		}
		if err := assertNotExistsInDir(env.req.ScopedFS, kfDir, kfDest); err != nil {
			return err
		}
	}
	return nil
}

func assertNotExistsInDir(scopedFS ports.ScopedRootFS, dir pathalg.LocalDir, dest pathalg.LocalRootedDest) error {
	exists := false
	err := scopedFS.WithRoot(dir, func(root ports.RootHandle) error {
		_, sErr := root.Lstat(dest)
		if errors.Is(sErr, ports.ErrNotFound) {
			return nil
		}
		if sErr != nil {
			return sErr
		}
		exists = true
		return nil
	})
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return i18n.WrapS(ErrApplyFailed, err, i18n.KeyMigrateApplyFailed)
	}
	if exists {
		return i18n.EF(ErrTargetExists, i18n.KeyMigrateApplyTargetExists, i18n.BoundStr("path", joinLocalDirDestString(dir, dest)))
	}
	return nil
}

func assertDirNotExists(scopedFS ports.ScopedRootFS, dir pathalg.LocalDir) error {
	parent, leaf, splittable, err := splitDirParent(dir)
	if err != nil {
		return i18n.WrapS(ErrApplyFailed, err, i18n.KeyMigrateApplyFailed)
	}
	if splittable {
		return assertNotExistsInDir(scopedFS, parent, leaf)
	}
	err = scopedFS.WithRoot(dir, func(root ports.RootHandle) error {
		_, rErr := root.ReadDir(algebraic.None[pathalg.LocalRootedDest]())
		return rErr
	})
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return i18n.WrapS(ErrApplyFailed, err, i18n.KeyMigrateApplyFailed)
	}
	return i18n.EF(ErrTargetExists, i18n.KeyMigrateApplyTargetExists, i18n.BoundStr("path", dir.String()))
}

func defaultTargetVaultOpener(_ context.Context, req TargetVaultOpenRequest) (TargetVaultHandle, error) {
	switch strings.ToLower(strings.TrimSpace(req.Store.Kind)) {
	case "offline_aead":
		return openDefaultOfflineVault(req)
	case "os_keychain":
		v, err := vault.NewPlatformOSKeychain(req.Env, req.Entropy)
		if err != nil {
			return TargetVaultHandle{}, err
		}
		return TargetVaultHandle{Vault: v}, nil
	case "external_helper":
		var timeoutOpt algebraic.Option[algebraic.Duration]
		if req.Store.Timeout != nil {
			timeoutOpt = algebraic.Some(*req.Store.Timeout)
		}
		v, err := helper.NewHelperVault(helper.HelperSpec{
			Process:  req.Process,
			Command:  req.Store.Command,
			Args:     req.Store.Args,
			Timeout:  timeoutOpt,
			ReadOnly: !req.ForWrite && req.Store.ReadOnly,
		})
		if err != nil {
			return TargetVaultHandle{}, err
		}
		return TargetVaultHandle{Vault: v}, nil
	case "none":
		return TargetVaultHandle{Vault: vault.NewDisabledVault()}, nil
	default:
		return TargetVaultHandle{}, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostYAMLVaultStoreInvalid, i18n.BoundStr("name", req.StoreName), i18n.BoundStr("kind", req.Store.Kind))
	}
}

func openDefaultOfflineVault(req TargetVaultOpenRequest) (TargetVaultHandle, error) {
	dir, err := resolveDirUnderBase(req.Store.Path, DefaultVaultDirName, req.TargetDir, req.HomeDir)
	if err != nil {
		return TargetVaultHandle{}, err
	}
	unlockMode := offline.UnlockModePassphrase
	var keyFileSpec offline.KeyFileSpec
	if isKeyFileUnlock(req.Store.Unlock) {
		unlockMode = offline.UnlockModeKeyFile
		kfDir, kfDest, kfErr := SplitScopedFilePath(req.Store.KeyFile, req.TargetDir, req.HomeDir)
		if kfErr != nil {
			return TargetVaultHandle{}, kfErr
		}
		keyFileSpec = offline.KeyFileSpec{
			ScopedFS: req.ScopedFS,
			RootDir:  kfDir,
			FileName: kfDest,
		}
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:       req.ScopedFS,
		RootDir:        dir,
		Entropy:        req.Entropy,
		Clock:          req.Clock,
		StoreNames:     []string{req.StoreName},
		UnlockMode:     unlockMode,
		KeyFile:        keyFileSpec,
		ReadOnly:       !req.ForWrite && req.Store.ReadOnly,
		NonInteractive: req.Store.NonInteractive,
		UnlockIdleTTL:  optionalDurationStd(req.Store.UnlockIdleTTL),
		PromptTimeout:  optionalDurationStd(req.Store.PromptTimeout),
		UnlockTimeout:  optionalDurationStd(req.Store.UnlockTimeout),
	})
	if err != nil {
		return TargetVaultHandle{}, err
	}
	return TargetVaultHandle{
		Vault:   v,
		Control: v,
		Close: func() error {
			lockErr := v.Lock(context.Background())
			if errors.Is(lockErr, ports.ErrNotFound) || errors.Is(lockErr, ports.ErrVaultLocked) {
				return nil
			}
			return lockErr
		},
	}, nil
}

func (s *applyState) closeAllVaults() error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(s.openedVaults)) {
		h := s.openedVaults[name]
		if err := closeSingleVaultHandle(h); err != nil {
			errs = append(errs, err)
		}
	}
	clear(s.openedVaults)
	return errors.Join(errs...)
}

func closeSingleVaultHandle(h TargetVaultHandle) error {
	var errs []error
	if h.Close != nil {
		if err := h.Close(); err != nil {
			errs = append(errs, err)
		}
		return errors.Join(errs...)
	}
	if h.Control != nil {
		if err := h.Control.Lock(context.Background()); err != nil && !errors.Is(err, ports.ErrNotFound) && !errors.Is(err, ports.ErrVaultLocked) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func notifyProgress(fn func(phase string, detail string), phase, detail string) {
	if fn != nil {
		fn(phase, detail)
	}
}

func isOfflineStoreKind(kind string) bool {
	return strings.EqualFold(strings.TrimSpace(kind), "offline_aead")
}

func isKeyFileUnlock(unlock string) bool {
	return strings.EqualFold(strings.TrimSpace(unlock), "key_file")
}

func optionalDurationStd(d *algebraic.Duration) time.Duration {
	if d == nil {
		return 0
	}
	return d.Std()
}

func phase1StoreErr(storeName, itemName string, cause error) error {
	return i18n.WrapS(ErrPhase1Failed, cause, i18n.KeyMigrateApplyPhase1Failed, i18n.BoundStr("store", storeName), i18n.BoundStr("item", itemName))
}

func phase1KeyFileErr(storeName, keyPath string, cause error) error {
	return phase1StoreErr(storeName, DefaultVaultKeyFileName, i18n.Wrap(cause, i18n.KeyMigrateApplyKeyFileGenFailed, i18n.BoundStr("path", keyPath)))
}
