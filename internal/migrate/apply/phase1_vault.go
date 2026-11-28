package apply

import (
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type keyFileVaultInitializer interface {
	InitWithKeyFile(ctx context.Context) error
}

// runPhase1 执行阶段 1：先初始化目标 v2 offline_aead 仓并按需生成全新 32B vault.key，
// 再逐条迁移并常量时间回读校验全部计划凭据；任一失败立即中止，绝不进入阶段 2。
func (s *applyState) runPhase1(ctx context.Context) error {
	if err := s.prepareTargetOfflineVaults(ctx); err != nil {
		return err
	}
	return s.migrateAllSecrets(ctx)
}

func (s *applyState) prepareTargetOfflineVaults(ctx context.Context) error {
	vaultCfg := s.env.req.Plan.Document.Vault
	if vaultCfg == nil || len(vaultCfg.Stores) == 0 {
		return nil
	}
	neededStores := s.collectTargetSecretStores()
	for _, storeName := range slices.Sorted(maps.Keys(vaultCfg.Stores)) {
		dto := vaultCfg.Stores[storeName]
		if !isOfflineStoreKind(dto.Kind) {
			continue
		}
		if err := s.prepareSingleOfflineVault(ctx, storeName, dto, neededStores[storeName]); err != nil {
			return err
		}
	}
	return nil
}

func (s *applyState) collectTargetSecretStores() map[string]bool {
	out := make(map[string]bool)
	for _, task := range s.env.req.Plan.SecretMigrations {
		if task.TargetStore != "" {
			out[task.TargetStore] = true
		}
	}
	return out
}

func (s *applyState) prepareSingleOfflineVault(
	ctx context.Context,
	storeName string,
	dto yamlcodec.VaultStoreDTO,
	hasSecretTasks bool,
) error {
	if err := ctx.Err(); err != nil {
		return phase1StoreErr(storeName, DefaultVaultDirName, err)
	}
	if s.env.req.Overwrite {
		vaultDir, err := resolveDirUnderBase(dto.Path, DefaultVaultDirName, s.env.req.TargetDir, s.env.homeDir)
		if err != nil {
			return phase1StoreErr(storeName, DefaultVaultDirName, err)
		}
		if err := clearStaleTargetOfflineVault(s.env.req.ScopedFS, vaultDir); err != nil {
			return phase1StoreErr(storeName, DefaultVaultDirName, err)
		}
	}
	if isKeyFileUnlock(dto.Unlock) {
		return s.initOfflineKeyFileVault(ctx, storeName, dto)
	}
	return s.initOfflinePassphraseVault(ctx, storeName, dto, hasSecretTasks)
}

func (s *applyState) initOfflineKeyFileVault(ctx context.Context, storeName string, dto yamlcodec.VaultStoreDTO) error {
	keyPath, err := s.generateVaultKeyFile(storeName, dto.KeyFile)
	if err != nil {
		return err
	}
	if s.result.VaultKeyPath == "" {
		s.result.VaultKeyPath = keyPath
	}
	s.result.VaultKeyPaths = append(s.result.VaultKeyPaths, keyPath)

	handle, err := s.openTargetStore(ctx, storeName, dto, true)
	if err != nil {
		return phase1StoreErr(storeName, DefaultVaultDirName, err)
	}
	if handle.Control == nil {
		return nil
	}
	if kfInit, ok := handle.Control.(keyFileVaultInitializer); ok {
		if err := kfInit.InitWithKeyFile(ctx); err != nil {
			return phase1StoreErr(storeName, DefaultVaultDirName, err)
		}
		return nil
	}
	if err := handle.Control.Init(ctx, nil); err != nil {
		return phase1StoreErr(storeName, DefaultVaultDirName, err)
	}
	return nil
}

func (s *applyState) initOfflinePassphraseVault(
	ctx context.Context,
	storeName string,
	dto yamlcodec.VaultStoreDTO,
	hasSecretTasks bool,
) error {
	if s.env.req.TargetPassphraseProvider == nil {
		if !hasSecretTasks {
			return nil
		}
		return phase1StoreErr(storeName, DefaultVaultDirName, i18n.EF(ports.ErrVaultLocked, i18n.KeyMigrateVaultPassphraseRequired, i18n.BoundStr("store", storeName)))
	}
	handle, err := s.openTargetStore(ctx, storeName, dto, true)
	if err != nil {
		return phase1StoreErr(storeName, DefaultVaultDirName, err)
	}
	if handle.Control == nil {
		return nil
	}
	initErr := s.env.req.TargetPassphraseProvider(ctx, storeName, func(pass *secret.SecretBox) error {
		return handle.Control.Init(ctx, pass)
	})
	if initErr != nil {
		return phase1StoreErr(storeName, DefaultVaultDirName, initErr)
	}
	return nil
}

// generateVaultKeyFile 从密码学熵源读取精确 32B 随机密钥材料，确保父目录 0o700 权限，
// 以 0o600 原子写入目标 vault.key 并在写入后无条件 clear() 局部缓冲。
func (s *applyState) generateVaultKeyFile(storeName, rawKeyPath string) (string, error) {
	kfDir, kfDest, err := SplitScopedFilePath(rawKeyPath, s.env.req.TargetDir, s.env.homeDir)
	if err != nil {
		return "", phase1KeyFileErr(storeName, rawKeyPath, err)
	}
	fullPath := joinLocalDirDestString(kfDir, kfDest)
	if err := s.env.req.ScopedFS.EnsureRoot(kfDir, 0o700); err != nil {
		return "", phase1KeyFileErr(storeName, fullPath, err)
	}
	rawKey := make([]byte, VaultKeyBytes)
	defer clear(rawKey)
	if _, err := io.ReadFull(s.env.entropy, rawKey); err != nil {
		return "", phase1KeyFileErr(storeName, fullPath, err)
	}
	writeErr := s.env.req.ScopedFS.WithRoot(kfDir, func(root ports.RootHandle) error {
		writeFn := func(w io.Writer) error {
			n, wErr := w.Write(rawKey)
			if wErr == nil && n != len(rawKey) {
				return io.ErrShortWrite
			}
			return wErr
		}
		if s.env.req.Overwrite {
			return root.AtomicReplace(kfDest, 0o600, writeFn)
		}
		return root.CreateExclusive(kfDest, 0o600, writeFn)
	})
	clear(rawKey)
	if writeErr != nil {
		return "", phase1KeyFileErr(storeName, fullPath, writeErr)
	}
	return fullPath, nil
}

// clearStaleTargetOfflineVault 仅在 Overwrite==true 且确认目录不含旧版 CURRENT 文件的前提下，
// 清理既有 v2 vault.meta.json 与 items/ 下的密文文件（不删除可复用旁路 .lock 文件以守 Windows/Unix 锁语义）。
func clearStaleTargetOfflineVault(scopedFS ports.ScopedRootFS, vaultDir pathalg.LocalDir) error {
	err := scopedFS.WithRoot(vaultDir, func(root ports.RootHandle) error {
		curDest, err := pathalg.ParseLocalRootedDest("CURRENT")
		if err != nil {
			return err
		}
		if _, sErr := root.Lstat(curDest); sErr == nil {
			return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "vault_dir"))
		} else if !errors.Is(sErr, ports.ErrNotFound) {
			return sErr
		}
		if err := removeRegularIfExists(root, "vault.meta.json"); err != nil {
			return err
		}
		return clearVaultItemsDir(root)
	})
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	return err
}

func removeRegularIfExists(root ports.RootHandle, rel string) error {
	dest, err := pathalg.ParseLocalRootedDest(rel)
	if err != nil {
		return err
	}
	info, err := root.Lstat(dest)
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.IsSymlink() {
		return ports.ErrSymlinkRejected
	}
	if !info.IsRegular() {
		return ports.ErrNotRegularFile
	}
	return root.Remove(dest)
}

func clearVaultItemsDir(root ports.RootHandle) error {
	itemsDir, err := pathalg.ParseLocalRootedDest("items")
	if err != nil {
		return err
	}
	exists, err := verifyRegularDir(root, itemsDir)
	if err != nil || !exists {
		return err
	}
	entries, err := root.ReadDir(algebraic.Some(itemsDir))
	if err != nil {
		return err
	}
	for _, ent := range entries {
		if err := removeStaleVaultItemEntry(root, itemsDir, ent); err != nil {
			return err
		}
	}
	return nil
}

func verifyRegularDir(root ports.RootHandle, dir pathalg.LocalRootedDest) (bool, error) {
	info, err := root.Lstat(dir)
	if errors.Is(err, ports.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.IsSymlink() {
		return false, ports.ErrSymlinkRejected
	}
	if !info.IsDir() {
		return false, ports.ErrNotRegularFile
	}
	return true, nil
}

func removeStaleVaultItemEntry(root ports.RootHandle, itemsDir pathalg.LocalRootedDest, ent ports.LocalDirEntry) error {
	if ent.IsSymlink() {
		return ports.ErrSymlinkRejected
	}
	if !ent.IsRegular() || strings.HasSuffix(ent.Name(), ".lock") {
		return nil
	}
	child, err := itemsDir.JoinComponent(ent.Name())
	if err != nil {
		return err
	}
	if rmErr := root.Remove(child); rmErr != nil && !errors.Is(rmErr, ports.ErrNotFound) {
		return rmErr
	}
	return nil
}

func (s *applyState) openTargetStore(ctx context.Context, storeName string, dto yamlcodec.VaultStoreDTO, forWrite bool) (TargetVaultHandle, error) {
	if h, ok := s.openedVaults[storeName]; ok {
		return h, nil
	}
	h, err := s.env.opener(ctx, TargetVaultOpenRequest{
		StoreName: storeName,
		Store:     dto,
		TargetDir: s.env.req.TargetDir,
		HomeDir:   s.env.homeDir,
		ScopedFS:  s.env.req.ScopedFS,
		Entropy:   s.env.entropy,
		Clock:     s.env.clock,
		Env:       s.env.req.Env,
		Process:   s.env.req.Process,
		ForWrite:  forWrite,
	})
	if err != nil {
		return TargetVaultHandle{}, err
	}
	if h.Vault == nil {
		return TargetVaultHandle{}, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "TargetVaultHandle.Vault"))
	}
	s.openedVaults[storeName] = h
	return h, nil
}

func (s *applyState) ensureTargetVaultForWrite(ctx context.Context, targetStore string) (ports.SecretVault, error) {
	if h, ok := s.openedVaults[targetStore]; ok {
		return h.Vault, nil
	}
	vaultCfg := s.env.req.Plan.Document.Vault
	if vaultCfg == nil {
		return nil, i18n.EF(ports.ErrSecretNotFound, i18n.KeyHostVaultStoreNotRegistered, i18n.BoundStr("name", targetStore))
	}
	dto, ok := vaultCfg.Stores[targetStore]
	if !ok {
		return nil, i18n.EF(ports.ErrSecretNotFound, i18n.KeyHostVaultStoreNotRegistered, i18n.BoundStr("name", targetStore))
	}
	h, err := s.openTargetStore(ctx, targetStore, dto, true)
	if err != nil {
		return nil, err
	}
	return h.Vault, nil
}
