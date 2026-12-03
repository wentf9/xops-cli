package apply

import (
	"errors"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/apply/internal/applypath"
)

type createdKeyFile struct {
	dir  pathalg.LocalDir
	dest pathalg.LocalRootedDest
}

// prevalidateApplyDocument 在阶段 1 任何目标写盘之前，先在内存中以与 xops 主程序同源的解码与校验链路
// 预检即将落盘的 config.yaml（全图拓扑、ProxyJump DAG、别名唯一性、52 项选项、Guardrail Glob、
// ValidateSecretStores 与已有私钥文件权限/非软链），任一不合规则零写入立即 fail-closed 返回 ErrDryLoadFailed。
func prevalidateApplyDocument(env resolvedApplyEnv, encodedYAML []byte) error {
	doc, graph, err := store.DecodeConfigDocumentYAML(encodedYAML)
	if err != nil {
		return dryLoadWrap(err)
	}
	if err := validateDecodedDocumentSections(doc); err != nil {
		return dryLoadWrap(err)
	}
	refs, pendingMCP, err := collectDocumentSecretRefs(doc, graph)
	if err != nil {
		return dryLoadWrap(err)
	}
	if len(refs) > 0 {
		if err := graph.ValidateSecretStores(collectDeclaredVaultStores(doc), pendingMCP...); err != nil {
			return dryLoadWrap(err)
		}
	}
	return verifyPrivateKeyPathsWithEnv(env, doc, nil)
}

// rollbackOnFailure 在 Apply 任一阶段或句柄关闭失败后执行原子化最小安全回滚并返回结构化回滚故障：
//   - 无条件复位 DryLoadPassed=false；
//   - 恢复覆盖前 config.yaml / known_hosts 或删除本次新建副本；
//   - 删除本次新建的目标 vault.key 与目标 offline_aead 目录，随后将 Overwrite=true 期间暂存的既有 vault.key 与 vault/
//     原子 Rename 恢复原位；任一回滚步骤出错时以 KeyMigrateApplyRollbackFailed 显式提示残留路径。
func (s *applyState) rollbackOnFailure() error {
	s.result.DryLoadPassed = false
	var errs []error
	if err := s.rollbackTargetTextFiles(); err != nil {
		errs = append(errs, err)
	}
	if err := s.rollbackOfflineVaultArtifacts(); err != nil {
		errs = append(errs, err)
	}
	joined := errors.Join(errs...)
	if joined == nil {
		return nil
	}
	return i18n.Wrap(joined, i18n.KeyMigrateApplyRollbackFailed, i18n.BoundStr("path", s.env.req.TargetDir.String()))
}

func (s *applyState) rollbackTargetTextFiles() error {
	var errs []error
	if s.wroteConfig {
		if err := restoreOrRemoveTargetFile(s.env.req.ScopedFS, s.env.req.TargetDir, TargetConfigFileName, s.hadPrevConfig, s.prevConfigRaw); err != nil {
			errs = append(errs, err)
		} else {
			s.wroteConfig = false
			if !s.hadPrevConfig {
				s.result.ConfigPath = ""
			}
		}
	}
	if s.wroteKnownHosts {
		if err := restoreOrRemoveTargetFile(s.env.req.ScopedFS, s.env.req.TargetDir, KnownHostsFileName, s.hadPrevKnownHosts, s.prevKnownHostsRaw); err != nil {
			errs = append(errs, err)
		} else {
			s.wroteKnownHosts = false
			s.result.KnownHostsCopied = false
		}
	}
	return errors.Join(errs...)
}

func (s *applyState) rollbackOfflineVaultArtifacts() error {
	var errs []error
	keyCleared := true
	for _, kf := range s.createdKeyFiles {
		if err := applypath.RemoveScopedRegularFile(s.env.req.ScopedFS, kf.dir, kf.dest.String()); err != nil {
			errs = append(errs, err)
			keyCleared = false
		}
	}
	if keyCleared && len(s.createdKeyFiles) > 0 {
		s.result.VaultKeyPath = ""
		s.result.VaultKeyPaths = nil
	}
	for _, vDir := range s.createdVaultDirs {
		if err := applypath.RemoveVaultDirSafely(s.env.req.ScopedFS, vDir); err != nil {
			errs = append(errs, err)
		}
	}
	for _, st := range s.stashedKeyFiles {
		if err := applypath.RestoreStashedEntry(s.env.req.ScopedFS, st); err != nil {
			errs = append(errs, err)
		}
	}
	for _, st := range s.stashedVaultDirs {
		if err := applypath.RestoreStashedEntry(s.env.req.ScopedFS, st); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// cleanupStashedBackups 仅在阶段 1-3 与全部 Vault 句柄关闭均成功后调用，清理 Overwrite=true 暂存的旧文件/旧离线库备份。
func (s *applyState) cleanupStashedBackups() {
	for _, st := range s.stashedKeyFiles {
		_ = applypath.CleanupStashedEntry(s.env.req.ScopedFS, st)
	}
	s.stashedKeyFiles = nil
	for _, st := range s.stashedVaultDirs {
		_ = applypath.CleanupStashedEntry(s.env.req.ScopedFS, st)
	}
	s.stashedVaultDirs = nil
}

func restoreOrRemoveTargetFile(scopedFS ports.ScopedRootFS, dir pathalg.LocalDir, rel string, hadPrev bool, prevRaw []byte) error {
	if !hadPrev {
		return applypath.RemoveScopedRegularFile(scopedFS, dir, rel)
	}
	dest, err := pathalg.ParseLocalRootedDest(rel)
	if err != nil {
		return err
	}
	return scopedFS.WithRoot(dir, func(root ports.RootHandle) error {
		return writeAtomicFileBytes(root, dest, 0o600, prevRaw)
	})
}
