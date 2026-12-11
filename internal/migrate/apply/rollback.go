package apply

import (
	"errors"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type createdKeyFile struct {
	dir  pathalg.LocalDir
	dest pathalg.LocalRootedDest
}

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
		if err := removeScopedRegularFile(s.env.req.ScopedFS, kf.dir, kf.dest.String()); err != nil {
			errs = append(errs, err)
			keyCleared = false
		}
	}
	if keyCleared && len(s.createdKeyFiles) > 0 {
		s.result.VaultKeyPath = ""
		s.result.VaultKeyPaths = nil
	}
	for _, vDir := range s.createdVaultDirs {
		if err := removeVaultDirSafely(s.env.req.ScopedFS, vDir); err != nil {
			errs = append(errs, err)
		}
	}
	for _, st := range s.stashedKeyFiles {
		if err := restoreStashedEntry(s.env.req.ScopedFS, st); err != nil {
			errs = append(errs, err)
		}
	}
	for _, st := range s.stashedVaultDirs {
		if err := restoreStashedEntry(s.env.req.ScopedFS, st); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *applyState) cleanupStashedBackups() {
	for _, st := range s.stashedKeyFiles {
		_ = cleanupStashedEntry(s.env.req.ScopedFS, st)
	}
	s.stashedKeyFiles = nil
	for _, st := range s.stashedVaultDirs {
		_ = cleanupStashedEntry(s.env.req.ScopedFS, st)
	}
	s.stashedVaultDirs = nil
}

func restoreOrRemoveTargetFile(scopedFS ports.ScopedRootFS, dir pathalg.LocalDir, rel string, hadPrev bool, prevRaw []byte) error {
	if !hadPrev {
		return removeScopedRegularFile(scopedFS, dir, rel)
	}
	dest, err := pathalg.ParseLocalRootedDest(rel)
	if err != nil {
		return err
	}
	return scopedFS.WithRoot(dir, func(root ports.RootHandle) error {
		return writeAtomicFileBytes(root, dest, 0o600, prevRaw)
	})
}
