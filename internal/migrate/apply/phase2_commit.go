package apply

import (
	"context"
	"errors"
	"io"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// runPhase2 执行阶段 2：在阶段 1 全部凭据迁移与常量时间回读核验通过后，
// 以 0o600 原子写出 config.yaml，并在 CopyKnownHosts==true 时只读拷贝旧目录常规文件 known_hosts。
func (s *applyState) runPhase2(ctx context.Context, encodedConfigYAML []byte) error {
	if err := ctx.Err(); err != nil {
		return i18n.WrapS(ErrPhase2Failed, err, i18n.KeyMigrateApplyPhase2Failed, i18n.BoundStr("path", s.env.req.TargetDir.String()))
	}
	if err := s.commitConfigYAML(encodedConfigYAML); err != nil {
		return err
	}
	if s.env.req.CopyKnownHosts {
		return s.copyLegacyKnownHosts()
	}
	return nil
}

func (s *applyState) commitConfigYAML(encoded []byte) error {
	cfgDest, err := pathalg.ParseLocalRootedDest(TargetConfigFileName)
	if err != nil {
		return i18n.WrapS(ErrPhase2Failed, err, i18n.KeyMigrateApplyPhase2Failed, i18n.BoundStr("path", TargetConfigFileName))
	}
	cfgPath := joinLocalDirDestString(s.env.req.TargetDir, cfgDest)
	if err := s.env.req.ScopedFS.EnsureRoot(s.env.req.TargetDir, 0o700); err != nil {
		return i18n.WrapS(ErrPhase2Failed, err, i18n.KeyMigrateApplyPhase2Failed, i18n.BoundStr("path", cfgPath))
	}
	writeErr := s.env.req.ScopedFS.WithRoot(s.env.req.TargetDir, func(root ports.RootHandle) error {
		if !s.env.req.Overwrite {
			if _, sErr := root.Lstat(cfgDest); sErr == nil {
				return i18n.EF(ErrTargetExists, i18n.KeyMigrateApplyTargetExists, i18n.BoundStr("path", cfgPath))
			} else if !errors.Is(sErr, ports.ErrNotFound) {
				return sErr
			}
		}
		return writeAtomicFileBytes(root, cfgDest, 0o600, encoded)
	})
	if writeErr != nil {
		if errors.Is(writeErr, ErrTargetExists) {
			return writeErr
		}
		return i18n.WrapS(ErrPhase2Failed, writeErr, i18n.KeyMigrateApplyPhase2Failed, i18n.BoundStr("path", cfgPath))
	}
	s.result.ConfigPath = cfgPath
	return nil
}

// copyLegacyKnownHosts 在旧目录存在常规文件 known_hosts（Lstat 严格拒绝符号链接与非常规文件）时，
// 只读读出并以 0o600 原子写入目标目录；若旧目录与目标目录相同则原地保留不修改，仅校非软链。
func (s *applyState) copyLegacyKnownHosts() error {
	khDest, err := pathalg.ParseLocalRootedDest(KnownHostsFileName)
	if err != nil {
		return phase2KnownHostsErr(KnownHostsFileName, err)
	}
	destPath := joinLocalDirDestString(s.env.req.TargetDir, khDest)
	raw, exists, err := readRegularKnownHosts(s.env.req.ScopedFS, s.env.req.SourceDir, khDest)
	if err != nil {
		return phase2KnownHostsErr(destPath, err)
	}
	if !exists {
		return nil
	}
	sameDir, err := samePhysicalPath(s.env.req.SourceDir.String(), s.env.req.TargetDir.String())
	if err != nil {
		return phase2KnownHostsErr(destPath, err)
	}
	if sameDir {
		return nil
	}
	copied, writeErr := writeKnownHostsToTarget(s.env.req.ScopedFS, s.env.req.TargetDir, khDest, raw, s.env.req.Overwrite)
	if writeErr != nil {
		return phase2KnownHostsErr(destPath, writeErr)
	}
	s.result.KnownHostsCopied = copied
	return nil
}

func writeKnownHostsToTarget(
	scopedFS ports.ScopedRootFS,
	targetDir pathalg.LocalDir,
	khDest pathalg.LocalRootedDest,
	raw []byte,
	overwrite bool,
) (bool, error) {
	copied := false
	err := scopedFS.WithRoot(targetDir, func(root ports.RootHandle) error {
		shouldWrite, sErr := canWriteKnownHostsDest(root, khDest, overwrite)
		if sErr != nil || !shouldWrite {
			return sErr
		}
		if err := writeAtomicFileBytes(root, khDest, 0o600, raw); err != nil {
			return err
		}
		copied = true
		return nil
	})
	return copied, err
}

func canWriteKnownHostsDest(root ports.RootHandle, khDest pathalg.LocalRootedDest, overwrite bool) (bool, error) {
	info, err := root.Lstat(khDest)
	if errors.Is(err, ports.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if info.IsSymlink() {
		return false, ports.ErrSymlinkRejected
	}
	return overwrite, nil
}

func readRegularKnownHosts(scopedFS ports.ScopedRootFS, sourceDir pathalg.LocalDir, khDest pathalg.LocalRootedDest) ([]byte, bool, error) {
	limits, err := ports.NewReadLimits(MaxKnownHostsReadBytes)
	if err != nil {
		return nil, false, err
	}
	var raw []byte
	var exists bool
	readErr := scopedFS.WithRoot(sourceDir, func(root ports.RootHandle) error {
		info, sErr := root.Lstat(khDest)
		if errors.Is(sErr, ports.ErrNotFound) {
			return nil
		}
		if sErr != nil {
			return sErr
		}
		if info.IsSymlink() {
			return ports.ErrSymlinkRejected
		}
		if !info.IsRegular() {
			return ports.ErrNotRegularFile
		}
		data, rErr := root.ReadAllBounded(khDest, limits)
		if rErr != nil {
			return rErr
		}
		raw = data
		exists = true
		return nil
	})
	if errors.Is(readErr, ports.ErrNotFound) {
		return nil, false, nil
	}
	return raw, exists, readErr
}

func writeAtomicFileBytes(root ports.RootHandle, dest pathalg.LocalRootedDest, perm uint32, data []byte) error {
	return root.AtomicReplace(dest, permMode(perm), func(w io.Writer) error {
		n, err := w.Write(data)
		if err == nil && n != len(data) {
			return io.ErrShortWrite
		}
		return err
	})
}

func phase2KnownHostsErr(destPath string, cause error) error {
	return i18n.WrapS(ErrPhase2Failed, i18n.Wrap(cause, i18n.KeyMigrateApplyKnownHostsFailed, i18n.BoundStr("path", destPath)), i18n.KeyMigrateApplyPhase2Failed, i18n.BoundStr("path", destPath))
}
