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
// 先在 CopyKnownHosts==true 时只读校验旧目录常规文件 known_hosts（拒软链，避免先写出 config.yaml 后失败），
// 并在 Overwrite==true 时快照覆盖前 config.yaml 以支持阶段 3 失败回滚，再以 0o600 原子写出 config.yaml 与 known_hosts。
func (s *applyState) runPhase2(ctx context.Context, encodedConfigYAML []byte) error {
	if err := ctx.Err(); err != nil {
		return i18n.WrapS(ErrPhase2Failed, err, i18n.KeyMigrateApplyPhase2Failed, i18n.BoundStr("path", s.env.req.TargetDir.String()))
	}
	var pendingKH *stagedKnownHosts
	if s.env.req.CopyKnownHosts {
		var err error
		pendingKH, err = s.prepareLegacyKnownHosts()
		if err != nil {
			return err
		}
	}
	if err := s.commitConfigYAML(encodedConfigYAML); err != nil {
		return err
	}
	if pendingKH != nil {
		return s.writeStagedKnownHosts(pendingKH)
	}
	return nil
}

type stagedKnownHosts struct {
	dest     pathalg.LocalRootedDest
	destPath string
	raw      []byte
	hadPrev  bool
	prevRaw  []byte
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
		if err := s.prepareTargetConfigBeforeWrite(root, cfgDest, cfgPath); err != nil {
			return err
		}
		return writeAtomicFileBytes(root, cfgDest, 0o600, encoded)
	})
	if writeErr != nil {
		if errors.Is(writeErr, ErrTargetExists) {
			return writeErr
		}
		return i18n.WrapS(ErrPhase2Failed, writeErr, i18n.KeyMigrateApplyPhase2Failed, i18n.BoundStr("path", cfgPath))
	}
	s.wroteConfig = true
	s.result.ConfigPath = cfgPath
	return nil
}

func (s *applyState) prepareTargetConfigBeforeWrite(root ports.RootHandle, cfgDest pathalg.LocalRootedDest, cfgPath string) error {
	info, sErr := root.Lstat(cfgDest)
	if errors.Is(sErr, ports.ErrNotFound) {
		return nil
	}
	if sErr != nil {
		return sErr
	}
	if !s.env.req.Overwrite {
		return i18n.EF(ErrTargetExists, i18n.KeyMigrateApplyTargetExists, i18n.BoundStr("path", cfgPath))
	}
	if info.IsSymlink() {
		return ports.ErrSymlinkRejected
	}
	if !info.IsRegular() {
		return ports.ErrNotRegularFile
	}
	limits, err := ports.NewReadLimits(MaxConfigReadBytes)
	if err != nil {
		return err
	}
	prevRaw, err := root.ReadAllBounded(cfgDest, limits)
	if err != nil {
		return err
	}
	s.hadPrevConfig = true
	s.prevConfigRaw = prevRaw
	return nil
}

// prepareLegacyKnownHosts 在写出 config.yaml 前只读读取并核验源目录常规文件 known_hosts（Lstat 拒软链），
// 并预先核验目标目录 known_hosts 非软链且在 Overwrite==true 时快照原文件内容以支持阶段 3 失败恢复；
// 同目录迁移原地保留不写入；仅在需要写入目标目录时返回待写内容。
func (s *applyState) prepareLegacyKnownHosts() (*stagedKnownHosts, error) {
	khDest, err := pathalg.ParseLocalRootedDest(KnownHostsFileName)
	if err != nil {
		return nil, phase2KnownHostsErr(KnownHostsFileName, err)
	}
	destPath := joinLocalDirDestString(s.env.req.TargetDir, khDest)
	raw, exists, err := readRegularKnownHosts(s.env.req.ScopedFS, s.env.req.SourceDir, khDest)
	if err != nil {
		return nil, phase2KnownHostsErr(destPath, err)
	}
	if !exists {
		return nil, nil
	}
	sameDir, err := samePhysicalPath(s.env.req.SourceDir.String(), s.env.req.TargetDir.String())
	if err != nil {
		return nil, phase2KnownHostsErr(destPath, err)
	}
	if sameDir {
		return nil, nil
	}
	shouldWrite, hadPrev, prevRaw, err := inspectTargetKnownHostsForWrite(s.env.req.ScopedFS, s.env.req.TargetDir, khDest, s.env.req.Overwrite)
	if err != nil {
		return nil, phase2KnownHostsErr(destPath, err)
	}
	if !shouldWrite {
		return nil, nil
	}
	return &stagedKnownHosts{dest: khDest, destPath: destPath, raw: raw, hadPrev: hadPrev, prevRaw: prevRaw}, nil
}

func inspectTargetKnownHostsForWrite(
	scopedFS ports.ScopedRootFS,
	targetDir pathalg.LocalDir,
	khDest pathalg.LocalRootedDest,
	overwrite bool,
) (shouldWrite, hadPrev bool, prevRaw []byte, err error) {
	limits, err := ports.NewReadLimits(MaxKnownHostsReadBytes)
	if err != nil {
		return false, false, nil, err
	}
	err = scopedFS.WithRoot(targetDir, func(root ports.RootHandle) error {
		info, lErr := root.Lstat(khDest)
		if errors.Is(lErr, ports.ErrNotFound) {
			shouldWrite = true
			return nil
		}
		if lErr != nil {
			return lErr
		}
		if info.IsSymlink() {
			return ports.ErrSymlinkRejected
		}
		if !overwrite {
			return nil
		}
		if !info.IsRegular() {
			return ports.ErrNotRegularFile
		}
		data, rErr := root.ReadAllBounded(khDest, limits)
		if rErr != nil {
			return rErr
		}
		shouldWrite, hadPrev, prevRaw = true, true, data
		return nil
	})
	if errors.Is(err, ports.ErrNotFound) {
		return true, false, nil, nil
	}
	return shouldWrite, hadPrev, prevRaw, err
}

func (s *applyState) writeStagedKnownHosts(staged *stagedKnownHosts) error {
	copied, writeErr := writeKnownHostsToTarget(s.env.req.ScopedFS, s.env.req.TargetDir, staged.dest, staged.raw, s.env.req.Overwrite)
	if writeErr != nil {
		return phase2KnownHostsErr(staged.destPath, writeErr)
	}
	if copied {
		s.result.KnownHostsCopied = true
		s.wroteKnownHosts = true
		s.hadPrevKnownHosts = staged.hadPrev
		s.prevKnownHostsRaw = staged.prevRaw
	}
	return nil
}

func writeKnownHostsToTarget(
	scopedFS ports.ScopedRootFS,
	targetDir pathalg.LocalDir,
	khDest pathalg.LocalRootedDest,
	raw []byte,
	overwrite bool,
) (copied bool, err error) {
	err = scopedFS.WithRoot(targetDir, func(root ports.RootHandle) error {
		shouldWrite, sErr := canWriteKnownHostsDest(root, khDest, overwrite)
		if sErr != nil || !shouldWrite {
			return sErr
		}
		if wErr := writeAtomicFileBytes(root, khDest, 0o600, raw); wErr != nil {
			return wErr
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
