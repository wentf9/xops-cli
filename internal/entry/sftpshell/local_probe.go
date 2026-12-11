package sftpshell

import (
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type localTargetRef struct {
	dir        pathalg.LocalDir
	sandboxSub []string
}

func (s *Shell) makeLocalRef(dir pathalg.LocalDir, sandboxSub []string) localTargetRef {
	if s.scopedLocalOnly {
		return localTargetRef{dir: dir, sandboxSub: slices.Clone(sandboxSub)}
	}
	return localTargetRef{dir: dir}
}

func (s *Shell) resolveLocalRefFromSnapshot(snap shellDirSnapshot, raw string) (localTargetRef, error) {
	if raw == "" {
		return s.makeLocalRef(snap.localDir, snap.sandboxSub), nil
	}
	dir, sub, err := s.resolveLocalDirFromSnapshot(snap, raw)
	if err != nil {
		return localTargetRef{}, err
	}
	return s.makeLocalRef(dir, sub), nil
}

func (s *Shell) requireScopedLocalFS() (ScopedLocalFS, error) {
	if s.localFS == nil {
		return nil, i18n.EF(engine.ErrUnsupported, i18n.KeySFTPLocalFSUnavailable)
	}
	scoped, ok := s.localFS.(ScopedLocalFS)
	if !ok {
		return nil, i18n.EF(engine.ErrUnsupported, i18n.KeySFTPScopedLocalFSRequired)
	}
	return scoped, nil
}

func sandboxRelOption(segs []string) (algebraic.Option[pathalg.LocalRootedDest], error) {
	if len(segs) == 0 {
		return algebraic.None[pathalg.LocalRootedDest](), nil
	}
	dest, err := pathalg.LocalRootedDestFromComponentsFor(engine.HostLocalPathFlavor(), segs...)
	if err != nil {
		return algebraic.None[pathalg.LocalRootedDest](), err
	}
	return algebraic.Some(dest), nil
}

func (s *Shell) localReadDir(ctx context.Context, ref localTargetRef) ([]LocalDirEntry, error) {
	if s.localFS == nil {
		return nil, i18n.EF(engine.ErrUnsupported, i18n.KeySFTPLocalFSUnavailable)
	}
	if s.scopedLocalOnly {
		scoped, err := s.requireScopedLocalFS()
		if err != nil {
			return nil, err
		}
		rel, err := sandboxRelOption(ref.sandboxSub)
		if err != nil {
			return nil, err
		}
		return scoped.ReadDirInRoot(ctx, s.sandboxRoot, rel)
	}
	return s.localFS.ReadDir(ctx, ref.dir)
}

func (s *Shell) statInSandboxRoot(ctx context.Context, ref localTargetRef) (LocalDirEntry, bool, error) {
	scoped, err := s.requireScopedLocalFS()
	if err != nil {
		return LocalDirEntry{}, false, err
	}
	rel, err := sandboxRelOption(ref.sandboxSub)
	if err != nil {
		return LocalDirEntry{}, false, err
	}
	return scoped.StatInRoot(ctx, s.sandboxRoot, rel)
}

func (s *Shell) localStat(ctx context.Context, ref localTargetRef) (LocalDirEntry, bool, error) {
	if s.localFS == nil {
		return LocalDirEntry{}, false, i18n.EF(engine.ErrUnsupported, i18n.KeySFTPLocalFSUnavailable)
	}
	if s.scopedLocalOnly {
		return s.statInSandboxRoot(ctx, ref)
	}
	return s.localFS.Stat(ctx, ref.dir)
}

func (s *Shell) localLstat(ctx context.Context, ref localTargetRef) (LocalDirEntry, bool, error) {
	if s.localFS == nil {
		return LocalDirEntry{}, false, i18n.EF(engine.ErrUnsupported, i18n.KeySFTPLocalFSUnavailable)
	}
	if s.scopedLocalOnly {
		return s.statInSandboxRoot(ctx, ref)
	}
	return s.localFS.Lstat(ctx, ref.dir)
}

func (s *Shell) probeLocalEntry(ctx context.Context, raw string) (LocalDirEntry, bool, error) {
	if s.localFS == nil {
		return LocalDirEntry{}, false, nil
	}
	ref, err := s.resolveLocalRefFromSnapshot(s.dirSnapshot(), raw)
	if err != nil {
		return LocalDirEntry{}, false, err
	}
	return s.localStat(ctx, ref)
}

func (s *Shell) probeLocalEntryLstat(ctx context.Context, raw string) (LocalDirEntry, bool, error) {
	if s.localFS == nil {
		return LocalDirEntry{}, false, nil
	}
	ref, err := s.resolveLocalRefFromSnapshot(s.dirSnapshot(), raw)
	if err != nil {
		return LocalDirEntry{}, false, err
	}
	return s.localLstat(ctx, ref)
}

func (s *Shell) probeLocalPathDir(ctx context.Context, raw string) (bool, error) {
	entry, exists, err := s.probeLocalEntry(ctx, raw)
	if err != nil || !exists {
		return false, err
	}
	return entry.IsDir, nil
}
