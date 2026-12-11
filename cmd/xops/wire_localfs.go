package main

import (
	"context"
	"errors"
	"io/fs"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/host/pathwire"
)

type scopedLocalFSAdapter struct {
	fs    ports.ScopedRootFS
	valid bool
}

var (
	_ sftpshell.LocalFS       = (*scopedLocalFSAdapter)(nil)
	_ sftpshell.ScopedLocalFS = (*scopedLocalFSAdapter)(nil)
)

func newScopedLocalFSAdapter(fsPort ports.ScopedRootFS) *scopedLocalFSAdapter {
	if fsPort == nil {
		return &scopedLocalFSAdapter{}
	}
	return &scopedLocalFSAdapter{fs: fsPort, valid: true}
}

func (a *scopedLocalFSAdapter) validateCall(ctx context.Context, dir pathalg.LocalDir) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if a == nil || !a.valid || !dir.IsValid() {
		return ports.ErrInvalidArgument
	}
	return nil
}

func (a *scopedLocalFSAdapter) ReadDir(ctx context.Context, dir pathalg.LocalDir) ([]sftpshell.LocalDirEntry, error) {
	return a.ReadDirInRoot(ctx, dir, algebraic.None[pathalg.LocalRootedDest]())
}

func (a *scopedLocalFSAdapter) ReadDirInRoot(
	ctx context.Context,
	root pathalg.LocalDir,
	rel algebraic.Option[pathalg.LocalRootedDest],
) ([]sftpshell.LocalDirEntry, error) {
	if err := a.validateCall(ctx, root); err != nil {
		return nil, err
	}
	if d, ok := rel.Get(); ok && !d.IsValid() {
		return nil, ports.ErrInvalidArgument
	}
	var out []sftpshell.LocalDirEntry
	err := a.fs.WithRoot(root, func(h ports.RootHandle) error {
		entries, rErr := h.ReadDir(rel)
		if rErr != nil {
			return rErr
		}
		out = make([]sftpshell.LocalDirEntry, 0, len(entries))
		for _, e := range entries {
			out = append(out, sftpshell.LocalDirEntry{
				Name:    e.Name(),
				IsDir:   e.IsDir(),
				Size:    e.Size(),
				Mode:    e.Mode(),
				ModTime: e.ModTime(),
			})
		}
		return nil
	})
	return out, mapPortsErr(err)
}

func (a *scopedLocalFSAdapter) Stat(ctx context.Context, target pathalg.LocalDir) (sftpshell.LocalDirEntry, bool, error) {
	if err := a.validateCall(ctx, target); err != nil {
		return sftpshell.LocalDirEntry{}, false, err
	}
	parent, base, hasParent, splitErr := splitLocalDirParent(target, ports.LocalPathFlavorOf(a.fs))
	if splitErr != nil {
		return sftpshell.LocalDirEntry{}, false, splitErr
	}
	if hasParent {
		return a.statWithinParent(parent, base)
	}
	return a.statRootDir(target)
}

func (a *scopedLocalFSAdapter) Lstat(ctx context.Context, target pathalg.LocalDir) (sftpshell.LocalDirEntry, bool, error) {
	if err := a.validateCall(ctx, target); err != nil {
		return sftpshell.LocalDirEntry{}, false, err
	}
	parent, base, hasParent, splitErr := splitLocalDirParent(target, ports.LocalPathFlavorOf(a.fs))
	if splitErr != nil {
		return sftpshell.LocalDirEntry{}, false, splitErr
	}
	if hasParent {
		return a.lstatWithinParent(parent, base)
	}
	return a.statRootDir(target)
}

func (a *scopedLocalFSAdapter) StatInRoot(
	ctx context.Context,
	root pathalg.LocalDir,
	rel algebraic.Option[pathalg.LocalRootedDest],
) (sftpshell.LocalDirEntry, bool, error) {
	if err := a.validateCall(ctx, root); err != nil {
		return sftpshell.LocalDirEntry{}, false, err
	}
	dest, hasDest := rel.Get()
	if !hasDest {
		return a.statRootDir(root)
	}
	if !dest.IsValid() {
		return sftpshell.LocalDirEntry{}, false, ports.ErrInvalidArgument
	}
	return a.statDestAnchored(root, dest)
}

func (a *scopedLocalFSAdapter) statDestAnchored(root pathalg.LocalDir, dest pathalg.LocalRootedDest) (sftpshell.LocalDirEntry, bool, error) {
	var out sftpshell.LocalDirEntry
	exists := false
	err := a.fs.WithRoot(root, func(h ports.RootHandle) error {
		ok, aErr := checkAnchoredAncestors(h, dest, ports.LocalPathFlavorOf(a.fs))
		if aErr != nil || !ok {
			return aErr
		}
		info, lErr := h.Lstat(dest)
		if isMissingOrNotDir(lErr) {
			return nil
		}
		if lErr != nil {
			return lErr
		}
		out = fileInfoToLocalDirEntry(info)
		exists = true
		return nil
	})
	if isMissingOrNotDir(err) {
		return sftpshell.LocalDirEntry{}, false, nil
	}
	if err != nil {
		return sftpshell.LocalDirEntry{}, false, mapPortsErr(err)
	}
	return out, exists, nil
}

func checkAnchoredAncestors(h ports.RootHandle, dest pathalg.LocalRootedDest, flavor pathalg.LocalPathFlavor) (bool, error) {
	segs := dest.Segments()
	for i := range len(segs) - 1 {
		anc, pErr := pathalg.LocalRootedDestFromComponentsFor(flavor, segs[:i+1]...)
		if pErr != nil {
			return false, pErr
		}
		info, lErr := h.Lstat(anc)
		if isMissingOrNotDir(lErr) {
			return false, nil
		}
		if lErr != nil {
			return false, lErr
		}
		if info.IsSymlink() {
			return false, ports.ErrSymlinkRejected
		}
		if !info.IsDir() {
			return false, nil
		}
	}
	return true, nil
}

func (a *scopedLocalFSAdapter) statWithinParent(parent pathalg.LocalDir, base pathalg.LocalRootedDest) (sftpshell.LocalDirEntry, bool, error) {
	var out sftpshell.LocalDirEntry
	err := a.fs.WithRoot(parent, func(root ports.RootHandle) error {
		info, sErr := root.Stat(base)
		if sErr != nil {
			if lInfo, lErr := root.Lstat(base); lErr == nil && lInfo.IsSymlink() {
				info, sErr = lInfo, nil
			}
		}
		if sErr != nil {
			return sErr
		}
		out = fileInfoToLocalDirEntry(info)
		return nil
	})
	if isMissingOrNotDir(err) {
		return sftpshell.LocalDirEntry{}, false, nil
	}
	if err != nil {
		return sftpshell.LocalDirEntry{}, false, mapPortsErr(err)
	}
	return out, true, nil
}

func (a *scopedLocalFSAdapter) lstatWithinParent(parent pathalg.LocalDir, base pathalg.LocalRootedDest) (sftpshell.LocalDirEntry, bool, error) {
	var out sftpshell.LocalDirEntry
	err := a.fs.WithRoot(parent, func(root ports.RootHandle) error {
		info, lErr := root.Lstat(base)
		if lErr != nil {
			return lErr
		}
		out = fileInfoToLocalDirEntry(info)
		return nil
	})
	if isMissingOrNotDir(err) {
		return sftpshell.LocalDirEntry{}, false, nil
	}
	if err != nil {
		return sftpshell.LocalDirEntry{}, false, mapPortsErr(err)
	}
	return out, true, nil
}

func (a *scopedLocalFSAdapter) statRootDir(dir pathalg.LocalDir) (sftpshell.LocalDirEntry, bool, error) {
	err := a.fs.WithRoot(dir, func(ports.RootHandle) error { return nil })
	if err == nil {
		return sftpshell.LocalDirEntry{
			Name:  dir.String(),
			IsDir: true,
			Mode:  fs.ModeDir | 0o755,
		}, true, nil
	}
	if isMissingOrNotDir(err) {
		return sftpshell.LocalDirEntry{}, false, nil
	}
	return sftpshell.LocalDirEntry{}, false, mapPortsErr(err)
}

func mapPortsErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ports.ErrAlreadyExists) && !errors.Is(err, engine.ErrAlreadyExists) {
		return domi18n.WrapSentinel(engine.ErrAlreadyExists, err)
	}
	if errors.Is(err, ports.ErrSymlinkRejected) && !errors.Is(err, engine.ErrSymlinkRejected) {
		return domi18n.WrapSentinel(engine.ErrSymlinkRejected, err)
	}
	if errors.Is(err, ports.ErrNotFound) && !errors.Is(err, engine.ErrNotFound) {
		return domi18n.WrapSentinel(engine.ErrNotFound, err)
	}
	return err
}

func fileInfoToLocalDirEntry(info ports.LocalFileInfo) sftpshell.LocalDirEntry {
	return sftpshell.LocalDirEntry{
		Name:    info.Name(),
		IsDir:   info.IsDir(),
		Size:    info.Size(),
		Mode:    info.Mode(),
		ModTime: info.ModTime(),
	}
}

func isMissingOrNotDir(err error) bool {
	return errors.Is(err, ports.ErrNotFound) || errors.Is(err, ports.ErrNotRegularFile)
}

func (a *scopedLocalFSAdapter) IsDir(ctx context.Context, dir pathalg.LocalDir) (bool, error) {
	entry, exists, err := a.Stat(ctx, dir)
	if err != nil || !exists {
		return false, err
	}
	return entry.IsDir, nil
}

func splitLocalDirParent(dir pathalg.LocalDir, flavor pathalg.LocalPathFlavor) (pathalg.LocalDir, pathalg.LocalRootedDest, bool, error) {
	parent, base, hasParent, err := pathwire.SplitDirParent(dir)
	if err != nil || !hasParent {
		return parent, base, hasParent, err
	}
	validParent, pErr := pathalg.ParseLocalDirFor(parent.String(), flavor)
	if pErr != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), false, pErr
	}
	validBase, bErr := pathalg.ParseLocalRootedDestFor(base.String(), flavor)
	if bErr != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), false, bErr
	}
	return validParent, validBase, true, nil
}
