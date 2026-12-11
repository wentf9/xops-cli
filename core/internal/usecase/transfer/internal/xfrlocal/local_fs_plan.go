package xfrlocal

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

type plannedLocalCopyFile struct {
	src    pathalg.LocalRootedDest
	dst    pathalg.LocalRootedDest
	perm   fs.FileMode
	exists bool
}

type plannedLocalCopy struct {
	dirs   []pathalg.LocalRootedDest
	files  []plannedLocalCopyFile
	isTree bool
}

func executeLocalCopyPhased(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	interaction ports.InteractionPort,
	anchorDir pathalg.LocalDir,
	req LocalFsOpRequest,
	ovPol xfrcore.OverwritePolicy,
	flavor pathalg.LocalPathFlavor,
	res *LocalFsOpResult,
) error {
	var pl plannedLocalCopy
	if err := scopedFS.WithRoot(anchorDir, func(root ports.RootHandle) error {
		return planLocalCopyInRoot(root, req, flavor, &pl)
	}); err != nil {
		return err
	}
	skipped, err := filterLocalCopyOverwriteConflicts(ctx, anchorDir, &pl, ovPol, interaction, req.OverwritePrompt)
	if err != nil {
		return err
	}
	res.FilesSkipped = skipped
	if !pl.isTree && len(pl.files) == 0 {
		return nil
	}
	effNoClobber := xfrcore.EffectiveNoClobber(ovPol, req.NoClobber)
	return scopedFS.WithRoot(anchorDir, func(root ports.RootHandle) error {
		return commitLocalCopyInRoot(root, pl, flavor, effNoClobber, &res.ItemsCopied)
	})
}

func planLocalCopyInRoot(
	//xops:borrowed
	root ports.RootHandle,
	req LocalFsOpRequest,
	flavor pathalg.LocalPathFlavor,
	pl *plannedLocalCopy,
) error {
	dest, _ := req.Dest.Get()
	if err := rejectExistingLocalSymlink(root, req.Target, flavor); err != nil {
		return err
	}
	if err := rejectExistingLocalSymlink(root, dest, flavor); err != nil {
		return err
	}
	st, err := root.Lstat(req.Target)
	if err != nil {
		return err
	}
	if _, err := checkLocalSelfOrOverlap(req.Target, dest, st.IsDir(), flavor, false); err != nil {
		return err
	}
	return planLocalCopyByType(root, req, dest, st, flavor, pl)
}

func planLocalCopyByType(
	//xops:borrowed
	root ports.RootHandle,
	req LocalFsOpRequest,
	dest pathalg.LocalRootedDest,
	st ports.LocalFileInfo,
	flavor pathalg.LocalPathFlavor,
	pl *plannedLocalCopy,
) error {
	switch {
	case st.IsSymlink():
		return domi18n.WrapS(
			xfrcore.ErrSymlinkPolicyDenied,
			ports.ErrSymlinkRejected,
			domi18n.KeyUCTransferSymlinkPol,
			domi18n.Str("policy", pathalg.SymlinkReject.String()),
			domi18n.BoundStr("path", req.Target.String()),
		)
	case st.IsDir():
		if !req.Recursive {
			return domi18n.EF(
				ports.ErrRemoteIsDir,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", req.Target.String()),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonRecursiveReq)),
			)
		}
		pl.isTree = true
		return walkLocalCopyTree(root, req.Target, dest, flavor, 0, pl)
	case st.IsRegular():
		exists, pErr := probeLocalCopyFileTarget(root, dest, flavor)
		if pErr != nil {
			return pErr
		}
		pl.files = []plannedLocalCopyFile{{src: req.Target, dst: dest, perm: st.Perm(), exists: exists}}
		return nil
	default:
		return domi18n.EF(
			ports.ErrNotRegularFile,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", req.Target.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNotRegular)),
		)
	}
}

func walkLocalCopyTree(
	//xops:borrowed
	root ports.RootHandle,
	src, dst pathalg.LocalRootedDest,
	flavor pathalg.LocalPathFlavor,
	depth int,
	pl *plannedLocalCopy,
) error {
	if depth > maxLocalFsOpDepth {
		return domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldMaxExceeded, domi18n.Str("field", "recursive_depth"), domi18n.Int("value", depth), domi18n.Int("max", maxLocalFsOpDepth))
	}
	if _, err := checkLocalSelfOrOverlap(src, dst, true, flavor, false); err != nil {
		return err
	}
	if err := probeLocalCopyDirTarget(root, dst, flavor); err != nil {
		return err
	}
	pl.dirs = append(pl.dirs, dst)
	sorted, err := readSortedLocalDir(root, src)
	if err != nil {
		return err
	}
	for _, ent := range sorted {
		if err := walkLocalCopyChild(root, src, dst, ent.Name(), flavor, depth, pl); err != nil {
			return err
		}
	}
	return nil
}

func walkLocalCopyChild(
	//xops:borrowed
	root ports.RootHandle,
	src, dst pathalg.LocalRootedDest,
	name string,
	flavor pathalg.LocalPathFlavor,
	depth int,
	pl *plannedLocalCopy,
) error {
	eff := xfrcore.EffectiveLocalFlavor(flavor)
	childSrc, e1 := src.JoinComponentFor(name, eff)
	childDst, e2 := dst.JoinComponentFor(name, eff)
	if err := cmp.Or(e1, e2); err != nil {
		return err
	}
	st, sErr := root.Lstat(childSrc)
	if sErr != nil {
		return sErr
	}
	switch {
	case st.IsSymlink():
		return domi18n.WrapS(
			xfrcore.ErrSymlinkPolicyDenied,
			ports.ErrSymlinkRejected,
			domi18n.KeyUCTransferSymlinkPol,
			domi18n.Str("policy", pathalg.SymlinkReject.String()),
			domi18n.BoundStr("path", childSrc.String()),
		)
	case st.IsDir():
		return walkLocalCopyTree(root, childSrc, childDst, flavor, depth+1, pl)
	case st.IsRegular():
		exists, pErr := probeLocalCopyFileTarget(root, childDst, flavor)
		if pErr != nil {
			return pErr
		}
		pl.files = append(pl.files, plannedLocalCopyFile{src: childSrc, dst: childDst, perm: st.Perm(), exists: exists})
		return nil
	default:
		return domi18n.EF(
			ports.ErrNotRegularFile,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", childSrc.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNotRegular)),
		)
	}
}

func probeLocalCopyDirTarget(
	//xops:borrowed
	root ports.RootHandle,
	dst pathalg.LocalRootedDest,
	flavor pathalg.LocalPathFlavor,
) error {
	if err := rejectExistingLocalSymlink(root, dst, flavor); err != nil {
		return err
	}
	st, err := root.Lstat(dst)
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return domi18n.EF(
			ports.ErrAlreadyExists,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", dst.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonExistsNonDir)),
		)
	}
	return nil
}

func probeLocalCopyFileTarget(
	//xops:borrowed
	root ports.RootHandle,
	dst pathalg.LocalRootedDest,
	flavor pathalg.LocalPathFlavor,
) (bool, error) {
	if err := rejectExistingLocalSymlink(root, dst, flavor); err != nil {
		return false, err
	}
	st, err := root.Lstat(dst)
	if errors.Is(err, ports.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if st.IsDir() {
		return false, domi18n.EF(
			ports.ErrRemoteIsDir,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", dst.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonTargetIsDir)),
		)
	}
	if !st.IsRegular() {
		return false, domi18n.EF(
			ports.ErrNotRegularFile,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", dst.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNotRegular)),
		)
	}
	return true, nil
}

func filterLocalCopyOverwriteConflicts(
	ctx context.Context,
	anchorDir pathalg.LocalDir,
	pl *plannedLocalCopy,
	ovPol xfrcore.OverwritePolicy,
	interaction ports.InteractionPort,
	promptFn xfrcore.OverwritePromptFunc,
) (int, error) {
	if !ovPol.NeedsOverwriteCheck() || len(pl.files) == 0 {
		return 0, nil
	}
	decider := xfrcore.NewOverwriteDecider(ovPol, interaction, promptFn, pl.isTree)
	kept := make([]plannedLocalCopyFile, 0, len(pl.files))
	skipped := 0
	for _, f := range pl.files {
		if f.exists {
			ok, dErr := decider.Decide(ctx, formatLocalDisplayPath(anchorDir, f.dst))
			if dErr != nil {
				return skipped, dErr
			}
			if !ok {
				skipped++
				continue
			}
		}
		kept = append(kept, f)
	}
	pl.files = kept
	return skipped, nil
}

func commitLocalCopyInRoot(
	//xops:borrowed
	root ports.RootHandle,
	pl plannedLocalCopy,
	flavor pathalg.LocalPathFlavor,
	noClobber bool,
	copied *int,
) error {
	for _, d := range pl.dirs {
		if err := probeLocalCopyDirTarget(root, d, flavor); err != nil {
			return err
		}
		if err := root.MkdirAll(d, xfrcore.DefaultDirPerm); err != nil {
			return err
		}
	}
	for _, f := range pl.files {
		if err := CopyLocalRegularFile(root, f.src, f.dst, flavor, f.perm, noClobber); err != nil {
			return err
		}
		*copied++
	}
	return nil
}

func executeLocalMovePhased(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	interaction ports.InteractionPort,
	anchorDir pathalg.LocalDir,
	req LocalFsOpRequest,
	ovPol xfrcore.OverwritePolicy,
	flavor pathalg.LocalPathFlavor,
	res *LocalFsOpResult,
) error {
	dest, _ := req.Dest.Get()
	var destExists, caseOnlyRename bool
	if err := scopedFS.WithRoot(anchorDir, func(root ports.RootHandle) error {
		var pErr error
		destExists, caseOnlyRename, pErr = planLocalMoveInRoot(root, req.Target, dest, flavor)
		return pErr
	}); err != nil {
		return err
	}
	if destExists && ovPol.NeedsOverwriteCheck() {
		ok, dErr := xfrcore.NewOverwriteDecider(ovPol, interaction, req.OverwritePrompt, false).Decide(ctx, formatLocalDisplayPath(anchorDir, dest))
		if dErr != nil {
			return dErr
		}
		if !ok {
			res.FilesSkipped = 1
			return nil
		}
	}
	effNoClobber := xfrcore.EffectiveNoClobber(ovPol, req.NoClobber)
	return scopedFS.WithRoot(anchorDir, func(root ports.RootHandle) error {
		return commitLocalMoveInRoot(root, req.Target, dest, flavor, effNoClobber, caseOnlyRename)
	})
}

func commitLocalMoveInRoot(
	//xops:borrowed
	root ports.RootHandle,
	src, dest pathalg.LocalRootedDest,
	flavor pathalg.LocalPathFlavor,
	noClobber, caseOnlyRename bool,
) error {
	if err := rejectExistingLocalSymlink(root, src, flavor); err != nil {
		return err
	}
	if err := rejectExistingLocalSymlink(root, dest, flavor); err != nil {
		return err
	}
	// Exempt Windows case-only leaf renames from NoClobber since they rename in place.
	if !caseOnlyRename {
		if err := xfrcore.CheckLocalNoClobber(root, dest, noClobber); err != nil {
			return err
		}
	}
	if err := xfrcore.EnsureParentLocalDir(root, dest); err != nil {
		return err
	}
	return root.Rename(src, dest)
}

func planLocalMoveInRoot(
	//xops:borrowed
	root ports.RootHandle,
	src, dest pathalg.LocalRootedDest,
	flavor pathalg.LocalPathFlavor,
) (destExists, caseOnlyRename bool, err error) {
	if err := rejectExistingLocalSymlink(root, src, flavor); err != nil {
		return false, false, err
	}
	st, err := root.Lstat(src)
	if err != nil {
		return false, false, err
	}
	if st.IsSymlink() {
		return false, false, domi18n.WrapS(
			xfrcore.ErrSymlinkPolicyDenied,
			ports.ErrSymlinkRejected,
			domi18n.KeyUCTransferSymlinkPol,
			domi18n.Str("policy", pathalg.SymlinkReject.String()),
			domi18n.BoundStr("path", src.String()),
		)
	}
	if err := rejectExistingLocalSymlink(root, dest, flavor); err != nil {
		return false, false, err
	}
	caseOnly, err := checkLocalSelfOrOverlap(src, dest, st.IsDir(), flavor, true)
	if err != nil {
		return false, false, err
	}
	if caseOnly {
		return false, true, nil
	}
	exists, err := probeLocalMoveTarget(root, dest, st.IsDir())
	return exists, false, err
}

func probeLocalMoveTarget(
	//xops:borrowed
	root ports.RootHandle,
	dest pathalg.LocalRootedDest,
	srcIsDir bool,
) (bool, error) {
	dstSt, err := root.Lstat(dest)
	if errors.Is(err, ports.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if dstSt.IsSymlink() {
		return false, domi18n.WrapS(
			xfrcore.ErrSymlinkPolicyDenied,
			ports.ErrSymlinkRejected,
			domi18n.KeyUCTransferSymlinkPol,
			domi18n.Str("policy", pathalg.SymlinkReject.String()),
			domi18n.BoundStr("path", dest.String()),
		)
	}
	if dstSt.IsDir() != srcIsDir {
		if dstSt.IsDir() {
			return false, domi18n.EF(
				ports.ErrRemoteIsDir,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", dest.String()),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonTargetIsDir)),
			)
		}
		return false, domi18n.EF(
			ports.ErrAlreadyExists,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", dest.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonExistsNonDir)),
		)
	}
	return true, nil
}

func checkLocalSelfOrOverlap(src, dst pathalg.LocalRootedDest, srcIsDir bool, flavor pathalg.LocalPathFlavor, allowWinCaseOnly bool) (caseOnly bool, err error) {
	s, d := src.String(), dst.String()
	isWin := xfrcore.EffectiveLocalFlavor(flavor) == pathalg.LocalPathFlavorWindows
	if sameLocalRelPath(s, d, isWin) {
		if allowWinCaseOnly && isWin && src.Base() != dst.Base() {
			return true, nil
		}
		return false, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyUCTransferSelfCopyForbidden, domi18n.BoundStr("src", s), domi18n.BoundStr("dst", d))
	}
	if srcIsDir && isLocalSubtreePath(s, d, isWin) {
		return false, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyUCTransferSubtreeOverlap, domi18n.BoundStr("src", s), domi18n.BoundStr("dst", d))
	}
	return false, nil
}

func sameLocalRelPath(a, b string, foldASCII bool) bool {
	if !foldASCII {
		return a == b
	}
	return equalFoldASCII(a, b)
}

func isLocalSubtreePath(src, dst string, foldASCII bool) bool {
	if !foldASCII {
		return strings.HasPrefix(dst, src+"/")
	}
	return len(dst) > len(src) && dst[len(src)] == '/' && equalFoldASCII(dst[:len(src)], src)
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		ca, cb := a[i], b[i]
		if ca == cb {
			continue
		}
		if toUpperASCIIByte(ca) != toUpperASCIIByte(cb) {
			return false
		}
	}
	return true
}

func toUpperASCIIByte(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - ('a' - 'A')
	}
	return b
}

func formatLocalDisplayPath(anchorDir pathalg.LocalDir, dest pathalg.LocalRootedDest) string {
	return strings.TrimRight(anchorDir.String(), `/\`) + "/" + dest.String()
}
