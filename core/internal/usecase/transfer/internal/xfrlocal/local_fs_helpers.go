package xfrlocal

import (
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

const maxLocalFsOpDepth = 64

func RemoveLocalTreePostOrder(
	//xops:borrowed
	root ports.RootHandle,
	dir pathalg.LocalRootedDest,
	flavor pathalg.LocalPathFlavor,
	depth int,
	removed *int,
) error {
	if depth > maxLocalFsOpDepth {
		return domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldMaxExceeded, domi18n.Str("field", "recursive_depth"), domi18n.Int("value", depth), domi18n.Int("max", maxLocalFsOpDepth))
	}
	sorted, err := readSortedLocalDir(root, dir)
	if err != nil {
		return err
	}
	for _, ent := range sorted {
		if err := removeLocalTreeChild(root, dir, ent.Name(), flavor, depth, removed); err != nil {
			return err
		}
	}
	if err := root.Remove(dir); err != nil {
		return err
	}
	*removed++
	return nil
}

func removeLocalTreeChild(
	//xops:borrowed
	root ports.RootHandle,
	dir pathalg.LocalRootedDest,
	name string,
	flavor pathalg.LocalPathFlavor,
	depth int,
	removed *int,
) error {
	child, jErr := dir.JoinComponentFor(name, xfrcore.EffectiveLocalFlavor(flavor))
	if jErr != nil {
		return jErr
	}
	st, sErr := root.Lstat(child)
	if sErr != nil {
		return sErr
	}
	if st.IsDir() && !st.IsSymlink() {
		return RemoveLocalTreePostOrder(root, child, flavor, depth+1, removed)
	}
	if err := root.Remove(child); err != nil {
		return err
	}
	*removed++
	return nil
}

func readSortedLocalDir(
	//xops:borrowed
	root ports.RootHandle,
	dir pathalg.LocalRootedDest,
) ([]ports.LocalDirEntry, error) {
	entries, err := root.ReadDir(algebraic.Some(dir))
	if err != nil {
		return nil, err
	}
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b ports.LocalDirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return sorted, nil
}

func CopyLocalRegularFile(
	//xops:borrowed
	root ports.RootHandle,
	src, dst pathalg.LocalRootedDest,
	flavor pathalg.LocalPathFlavor,
	perm fs.FileMode,
	noClobber bool,
) error {
	if err := rejectExistingLocalSymlink(root, dst, flavor); err != nil {
		return err
	}
	if err := xfrcore.CheckLocalNoClobber(root, dst, noClobber); err != nil {
		return err
	}
	if err := xfrcore.EnsureParentLocalDir(root, dst); err != nil {
		return err
	}
	limits, err := ports.NewReadLimits(int64(fsm.MaxTransferBytes))
	if err != nil {
		return err
	}
	if perm == 0 || perm != perm.Perm() {
		perm = xfrcore.DefaultLocalStagePerm
	}
	return root.WithReadRegular(src, limits, func(r ports.BoundedReadHandle, _ int64) error {
		return root.AtomicReplace(dst, perm, func(w io.Writer) error {
			_, copyErr := io.Copy(w, r)
			return copyErr
		})
	})
}

func rejectLocalAncestorSymlinks(
	//xops:borrowed
	root ports.RootHandle,
	dest pathalg.LocalRootedDest,
	flavor pathalg.LocalPathFlavor,
) error {
	segs := dest.Segments()
	if len(segs) <= 1 {
		return nil
	}
	return rejectLocalSymlinkPrefix(root, segs[:len(segs)-1], flavor)
}

func rejectExistingLocalSymlink(
	//xops:borrowed
	root ports.RootHandle,
	dest pathalg.LocalRootedDest,
	flavor pathalg.LocalPathFlavor,
) error {
	return rejectLocalSymlinkPrefix(root, dest.Segments(), flavor)
}

func rejectLocalSymlinkPrefix(
	//xops:borrowed
	root ports.RootHandle,
	segs []string,
	flavor pathalg.LocalPathFlavor,
) error {
	eff := xfrcore.EffectiveLocalFlavor(flavor)
	var cur pathalg.LocalRootedDest
	for i, seg := range segs {
		var pErr error
		if i == 0 {
			cur, pErr = pathalg.ParseLocalRootedDestFor(seg, eff)
		} else {
			cur, pErr = cur.JoinComponentFor(seg, eff)
		}
		if pErr != nil {
			return pErr
		}
		st, err := root.Lstat(cur)
		if errors.Is(err, ports.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if st.IsSymlink() {
			return domi18n.WrapS(
				xfrcore.ErrSymlinkPolicyDenied,
				ports.ErrSymlinkRejected,
				domi18n.KeyUCTransferSymlinkPol,
				domi18n.Str("policy", pathalg.SymlinkReject.String()),
				domi18n.BoundStr("path", cur.String()),
			)
		}
	}
	return nil
}
