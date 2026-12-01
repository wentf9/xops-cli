package xfrcore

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
	"github.com/wentf9/xops-cli/core/ports"
)

const maxLocalFsOpDepth = 64

// RemoveLocalTreePostOrder 在受控 RootHandle 内以后序遍历方式递归删除目录树：
// 严格使用 Lstat 判定节点类型，遇符号链接仅删除链接自身绝不跟随，防止软链逃逸误删外部文件。
func RemoveLocalTreePostOrder(
	//xops:borrowed
	root ports.RootHandle,
	dir pathalg.LocalRootedDest,
	depth int,
	removed *int,
) error {
	if depth > maxLocalFsOpDepth {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldMaxExceeded, domi18n.Str("field", "recursive_depth"), domi18n.Int("value", depth), domi18n.Int("max", maxLocalFsOpDepth))
	}
	sorted, err := readSortedLocalDir(root, dir)
	if err != nil {
		return err
	}
	for _, ent := range sorted {
		if err := removeLocalTreeChild(root, dir, ent.Name(), depth, removed); err != nil {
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
	depth int,
	removed *int,
) error {
	child, jErr := dir.JoinComponent(name)
	if jErr != nil {
		return jErr
	}
	st, sErr := root.Lstat(child)
	if sErr != nil {
		return sErr
	}
	if st.IsDir() && !st.IsSymlink() {
		return RemoveLocalTreePostOrder(root, child, depth+1, removed)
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

// CopyLocalRegularFile 在同一 RootHandle 内以有界读取与原子替换拷贝单个常规文件（SymlinkReject）。
func CopyLocalRegularFile(
	//xops:borrowed
	root ports.RootHandle,
	src, dst pathalg.LocalRootedDest,
	perm fs.FileMode,
	noClobber bool,
) error {
	if err := rejectExistingLocalSymlink(root, dst); err != nil {
		return err
	}
	if err := CheckLocalNoClobber(root, dst, noClobber); err != nil {
		return err
	}
	if err := EnsureParentLocalDir(root, dst); err != nil {
		return err
	}
	limits, err := ports.NewReadLimits(int64(fsm.MaxTransferBytes))
	if err != nil {
		return err
	}
	if perm == 0 || perm != perm.Perm() {
		perm = DefaultLocalStagePerm
	}
	return root.WithReadRegular(src, limits, func(r ports.BoundedReadHandle, _ int64) error {
		return root.AtomicReplace(dst, perm, func(w io.Writer) error {
			_, copyErr := io.Copy(w, r)
			return copyErr
		})
	})
}

// CopyLocalTree 在同一 RootHandle 内递归拷贝目录树：严守 SymlinkReject、子树重叠拒绝与有界深度。
func CopyLocalTree(
	//xops:borrowed
	root ports.RootHandle,
	src, dst pathalg.LocalRootedDest,
	noClobber bool,
	depth int,
	copied *int,
) error {
	if depth > maxLocalFsOpDepth {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldMaxExceeded, domi18n.Str("field", "recursive_depth"), domi18n.Int("value", depth), domi18n.Int("max", maxLocalFsOpDepth))
	}
	if dst.String() == src.String() || strings.HasPrefix(dst.String(), src.String()+"/") {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCTransferSubtreeOverlap, domi18n.BoundStr("src", src.String()), domi18n.BoundStr("dst", dst.String()))
	}
	if err := rejectExistingLocalSymlink(root, dst); err != nil {
		return err
	}
	if err := root.MkdirAll(dst, DefaultDirPerm); err != nil {
		return err
	}
	sorted, err := readSortedLocalDir(root, src)
	if err != nil {
		return err
	}
	for _, ent := range sorted {
		if err := copyLocalTreeChild(root, src, dst, ent.Name(), noClobber, depth, copied); err != nil {
			return err
		}
	}
	return nil
}

func copyLocalTreeChild(
	//xops:borrowed
	root ports.RootHandle,
	src, dst pathalg.LocalRootedDest,
	name string,
	noClobber bool,
	depth int,
	copied *int,
) error {
	childSrc, e1 := src.JoinComponent(name)
	childDst, e2 := dst.JoinComponent(name)
	if err := FirstErr(e1, e2); err != nil {
		return err
	}
	st, sErr := root.Lstat(childSrc)
	if sErr != nil {
		return sErr
	}
	switch {
	case st.IsSymlink():
		return domi18n.WrapS(ErrSymlinkPolicyDenied, ports.ErrSymlinkRejected, domi18n.KeyUCTransferSymlinkPol, domi18n.Str("policy", pathalg.SymlinkReject.String()), domi18n.BoundStr("path", childSrc.String()))
	case st.IsDir():
		return CopyLocalTree(root, childSrc, childDst, noClobber, depth+1, copied)
	case st.IsRegular():
		if err := CopyLocalRegularFile(root, childSrc, childDst, st.Perm(), noClobber); err != nil {
			return err
		}
		*copied++
		return nil
	default:
		return domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", childSrc.String()), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNotRegular)))
	}
}

func rejectLocalAncestorSymlinks(
	//xops:borrowed
	root ports.RootHandle,
	dest pathalg.LocalRootedDest,
) error {
	segs := dest.Segments()
	if len(segs) <= 1 {
		return nil
	}
	return rejectLocalSymlinkPrefix(root, segs[:len(segs)-1])
}

func rejectExistingLocalSymlink(
	//xops:borrowed
	root ports.RootHandle,
	dest pathalg.LocalRootedDest,
) error {
	return rejectLocalSymlinkPrefix(root, dest.Segments())
}

func rejectLocalSymlinkPrefix(
	//xops:borrowed
	root ports.RootHandle,
	segs []string,
) error {
	var cur pathalg.LocalRootedDest
	for i, seg := range segs {
		var pErr error
		if i == 0 {
			cur, pErr = pathalg.ParseLocalRootedDest(seg)
		} else {
			cur, pErr = cur.JoinComponent(seg)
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
			return domi18n.WrapS(ErrSymlinkPolicyDenied, ports.ErrSymlinkRejected, domi18n.KeyUCTransferSymlinkPol, domi18n.Str("policy", pathalg.SymlinkReject.String()), domi18n.BoundStr("path", cur.String()))
		}
	}
	return nil
}
