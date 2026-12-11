package osfs

import (
	"context"
	"io/fs"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
)

func EnsureDir(dir pathalg.LocalDir, perm fs.FileMode) error {
	if !dir.IsValid() || perm == 0 || perm != perm.Perm() {
		return osfsutil.ErrField(ports.ErrInvalidArgument, "dir/perm")
	}
	nativeDir, err := localPathToNativeOS(dir.Kind(), dir.String())
	if err != nil {
		return err
	}
	return ensureDirOS(nativeDir, perm)
}

func EnsureOwnerOnlyDir(dir pathalg.LocalDir) error { return EnsureDir(dir, defaultDirPerm) }

//xops:opaque
//xops:failclosed
type OperatorFS struct{ valid bool }

func NewOperatorReadFS() *OperatorFS { return &OperatorFS{valid: true} }

//xops:syncclosure
//xops:borrowed
func (o *OperatorFS) WithOperatorRead(ctx context.Context, path pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy, fn func(r ports.BoundedReadHandle, size int64) error) error {
	if err := osfsutil.CheckOperatorReadArgs(ctx, o != nil && o.valid, path, policy, fn == nil); err != nil {
		return err
	}
	nativePath, err := localPathToNativeOS(path.Kind(), path.String())
	if err != nil {
		return err
	}
	f, size, err := openOperatorReadOS(nativePath, policy)
	if err != nil {
		return err
	}
	var active atomic.Bool
	active.Store(true)
	defer func() { active.Store(false); _ = f.Close() }()
	return fn(osfsutil.NewBorrowedReader(f, 0, false, &active), size)
}
