package osfs

import (
	"context"
	"io/fs"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
)

// EnsureDir 跨平台安全确保本地根目录 dir 存在且末段非符号链接：
// Unix 逐段使用 Mkdirat + O_DIRECTORY|O_NOFOLLOW 建目录（默认 0700）；Windows 当 perm&0o077==0 时附带 Owner-Only DACL。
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

// EnsureOwnerOnlyDir 跨平台确保目录 dir 存在且仅所有者可访问（Unix 0700 + 非软链；Windows Owner-Only DACL）。
func EnsureOwnerOnlyDir(dir pathalg.LocalDir) error { return EnsureDir(dir, defaultDirPerm) }

// OperatorFS 是面向 CLI/Playbook DirectOperatorProfile 的人工显式本地只读源适配器，
// 仅实现 ports.OperatorReadFS（物理上绝不注入 mcpruntime，零值失败关闭）。
//
//xops:opaque
//xops:failclosed
type OperatorFS struct{ valid bool }

// NewOperatorReadFS 构造可用的操作员只读源文件适配器实例（ports.OperatorReadFS 生产实现）。
func NewOperatorReadFS() *OperatorFS { return &OperatorFS{valid: true} }

// WithOperatorRead 按 policy 管控符号链接行为打开只读常规文件，并在同步闭包内借出随机只读句柄与字节长度；
// 回调退出后立即使借出句柄失效并关闭底层文件句柄。
//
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
