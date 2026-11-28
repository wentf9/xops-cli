package osfs

import (
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
)

// 编译期断言 *rootHandle 同时满足 ports.PrivateFileReader 句柄级私密文件校验读取窄接口。
var _ ports.PrivateFileReader = (*rootHandle)(nil)

// ReadVerifiedPrivateFile 以句柄级权限校验原子读取沙箱常规私密文件并在同步闭包内借出 *secret.SecretBox（ADR-018）：
// Unix 使用 O_RDONLY|O_NOFOLLOW|O_CLOEXEC 打开后对同一 fd 执行 fstat 强校验常规文件、uid==euid、mode&0o077==0 与体积上限；
// Windows 无重解析点跟进打开常规文件句柄后对同一句柄执行 GetSecurityInfo Owner-Only DACL 校验与体积上限；
// 读入字节立即经 secret.WithBytes 借出，退出（含 panic）前无条件清零所有中间缓冲。
//
//xops:syncclosure
//xops:borrowed
func (h *rootHandle) ReadVerifiedPrivateFile(dest pathalg.LocalRootedDest, limits ports.ReadLimits, fn func(box *secret.SecretBox) error) error {
	if err := h.checkDestCB(dest, fn == nil); err != nil {
		return err
	}
	if !limits.IsValid() {
		return ports.ErrInvalidReadLimits
	}
	f, size, err := openVerifiedPrivateFileOS(h.root, dest, limits)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	raw, err := osfsutil.ReadAllBoundedZeroing(f, size, limits.MaxBytes(), dest.String())
	defer clear(raw)
	if err != nil {
		return err
	}
	return secret.WithBytes(raw, func(box *secret.SecretBox) error { return fn(box) })
}

// ReadVerifiedPrivateFileInRoot 在已借出的 ports.RootHandle 沙箱内通过 ports.PrivateFileReader 窄接口
// 原子校验并读取私密文件至 *secret.SecretBox；底层 RootHandle 未实现该接口时 fail-closed 返回 ports.ErrUnsupported。
//
//xops:syncclosure
//xops:borrowed
func ReadVerifiedPrivateFileInRoot(root ports.RootHandle, dest pathalg.LocalRootedDest, limits ports.ReadLimits, fn func(box *secret.SecretBox) error) error {
	if err := osfsutil.CheckRootCB(root, fn == nil); err != nil {
		return err
	}
	reader, ok := root.(ports.PrivateFileReader)
	if !ok {
		return ports.ErrUnsupported
	}
	return reader.ReadVerifiedPrivateFile(dest, limits, func(box *secret.SecretBox) error { return fn(box) })
}

// ReadVerifiedPrivateFile 是面向 ports.ScopedRootFS 的跨平台原子私密文件读取便捷入口（ADR-018）：
// 打开 rootDir 沙箱并在同步闭包内将通过句柄级权限校验的常规文件 dest 借出为 *secret.SecretBox，
// 完整兼容生产 *osfs.ScopedFS 与仿真 *sim.SimScopedRootFS。
//
//xops:syncclosure
//xops:borrowed
func ReadVerifiedPrivateFile(fsPort ports.ScopedRootFS, rootDir pathalg.LocalDir, dest pathalg.LocalRootedDest, limits ports.ReadLimits, fn func(box *secret.SecretBox) error) error {
	if fsPort == nil {
		return osfsutil.ErrFieldNil(ports.ErrInvalidArgument, "scoped_fs")
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	return fsPort.WithRoot(rootDir, func(root ports.RootHandle) error {
		return ReadVerifiedPrivateFileInRoot(root, dest, limits, func(box *secret.SecretBox) error { return fn(box) })
	})
}
