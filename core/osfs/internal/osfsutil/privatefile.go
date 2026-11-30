package osfsutil

import (
	"io"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// ReadAndBorrowPrivateFile 从已校验权限的私密文件流 r 有界读取字节、经 secret.WithBytes 借出 *secret.SecretBox，
// 并在退出（含 panic）前无条件关闭流且清零所有中间明文缓冲（ADR-018）。
//
//xops:syncclosure
//xops:borrowed
func ReadAndBorrowPrivateFile(r io.ReadCloser, size, maxBytes int64, dest string, fn func(box *secret.SecretBox) error) error {
	defer func() { _ = r.Close() }()
	raw, err := ReadAllBoundedZeroing(r, size, maxBytes, dest)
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
func ReadVerifiedPrivateFileInRoot(
	//xops:borrowed
	root ports.RootHandle,
	dest pathalg.LocalRootedDest,
	limits ports.ReadLimits,
	fn func(box *secret.SecretBox) error,
) error {
	if err := CheckRootCB(root, fn == nil); err != nil {
		return err
	}
	reader, ok := root.(ports.PrivateFileReader)
	if !ok {
		return ports.ErrUnsupported
	}
	return reader.ReadVerifiedPrivateFile(dest, limits, func(box *secret.SecretBox) error { return fn(box) })
}

// ReadVerifiedPrivateFile 是面向 ports.ScopedRootFS 的跨平台原子私密文件读取核心实现（ADR-018）：
// 打开 rootDir 沙箱并在同步闭包内将通过句柄级权限校验的常规文件 dest 借出为 *secret.SecretBox，
// 完整兼容生产 *osfs.ScopedFS 与仿真 *sim.SimScopedRootFS。
//
//xops:syncclosure
//xops:borrowed
func ReadVerifiedPrivateFile(fsPort ports.ScopedRootFS, rootDir pathalg.LocalDir, dest pathalg.LocalRootedDest, limits ports.ReadLimits, fn func(box *secret.SecretBox) error) error {
	if fsPort == nil {
		return ErrFieldNil(ports.ErrInvalidArgument, "scoped_fs")
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	return fsPort.WithRoot(rootDir, func(root ports.RootHandle) error {
		return ReadVerifiedPrivateFileInRoot(root, dest, limits, func(box *secret.SecretBox) error { return fn(box) })
	})
}
