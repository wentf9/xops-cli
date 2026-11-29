package osfs

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"sync/atomic"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
)

const maxSameFileLockRetries = 16

type lockedFile = osfsutil.LockedFile

// WithLockedFile 在 ctx 取消控制下获取内核文件锁并校验 SameFile（INV-A2），零后台协程退避等待。
//
//xops:syncclosure
//xops:borrowed
func (h *rootHandle) WithLockedFile(ctx context.Context, dest pathalg.LocalRootedDest, mode ports.LockMode, create bool, perm fs.FileMode, fn func(f ports.LockedFile) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := osfsutil.CheckLockArgs(h.checkActiveDest(dest), mode, fn == nil); err != nil {
		return err
	}
	var f *os.File
	if err := osfsutil.RetryLockBackoff(ctx, func() (ok bool, tErr error) {
		f, ok, tErr = h.tryAcquireLockedHandle(dest, mode, create, perm)
		return ok, tErr
	}); err != nil {
		return err
	}
	return runWithLockedFile(f, dest.Base(), fn)
}

// TryWithLockedFile 非阻塞尝试获取文件锁并校验 SameFile；锁忙立即返回 (false, nil)。
//
//xops:syncclosure
//xops:borrowed
func (h *rootHandle) TryWithLockedFile(dest pathalg.LocalRootedDest, mode ports.LockMode, create bool, perm fs.FileMode, fn func(f ports.LockedFile) error) (bool, error) {
	if err := osfsutil.CheckLockArgs(h.checkActiveDest(dest), mode, fn == nil); err != nil {
		return false, err
	}
	f, acquired, err := h.tryAcquireLockedHandle(dest, mode, create, perm)
	if err != nil || !acquired {
		return false, err
	}
	return true, runWithLockedFile(f, dest.Base(), fn)
}

//xops:syncclosure
func runWithLockedFile(f *os.File, baseName string, fn func(f ports.LockedFile) error) (retErr error) {
	var active atomic.Bool
	active.Store(true)
	defer func() {
		active.Store(false)
		retErr = errors.Join(retErr, osfsutil.MapOSError(errors.Join(unlockFileOS(f), f.Close())))
	}()
	return fn(osfsutil.NewLockedFile(f, baseName, &active))
}

func lockFileWithContext(ctx context.Context, f *os.File, exclusive bool) error {
	return osfsutil.RetryLockBackoff(ctx, func() (bool, error) {
		err := tryLockFileOS(f, exclusive)
		if err == nil || errors.Is(err, ports.ErrLockBusy) {
			return err == nil, nil
		}
		return false, osfsutil.MapOSError(err)
	})
}
func (h *rootHandle) tryAcquireLockedHandle(dest pathalg.LocalRootedDest, mode ports.LockMode, create bool, perm fs.FileMode) (*os.File, bool, error) {
	op := osfsutil.PickIf(create, leafOpLockCreate, osfsutil.PickIf(mode == ports.LockExclusive, leafOpLockRW, leafOpLockRO))
	createPerm := osfsutil.PickIf(create, osfsutil.SanitizeFilePerm(perm, defaultFilePerm), 0)
	for range maxSameFileLockRetries {
		f, err := openLeafInRootOS(h.root, dest, op, createPerm)
		if err != nil {
			return nil, false, err
		}
		if lockErr := tryLockFileOS(f, mode == ports.LockExclusive); lockErr != nil {
			_ = f.Close()
			return nil, false, osfsutil.PickIf[error](errors.Is(lockErr, ports.ErrLockBusy), nil, osfsutil.MapOSError(lockErr))
		}
		same, vErr := verifyRegularSameFile(h.root, dest.String(), f, true)
		if vErr == nil && same {
			return f, true, nil
		}
		_ = errors.Join(unlockFileOS(f), f.Close())
		if vErr != nil {
			return nil, false, vErr
		}
	}
	return nil, false, domi18n.EF(ErrSameFileMismatch, domi18n.KeyOSFSLockTargetReplaced, domi18n.BoundStr("path", dest.String()))
}

// SidecarLockDest 为目标文件构造同目录旁路锁路径 <name>.lock（ADR-007）。
func SidecarLockDest(dest pathalg.LocalRootedDest) (pathalg.LocalRootedDest, error) {
	return osfsutil.SidecarLockDest(dest)
}

// RemoveLockedFileSafely 按三平台安全删锁协议清理已退役的单进程实例锁文件：
// 持独占锁截断清空刷盘 -> 解锁关句柄 -> Remove（忽略 ErrNotFound），消除 Windows 共享冲突。
func RemoveLockedFileSafely(root ports.RootHandle, lockDest pathalg.LocalRootedDest) (bool, error) {
	return osfsutil.RemoveLockedFileSafely(root, lockDest)
}

// OpenRegularFunc / WriteFileFunc / LockedFileFunc 定义包级作用域闭包原语的借用回调契约。
//
//xops:syncclosure
//xops:borrowed
type OpenRegularFunc func(r ports.BoundedReadHandle, size int64) error

//xops:syncclosure
//xops:borrowed
type WriteFileFunc func(w io.Writer) error

//xops:syncclosure
//xops:borrowed
type LockedFileFunc func(f ports.LockedFile) error

// OpenRegular / CreateExclusive / OpenLockedContext / AtomicReplace 为 ports.RootHandle 提供包级显式作用域原语（ADR-007）。
//
//xops:syncclosure
//xops:borrowed
func OpenRegular(r ports.RootHandle, d pathalg.LocalRootedDest, l ports.ReadLimits, fn OpenRegularFunc) error {
	if err := osfsutil.CheckRootCB(r, fn == nil); err != nil {
		return err
	}
	return r.WithReadRegular(d, l, fn)
}

//xops:syncclosure
//xops:borrowed
func CreateExclusive(r ports.RootHandle, d pathalg.LocalRootedDest, p fs.FileMode, fn WriteFileFunc) error {
	if err := osfsutil.CheckRootCB(r, fn == nil); err != nil {
		return err
	}
	return r.CreateExclusive(d, p, fn)
}

//xops:syncclosure
//xops:borrowed
func OpenLockedContext(ctx context.Context, r ports.RootHandle, d pathalg.LocalRootedDest, m ports.LockMode, c bool, p fs.FileMode, fn LockedFileFunc) error {
	if err := osfsutil.CheckRootCB(r, fn == nil); err != nil {
		return err
	}
	return r.WithLockedFile(ctx, d, m, c, p, fn)
}

//xops:syncclosure
//xops:borrowed
func AtomicReplace(r ports.RootHandle, d pathalg.LocalRootedDest, p fs.FileMode, fn WriteFileFunc) error {
	if err := osfsutil.CheckRootCB(r, fn == nil); err != nil {
		return err
	}
	return r.AtomicReplace(d, p, fn)
}

// WithSidecarLock 锁定 target 同目录旁路锁文件 <target>.lock 并同步执行回调（ADR-007）。
//
//xops:syncclosure
//xops:borrowed
func WithSidecarLock(ctx context.Context, root ports.RootHandle, target pathalg.LocalRootedDest, mode ports.LockMode, perm fs.FileMode, fn LockedFileFunc) error {
	if fn == nil {
		return osfsutil.CheckRootCB(root, true)
	}
	return osfsutil.WithSidecarLock(ctx, root, target, mode, perm, func(f ports.LockedFile) error { return fn(f) })
}

// AtomicReplaceWithSidecarLock 持有同目录旁路独占锁 <dest>.lock（绝不锁目标文件）并原子替换 dest（ADR-007）；
// 完全通过 ports.RootHandle 接口委派，零具体类型断言，同时兼容真实 osfs、仿真器及包装适配器。
//
//xops:syncclosure
//xops:borrowed
func AtomicReplaceWithSidecarLock(ctx context.Context, root ports.RootHandle, dest pathalg.LocalRootedDest, perm fs.FileMode, fn WriteFileFunc) error {
	if fn == nil {
		return osfsutil.PickIf[error](ctx == nil, ports.ErrNilContext, osfsutil.CheckRootCB(root, true))
	}
	return osfsutil.AtomicReplaceWithSidecarLock(ctx, root, dest, perm, func(w io.Writer) error { return fn(w) })
}

func checkLstatKind(root *os.Root, rel string, wantDir, allowMissing bool) (os.FileInfo, error) {
	lst, err := root.Lstat(rel)
	if err != nil {
		return nil, osfsutil.PickIf[error](allowMissing && errors.Is(err, os.ErrNotExist), nil, osfsutil.MapOSError(err))
	}
	if err := osfsutil.CheckLstatInfo(rel, lst, wantDir); err != nil {
		return nil, err
	}
	return lst, nil
}

func verifyRegularSameFile(root *os.Root, rel string, f *os.File, allowMissing bool) (bool, error) {
	openSt, err := f.Stat()
	if err != nil {
		return false, osfsutil.MapOSError(err)
	}
	if !openSt.Mode().IsRegular() {
		return false, domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyOSFSNotRegularFile, domi18n.BoundStr("path", rel))
	}
	pathSt, err := checkLstatKind(root, rel, false, allowMissing)
	if err != nil || pathSt == nil {
		return false, err
	}
	return os.SameFile(openSt, pathSt), nil
}
