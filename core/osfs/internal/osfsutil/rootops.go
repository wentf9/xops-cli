package osfsutil

import (
	"errors"
	"io"
	"io/fs"
	"strings"
	"sync/atomic"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

// RootOps 抽象 *os.Root 的无 os 类型元数据与变更子集，使沙箱根内通用编排逻辑保持在零特权辅助层。
type RootOps interface {
	Lstat(name string) (fs.FileInfo, error)
	Stat(name string) (fs.FileInfo, error)
	Rename(oldname, newname string) error
	Remove(name string) error
	Symlink(oldname, newname string) error
	Chtimes(name string, atime, mtime time.Time) error
}

// StatReadCloser 抽象支持 Stat 与随机只读的已打开文件句柄（*os.File 原生满足）。
type StatReadCloser interface {
	io.Reader
	io.ReaderAt
	io.Closer
	Stat() (fs.FileInfo, error)
}

// CheckLstatKind 在沙箱根内执行 Lstat 并按期望类型（目录或常规文件）强校验，拒绝符号链接。
func CheckLstatKind(root RootOps, rel string, wantDir, allowMissing bool) (fs.FileInfo, error) {
	lst, err := root.Lstat(rel)
	if err != nil {
		return nil, PickIf[error](allowMissing && errors.Is(err, fs.ErrNotExist), nil, MapOSError(err))
	}
	if err := CheckLstatInfo(rel, lst, wantDir); err != nil {
		return nil, err
	}
	return lst, nil
}

// PrepareDest 校验目标路径在活跃沙箱句柄中的全部祖先目录均存在且非符号链接。
func PrepareDest(root RootOps, activeDestErr error, dest pathalg.LocalRootedDest) error {
	if activeDestErr != nil {
		return activeDestErr
	}
	segs := dest.Segments()
	for i := range len(segs) - 1 {
		if _, err := CheckLstatKind(root, strings.Join(segs[:i+1], "/"), true, false); err != nil {
			return err
		}
	}
	return nil
}

// RunWithReadRegular 校验已打开文件体量上限并在同步闭包内借出有界随机只读句柄，退出前失效并关闭。
//
//xops:syncclosure
//xops:borrowed
func RunWithReadRegular(f StatReadCloser, dest string, maxBytes int64, fn func(r ports.BoundedReadHandle, size int64) error) error {
	var active atomic.Bool
	defer func() { active.Store(false); _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return MapOSError(err)
	}
	if err := CheckReadSizeLimit(dest, st.Size(), maxBytes); err != nil {
		return err
	}
	active.Store(true)
	return fn(NewBorrowedReader(f, maxBytes, true, &active), st.Size())
}

// WriteScopedFile 在同步作用域内借出写入流，落盘并刷盘后按需原子重命名并同步父目录，未提交时自动回滚清理。
//
//xops:syncclosure
//xops:borrowed
func WriteScopedFile(
	root RootOps,
	f SyncCloseWriter,
	writeDest, renameTarget pathalg.LocalRootedDest,
	syncParent func(pathalg.LocalRootedDest) error,
	fn func(w io.Writer) error,
) error {
	var active atomic.Bool
	active.Store(true)
	openFile, committed := f, false
	defer func() {
		active.Store(false)
		if openFile != nil {
			_ = openFile.Close()
		}
		if !committed {
			_ = root.Remove(writeDest.String())
		}
	}()
	if err := fn(NewBorrowedWriter(f, &active)); err != nil {
		return err
	}
	active.Store(false)
	syncErr := f.Sync()
	openFile = nil
	if err := errors.Join(syncErr, f.Close()); err != nil {
		return MapOSError(err)
	}
	syncDest := writeDest
	if renameTarget.IsValid() {
		if err := root.Rename(writeDest.String(), renameTarget.String()); err != nil {
			return MapOSError(err)
		}
		syncDest = renameTarget
	}
	committed = true
	return syncParent(syncDest)
}

// RenameInRoot 在沙箱根内执行非软链校验、原子重命名以及单/双父目录同步。
func RenameInRoot(
	root RootOps,
	oldPrepErr, newPrepErr error,
	oldDest, newDest pathalg.LocalRootedDest,
	syncParent func(pathalg.LocalRootedDest) error,
) error {
	if err := errors.Join(oldPrepErr, newPrepErr); err != nil {
		return err
	}
	srcInfo, err := root.Lstat(oldDest.String())
	if err != nil {
		return MapOSError(err)
	}
	if srcInfo.Mode()&fs.ModeSymlink != 0 {
		return domi18n.EF(ports.ErrSymlinkRejected, domi18n.KeyOSFSSymlinkDetected, domi18n.BoundStr("path", oldDest.String()))
	}
	if _, err := CheckLstatKind(root, newDest.String(), srcInfo.IsDir(), true); err != nil {
		return err
	}
	if err := root.Rename(oldDest.String(), newDest.String()); err != nil {
		return MapOSError(err)
	}
	err = syncParent(newDest)
	if NeedsDualParentSync(oldDest, newDest) {
		err = errors.Join(err, syncParent(oldDest))
	}
	return err
}

// StatDestInRoot 对沙箱目标路径执行 Stat 或 Lstat 并转换为平台无关的 ports.LocalFileInfo。
func StatDestInRoot(root RootOps, activeDestErr error, dest pathalg.LocalRootedDest, lstat bool) (ports.LocalFileInfo, error) {
	if activeDestErr != nil {
		return Zero[ports.LocalFileInfo](), activeDestErr
	}
	fi, err := PickIf(lstat, root.Lstat, root.Stat)(dest.String())
	if err != nil {
		return Zero[ports.LocalFileInfo](), MapOSError(err)
	}
	return FileInfoToLocalFileInfo(dest.Base(), fi)
}

// MkdirAllInRoot 在沙箱根内逐段调用平台 mkdirSeg 创建目录树，已存在段必须通过非软链目录复核。
func MkdirAllInRoot(
	root RootOps,
	activeDestErr error,
	dir pathalg.LocalRootedDest,
	perm fs.FileMode,
	mkdirSeg func(parentSegs []string, leaf string, mode fs.FileMode) error,
) error {
	if activeDestErr != nil {
		return activeDestErr
	}
	mode, segs := SanitizeFilePerm(perm, DefaultDirPerm), dir.Segments()
	for i := range segs {
		if err := mkdirSeg(segs[:i], segs[i], mode); err == nil {
			continue
		} else if !errors.Is(err, fs.ErrExist) && !errors.Is(err, ports.ErrAlreadyExists) {
			return MapOSError(err)
		}
		if _, err := CheckLstatKind(root, strings.Join(segs[:i+1], "/"), true, false); err != nil {
			return err
		}
	}
	return nil
}

// CreateSymlinkInRoot 校验相对符号链接目标合规性并在沙箱根内创建符号链接。
func CreateSymlinkInRoot(root RootOps, prepErr error, link pathalg.LocalRootedDest, target string) error {
	if prepErr != nil {
		return prepErr
	}
	if err := ValidateCreateSymlinkTarget(link, target); err != nil {
		return err
	}
	return MapOSError(root.Symlink(target, link.String()))
}

// ChtimesInRoot 校验时间戳范围与目标非软链属性后修改沙箱目标的访问与修改时间。
func ChtimesInRoot(root RootOps, prepErr error, dest pathalg.LocalRootedDest, atime, mtime time.Time) error {
	if prepErr != nil {
		return prepErr
	}
	if err := ValidateChtimesArgs(atime, mtime); err != nil {
		return err
	}
	lst, err := root.Lstat(dest.String())
	if err != nil {
		return MapOSError(err)
	}
	if err := CheckChtimesLstatInfo(dest.String(), lst); err != nil {
		return err
	}
	return MapOSError(root.Chtimes(dest.String(), atime, mtime))
}

// RunWithLockedFile 绑定活性哨兵后在同步闭包内借出 ports.LockedFile，退出时无条件失效、解锁并关闭。
//
//xops:syncclosure
//xops:borrowed
func RunWithLockedFile(f SyncTruncateStatFile, baseName string, unlockAndClose func() error, fn func(f ports.LockedFile) error) (retErr error) {
	var active atomic.Bool
	active.Store(true)
	defer func() {
		active.Store(false)
		retErr = errors.Join(retErr, MapOSError(unlockAndClose()))
	}()
	return fn(NewLockedFile(f, baseName, &active))
}

// AcquireLockedHandle 在有界重试次数内执行「打开句柄 -> 非阻塞加锁 -> SameFile 核验」，防锁目标替换竞态（INV-A2）。
func AcquireLockedHandle[F any](
	dest string,
	maxRetries int,
	openFn func() (F, error),
	tryLockFn func(F) error,
	verifySameFn func(F) (bool, error),
	closeFn func(F),
	unlockCloseFn func(F),
	errMismatch error,
) (F, bool, error) {
	var zero F
	for range maxRetries {
		f, err := openFn()
		if err != nil {
			return zero, false, err
		}
		if lockErr := tryLockFn(f); lockErr != nil {
			closeFn(f)
			return zero, false, PickIf[error](errors.Is(lockErr, ports.ErrLockBusy), nil, MapOSError(lockErr))
		}
		same, vErr := verifySameFn(f)
		if vErr == nil && same {
			return f, true, nil
		}
		unlockCloseFn(f)
		if vErr != nil {
			return zero, false, vErr
		}
	}
	return zero, false, domi18n.EF(errMismatch, domi18n.KeyOSFSLockTargetReplaced, domi18n.BoundStr("path", dest))
}
