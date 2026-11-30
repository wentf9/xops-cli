//go:build unix

package osfs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/unix"
)

func localPathToNativeOS(kind pathalg.LocalPathKind, raw string) (string, error) {
	if kind == pathalg.LocalPathWindowsDrive {
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyOSFSPathPlatformMismatch, domi18n.BoundStr("path", raw))
	}
	return raw, nil
}
func unlockFileOS(f *os.File) error { return flockFileUnix(f, unix.LOCK_UN) }
func openLeafInRootOS(root *os.Root, dest pathalg.LocalRootedDest, op rootLeafOp, perm fs.FileMode) (*os.File, error) {
	flags := [7]int{
		unix.O_RDONLY | unix.O_NONBLOCK, unix.O_RDWR | unix.O_CREAT | unix.O_EXCL,
		unix.O_WRONLY | unix.O_CREAT | unix.O_APPEND | unix.O_NONBLOCK,
		unix.O_RDWR | unix.O_CREAT | unix.O_NONBLOCK, unix.O_RDONLY | unix.O_NONBLOCK,
		unix.O_RDWR | unix.O_NONBLOCK, unix.O_RDWR | unix.O_CREAT | unix.O_NONBLOCK,
	}
	return openLeafInRootUnix(root, dest, flags[op], perm)
}
func openatNoFollow(dirFD int, name string, flags int, mode uint32) (int, error) {
	for n, retry := 0, flags&(unix.O_CREAT|unix.O_EXCL) == unix.O_CREAT; ; {
		fd, err := unix.Openat(dirFD, name, flags, mode)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if !retry || !errors.Is(err, unix.ENOENT) || n >= 32 { // 规避 macOS XNU/APFS 并发 O_CREAT 假性 ENOENT 竞态
			return fd, err
		}
		n++
		runtime.Gosched()
	}
}

// stepDirChainUnix / stepDirFDChainUnix 从基准目录逐段以 O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC 步进；createMode!=0 时按序 Mkdirat。
//
//xops:syncclosure
func stepDirChainUnix(baseF *os.File, segs []string, createMode fs.FileMode, fn func(leafFD int) error) error {
	err := stepDirFDChainUnix(int(baseF.Fd()), segs, createMode, fn)
	runtime.KeepAlive(baseF)
	return err
}

//xops:syncclosure
func stepDirFDChainUnix(baseFD int, segs []string, createMode fs.FileMode, fn func(leafFD int) error) error {
	curFD, ownedFD := baseFD, -1
	defer func() {
		if ownedFD >= 0 {
			_ = unix.Close(ownedFD)
		}
	}()
	for _, seg := range segs {
		if createMode != 0 {
			if mkErr := unix.Mkdirat(curFD, seg, uint32(createMode.Perm())); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
				return mapUnixOpenError(mkErr)
			}
		}
		nextFD, oErr := openatNoFollow(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if oErr != nil {
			return mapUnixDirOpenError(curFD, seg, oErr)
		}
		if ownedFD >= 0 {
			_ = unix.Close(ownedFD)
		}
		curFD, ownedFD = nextFD, nextFD
	}
	if fn != nil {
		return fn(curFD)
	}
	return nil
}
func ensureDirOS(nativeDir string, mode fs.FileMode) error { return ensureDirRawUnix(nativeDir, mode) }

// ensureDirRawUnix 在 Unix 上逐段以 Mkdirat + O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC 安全创建目录，
// 容忍 OS 级祖先软链（如 macOS /tmp -> /private/tmp），同时严格拒绝末段或新建路径中的符号链接。
func ensureDirRawUnix(nativeDir string, mode fs.FileMode) error {
	if nativeDir == "" {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "dir"))
	}
	target := filepath.Clean(nativeDir)
	base, missing, err := walkExistingAncestorUnix(target)
	if err != nil {
		return err
	}
	if len(missing) == 0 {
		fd, oErr := openatNoFollow(unix.AT_FDCWD, target, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if oErr != nil {
			return mapUnixDirOpenError(unix.AT_FDCWD, target, oErr)
		}
		return osfsutil.MapOSError(unix.Close(fd))
	}
	baseF, err := os.OpenFile(base, os.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return mapUnixOpenError(err)
	}
	defer func() { _ = baseF.Close() }()
	slices.Reverse(missing)
	return stepDirChainUnix(baseF, missing, mode, nil)
}
func walkExistingAncestorUnix(target string) (string, []string, error) {
	return osfsutil.CollectMissingDirChain(target, func(cur string) (bool, error) {
		st, err := os.Stat(cur)
		if err == nil {
			if !st.IsDir() {
				return false, domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyOSFSNotDirectory, domi18n.BoundStr("path", cur))
			}
			return true, nil
		}
		return false, osfsutil.PickIf[error](errors.Is(err, os.ErrNotExist), nil, osfsutil.MapOSError(err))
	}, func(cur string) (string, string) { return filepath.Dir(cur), filepath.Base(cur) },
		func(cur string) error { return osfsutil.MapOSError(os.ErrNotExist) })
}

//xops:syncclosure
func withParentDirFDUnix(root *os.Root, parentSegs []string, fn func(parentFD int) error) error {
	rootF, err := root.Open(".")
	if err != nil {
		return mapUnixOpenError(err)
	}
	defer func() { _ = rootF.Close() }()
	return stepDirChainUnix(rootF, parentSegs, 0, fn)
}
func openLeafInRootUnix(root *os.Root, dest pathalg.LocalRootedDest, flags int, mode fs.FileMode) (*os.File, error) {
	segs, fd := dest.Segments(), -1
	if err := withParentDirFDUnix(root, segs[:len(segs)-1], func(parentFD int) (oErr error) {
		fd, oErr = openatNoFollow(parentFD, dest.Base(), flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(mode.Perm()))
		return mapUnixOpenError(oErr)
	}); err != nil {
		return nil, err
	}
	if err := verifyRegularFDUnix(fd, dest.String(), flags&unix.O_NONBLOCK != 0); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), dest.String()), nil
}
func verifyRegularFDUnix(fd int, rel string, clearNonblock bool) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return osfsutil.MapOSError(err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyOSFSNotRegularFile, domi18n.BoundStr("path", rel))
	}
	if clearNonblock {
		return osfsutil.MapOSError(unix.SetNonblock(fd, false))
	}
	return nil
}

// openVerifiedPrivateFileOS 在 *os.Root 内以 O_RDONLY|O_NOFOLLOW|O_CLOEXEC 原子打开常规文件，
// 并对同一已打开 fd 执行 fstat 强校验常规文件、st_uid == os.Geteuid()、st_mode & 0o077 == 0 与体积上限（ADR-018）。
func openVerifiedPrivateFileOS(root *os.Root, dest pathalg.LocalRootedDest, limits ports.ReadLimits) (*os.File, int64, error) {
	segs, fd := dest.Segments(), -1
	if err := withParentDirFDUnix(root, segs[:len(segs)-1], func(parentFD int) (oErr error) {
		fd, oErr = openatNoFollow(parentFD, dest.Base(), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		return mapUnixOpenError(oErr)
	}); err != nil {
		return nil, 0, err
	}
	size, err := verifyPrivateFileFDUnix(fd, dest.String(), limits.MaxBytes())
	if err != nil {
		_ = unix.Close(fd)
		return nil, 0, err
	}
	return os.NewFile(uintptr(fd), dest.String()), size, nil
}

func verifyPrivateFileFDUnix(fd int, rel string, maxBytes int64) (int64, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, osfsutil.MapOSError(err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return 0, domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyOSFSNotRegularFile, domi18n.BoundStr("path", rel))
	}
	if err := osfsutil.CheckUnixPrivateOwnerAndMode(st.Uid, os.Geteuid(), fs.FileMode(st.Mode), ErrInsecurePermissions); err != nil {
		return 0, err
	}
	if err := osfsutil.CheckReadSizeLimit(rel, st.Size, maxBytes); err != nil {
		return 0, err
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		return 0, osfsutil.MapOSError(err)
	}
	return st.Size, nil
}
func mkdirSegmentInRootOS(root *os.Root, parentSegs []string, leaf string, mode fs.FileMode) error {
	return withParentDirFDUnix(root, parentSegs, func(parentFD int) error { return mapUnixOpenError(unix.Mkdirat(parentFD, leaf, uint32(mode.Perm()))) })
}
func openOperatorReadOS(nativePath string, policy pathalg.SymlinkPolicy) (*os.File, int64, error) {
	rejectSymlink, err := osfsutil.ShouldRejectOperatorSymlink(policy)
	if err != nil {
		return nil, 0, err
	}
	flags := os.O_RDONLY | unix.O_NONBLOCK | osfsutil.PickIf(rejectSymlink, unix.O_NOFOLLOW, 0)
	f, err := os.OpenFile(nativePath, flags, 0)
	if err != nil {
		return nil, 0, mapUnixOpenError(err)
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, osfsutil.PickIf[error](err != nil, osfsutil.MapOSError(err), domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyOSFSNotRegularFile, domi18n.BoundStr("path", nativePath)))
	}
	return f, st.Size(), nil
}
func mapUnixDirOpenError(dirFD int, name string, err error) error {
	var st unix.Stat_t
	if errors.Is(err, unix.ENOTDIR) && unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return osfsutil.WrapS(ports.ErrSymlinkRejected, err)
	}
	return mapUnixOpenError(err)
}
func mapUnixOpenError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.EMLINK), isBSDFileTypeErr(err):
		return osfsutil.WrapS(ports.ErrSymlinkRejected, err)
	case errors.Is(err, unix.EISDIR), errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ENXIO):
		return osfsutil.WrapS(ports.ErrNotRegularFile, err)
	default:
		return osfsutil.MapOSError(err)
	}
}
func flockFDUnix(fd, how int) error {
	for {
		if err := unix.Flock(fd, how); !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}
func flockFileUnix(f *os.File, how int) error {
	rawConn, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var lockErr error
	if ctrlErr := rawConn.Control(func(fd uintptr) { lockErr = flockFDUnix(int(fd), how) }); ctrlErr != nil {
		return ctrlErr
	}
	return lockErr
}
func tryLockFileOS(f *os.File, exclusive bool) error {
	err := flockFileUnix(f, osfsutil.PickIf(exclusive, unix.LOCK_EX|unix.LOCK_NB, unix.LOCK_SH|unix.LOCK_NB))
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
		return osfsutil.WrapS(ports.ErrLockBusy, err)
	}
	return osfsutil.MapOSError(err)
}
func syncRootParentDirOS(root *os.Root, dest pathalg.LocalRootedDest) error {
	parentRel := "."
	if parent, ok := dest.Parent(); ok {
		parentRel = parent.String()
	}
	dirFile, err := root.Open(parentRel)
	if err != nil {
		return osfsutil.MapOSError(err)
	}
	syncErr := dirFile.Sync()
	if errors.Is(syncErr, unix.EINVAL) || errors.Is(syncErr, unix.EROFS) || errors.Is(syncErr, unix.EBADF) || errors.Is(syncErr, unix.EOPNOTSUPP) {
		syncErr = nil
	}
	return osfsutil.MapOSError(errors.Join(syncErr, dirFile.Close()))
}
func probePhysicalNodeOS(candidate string) (osfsutil.PhysicalNodeProbe, error) {
	fi, err := os.Lstat(candidate)
	if err != nil {
		return osfsutil.PhysicalNodeProbe{}, osfsutil.PickIf[error](errors.Is(err, fs.ErrNotExist), nil, osfsutil.MapOSError(err))
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		target, rErr := os.Readlink(candidate)
		if rErr != nil {
			return osfsutil.PhysicalNodeProbe{}, osfsutil.WrapS(ports.ErrSymlinkRejected, rErr)
		}
		return osfsutil.PhysicalNodeProbe{Exists: true, IsLink: true, LinkTarget: target}, nil
	}
	var canon string
	if runtime.GOOS == "darwin" {
		canon, _ = filepath.EvalSymlinks(candidate)
	}
	return osfsutil.PhysicalNodeProbe{Exists: true, Canonical: canon}, nil
}

// OpenNullDevice 以 O_RDWR|O_NOFOLLOW|O_CLOEXEC 打开 /dev/null 并核验字符设备（S_IFCHR），
// 返回可同时用于 stdin/stdout/stderr 重定向且拥有所有权的 *os.File。
func OpenNullDevice() (*os.File, error) {
	fd, err := openatNoFollow(unix.AT_FDCWD, "/dev/null", unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, mapUnixOpenError(err)
	}
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err == nil && st.Mode&unix.S_IFMT == unix.S_IFCHR {
		if f := os.NewFile(uintptr(fd), "/dev/null"); f != nil {
			return f, nil
		}
		err = osfsutil.ErrFieldNil(ports.ErrInvalidArgument, "os.NewFile")
	} else {
		err = osfsutil.PickIf(err != nil, osfsutil.MapOSError(err), osfsutil.ErrNullDeviceTypeMismatch(ErrInsecurePermissions, "char_device", uint64(st.Mode&unix.S_IFMT)))
	}
	_ = unix.Close(fd)
	return nil, err
}

// tightenOwnerOnlyOS 在 Unix 上以 O_NOFOLLOW + Fstat(uid==euid) + Fchmod 原子收敛目录(0700)或常规文件(0600)权限，
// 无论 dest 是否存在均先以 O_DIRECTORY|O_NOFOLLOW 打开根目录，彻底消除根目录软链跟随与 TOCTOU。
func tightenOwnerOnlyOS(nativeDir string, dest algebraic.Option[pathalg.LocalRootedDest]) error {
	rootFD, err := openatNoFollow(unix.AT_FDCWD, nativeDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return mapUnixDirOpenError(unix.AT_FDCWD, nativeDir, err)
	}
	defer func() { _ = unix.Close(rootFD) }()
	d, hasDest := dest.Get()
	if !hasDest {
		return tightenFDUnix(rootFD, nativeDir, true)
	}
	segs, fd := d.Segments(), -1
	if err := stepDirFDChainUnix(rootFD, segs[:len(segs)-1], 0, func(parentFD int) (oErr error) {
		fd, oErr = openatNoFollow(parentFD, d.Base(), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		return mapUnixOpenError(oErr)
	}); err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	return tightenFDUnix(fd, d.String(), false)
}

func tightenFDUnix(fd int, label string, dirOnly bool) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return osfsutil.MapOSError(err)
	}
	if uint64(st.Uid) != uint64(os.Geteuid()) {
		return domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyOSFSTightenNotOwner, domi18n.BoundStr("path", label))
	}
	var wantMode uint32
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		wantMode = 0o700
	case unix.S_IFREG:
		if dirOnly {
			return domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyOSFSNotDirectory, domi18n.BoundStr("path", label))
		}
		wantMode = 0o600
	case unix.S_IFLNK:
		return domi18n.EF(ports.ErrSymlinkRejected, domi18n.KeyOSFSSymlinkDetected, domi18n.BoundStr("path", label))
	default:
		return domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyOSFSTightenUnsupported, domi18n.BoundStr("path", label))
	}
	if err := unix.Fchmod(fd, wantMode); err != nil {
		return osfsutil.MapOSError(domi18n.Wrap(err, domi18n.KeyOSFSTightenFailed, domi18n.BoundStr("path", label)))
	}
	return nil
}
