//go:build unix

package osfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/unix"
)

func HostLocalPathFlavor() pathalg.LocalPathFlavor { return pathalg.LocalPathFlavorPOSIX }

func localPathToNativeOS(kind pathalg.LocalPathKind, raw string) (string, error) {
	if kind == pathalg.LocalPathWindowsDrive {
		return "", fmt.Errorf("%w: path %s is not supported on this platform", ports.ErrInvalidArgument, raw)
	}
	return raw, nil
}
func unlockFileOS(f *os.File) error { return flockFileUnix(f, unix.LOCK_UN) }
func openLeafInRootOS(root *os.Root, dest pathalg.LocalRootedDest, op rootLeafOp, perm fs.FileMode) (*os.File, error) {
	flags := [8]int{
		leafOpRead:           unix.O_RDONLY | unix.O_NONBLOCK,
		leafOpCreateExcl:     unix.O_RDWR | unix.O_CREAT | unix.O_EXCL,
		leafOpAppend:         unix.O_WRONLY | unix.O_CREAT | unix.O_APPEND | unix.O_NONBLOCK,
		leafOpAppendExisting: unix.O_WRONLY | unix.O_APPEND | unix.O_NONBLOCK,
		leafOpWriteChunk:     unix.O_RDWR | unix.O_CREAT | unix.O_NONBLOCK,
		leafOpLockRO:         unix.O_RDONLY | unix.O_NONBLOCK,
		leafOpLockRW:         unix.O_RDWR | unix.O_NONBLOCK,
		leafOpLockCreate:     unix.O_RDWR | unix.O_CREAT | unix.O_NONBLOCK,
	}
	return openLeafInRootUnix(root, dest, flags[op], perm)
}
func openatNoFollow(dirFD int, name string, flags int, mode uint32) (int, error) {
	for n, retry := 0, flags&(unix.O_CREAT|unix.O_EXCL) == unix.O_CREAT; ; {
		fd, err := unix.Openat(dirFD, name, flags, mode)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if !retry || !errors.Is(err, unix.ENOENT) || n >= 32 { // macOS XNU/APFS concurrent O_CREAT spurious ENOENT.
			return fd, err
		}
		n++
		runtime.Gosched()
	}
}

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

// Tolerates OS ancestor symlinks (e.g. macOS /tmp -> /private/tmp) while rejecting leaf or newly created symlinks.
func ensureDirRawUnix(nativeDir string, mode fs.FileMode) error {
	if nativeDir == "" {
		return fmt.Errorf("%w: dir must not be empty", ports.ErrInvalidArgument)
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
				return false, fmt.Errorf("%w: %s is not a directory", ports.ErrNotRegularFile, cur)
			}
			return true, nil
		}
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, osfsutil.MapOSError(err)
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
		return fmt.Errorf("%w: %s is not a regular file", ports.ErrNotRegularFile, rel)
	}
	if clearNonblock {
		return osfsutil.MapOSError(unix.SetNonblock(fd, false))
	}
	return nil
}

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
		return 0, fmt.Errorf("%w: %s is not a regular file", ports.ErrNotRegularFile, rel)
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
	flags := os.O_RDONLY | unix.O_NONBLOCK
	if rejectSymlink {
		flags |= unix.O_NOFOLLOW
	}
	f, err := os.OpenFile(nativePath, flags, 0)
	if err != nil {
		return nil, 0, mapUnixOpenError(err)
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		if err != nil {
			return nil, 0, osfsutil.MapOSError(err)
		}
		return nil, 0, fmt.Errorf("%w: %s is not a regular file", ports.ErrNotRegularFile, nativePath)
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
func mapRootOpenErrorOS(_ string, err error) error { return mapUnixOpenError(err) }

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
	how := unix.LOCK_SH | unix.LOCK_NB
	if exclusive {
		how = unix.LOCK_EX | unix.LOCK_NB
	}
	err := flockFileUnix(f, how)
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
		if errors.Is(err, fs.ErrNotExist) {
			return osfsutil.PhysicalNodeProbe{}, nil
		}
		return osfsutil.PhysicalNodeProbe{}, osfsutil.MapOSError(err)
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
	} else if err != nil {
		err = osfsutil.MapOSError(err)
	} else {
		err = osfsutil.ErrNullDeviceTypeMismatch(ErrInsecurePermissions, "char_device", uint64(st.Mode&unix.S_IFMT))
	}
	_ = unix.Close(fd)
	return nil, err
}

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
		return fmt.Errorf("%w: refusing to tighten permissions on %s: not owned by current user", ports.ErrPermissionDenied, label)
	}
	var wantMode uint32
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		wantMode = 0o700
	case unix.S_IFREG:
		if dirOnly {
			return fmt.Errorf("%w: %s is not a directory", ports.ErrNotRegularFile, label)
		}
		wantMode = 0o600
	case unix.S_IFLNK:
		return fmt.Errorf("%w: %s is a symbolic link or reparse point", ports.ErrSymlinkRejected, label)
	default:
		return fmt.Errorf("%w: refusing to tighten permissions on %s: target is neither regular file nor directory", ports.ErrNotRegularFile, label)
	}
	if err := unix.Fchmod(fd, wantMode); err != nil {
		return osfsutil.MapOSError(fmt.Errorf("failed to tighten owner-only permissions on %s: %w", label, err))
	}
	return nil
}
