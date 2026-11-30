//go:build unix

package osfs

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/unix"
)

type (
	socketFileID   = os.FileInfo
	socketDirToken = int
)

func sameSocketFileID(a, b socketFileID) bool { return a != nil && b != nil && os.SameFile(a, b) }
func validateControlSocketPathOS(raw string) (ControlSocketPath, error) {
	return ValidateUnixControlSocketPath(raw, maxUnixSocketPathBytesOS())
}
func isConnRefusedOS(err error) bool                        { return errors.Is(err, syscall.ECONNREFUSED) }
func isAddrInUseOS(err error) bool                          { return errors.Is(err, syscall.EADDRINUSE) }
func isSocketUnlinkRetryableOS(error) bool                  { return false }
func disableUnixListenerAutoUnlinkOS(uln *net.UnixListener) { uln.SetUnlinkOnClose(false) }

func inspectSocketEntryOS(nativePath string) (socketFileID, SocketProbeStatus, error) {
	fi, err := os.Lstat(nativePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, SocketProbeMissing, nil
		}
		return nil, SocketProbeUnknown, osfsutil.MapOSError(err)
	}
	return fi, osfsutil.PickIf(fi.Mode()&fs.ModeSocket == 0, SocketProbeNotSocket, SocketProbeUnknown), nil
}

func verifySocketTargetBeforeDialOS(nativePath string) error {
	_, status, err := inspectSocketEntryOS(nativePath)
	return osfsutil.CheckSocketDialTarget(nativePath, uint8(status), err, ErrNotSocket)
}

//xops:syncclosure
func withSocketDirLockConfinedOS(ctx context.Context, dir, confineRoot string, createDir bool, fn func(dirFD int) error) error {
	if confineRoot != "" {
		return withConfinedDirLockUnix(ctx, dir, confineRoot, createDir, fn)
	}
	if createDir {
		if err := ensureDirRawUnix(dir, defaultDirPerm); err != nil {
			return err
		}
	}
	dirFile, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return mapUnixDirOpenError(unix.AT_FDCWD, dir, err)
	}
	defer func() { _ = dirFile.Close() }()
	err = runWithLockedDirFDUnix(ctx, int(dirFile.Fd()), dir, "", fn)
	runtime.KeepAlive(dirFile)
	return err
}

//xops:syncclosure
func withConfinedDirLockUnix(ctx context.Context, dir, confineRoot string, createDir bool, fn func(dirFD int) error) error {
	relSegs, err := osfsutil.RelSegmentsUnderRoot(confineRoot, dir, false, ports.ErrPermissionDenied)
	if err != nil {
		return err
	}
	osRoot, err := os.OpenRoot(confineRoot)
	if err != nil {
		return mapUnixOpenError(err)
	}
	defer func() { _ = osRoot.Close() }()
	rootF, err := osRoot.Open(".")
	if err != nil {
		return mapUnixOpenError(err)
	}
	defer func() { _ = rootF.Close() }()
	return stepDirChainUnix(rootF, relSegs, osfsutil.PickIf(createDir, defaultDirPerm, fs.FileMode(0)), func(dirFD int) error {
		return runWithLockedDirFDUnix(ctx, dirFD, dir, confineRoot, fn)
	})
}

//xops:syncclosure
func runWithLockedDirFDUnix(ctx context.Context, dirFD int, dir, confineRoot string, fn func(int) error) error {
	if err := osfsutil.RetryLockBackoff(ctx, func() (bool, error) {
		err := flockFDUnix(dirFD, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return err == nil, nil
		}
		return false, osfsutil.MapOSError(err)
	}); err != nil {
		return err
	}
	defer func() { _ = flockFDUnix(dirFD, unix.LOCK_UN) }()
	if confineRoot != "" {
		within, err := IsPathWithinRoot(dir, confineRoot)
		if err := osfsutil.CheckSocketWithinRoot(within, err, dir); err != nil {
			return err
		}
	}
	return fn(dirFD)
}

// listenSocketLockedOS 在目录排他锁内以「同目录 0o700 私有暂存目录（openat+fchmod+fstat 句柄级加固） -> 预 fchmod 绑定 ->
// 原子 unix.Linkat(stageFD,"s",dirFD,base,0) -> unix.Unlinkat 清理」消除权限暴露窗口与软链 TOCTOU；
// 受限沙箱模式（confineRoot!=""）下超长路径严格 fail-closed 拒绝未暂存直绑回退。
func listenSocketLockedOS(ctx context.Context, path ControlSocketPath, opts resolvedSocketSlotOptions, dirFD int) (*net.UnixListener, socketFileID, error) {
	dir, target := path.Dir(), path.NativePath()
	tok, err := osfsutil.RandomHexToken(4)
	if err != nil {
		return nil, nil, err
	}
	stageName := ".xs" + tok
	stageDir := filepath.Join(dir, stageName)
	stageSock := filepath.Join(stageDir, "s")
	if len(stageSock) <= maxUnixSocketPathBytesOS() {
		return listenUnixStagedOS(ctx, dirFD, stageName, stageDir, stageSock, path.Name(), target, opts.filePerm)
	}
	if opts.confineRoot != "" {
		return nil, nil, osfsutil.ErrSocketPathTooLong(ErrControlPathTooLong, len(stageSock), maxUnixSocketPathBytesOS())
	}
	return listenUnixLongPathDirectOS(ctx, dirFD, target, len(stageSock), opts.filePerm)
}

func listenUnixStagedOS(ctx context.Context, dirFD int, stageName, stageDir, stageSock, base, target string, filePerm fs.FileMode) (*net.UnixListener, socketFileID, error) {
	stageFD, err := createPrivateStageDirFDUnix(dirFD, stageName, stageDir)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = unix.Close(stageFD) }()
	cleanupStage := func() {
		_ = unix.Unlinkat(stageFD, "s", 0)
		_ = unix.Unlinkat(dirFD, stageName, unix.AT_REMOVEDIR)
	}
	defer cleanupStage()
	uln, origID, err := bindUnixDirect(ctx, stageSock, filePerm)
	if err != nil {
		return nil, nil, err
	}
	if lErr := unix.Linkat(stageFD, "s", dirFD, base, 0); lErr != nil {
		_ = uln.Close()
		return nil, nil, osfsutil.MapSocketLinkErr(target, lErr, errors.Is(lErr, unix.EEXIST) || errors.Is(lErr, os.ErrExist), ErrSlotOccupied)
	}
	return uln, origID, nil
}

// createPrivateStageDirFDUnix 通过 dirFD 原子创建并打开 0o700 私有暂存目录句柄，
// 在同一 stageFD 上完成属主核验、unix.Fchmod(0o700) 与 unix.Fstat 二次复核后返回持有的 stageFD，
// 供上层通过 unix.Linkat/Unlinkat 在内核句柄级完成零 TOCTOU 发布与清理。
func createPrivateStageDirFDUnix(dirFD int, stageName, stageDir string) (int, error) {
	if err := unix.Mkdirat(dirFD, stageName, uint32(defaultDirPerm)); err != nil {
		return -1, osfsutil.MapOSError(err)
	}
	stageFD, err := openatNoFollow(dirFD, stageName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Unlinkat(dirFD, stageName, unix.AT_REMOVEDIR)
		return -1, mapUnixDirOpenError(dirFD, stageName, err)
	}
	if err := hardenStageDirFDUnix(stageFD, stageDir); err != nil {
		_ = unix.Close(stageFD)
		_ = unix.Unlinkat(dirFD, stageName, unix.AT_REMOVEDIR)
		return -1, err
	}
	return stageFD, nil
}

func hardenStageDirFDUnix(stageFD int, stageDir string) error {
	var st unix.Stat_t
	if err := unix.Fstat(stageFD, &st); err != nil {
		return osfsutil.MapOSError(err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || !isOwnedByCurrentUserUnix(st.Uid) {
		return osfsutil.ErrStageDirAccessDenied(ErrInsecurePermissions, stageDir)
	}
	if err := unix.Fchmod(stageFD, uint32(defaultDirPerm)); err != nil {
		return osfsutil.MapOSError(err)
	}
	if err := unix.Fstat(stageFD, &st); err != nil {
		return osfsutil.MapOSError(err)
	}
	return osfsutil.PickIf[error](st.Mode&unix.S_IFMT == unix.S_IFDIR && isOwnedPrivateModeUnix(st.Uid, fs.FileMode(st.Mode)),
		nil, osfsutil.ErrStageDirAccessDenied(ErrInsecurePermissions, stageDir))
}

func listenUnixLongPathDirectOS(ctx context.Context, dirFD int, target string, stageLen int, filePerm fs.FileMode) (*net.UnixListener, socketFileID, error) {
	var st unix.Stat_t
	if err := unix.Fstat(dirFD, &st); err != nil {
		return nil, nil, osfsutil.MapOSError(err)
	}
	if !isOwnedPrivateModeUnix(st.Uid, fs.FileMode(st.Mode)) {
		return nil, nil, osfsutil.ErrSocketPathTooLong(ErrControlPathTooLong, stageLen, maxUnixSocketPathBytesOS())
	}
	return bindUnixDirect(ctx, target, filePerm)
}

func isOwnedByCurrentUserUnix(uid uint32) bool {
	euid := os.Geteuid()
	return euid >= 0 && uint64(uid) == uint64(euid)
}
func isOwnedPrivateModeUnix(uid uint32, mode fs.FileMode) bool {
	return isOwnedByCurrentUserUnix(uid) && (mode&0o077) == 0
}
func bindUnixDirect(ctx context.Context, addr string, filePerm fs.FileMode) (*net.UnixListener, socketFileID, error) {
	uln, err := listenUnixWithConfig(ctx, addr, net.ListenConfig{Control: fchmodBeforeBindUnix(filePerm)})
	if err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(addr, filePerm); err != nil {
		return nil, nil, cleanupSocketBind(uln, addr, osfsutil.MapOSError(err))
	}
	origID, err := os.Lstat(addr)
	if err != nil {
		return nil, nil, cleanupSocketBind(uln, addr, osfsutil.MapOSError(err))
	}
	return uln, origID, nil
}
func fchmodBeforeBindUnix(filePerm fs.FileMode) func(string, string, syscall.RawConn) error {
	return func(_, _ string, rawConn syscall.RawConn) error {
		var fchmodErr error
		if ctrlErr := rawConn.Control(func(fd uintptr) { fchmodErr = unix.Fchmod(int(fd), uint32(filePerm)) }); ctrlErr != nil {
			return ctrlErr
		}
		// macOS/FreeBSD 对尚未 bind 的套接字调用 fchmod 返回 EINVAL/EOPNOTSUPP/ENOTSUP，由 0o700 暂存目录与后续 os.Chmod 兜底。
		if fchmodErr != nil && !errors.Is(fchmodErr, unix.EINVAL) && !errors.Is(fchmodErr, unix.EOPNOTSUPP) && !errors.Is(fchmodErr, unix.ENOTSUP) {
			return fchmodErr
		}
		return nil
	}
}

// verifyPeerCurrentUserFD 在 Unix 上核验本地 AF_UNIX 对端 UID 与当前进程 EUID 一致。
func verifyPeerCurrentUserFD(fd uintptr) (PeerCred, error) {
	cred, err := queryPeerCredFD(fd)
	if err != nil {
		return osfsutil.Zero[PeerCred](), err
	}
	uid, hasUID := cred.UID()
	if err := osfsutil.ValidateSocketPeerUID(cred.IsValid(), hasUID, uid, uint32(os.Geteuid()), ErrUnauthorizedPeer); err != nil {
		return osfsutil.Zero[PeerCred](), err
	}
	return cred, nil
}
