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

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/unix"
)

type socketFileID = os.FileInfo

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
	switch {
	case err != nil:
		return err
	case status == SocketProbeMissing:
		return osfsutil.MapOSError(os.ErrNotExist)
	case status == SocketProbeNotSocket:
		return domi18n.EF(ErrNotSocket, domi18n.KeyOSFSNotUnixSocket, domi18n.BoundStr("path", nativePath))
	}
	return nil
}

//xops:syncclosure
func withSocketDirLockOS(ctx context.Context, dir string, createDir bool, fn func() error) error {
	if createDir {
		if err := ensureDirRawUnix(dir, defaultDirPerm); err != nil {
			return err
		}
	}
	dirFile, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return osfsutil.MapOSError(err)
	}
	defer func() { _ = dirFile.Close() }()
	if err := lockFileWithContext(ctx, dirFile, true); err != nil {
		return err
	}
	defer func() { _ = unlockFileOS(dirFile) }()
	return fn()
}

// listenSocketLockedOS 在目录排他锁内以「同目录 0o700 私有暂存目录 -> 预 fchmod 绑定 -> os.Chmod -> 原子 os.Link」
// 消除 Unix bind->chmod 权限暴露窗口（0 syscall.Umask、0 fchdir）；超长路径仅在属主 0o700 私有父目录内允许回退直绑，
// 共享父目录下严格 fail-closed 返回 ErrControlPathTooLong。
func listenSocketLockedOS(ctx context.Context, path ControlSocketPath, opts resolvedSocketSlotOptions) (*net.UnixListener, socketFileID, error) {
	dir, target := path.Dir(), path.NativePath()
	tok, err := osfsutil.RandomHexToken(4)
	if err != nil {
		return nil, nil, err
	}
	stageName := ".xs" + tok
	stageDir := filepath.Join(dir, stageName)
	stageSock := filepath.Join(stageDir, "s")
	if len(stageSock) <= maxUnixSocketPathBytesOS() {
		return listenUnixStagedOS(ctx, dir, stageName, stageDir, stageSock, target, opts.filePerm)
	}
	return listenUnixLongPathDirectOS(ctx, dir, target, len(stageSock), opts.filePerm)
}

func listenUnixStagedOS(ctx context.Context, dir, stageName, stageDir, stageSock, target string, filePerm fs.FileMode) (*net.UnixListener, socketFileID, error) {
	dirFile, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, osfsutil.MapOSError(err)
	}
	defer func() { _ = dirFile.Close() }()
	if err := createPrivateStageDirUnix(dirFile, stageName, stageDir); err != nil {
		return nil, nil, err
	}
	published := false
	defer func() {
		if !published {
			_ = os.Remove(stageSock)
			_ = os.Remove(stageDir)
		}
	}()
	uln, origID, err := bindUnixDirect(ctx, stageSock, filePerm)
	if err != nil {
		return nil, nil, err
	}
	if lErr := os.Link(stageSock, target); lErr != nil {
		mapped := osfsutil.PickIf(errors.Is(lErr, os.ErrExist),
			domi18n.EF(ErrSlotOccupied, domi18n.KeyOSFSSlotOccupiedAt, domi18n.BoundStr("path", target)),
			osfsutil.MapOSError(lErr))
		return nil, nil, cleanupSocketBind(uln, stageSock, mapped)
	}
	published = true
	_ = os.Remove(stageSock)
	_ = os.Remove(stageDir)
	return uln, origID, nil
}

func createPrivateStageDirUnix(dirFile *os.File, stageName, stageDir string) error {
	if err := unix.Mkdirat(int(dirFile.Fd()), stageName, uint32(defaultDirPerm)); err != nil {
		runtime.KeepAlive(dirFile)
		return osfsutil.MapOSError(err)
	}
	if err := os.Chmod(stageDir, defaultDirPerm); err != nil {
		_ = os.Remove(stageDir)
		return osfsutil.MapOSError(err)
	}
	var st unix.Stat_t
	err := unix.Fstatat(int(dirFile.Fd()), stageName, &st, unix.AT_SYMLINK_NOFOLLOW)
	runtime.KeepAlive(dirFile)
	if err != nil {
		_ = os.Remove(stageDir)
		return osfsutil.MapOSError(err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || !isOwnedPrivateModeUnix(st.Uid, fs.FileMode(st.Mode)) {
		_ = os.Remove(stageDir)
		return domi18n.WrapS(ports.ErrPermissionDenied, ErrInsecurePermissions,
			domi18n.KeyOSFSRootAccessDenied, domi18n.BoundStr("path", stageDir))
	}
	return nil
}

func listenUnixLongPathDirectOS(ctx context.Context, dir, target string, stageLen int, filePerm fs.FileMode) (*net.UnixListener, socketFileID, error) {
	dirFile, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, osfsutil.MapOSError(err)
	}
	defer func() { _ = dirFile.Close() }()
	var st unix.Stat_t
	fErr := unix.Fstat(int(dirFile.Fd()), &st)
	runtime.KeepAlive(dirFile)
	if fErr != nil {
		return nil, nil, osfsutil.MapOSError(fErr)
	}
	if !isOwnedPrivateModeUnix(st.Uid, fs.FileMode(st.Mode)) {
		return nil, nil, domi18n.EF(ErrControlPathTooLong, domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "socket_path"), domi18n.Int("size", stageLen), domi18n.Int("limit", maxUnixSocketPathBytesOS()))
	}
	return bindUnixDirect(ctx, target, filePerm)
}

func isOwnedPrivateModeUnix(uid uint32, mode fs.FileMode) bool {
	euid := os.Geteuid()
	return euid >= 0 && uint64(uid) == uint64(euid) && (mode&0o077) == 0
}

func bindUnixDirect(ctx context.Context, addr string, filePerm fs.FileMode) (*net.UnixListener, socketFileID, error) {
	uln, err := listenUnixWithPreChmod(ctx, addr, filePerm)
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

func listenUnixWithPreChmod(ctx context.Context, addr string, filePerm fs.FileMode) (*net.UnixListener, error) {
	return listenUnixWithConfig(ctx, addr, net.ListenConfig{Control: fchmodBeforeBindUnix(filePerm)})
}

func fchmodBeforeBindUnix(filePerm fs.FileMode) func(string, string, syscall.RawConn) error {
	return func(_, _ string, rawConn syscall.RawConn) error {
		var fchmodErr error
		if ctrlErr := rawConn.Control(func(fd uintptr) {
			fchmodErr = unix.Fchmod(int(fd), uint32(filePerm))
		}); ctrlErr != nil {
			return ctrlErr
		}
		// macOS/FreeBSD 对尚未 bind 的套接字调用 fchmod 返回 EINVAL/EOPNOTSUPP/ENOTSUP，
		// 此时由外层 0o700 私有暂存目录完整隔离窗口，绑定后立即执行 os.Chmod 精确落盘权限。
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
		return PeerCred{}, err
	}
	if err := osfsutil.ValidateSocketPeerUID(cred.IsValid(), cred.hasUID, cred.uid, uint32(os.Geteuid()), ErrUnauthorizedPeer); err != nil {
		return PeerCred{}, err
	}
	return cred, nil
}
