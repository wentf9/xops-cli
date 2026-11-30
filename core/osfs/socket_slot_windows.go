//go:build windows

package osfs

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"unsafe"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/windows"
)

const (
	windowsSocketDirLockName        = ".xops-socket-slot.lock"
	sioAFUnixGetPeerPID      uint32 = windows.IOC_OUT | windows.IOC_VENDOR | 256
)

func maxUnixSocketPathBytesOS() int { return 107 } // Windows <afunix.h> UNIX_PATH_MAX - 1

// socketFileID 在 Windows 上以急切读取的 (VolumeSerialNumber, FileIndexHigh, FileIndexLow)
// 锚定套接字身份，规避 Go os.Lstat 延迟 loadFileId 的 TOCTOU 竞态。
type socketFileID struct {
	vol, idxHi, idxLo uint32
	valid             bool
}

type socketDirToken struct{}

func sameSocketFileID(a, b socketFileID) bool { return a.valid && b.valid && a == b }
func validateControlSocketPathOS(raw string) (ControlSocketPath, error) {
	return ValidateWindowsControlSocketPath(raw, maxUnixSocketPathBytesOS())
}
func verifySocketTargetBeforeDialOS(nativePath string) error {
	return VerifyOwnerOnlySocketByHandle(nativePath)
}
func isConnRefusedOS(err error) bool { return errors.Is(err, windows.WSAECONNREFUSED) }
func isAddrInUseOS(err error) bool   { return errors.Is(err, windows.WSAEADDRINUSE) }
func isSocketUnlinkRetryableOS(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED)
}
func disableUnixListenerAutoUnlinkOS(uln *net.UnixListener) { uln.SetUnlinkOnClose(false) }
func inspectSocketEntryOS(nativePath string) (socketFileID, SocketProbeStatus, error) {
	handle, info, openErr := openObjectHandleInfoNoFollow(nativePath, windows.READ_CONTROL)
	if openErr != nil {
		if mapped := mapWindowsOpenError(nativePath, openErr); errors.Is(mapped, ports.ErrNotFound) {
			return socketFileID{}, SocketProbeMissing, nil
		} else {
			return socketFileID{}, SocketProbeUnknown, mapped
		}
	}
	defer func() { _ = windows.CloseHandle(handle) }()
	id := socketFileID{vol: info.VolumeSerialNumber, idxHi: info.FileIndexHigh, idxLo: info.FileIndexLow, valid: true}
	return id, osfsutil.PickIf(verifyAFUnixReparseHandle(handle, nativePath) != nil, SocketProbeNotSocket, SocketProbeUnknown), nil
}

//xops:syncclosure
func withSocketDirLockConfinedOS(ctx context.Context, dir, confineRoot string, createDir bool, fn func(socketDirToken) error) error {
	if confineRoot != "" {
		if err := ensureConfinedDirWin(dir, confineRoot, createDir); err != nil {
			return err
		}
	} else if createDir {
		if err := EnsureOwnerOnlyDirectory(dir); err != nil {
			return err
		}
	} else if err := verifyOwnerOnlyPathByHandle(dir, true, false, nil); err != nil {
		return err
	}
	f, err := createWindowsOwnerOnlyFile(filepath.Join(dir, windowsSocketDirLockName), windows.OPEN_ALWAYS)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := lockFileWithContext(ctx, f, true); err != nil {
		return err
	}
	defer func() { _ = unlockFileOS(f) }()
	return fn(socketDirToken{})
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

func ensureConfinedDirWin(dir, confineRoot string, createDir bool) error {
	relSegs, err := osfsutil.RelSegmentsUnderRoot(confineRoot, dir, true, ports.ErrPermissionDenied)
	if err != nil {
		return err
	}
	osRoot, err := os.OpenRoot(confineRoot)
	if err != nil {
		return mapWindowsOpenError(confineRoot, err)
	}
	defer func() { _ = osRoot.Close() }()
	if createDir {
		for i, seg := range relSegs {
			if mErr := mkdirSegmentInRootOS(osRoot, relSegs[:i], seg, defaultDirPerm); mErr != nil && !errors.Is(mErr, ports.ErrAlreadyExists) {
				return mErr
			}
		}
	}
	if err := withParentDirHandleWin(osRoot, relSegs, func(windows.Handle) error { return nil }); err != nil {
		return err
	}
	within, err := IsPathWithinRoot(dir, confineRoot)
	return osfsutil.CheckSocketWithinRoot(within, err, dir)
}

func verifySocketConfinedWin(addr, confineRoot string) error {
	if confineRoot == "" {
		return nil
	}
	within, err := IsPathWithinRoot(addr, confineRoot)
	return osfsutil.CheckSocketWithinRoot(within, err, addr)
}

func listenSocketLockedOS(ctx context.Context, path ControlSocketPath, opts resolvedSocketSlotOptions, _ socketDirToken) (*net.UnixListener, socketFileID, error) {
	// Windows AF_UNIX 仅支持 Owner-Only DACL 与同 SID 校验，严禁静默忽略非属主权限位或放权策略。
	if opts.peerPolicy != SocketPeerOwnerOnly || opts.filePerm&0o077 != 0 {
		return nil, socketFileID{}, domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "windows_streamlocal_non_owner_mask"))
	}
	addr := path.NativePath()
	if err := verifySocketConfinedWin(addr, opts.confineRoot); err != nil {
		return nil, socketFileID{}, err
	}
	uln, err := listenUnixWithConfig(ctx, addr, net.ListenConfig{})
	if err != nil {
		return nil, socketFileID{}, err
	}
	if err := errors.Join(verifySocketConfinedWin(addr, opts.confineRoot), HardenSocketOwnerOnly(addr), VerifyOwnerOnlySocketByHandle(addr)); err != nil {
		return nil, socketFileID{}, cleanupSocketBind(uln, addr, err)
	}
	origID, status, err := inspectSocketEntryOS(addr)
	if err != nil || status != SocketProbeUnknown || !origID.valid {
		return nil, socketFileID{}, cleanupSocketBind(uln, addr, osfsutil.PickIf[error](err != nil, err, ErrNotSocket))
	}
	return uln, origID, nil
}

// queryPeerCredFD 在 Windows 上经 WSAIoctl(SIO_AF_UNIX_GETPEERPID) 查询对端 PID。
// Windows afunix.sys/afd.sys 写入 4 字节 ULONG PID 后可能保持 bytesReturned == 0，
// 因此仅当调用成功、bytesReturned 为 0 或 4 且 peerPID != 0 时放行，其余一律 fail-closed。
func queryPeerCredFD(fd uintptr) (PeerCred, error) {
	var peerPID, bytesReturned uint32
	err := windows.WSAIoctl(windows.Handle(fd), sioAFUnixGetPeerPID, nil, 0,
		(*byte)(unsafe.Pointer(&peerPID)), uint32(unsafe.Sizeof(peerPID)), &bytesReturned, nil, 0)
	if err != nil {
		if errors.Is(err, windows.WSAEOPNOTSUPP) || errors.Is(err, windows.WSAEINVAL) || errors.Is(err, windows.WSAENOPROTOOPT) {
			return osfsutil.Zero[PeerCred](), osfsutil.WrapS(ErrUnauthorizedPeer, osfsutil.WrapS(ErrUnsupportedPeerCred, err))
		}
		return osfsutil.Zero[PeerCred](), osfsutil.WrapOp(ErrUnauthorizedPeer, err, "WSAIoctl(SIO_AF_UNIX_GETPEERPID)")
	}
	if (bytesReturned != 0 && bytesReturned != uint32(unsafe.Sizeof(peerPID))) || peerPID == 0 {
		return osfsutil.Zero[PeerCred](), osfsutil.ErrField(ErrUnauthorizedPeer, "peer_pid")
	}
	return osfsutil.NewPeerCred(0, 0, peerPID, false, false, true), nil
}

// verifyPeerCurrentUserFD 在 Windows 上核验对端进程令牌用户 SID 与当前进程一致（fail-closed）。
func verifyPeerCurrentUserFD(fd uintptr) (PeerCred, error) {
	cred, err := queryPeerCredFD(fd)
	peerPID, _ := cred.PID()
	if err != nil || peerPID == uint32(os.Getpid()) {
		return cred, err
	}
	currSID, err := CurrentProcessUserSID()
	if err != nil {
		return osfsutil.Zero[PeerCred](), osfsutil.WrapOp(ErrUnauthorizedPeer, err, "CurrentProcessUserSID")
	}
	peerSID, err := ProcessUserSID(peerPID)
	if err != nil {
		return osfsutil.Zero[PeerCred](), osfsutil.WrapOp(ErrUnauthorizedPeer, err, "ProcessUserSID")
	}
	if !peerSID.IsValid() || !currSID.IsValid() || !peerSID.Equals(currSID) {
		return osfsutil.Zero[PeerCred](), domi18n.EF(ErrUnauthorizedPeer, domi18n.KeyOSFSPeerSIDMismatch, domi18n.Uint64("pid", uint64(peerPID)))
	}
	return cred, nil
}
