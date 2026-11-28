//go:build windows

package osfs

import (
	"context"
	"errors"
	"net"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/osfs/internal/winpipe"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/windows"
)

const winPipeOpenFlags = windows.FILE_FLAG_OVERLAPPED | windows.SECURITY_SQOS_PRESENT | windows.SECURITY_IDENTIFICATION

// DialWindowsNamedPipeVerified 以受控 QoS 与服务端所有者/DACL 强校验拨号本地 Windows 命名管道（\\.\pipe\<name>），
// 并以全双工独立重叠 I/O 封装为无数据竞争的 net.Conn。
func DialWindowsNamedPipeVerified(ctx context.Context, pipePath string) (net.Conn, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	norm, err := osfsutil.NormalizeWindowsNamedPipePath(pipePath)
	if err != nil {
		return nil, err
	}
	pathPtr, err := windows.UTF16PtrFromString(norm)
	if err != nil {
		return nil, osfsutil.WrapS(ports.ErrInvalidArgument, err)
	}
	var h windows.Handle
	if err = osfsutil.RetryLockBackoff(ctx, func() (bool, error) {
		handle, cErr := windows.CreateFile(pathPtr, windows.FILE_GENERIC_READ|windows.FILE_WRITE_DATA, 0, nil, windows.OPEN_EXISTING, winPipeOpenFlags, 0)
		h = handle
		return cErr == nil, osfsutil.PickIf[error](cErr == nil || errors.Is(cErr, windows.ERROR_PIPE_BUSY), nil, mapWindowsOpenError(norm, cErr))
	}); err != nil {
		return nil, err
	}
	if err = verifyNamedPipeHandle(h, norm); err == nil {
		var conn *winpipe.Conn
		if conn, err = winpipe.NewConn(h, norm); err == nil {
			return conn, nil
		}
		err = osfsutil.MapOSError(err)
	}
	_ = windows.CloseHandle(h)
	return nil, err
}

func verifyNamedPipeHandle(h windows.Handle, norm string) error {
	if ft, err := windows.GetFileType(h); err != nil || ft != windows.FILE_TYPE_PIPE {
		return osfsutil.PickIf[error](err != nil, osfsutil.MapOSError(err), domi18n.EF(ErrNotSocket, domi18n.KeyOSFSNamedPipeInvalid, domi18n.BoundStr("path", norm)))
	}
	currSID, err := CurrentProcessUserSID()
	if err != nil {
		return osfsutil.WrapOp(ErrUnauthorizedPeer, err, "CurrentProcessUserSID")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return osfsutil.WrapOp(ErrUnauthorizedPeer, osfsutil.PickIf[error](err != nil, err, ErrInsecurePermissions), "GetSecurityInfo")
	}
	if err := verifySecurityDescriptorACL(sd, currSID, WindowsACLPipeServerSafe, 0, false, false, norm, ErrUnauthorizedPeer); err != nil {
		return err
	}
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(h, &pid); err == nil && pid != 0 {
		if peerSID, pErr := ProcessUserSID(pid); pErr == nil && !IsTrustedPrincipalSID(peerSID, currSID) {
			return domi18n.EF(ErrUnauthorizedPeer, domi18n.KeyOSFSPeerSIDMismatch, domi18n.Uint64("pid", uint64(pid)))
		}
	}
	return nil
}
