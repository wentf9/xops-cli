//go:build windows

package osfs

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/windows"

	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/osfs/internal/winpipe"
	"github.com/wentf9/xops-cli/core/ports"
)

const winPipeOpenFlags = windows.FILE_FLAG_OVERLAPPED | windows.SECURITY_SQOS_PRESENT | windows.SECURITY_IDENTIFICATION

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
		if cErr == nil {
			return true, nil
		}
		if errors.Is(cErr, windows.ERROR_PIPE_BUSY) {
			return false, nil
		}
		return false, mapWindowsOpenError(norm, cErr)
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
		if err != nil {
			return osfsutil.MapOSError(err)
		}
		return fmt.Errorf("%w: invalid Windows named pipe path %s", ErrNotSocket, norm)
	}
	currSID, err := CurrentProcessUserSID()
	if err != nil {
		return osfsutil.WrapOp(ErrUnauthorizedPeer, err, "CurrentProcessUserSID")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return osfsutil.WrapOp(ErrUnauthorizedPeer, cmp.Or(err, ErrInsecurePermissions), "GetSecurityInfo")
	}
	if err := verifySecurityDescriptorACL(sd, currSID, WindowsACLPipeServerSafe, 0, false, false, norm, ErrUnauthorizedPeer); err != nil {
		return err
	}
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(h, &pid); err == nil && pid != 0 {
		if peerSID, pErr := ProcessUserSID(pid); pErr == nil && !IsTrustedPrincipalSID(peerSID, currSID) {
			return fmt.Errorf("%w: peer process PID %d user SID is not trusted", ErrUnauthorizedPeer, uint64(pid))
		}
	}
	return nil
}
