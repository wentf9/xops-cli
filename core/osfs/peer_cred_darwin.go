//go:build darwin

package osfs

import (
	"errors"

	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"golang.org/x/sys/unix"
)

func maxUnixSocketPathBytesOS() int   { return 103 } // Darwin sockaddr_un.sun_path = 104 - 1
func isBSDFileTypeErr(err error) bool { return errors.Is(err, unix.EFTYPE) }

// queryPeerCredFD 在 macOS 上经 LOCAL_PEERCRED 与 LOCAL_PEERPID 查询本地 AF_UNIX 对端凭据。
func queryPeerCredFD(fd uintptr) (PeerCred, error) {
	xucred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return osfsutil.Zero[PeerCred](), osfsutil.WrapOp(ErrUnauthorizedPeer, err, "getsockopt(LOCAL_PEERCRED)")
	}
	hasGID := xucred.Ngroups > 0
	pid, pidErr := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	hasPID := pidErr == nil && pid > 0
	return osfsutil.NewPeerCred(xucred.Uid, osfsutil.PickIf(hasGID, xucred.Groups[0], 0), osfsutil.PickIf(hasPID, uint32(pid), 0), true, hasGID, hasPID), nil
}
