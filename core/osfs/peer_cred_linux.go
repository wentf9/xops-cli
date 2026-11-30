//go:build linux

package osfs

import (
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"golang.org/x/sys/unix"
)

func maxUnixSocketPathBytesOS() int { return 107 } // Linux sockaddr_un.sun_path = 108 - 1
func isBSDFileTypeErr(error) bool   { return false }

// queryPeerCredFD 在 Linux 上经 SO_PEERCRED 查询本地 AF_UNIX 对端 UID/GID/PID。
func queryPeerCredFD(fd uintptr) (PeerCred, error) {
	ucred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return osfsutil.Zero[PeerCred](), osfsutil.WrapOp(ErrUnauthorizedPeer, err, "getsockopt(SO_PEERCRED)")
	}
	return osfsutil.NewPeerCred(ucred.Uid, ucred.Gid, uint32(ucred.Pid), true, true, ucred.Pid > 0), nil
}
