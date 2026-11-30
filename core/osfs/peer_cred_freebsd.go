//go:build freebsd

package osfs

import (
	"errors"

	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"golang.org/x/sys/unix"
)

func maxUnixSocketPathBytesOS() int   { return 103 } // FreeBSD sockaddr_un.sun_path = 104 - 1
func isBSDFileTypeErr(err error) bool { return errors.Is(err, unix.EFTYPE) }

// queryPeerCredFD 在 FreeBSD 上经 LOCAL_PEERCRED 查询本地 AF_UNIX 对端 UID/GID。
func queryPeerCredFD(fd uintptr) (PeerCred, error) {
	xucred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return osfsutil.Zero[PeerCred](), osfsutil.WrapOp(ErrUnauthorizedPeer, err, "getsockopt(LOCAL_PEERCRED)")
	}
	hasGID := xucred.Ngroups > 0
	return osfsutil.NewPeerCred(xucred.Uid, osfsutil.PickIf(hasGID, xucred.Groups[0], 0), 0, true, hasGID, false), nil
}
