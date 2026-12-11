//go:build linux

package osfs

import (
	"golang.org/x/sys/unix"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
)

func maxUnixSocketPathBytesOS() int { return len(unix.RawSockaddrUnix{}.Path) - 1 }
func isBSDFileTypeErr(error) bool   { return false }

func queryPeerCredFD(fd uintptr) (PeerCred, error) {
	ucred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return algebraic.Zero[PeerCred](), osfsutil.WrapOp(ErrUnauthorizedPeer, err, "getsockopt(SO_PEERCRED)")
	}
	return osfsutil.NewPeerCred(ucred.Uid, ucred.Gid, uint32(ucred.Pid), true, true, ucred.Pid > 0), nil
}
