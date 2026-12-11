//go:build darwin

package osfs

import (
	"errors"

	"golang.org/x/sys/unix"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
)

func maxUnixSocketPathBytesOS() int   { return len(unix.RawSockaddrUnix{}.Path) - 1 }
func isBSDFileTypeErr(err error) bool { return errors.Is(err, unix.EFTYPE) }

func queryPeerCredFD(fd uintptr) (PeerCred, error) {
	xucred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return algebraic.Zero[PeerCred](), osfsutil.WrapOp(ErrUnauthorizedPeer, err, "getsockopt(LOCAL_PEERCRED)")
	}
	hasGID := xucred.Ngroups > 0
	var gid uint32
	if hasGID {
		gid = xucred.Groups[0]
	}
	pid, pidErr := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	hasPID := pidErr == nil && pid > 0
	var peerPID uint32
	if hasPID {
		peerPID = uint32(pid)
	}
	return osfsutil.NewPeerCred(xucred.Uid, gid, peerPID, true, hasGID, hasPID), nil
}
