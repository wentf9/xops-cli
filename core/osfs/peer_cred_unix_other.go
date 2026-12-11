//go:build unix && !linux && !darwin && !freebsd

package osfs

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
)

func maxUnixSocketPathBytesOS() int { return 103 }
func isBSDFileTypeErr(error) bool   { return false }
func queryPeerCredFD(uintptr) (PeerCred, error) {
	return algebraic.Zero[PeerCred](), osfsutil.WrapS(ErrUnauthorizedPeer, ErrUnsupportedPeerCred)
}
