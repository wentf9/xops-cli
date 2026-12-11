//go:build unix && !linux && !darwin && !freebsd

package mux

import (
	"fmt"

	"github.com/wentf9/xops-cli/core/osfs"
)

func formatPeerDetail(cred osfs.PeerCred) string {
	uid, _ := cred.UID()
	return fmt.Sprintf("unix(uid=%d)", uid)
}
