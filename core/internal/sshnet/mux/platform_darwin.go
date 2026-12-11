//go:build darwin

package mux

import (
	"fmt"

	"github.com/wentf9/xops-cli/core/osfs"
)

func formatPeerDetail(cred osfs.PeerCred) string {
	uid, _ := cred.UID()
	pid, hasPID := cred.PID()
	if hasPID {
		return fmt.Sprintf("darwin(uid=%d,pid=%d)", uid, pid)
	}
	return fmt.Sprintf("darwin(uid=%d)", uid)
}
