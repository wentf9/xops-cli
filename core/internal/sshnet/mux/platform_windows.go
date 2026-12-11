//go:build windows

package mux

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"

	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func isMuxUnavailableErr(err error) bool {
	return errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, ports.ErrNotFound) ||
		errors.Is(err, windows.WSAECONNREFUSED) ||
		errors.Is(err, windows.WSAECONNRESET) ||
		errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_PATH_NOT_FOUND) ||
		errors.Is(err, osfs.ErrNotSocket)
}

func formatPeerDetail(cred osfs.PeerCred) string {
	pid, hasPID := cred.PID()
	if hasPID {
		return fmt.Sprintf("windows(pid=%d)", pid)
	}
	return "windows(verified)"
}
