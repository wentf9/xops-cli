//go:build windows

package vaultagent

import (
	"errors"
	"os"

	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/windows"
)

func isSocketUnavailableErr(err error) bool {
	return errors.Is(err, ports.ErrNotFound) ||
		errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, windows.WSAECONNREFUSED) ||
		errors.Is(err, windows.WSAECONNRESET) ||
		errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}
