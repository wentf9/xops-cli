//go:build unix

package vaultagent

import (
	"errors"
	"os"
	"syscall"

	"github.com/wentf9/xops-cli/core/ports"
)

func isSocketUnavailableErr(err error) bool {
	return errors.Is(err, ports.ErrNotFound) ||
		errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, syscall.ENOENT) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET)
}
