//go:build !unix && !windows

package vaultagent

import (
	"errors"
	"os"

	"github.com/wentf9/xops-cli/core/ports"
)

func isSocketUnavailableErr(err error) bool {
	return errors.Is(err, ports.ErrNotFound) || errors.Is(err, os.ErrNotExist)
}
