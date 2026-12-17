//go:build windows

package sys

import (
	"errors"

	"golang.org/x/sys/windows"
)

func IsReadOnlyFSErr(err error) bool {
	return errors.Is(err, windows.ERROR_WRITE_PROTECT)
}

func IsConnResetErr(err error) bool {
	return errors.Is(err, windows.WSAECONNRESET)
}

func ReadOnlyFSErr() error {
	return windows.ERROR_WRITE_PROTECT
}

func ConnResetErr() error {
	return windows.WSAECONNRESET
}
