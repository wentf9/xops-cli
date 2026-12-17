//go:build unix

package sys

import (
	"errors"
	"syscall"
)

func IsReadOnlyFSErr(err error) bool {
	return errors.Is(err, syscall.EROFS)
}

func IsConnResetErr(err error) bool {
	return errors.Is(err, syscall.ECONNRESET)
}

func ReadOnlyFSErr() error {
	return syscall.EROFS
}

func ConnResetErr() error {
	return syscall.ECONNRESET
}
