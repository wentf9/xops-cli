//go:build !unix && !windows

package sys

import "errors"

var (
	errReadOnlyFSOther = errors.New("read-only file system")
	errConnResetOther  = errors.New("connection reset by peer")
)

func IsReadOnlyFSErr(err error) bool {
	return errors.Is(err, errReadOnlyFSOther)
}

func IsConnResetErr(err error) bool {
	return errors.Is(err, errConnResetOther)
}

func ReadOnlyFSErr() error {
	return errReadOnlyFSOther
}

func ConnResetErr() error {
	return errConnResetOther
}
