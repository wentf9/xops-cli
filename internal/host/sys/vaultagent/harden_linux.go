//go:build linux

package vaultagent

import (
	"errors"

	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/sys/unix"
)

func HardenProcessMemory() error {
	var prctlErr, rlimitErr error
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		prctlErr = i18n.Wrap(err, i18n.KeyHostSysSyscallFailed, i18n.Str("call", "prctl_set_dumpable"))
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		rlimitErr = i18n.Wrap(err, i18n.KeyHostSysSyscallFailed, i18n.Str("call", "setrlimit_core"))
	}
	return errors.Join(prctlErr, rlimitErr)
}
