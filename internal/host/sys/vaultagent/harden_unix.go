//go:build unix && !linux

package vaultagent

import (
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/sys/unix"
)

func HardenProcessMemory() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return i18n.Wrap(err, i18n.KeyHostSysSyscallFailed, i18n.Str("call", "setrlimit_core"))
	}
	return nil
}
