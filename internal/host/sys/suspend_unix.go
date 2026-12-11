//go:build unix

package sys

import (
	"os"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/sys/unix"
)

type suspendProcessSnapshot struct {
	pid           int
	ppid          int
	pgrp          int
	sid           int
	sidErr        error
	parentSID     int
	parentSIDErr  error
	parentPGRP    int
	parentPGRPErr error
}

func checkSuspendProcessGroupOS() (security.Verdict, error) {
	pid := os.Getpid()
	ppid := os.Getppid()
	pgrp := unix.Getpgrp()
	sid, sidErr := unix.Getsid(0)
	var (
		parentSID     int
		parentSIDErr  error
		parentPGRP    int
		parentPGRPErr error
	)
	if ppid > 1 {
		parentSID, parentSIDErr = unix.Getsid(ppid)
		parentPGRP, parentPGRPErr = unix.Getpgid(ppid)
	}
	return evaluateSuspendProcessGroup(suspendProcessSnapshot{
		pid:           pid,
		ppid:          ppid,
		pgrp:          pgrp,
		sid:           sid,
		sidErr:        sidErr,
		parentSID:     parentSID,
		parentSIDErr:  parentSIDErr,
		parentPGRP:    parentPGRP,
		parentPGRPErr: parentPGRPErr,
	})
}

// evaluateSuspendProcessGroup 按 POSIX 孤儿进程组规则判定可挂起性：须非会话首进程/首组且父进程同会话异进程组，否则 SIGTSTP 无法安全恢复。
func evaluateSuspendProcessGroup(s suspendProcessSnapshot) (security.Verdict, error) {
	if s.pid <= 0 || s.ppid <= 1 || s.pgrp <= 0 {
		return security.VerdictDeny, ErrOrphanedProcessGroup
	}
	if s.sidErr != nil {
		return security.VerdictDeny, domi18n.WrapSentinel(ErrOrphanedProcessGroup, i18n.Wrap(s.sidErr, i18n.KeyHostSysSyscallFailed, i18n.Str("call", "getsid(0)")))
	}
	if s.sid <= 0 || s.pid == s.sid || s.pgrp == s.sid {
		return security.VerdictDeny, ErrOrphanedProcessGroup
	}
	if s.parentSIDErr != nil {
		return security.VerdictDeny, domi18n.WrapSentinel(ErrOrphanedProcessGroup, i18n.Wrap(s.parentSIDErr, i18n.KeyHostSysSyscallFailed, i18n.Str("call", "getsid(ppid)")))
	}
	if s.parentSID <= 0 || s.parentSID != s.sid {
		return security.VerdictDeny, ErrOrphanedProcessGroup
	}
	if s.parentPGRPErr != nil {
		return security.VerdictDeny, domi18n.WrapSentinel(ErrOrphanedProcessGroup, i18n.Wrap(s.parentPGRPErr, i18n.KeyHostSysSyscallFailed, i18n.Str("call", "getpgid(ppid)")))
	}
	if s.parentPGRP <= 0 || s.parentPGRP == s.pgrp {
		return security.VerdictDeny, ErrOrphanedProcessGroup
	}
	return security.VerdictAllow, nil
}
