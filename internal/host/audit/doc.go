// Package audit 实现本地沙箱 JSONL 审计日志、进程锁追踪与跨进程崩溃对账适配器。
package audit

import (
	"bytes"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	defaultAuditFileName     = "audit.jsonl"
	defaultRunDirName        = "run"
	auditFilePerm            = fs.FileMode(0o600)
	runDirPerm               = fs.FileMode(0o700)
	defaultMaxAuditReadBytes = int64(64 << 20)
	maxAllowedAuditReadBytes = int64(256 << 20)
	defaultMaxLockReadBytes  = int64(4 << 20)
	maxAllowedLockReadBytes  = int64(32 << 20)
	defaultMaxLockLogLines   = 16384
	maxAllowedLockLogLines   = 262144
)

var (
	ErrCorruptAuditLog = i18n.Sentinel(i18n.KeyHostAuditCorruptLog)
)

type SinkSpec struct {
	ScopedFS        ports.ScopedRootFS
	RootDir         pathalg.LocalDir
	ProcessID       ports.ProcessInstanceID
	AuditFile       algebraic.Option[pathalg.LocalRootedDest]
	RunDir          algebraic.Option[pathalg.LocalRootedDest]
	MaxLockLogLines int
}

type ReconcilerSpec struct {
	ScopedFS      ports.ScopedRootFS
	RootDir       pathalg.LocalDir
	AuditFile     algebraic.Option[pathalg.LocalRootedDest]
	RunDir        algebraic.Option[pathalg.LocalRootedDest]
	MaxAuditBytes int64
	MaxLockBytes  int64
}

func resolveAuditPaths(auditOpt, runOpt algebraic.Option[pathalg.LocalRootedDest]) (auditDest, runDest pathalg.LocalRootedDest, err error) {
	if a, ok := auditOpt.Get(); ok {
		if !a.IsValid() {
			return algebraic.Zero[pathalg.LocalRootedDest](), algebraic.Zero[pathalg.LocalRootedDest](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "AuditFile"))
		}
		auditDest = a
	} else {
		auditDest, err = pathalg.ParseLocalRootedDest(defaultAuditFileName)
		if err != nil {
			return algebraic.Zero[pathalg.LocalRootedDest](), algebraic.Zero[pathalg.LocalRootedDest](), err
		}
	}
	if r, ok := runOpt.Get(); ok {
		if !r.IsValid() {
			return algebraic.Zero[pathalg.LocalRootedDest](), algebraic.Zero[pathalg.LocalRootedDest](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "RunDir"))
		}
		runDest = r
	} else {
		runDest, err = pathalg.ParseLocalRootedDest(defaultRunDirName)
		if err != nil {
			return algebraic.Zero[pathalg.LocalRootedDest](), algebraic.Zero[pathalg.LocalRootedDest](), err
		}
	}
	return auditDest, runDest, nil
}

func replayLockLog(raw []byte) []security.OperationID {
	active := make(map[security.OperationID]struct{})
	for line := range bytes.SplitSeq(raw, []byte{'\n'}) {
		s := strings.TrimSpace(strings.TrimSuffix(string(line), "\r"))
		if len(s) < 2 {
			continue
		}
		prefix, body := s[0], s[1:]
		if prefix != '+' && prefix != '-' {
			continue
		}
		opID, err := security.ParseOperationID(body)
		if err != nil {
			continue
		}
		if prefix == '+' {
			active[opID] = struct{}{}
		} else {
			delete(active, opID)
		}
	}
	if len(active) == 0 {
		return nil
	}
	ops := slices.Collect(maps.Keys(active))
	slices.SortFunc(ops, security.OperationID.Compare)
	return ops
}
