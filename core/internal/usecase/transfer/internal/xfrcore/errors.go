package xfrcore

import (
	"io/fs"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	DefaultMaxRecursiveFiles             = 10000
	MaxRecursiveFilesLimit               = 100000
	DefaultLocalStagePerm    fs.FileMode = 0o600
	DefaultDirPerm           fs.FileMode = 0o755
	TerminalEventEmitTimeout             = 50 * time.Millisecond
)

var (
	ErrNilContext              = domi18n.Sentinel(domi18n.KeyUCTransferNilContext)
	ErrInvalidConfig           = domi18n.Sentinel(domi18n.KeyUCTransferInvalidCfg)
	ErrServiceNotInitialized   = domi18n.Sentinel(domi18n.KeyUCTransferNotInit)
	ErrInvalidRequest          = domi18n.Sentinel(domi18n.KeyUCTransferInvalidReq)
	ErrOperatorReadUnavailable = domi18n.Sentinel(domi18n.KeyUCTransferOpReadUnav)
	ErrScopedFSUnavailable     = domi18n.Sentinel(domi18n.KeyUCTransferScopedUnav)
	ErrJournalStoreUnavailable = domi18n.Sentinel(domi18n.KeyUCTransferJournalUnav)
	ErrPatchConflict           = domi18n.Sentinel(domi18n.KeyUCTransferPatchConf)
	ErrPatchNoMatch            = domi18n.Sentinel(domi18n.KeyUCTransferPatchNoHit)
	ErrPatchAmbiguous          = domi18n.Sentinel(domi18n.KeyUCTransferPatchAmbig)
	ErrUncertainCommit         = domi18n.Sentinel(domi18n.KeyUCTransferUncertain)
	ErrCorruptJournal          = domi18n.Sentinel(domi18n.KeyUCTransferCorruptJrn)
	ErrTransferNotFound        = domi18n.Sentinel(domi18n.KeyUCTransferNotFound)
	ErrTransferHandleMismatch  = domi18n.Sentinel(domi18n.KeyUCTransferHandleDiff)
	ErrSymlinkPolicyDenied     = domi18n.Sentinel(domi18n.KeyUCTransferSymlinkDeny)
	ErrRemoteObjectUnsupported = domi18n.Sentinel(domi18n.KeyUCTransferRemoteUnsup)
	ErrDigestMismatch          = domi18n.Sentinel(domi18n.KeyUCTransferDigestDiff)
)
