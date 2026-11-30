package xfrcore

import (
	"io/fs"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// 传输用例共享的限流与权限常量（父包 transfer 经同名私有常量重导出）。
const (
	DefaultMaxRecursiveFiles             = 10000                 // 递归 SCP 默认最大条目数
	MaxRecursiveFilesLimit               = 100000                // 递归 SCP 最大条目数上限
	DefaultLocalStagePerm    fs.FileMode = 0o600                 // 本地暂存文件默认权限
	DefaultDirPerm           fs.FileMode = 0o755                 // 目录默认权限
	TerminalEventEmitTimeout             = 50 * time.Millisecond // 终态事件发射超时
)

// 本包导出的不可变哨兵错误，由父包 transfer 跨包只读重导出，供 core/engine、mcpruntime 与测试经 errors.Is 精确区分故障类别。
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
