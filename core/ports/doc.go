// Package ports 定义 XOps v2 六边形核心的全部出站端口契约（公开契约 2，ADR-002 / ADR-003）。
//
// 本包仅允许依赖 core/domain/** 与受控标准库，严禁引入 core/internal/**、core/osfs、core/conc、
// core/events、testing 或具体协议实现库；全作用域闭包（//xops:syncclosure + //xops:borrowed）、
// 双模态本地 FS 隔离（ScopedRootFS vs OperatorReadFS）、失败关闭零值与严格 json/v2 编解码均由本包确立。
package ports

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

const (
	maxPortTokenLen    = portscheck.MaxTokenLen
	maxPortDetailBytes = portscheck.MaxDetailBytes
)

// 本包导出的规范化哨兵错误，供用例、连接池、能力门控、宿主适配器、仿真器与 TCK 统一以 errors.Is 判定。
var (
	// 通用契约与参数错误。
	ErrNilContext       = domi18n.Sentinel(domi18n.KeyPortsNilContext)
	ErrNilCallback      = domi18n.Sentinel(domi18n.KeyPortsNilCallback)
	ErrNilReceiver      = domi18n.Sentinel(domi18n.KeyPortsNilReceiver)
	ErrInvalidArgument  = domi18n.Sentinel(domi18n.KeyPortsInvalidArgument)
	ErrUnsupported      = domi18n.Sentinel(domi18n.KeyPortsUnsupported)
	ErrClosed           = domi18n.Sentinel(domi18n.KeyPortsClosed)
	ErrNotFound         = domi18n.Sentinel(domi18n.KeyPortsNotFound)
	ErrAlreadyExists    = domi18n.Sentinel(domi18n.KeyPortsAlreadyExists)
	ErrPermissionDenied = domi18n.Sentinel(domi18n.KeyPortsPermissionDenied)
	ErrLimitExceeded    = domi18n.Sentinel(domi18n.KeyPortsLimitExceeded)
	// 配置存储、CAS 与持久化结果错误。
	ErrRevisionConflict  = domi18n.Sentinel(domi18n.KeyPortsRevisionConflict)
	ErrCorruptData       = domi18n.Sentinel(domi18n.KeyPortsCorruptData)
	ErrInvalidRevision   = domi18n.Sentinel(domi18n.KeyPortsInvalidRevision)
	ErrInvalidDurability = domi18n.Sentinel(domi18n.KeyPortsInvalidDurability)
	// 本地双模态文件系统与文件锁错误。
	ErrInvalidLockMode   = domi18n.Sentinel(domi18n.KeyPortsInvalidLockMode)
	ErrInvalidReadLimits = domi18n.Sentinel(domi18n.KeyPortsInvalidReadLimits)
	ErrLockBusy          = domi18n.Sentinel(domi18n.KeyPortsLockBusy)
	ErrNotRegularFile    = domi18n.Sentinel(domi18n.KeyPortsNotRegularFile)
	ErrSymlinkRejected   = domi18n.Sentinel(domi18n.KeyPortsSymlinkRejected)
	ErrHandleExpired     = domi18n.Sentinel(domi18n.KeyPortsHandleExpired)
	// 凭据库、签名器与主机密钥信任错误。
	ErrVaultLocked        = domi18n.Sentinel(domi18n.KeyPortsVaultLocked)
	ErrSecretNotFound     = domi18n.Sentinel(domi18n.KeyPortsSecretNotFound)
	ErrSecretVerifyFailed = domi18n.Sentinel(domi18n.KeyPortsSecretVerifyFailed)
	ErrHostKeyMismatch    = domi18n.Sentinel(domi18n.KeyPortsHostKeyMismatch)
	ErrHostKeyUnknown     = domi18n.Sentinel(domi18n.KeyPortsHostKeyUnknown)
	ErrHostKeyRevoked     = domi18n.Sentinel(domi18n.KeyPortsHostKeyRevoked)
	ErrSignerUnavailable  = domi18n.Sentinel(domi18n.KeyPortsSignerUnavailable)
	// 传输拨号、多路复用与远端 SFTP 错误。
	ErrDialFailed           = domi18n.Sentinel(domi18n.KeyPortsDialFailed)
	ErrAuthFailed           = domi18n.Sentinel(domi18n.KeyPortsAuthFailed)
	ErrMuxUnavailable       = domi18n.Sentinel(domi18n.KeyPortsMuxUnavailable)
	ErrRemoteAnchorMismatch = domi18n.Sentinel(domi18n.KeyPortsRemoteAnchorMismatch)
	ErrRemoteIsDir          = domi18n.Sentinel(domi18n.KeyPortsRemoteIsDir)
	// 安全审计、崩溃对账、系统与交互错误。
	ErrAuditWriteFailed         = domi18n.Sentinel(domi18n.KeyPortsAuditWriteFailed)
	ErrAuditPostWrite           = domi18n.Sentinel(domi18n.KeyPortsAuditPostWrite)
	ErrAuditHalted              = domi18n.Sentinel(domi18n.KeyPortsAuditHalted)
	ErrInvalidAuditEntry        = domi18n.Sentinel(domi18n.KeyPortsInvalidAuditEntry)
	ErrInvalidProcessInstanceID = domi18n.Sentinel(domi18n.KeyPortsInvalidProcInstID)
	ErrInteractionUnavailable   = domi18n.Sentinel(domi18n.KeyPortsInteractionUnavail)
	ErrInteractionCanceled      = domi18n.Sentinel(domi18n.KeyPortsInteractionCanceled)
	ErrEntropyShortRead         = domi18n.Sentinel(domi18n.KeyPortsEntropyShortRead)
	ErrInvalidTTYSize           = domi18n.Sentinel(domi18n.KeyPortsInvalidTTYSize)
)
