// Package ports 定义六边形核心的全部出站端口接口与值对象契约。
package ports

import (
	"errors"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	MaxPromptSubjectBytes = maxPortTokenLen

	maxPortTokenLen             = 128
	maxPromptPatternBytes       = 256
	maxApprovalCommentBytes     = 256
	maxPortDetailBytes          = 512
	maxAuditCommandBytes        = 4096
	maxEnvCount                 = 256
	maxEnvValBytes              = 8192
	maxKeyAlgoBytes             = 128
	maxWireBlobBytes            = 64 * 1024
	sshfpSHA1Bytes              = 20
	sshfpSHA256Bytes            = 32
	processInstanceEntropyBytes = 16
	maxProcessInstanceIDLen     = 64
	maxAuditErrorCodeLen        = 64
	maxTUNUnit                  = uint32(4096)

	defaultProcessMaxOutputBytes uint64 = 1 << 20
	maxProcessOutputBytes        uint64 = 64 << 20
	maxProcessArgs                      = 256
	maxMuxHopCount               uint32 = 64
	maxActiveForwards                   = 1024
	maxSyncSourceKeyBytes               = 1024
)

var (
	ErrNilContext                 = domi18n.Sentinel(domi18n.KeyPortsNilContext)
	ErrNilCallback                = errors.New("ports: scoped callback must not be nil")
	ErrNilReceiver                = errors.New("ports: unmarshal receiver must not be nil")
	ErrInvalidArgument            = domi18n.Sentinel(domi18n.KeyPortsInvalidArgument)
	ErrUnsupported                = domi18n.Sentinel(domi18n.KeyPortsUnsupported)
	ErrClosed                     = domi18n.Sentinel(domi18n.KeyPortsClosed)
	ErrNotFound                   = domi18n.Sentinel(domi18n.KeyPortsNotFound)
	ErrAlreadyExists              = domi18n.Sentinel(domi18n.KeyPortsAlreadyExists)
	ErrPermissionDenied           = domi18n.Sentinel(domi18n.KeyPortsPermissionDenied)
	ErrLimitExceeded              = domi18n.Sentinel(domi18n.KeyPortsLimitExceeded)
	ErrRevisionConflict           = domi18n.Sentinel(domi18n.KeyPortsRevisionConflict)
	ErrCorruptData                = domi18n.Sentinel(domi18n.KeyPortsCorruptData)
	ErrInvalidRevision            = domi18n.Sentinel(domi18n.KeyPortsInvalidRevision)
	ErrInvalidDurability          = domi18n.Sentinel(domi18n.KeyPortsInvalidDurability)
	ErrInvalidLockMode            = domi18n.Sentinel(domi18n.KeyPortsInvalidLockMode)
	ErrInvalidReadLimits          = domi18n.Sentinel(domi18n.KeyPortsInvalidReadLimits)
	ErrLockBusy                   = domi18n.Sentinel(domi18n.KeyPortsLockBusy)
	ErrNotRegularFile             = domi18n.Sentinel(domi18n.KeyPortsNotRegularFile)
	ErrSymlinkRejected            = domi18n.Sentinel(domi18n.KeyPortsSymlinkRejected)
	ErrHandleExpired              = domi18n.Sentinel(domi18n.KeyPortsHandleExpired)
	ErrVaultLocked                = domi18n.Sentinel(domi18n.KeyPortsVaultLocked)
	ErrSecretNotFound             = domi18n.Sentinel(domi18n.KeyPortsSecretNotFound)
	ErrSecretVerifyFailed         = domi18n.Sentinel(domi18n.KeyPortsSecretVerifyFailed)
	ErrHostKeyMismatch            = domi18n.Sentinel(domi18n.KeyPortsHostKeyMismatch)
	ErrHostKeyUnknown             = domi18n.Sentinel(domi18n.KeyPortsHostKeyUnknown)
	ErrHostKeyRevoked             = domi18n.Sentinel(domi18n.KeyPortsHostKeyRevoked)
	ErrSignerUnavailable          = domi18n.Sentinel(domi18n.KeyPortsSignerUnavailable)
	ErrDialFailed                 = domi18n.Sentinel(domi18n.KeyPortsDialFailed)
	ErrAuthFailed                 = domi18n.Sentinel(domi18n.KeyPortsAuthFailed)
	ErrMuxUnavailable             = domi18n.Sentinel(domi18n.KeyPortsMuxUnavailable)
	ErrRemoteAnchorMismatch       = domi18n.Sentinel(domi18n.KeyPortsRemoteAnchorMismatch)
	ErrRemoteIsDir                = domi18n.Sentinel(domi18n.KeyPortsRemoteIsDir)
	ErrAuditWriteFailed           = domi18n.Sentinel(domi18n.KeyPortsAuditWriteFailed)
	ErrAuditPostWrite             = domi18n.Sentinel(domi18n.KeyPortsAuditPostWrite)
	ErrAuditHalted                = domi18n.Sentinel(domi18n.KeyPortsAuditHalted)
	ErrInvalidAuditEntry          = domi18n.Sentinel(domi18n.KeyPortsInvalidAuditEntry)
	ErrInvalidProcessInstanceID   = domi18n.Sentinel(domi18n.KeyPortsInvalidProcInstID)
	ErrInteractionUnavailable     = domi18n.Sentinel(domi18n.KeyPortsInteractionUnavail)
	ErrInteractionCanceled        = domi18n.Sentinel(domi18n.KeyPortsInteractionCanceled)
	ErrApprovalChannelUnavailable = domi18n.Sentinel(domi18n.KeyPortsApprovalChannelUnavailable)
	ErrEntropyShortRead           = domi18n.Sentinel(domi18n.KeyPortsEntropyShortRead)
	ErrInvalidTTYSize             = domi18n.Sentinel(domi18n.KeyPortsInvalidTTYSize)
)
