// Package inventory 实现资产管理（主机、身份、模板、节点、拓扑）与目标解析用例服务。
package inventory

import (
	"time"

	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
)

const (
	toolInventory           = "inventory"
	defaultMaxJumpDepth     = 16
	maxAllowedJumpDepth     = 31
	maxPlanHops             = 32
	defaultPendingEnrollTTL = 5 * time.Minute
	cleanupEffectTimeout    = 5 * time.Second
)

var (
	ErrNilContext             = invresolve.ErrNilContext
	ErrInvalidConfig          = invresolve.ErrInvalidConfig
	ErrServiceNotInitialized  = invresolve.ErrServiceNotInitialized
	ErrInvalidTarget          = invresolve.ErrInvalidTarget
	ErrUnsupportedOrigin      = invresolve.ErrUnsupportedOrigin
	ErrMissingUsername        = invresolve.ErrMissingUsername
	ErrNoAuthMethod           = invresolve.ErrNoAuthMethod
	ErrProxyJumpCycle         = invresolve.ErrProxyJumpCycle
	ErrProxyJumpDepthExceeded = invresolve.ErrProxyJumpDepthExceeded
	ErrNilCallback            = invresolve.ErrNilCallback
	ErrInvalidRequest         = invresolve.ErrInvalidRequest
	ErrStoreUnavailable       = invresolve.ErrStoreUnavailable
	ErrGateUnavailable        = invresolve.ErrGateUnavailable
	ErrVaultUnavailable       = invresolve.ErrVaultUnavailable
	ErrKeySignerUnavailable   = invresolve.ErrKeySignerUnavailable
	ErrInteractionUnavailable = invresolve.ErrInteractionUnavailable
	ErrClockUnavailable       = invresolve.ErrClockUnavailable
	ErrAssetNotFound          = invresolve.ErrAssetNotFound
	ErrAssetAlreadyExists     = invresolve.ErrAssetAlreadyExists
	ErrAssetStillReferenced   = invresolve.ErrAssetStillReferenced
	ErrSecretStillReferenced  = invresolve.ErrSecretStillReferenced
	ErrUnknownImportFormat    = invresolve.ErrUnknownImportFormat
	ErrImportConflict         = invresolve.ErrImportConflict
	ErrCommitNotApplied       = invresolve.ErrCommitNotApplied
	ErrUncertainDurability    = invresolve.ErrUncertainDurability
	ErrCommitOutcomeUnknown   = invresolve.ErrCommitOutcomeUnknown
	ErrLeaseExpired           = invresolve.ErrLeaseExpired
	ErrEnrollmentAborted      = invresolve.ErrEnrollmentAborted
	ErrEnrollmentUncertain    = invresolve.ErrEnrollmentUncertain
	ErrKeyFingerprintMismatch = invresolve.ErrKeyFingerprintMismatch
	ErrAmbiguousTarget        = invresolve.ErrAmbiguousTarget
)

type RetainedSecret = credential.RetainedSecret

type (
	AssetReferencedError  = invresolve.AssetReferencedError
	SecretReferencedError = invresolve.SecretReferencedError
	AmbiguousTargetError  = invresolve.AmbiguousTargetError
)

func AmbiguousTargetCandidates(err error) ([]string, bool) {
	return invresolve.AmbiguousTargetCandidates(err)
}
