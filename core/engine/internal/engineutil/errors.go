// Package engineutil 提供引擎层无状态纯辅助函数与公开请求规格。
package engineutil

import (
	"errors"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

var (
	ErrNilContext               = domi18n.Sentinel(domi18n.KeyEngineNilContext)
	ErrInvalidConfig            = domi18n.Sentinel(domi18n.KeyEngineInvalidConfig)
	ErrEngineNotInitialized     = domi18n.Sentinel(domi18n.KeyEngineNotInitialized)
	ErrEngineClosed             = domi18n.Sentinel(domi18n.KeyEngineClosed)
	ErrEngineHalted             = domi18n.Sentinel(domi18n.KeyEngineHalted)
	ErrInvalidRequest           = domi18n.Sentinel(domi18n.KeyEngineInvalidRequest)
	ErrInvalidProfile           = domi18n.Sentinel(domi18n.KeyEngineInvalidProfile)
	ErrInvalidRequestTTY        = domi18n.Sentinel(domi18n.KeyEngineInvalidReqTTY)
	ErrReconcilerUnavailable    = domi18n.Sentinel(domi18n.KeyEngineReconcilerUnav)
	ErrVaultUnavailable         = domi18n.Sentinel(domi18n.KeyEngineVaultUnavail)
	ErrMCPServerNotInitialized  = domi18n.Sentinel(domi18n.KeyEngineMCPNotInit)
	ErrProjectionNotInitialized = domi18n.Sentinel(domi18n.KeyEngineProjNotInit)
	ErrApprovalRequired         = domi18n.Sentinel(domi18n.KeyEngineApprovalReq)
	ErrApprovalRejected         = domi18n.Sentinel(domi18n.KeyEngineApprovalReject)
	ErrApprovalCanceled         = gate.ErrApprovalCanceled
	ErrApprovalExpired          = gate.ErrApprovalExpired
	ErrAuthorizationDenied      = domi18n.Sentinel(domi18n.KeyEngineAuthDenied)
	ErrScopeEscalated           = domi18n.Sentinel(domi18n.KeyEngineScopeEscalated)
	ErrNotFound                 = domi18n.Sentinel(domi18n.KeyEngineNotFound)
	ErrAlreadyExists            = domi18n.Sentinel(domi18n.KeyEngineAlreadyExists)
	ErrRevisionConflict         = domi18n.Sentinel(domi18n.KeyEngineRevisionConf)
	ErrStillReferenced          = domi18n.Sentinel(domi18n.KeyEngineStillReferenced)
	ErrImportConflict           = domi18n.Sentinel(domi18n.KeyEngineImportConflict)
	ErrUncertainDurability      = domi18n.Sentinel(domi18n.KeyEngineUncertainDur)
	ErrOutcomeUnknown           = domi18n.Sentinel(domi18n.KeyEngineOutcomeUnknown)
	ErrVaultLocked              = domi18n.Sentinel(domi18n.KeyEngineVaultLocked)
	ErrSecretNotFound           = domi18n.Sentinel(domi18n.KeyEngineSecretNotFound)
	ErrAuthFailed               = domi18n.Sentinel(domi18n.KeyEngineAuthFailed)
	ErrHostKeyUnknown           = domi18n.Sentinel(domi18n.KeyEngineHostKeyUnknown)
	ErrHostKeyMismatch          = domi18n.Sentinel(domi18n.KeyEngineHostKeyMismatch)
	ErrHostKeyRevoked           = domi18n.Sentinel(domi18n.KeyEngineHostKeyRevoked)
	ErrDialFailed               = domi18n.Sentinel(domi18n.KeyEngineDialFailed)
	ErrControlMasterDisabled    = domi18n.Sentinel(domi18n.KeyEngineMuxDisabled)
	ErrMuxUnavailable           = domi18n.Sentinel(domi18n.KeyEngineMuxUnavailable)
	ErrHandleNotFound           = domi18n.Sentinel(domi18n.KeyEngineHandleNotFound)
	ErrHandleRevoked            = domi18n.Sentinel(domi18n.KeyEngineHandleRevoked)
	ErrInteractionUnavailable   = domi18n.Sentinel(domi18n.KeyEngineInteractUnav)
	ErrInteractionCanceled      = domi18n.Sentinel(domi18n.KeyEngineInteractCancel)
	ErrRemoteAnchorMismatch     = domi18n.Sentinel(domi18n.KeyEngineAnchorMismatch)
	ErrRemoteIsDir              = domi18n.Sentinel(domi18n.KeyEngineRemoteIsDir)
	ErrNotRegularFile           = domi18n.Sentinel(domi18n.KeyEngineNotRegularFile)
	ErrPatchConflict            = domi18n.Sentinel(domi18n.KeyEnginePatchConflict)
	ErrDigestMismatch           = domi18n.Sentinel(domi18n.KeyEngineDigestMismatch)
	ErrSymlinkRejected          = domi18n.Sentinel(domi18n.KeyEngineSymlinkReject)
	ErrCorruptData              = domi18n.Sentinel(domi18n.KeyEngineCorruptData)
	ErrLimitExceeded            = domi18n.Sentinel(domi18n.KeyEngineLimitExceeded)
	ErrUnsupported              = domi18n.Sentinel(domi18n.KeyEngineUnsupported)
	ErrAmbiguousTarget          = ucinv.ErrAmbiguousTarget
	ErrEscapeDisconnected       = ucsess.ErrEscapeDisconnected
	ErrNoTargets                = ucauto.ErrNoTargets
	ErrAuditPostWrite           = ports.ErrAuditPostWrite
)

func WrapInitErr(component string, err error) error {
	if err == nil {
		return nil
	}
	return domi18n.WrapS(ErrInvalidConfig, err, domi18n.KeyEngineInitCompFailed, domi18n.Str("component", component))
}

func WrapCfgFieldErr(field string, err error) error {
	if err == nil {
		return nil
	}
	return domi18n.WrapS(ErrInvalidConfig, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", field))
}

func MapRes[T any](v T, err error) (T, error) { return v, MapEngineError(err) }

func NotStartedOutcome(phase execution.StartPhase, code string, err error) execution.ExecutionOutcome {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	out, _ := execution.NewOutcomeNotStarted(phase, code, msg)
	return out
}

//xops:opaque
//xops:failclosed
type ReferenceConflict struct {
	assetKind, subject string
	assetRefs          []inventory.AssetReference
	secretRefs         []inventory.SecretReference
	valid              bool
}

func ExtractReferenceConflict(err error) (ReferenceConflict, bool) {
	if ae, ok := errors.AsType[*ucinv.AssetReferencedError](err); ok && ae.IsValid() {
		return ReferenceConflict{assetKind: ae.AssetKind(), subject: ae.AssetID(), assetRefs: ae.References(), valid: true}, true
	}
	if se, ok := errors.AsType[*ucinv.SecretReferencedError](err); ok && se.IsValid() {
		return ReferenceConflict{assetKind: "secret", subject: se.Subject(), secretRefs: se.References(), valid: true}, true
	}
	return ReferenceConflict{}, false
}

func (c ReferenceConflict) IsValid() bool {
	return c.valid && c.subject != "" && (len(c.assetRefs) > 0 || len(c.secretRefs) > 0)
}
func (c ReferenceConflict) IsZero() bool      { return !c.IsValid() }
func (c ReferenceConflict) AssetKind() string { return algebraic.OrZero(c.IsValid(), c.assetKind) }
func (c ReferenceConflict) Subject() string   { return algebraic.OrZero(c.IsValid(), c.subject) }
func (c ReferenceConflict) AssetReferences() []inventory.AssetReference {
	return algebraic.OrZero(c.IsValid(), slices.Clone(c.assetRefs))
}
func (c ReferenceConflict) SecretReferences() []inventory.SecretReference {
	return algebraic.OrZero(c.IsValid(), slices.Clone(c.secretRefs))
}

//xops:opaque
//xops:failclosed
type ApprovalContext struct {
	risk       security.RiskLevel
	capability security.CapabilityKind
	reason     string
	valid      bool
}

func ExtractApprovalContext(err error) (ApprovalContext, bool) {
	if ae, ok := errors.AsType[*gate.ApprovalRequiredError](err); ok && ae.IsValid() {
		return ApprovalContext{
			risk:       ae.Risk(),
			capability: ae.Capability(),
			reason:     ae.Reason(),
			valid:      true,
		}, true
	}
	return ApprovalContext{}, false
}

func (c ApprovalContext) IsValid() bool {
	return c.valid && c.risk.IsValid() && c.capability.IsValid()
}
func (c ApprovalContext) IsZero() bool { return !c.IsValid() }
func (c ApprovalContext) Risk() security.RiskLevel {
	if !c.IsValid() {
		return security.RiskUnknown
	}
	return c.risk
}
func (c ApprovalContext) Capability() security.CapabilityKind {
	if !c.IsValid() {
		return security.CapabilityInvalid
	}
	return c.capability
}
func (c ApprovalContext) Reason() string { return algebraic.OrZero(c.IsValid(), c.reason) }

type errMapMode uint8

const (
	errMapAliasSuppress errMapMode = iota
	errMapRollupPreserveSource
)

type engineErrRule struct {
	src  error
	pub  error
	mode errMapMode
}

type engineErrGroup struct {
	pub        error
	suppressed []error
}

func addEngineErrGroup(groups []engineErrGroup, pub, src error, mode errMapMode) []engineErrGroup {
	preserveSrc := mode == errMapRollupPreserveSource
	for i := range groups {
		if errors.Is(groups[i].pub, pub) {
			if !preserveSrc && !slices.ContainsFunc(groups[i].suppressed, func(s error) bool { return errors.Is(s, src) && errors.Is(src, s) }) {
				groups[i].suppressed = append(groups[i].suppressed, src)
			}
			return groups
		}
	}
	var suppressed []error
	if !preserveSrc {
		suppressed = []error{src}
	}
	return append(groups, engineErrGroup{pub: pub, suppressed: suppressed})
}

func MapEngineError(err error) error {
	if err == nil {
		return nil
	}
	var groups []engineErrGroup
	for _, r := range engineErrorRules() {
		if errors.Is(err, r.src) && !errors.Is(err, r.pub) {
			groups = addEngineErrGroup(groups, r.pub, r.src, r.mode)
		}
	}
	out := err
	for i := len(groups) - 1; i >= 0; i-- {
		out = domi18n.WrapSentinel(groups[i].pub, out, groups[i].suppressed...)
	}
	return out
}
