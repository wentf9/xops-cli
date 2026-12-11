package invresolve

import (
	"errors"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
)

var (
	ErrNilContext             = domi18n.Sentinel(domi18n.KeyUCInvNilContext)
	ErrInvalidConfig          = domi18n.Sentinel(domi18n.KeyUCInvInvalidConfig)
	ErrServiceNotInitialized  = domi18n.Sentinel(domi18n.KeyUCInvNotInitialized)
	ErrInvalidTarget          = domi18n.Sentinel(domi18n.KeyUCInvInvalidTarget)
	ErrUnsupportedOrigin      = domi18n.Sentinel(domi18n.KeyUCInvUnsupportedOrigin)
	ErrMissingUsername        = domi18n.Sentinel(domi18n.KeyUCInvMissingUsername)
	ErrNoAuthMethod           = domi18n.Sentinel(domi18n.KeyUCInvNoAuthMethod)
	ErrProxyJumpCycle         = domi18n.Sentinel(domi18n.KeyUCInvProxyJumpCycle)
	ErrProxyJumpDepthExceeded = domi18n.Sentinel(domi18n.KeyUCInvProxyJumpDepth)
	ErrNilCallback            = domi18n.Sentinel(domi18n.KeyUCInvNilCallback)
	ErrInvalidRequest         = domi18n.Sentinel(domi18n.KeyUCInvInvalidRequest)
	ErrStoreUnavailable       = domi18n.Sentinel(domi18n.KeyUCInvStoreUnavail)
	ErrGateUnavailable        = domi18n.Sentinel(domi18n.KeyUCInvGateUnavail)
	ErrVaultUnavailable       = domi18n.Sentinel(domi18n.KeyUCInvVaultUnavail)
	ErrKeySignerUnavailable   = domi18n.Sentinel(domi18n.KeyUCInvKeySignerUnavail)
	ErrInteractionUnavailable = domi18n.Sentinel(domi18n.KeyUCInvInteractUnavail)
	ErrClockUnavailable       = domi18n.Sentinel(domi18n.KeyUCInvClockUnavail)
	ErrAssetNotFound          = domi18n.Sentinel(domi18n.KeyUCInvAssetNotFound)
	ErrAssetAlreadyExists     = domi18n.Sentinel(domi18n.KeyUCInvAssetExists)
	ErrAssetStillReferenced   = domi18n.Sentinel(domi18n.KeyUCInvAssetReferenced)
	ErrSecretStillReferenced  = domi18n.Sentinel(domi18n.KeyUCInvSecretReferenced)
	ErrUnknownImportFormat    = domi18n.Sentinel(domi18n.KeyUCInvUnknownImportFmt)
	ErrImportConflict         = domi18n.Sentinel(domi18n.KeyUCInvImportConflict)
	ErrCommitNotApplied       = domi18n.Sentinel(domi18n.KeyUCInvCommitNotApplied)
	ErrUncertainDurability    = domi18n.Sentinel(domi18n.KeyUCInvUncertainDurable)
	ErrCommitOutcomeUnknown   = domi18n.Sentinel(domi18n.KeyUCInvCommitUnknown)
	ErrLeaseExpired           = domi18n.Sentinel(domi18n.KeyUCInvLeaseExpired)
	ErrEnrollmentAborted      = domi18n.Sentinel(domi18n.KeyUCInvEnrollAborted)
	ErrEnrollmentUncertain    = domi18n.Sentinel(domi18n.KeyUCInvEnrollUncertain)
	ErrKeyFingerprintMismatch = domi18n.Sentinel(domi18n.KeyUCInvKeyFPMismatch)
	ErrAmbiguousTarget        = domi18n.Sentinel(domi18n.KeyUCInvAmbiguousTarget)
)

type (
	//xops:opaque
	//xops:failclosed
	AssetReferencedError struct {
		assetKind, assetID string
		refs               []inventory.AssetReference
		valid              bool
	}
	SecretReferencedError = opstream.SecretReferencedError
	//xops:opaque
	//xops:failclosed
	AmbiguousTargetError struct {
		target     string
		candidates []string
		valid      bool
	}
)

var (
	_ domi18n.LocalizableNode = (*AssetReferencedError)(nil)
	_ domi18n.LocalizableNode = (*AmbiguousTargetError)(nil)
)

func NewAssetReferencedError(kind, id string, refs []inventory.AssetReference) *AssetReferencedError {
	return &AssetReferencedError{assetKind: kind, assetID: id, refs: slices.Clone(refs), valid: kind != "" && id != "" && len(refs) > 0}
}

func (e *AssetReferencedError) IsValid() bool {
	return e != nil && e.valid && e.assetKind != "" && e.assetID != "" && len(e.refs) > 0
}
func (e *AssetReferencedError) AssetKind() string {
	return ifValid(e, func(v *AssetReferencedError) string { return v.assetKind })
}
func (e *AssetReferencedError) AssetID() string {
	return ifValid(e, func(v *AssetReferencedError) string { return v.assetID })
}
func (e *AssetReferencedError) References() []inventory.AssetReference {
	return ifValid(e, func(v *AssetReferencedError) []inventory.AssetReference { return slices.Clone(v.refs) })
}
func (e *AssetReferencedError) Unwrap() error {
	if !e.IsValid() {
		return nil
	}
	return ErrAssetStillReferenced
}
func (e *AssetReferencedError) LocalizableView() domi18n.ErrorNode {
	if !e.IsValid() {
		return domi18n.ErrorNode{Message: domi18n.NewMessage(domi18n.KeyUCInvAssetReferenced)}
	}
	return domi18n.ErrorNode{
		Sentinel: ErrAssetStillReferenced,
		Message: domi18n.NewMessage(
			domi18n.KeyUCInvAssetRefDetail,
			domi18n.BoundStr("kind", e.assetKind),
			domi18n.BoundStr("id", e.assetID),
			domi18n.Int("count", len(e.refs)),
		),
	}
}
func (e *AssetReferencedError) Error() string { return domi18n.CanonicalError(e) }

func NewSecretReferencedError(subject string, refs []inventory.SecretReference) *SecretReferencedError {
	return opstream.NewSecretReferencedErrorForSubject(ErrSecretStillReferenced, subject, refs)
}

func NewAmbiguousTargetError(target string, candidates []string) *AmbiguousTargetError {
	clean := slices.DeleteFunc(slices.Clone(candidates), func(s string) bool { return s == "" })
	return &AmbiguousTargetError{target: target, candidates: clean, valid: target != "" && len(clean) > 0}
}

func (e *AmbiguousTargetError) IsValid() bool {
	return e != nil && e.valid && e.target != "" && len(e.candidates) > 0
}
func (e *AmbiguousTargetError) Target() string {
	return ifValid(e, func(v *AmbiguousTargetError) string { return v.target })
}
func (e *AmbiguousTargetError) Candidates() []string {
	return ifValid(e, func(v *AmbiguousTargetError) []string { return slices.Clone(v.candidates) })
}
func (e *AmbiguousTargetError) Unwrap() error {
	if !e.IsValid() {
		return nil
	}
	return ErrAmbiguousTarget
}
func (e *AmbiguousTargetError) LocalizableView() domi18n.ErrorNode {
	if !e.IsValid() {
		return domi18n.ErrorNode{Message: domi18n.NewMessage(domi18n.KeyUCInvAmbiguousTarget)}
	}
	return domi18n.ErrorNode{
		Sentinel: ErrAmbiguousTarget,
		Message:  domi18n.NewMessage(domi18n.KeyUCInvAmbiguousTargetDetail, domi18n.BoundStr("target", e.target), domi18n.BoundStr("nodes", strings.Join(e.candidates, ", "))),
	}
}
func (e *AmbiguousTargetError) Error() string { return domi18n.CanonicalError(e) }

func AmbiguousTargetCandidates(err error) ([]string, bool) {
	if ae, ok := errors.AsType[*AmbiguousTargetError](err); ok && ae.IsValid() {
		return ae.Candidates(), true
	}
	return nil, false
}

func ifValid[R interface{ IsValid() bool }, T any](r R, fn func(R) T) T {
	if !r.IsValid() {
		return algebraic.Zero[T]()
	}
	return fn(r)
}

func ErrMsg(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}

func WrapCommitError(sentinel error, detail string, cause error) error {
	if cause != nil {
		return domi18n.WrapSentinel(sentinel, cause)
	}
	if detail != "" {
		return domi18n.WrapSentinelDetail(sentinel, nil, detail)
	}
	return sentinel
}

func ValidateExtraPending(extra []inventory.PendingSecretRef) error {
	for i, p := range extra {
		if !p.Ref.IsValid() {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "ExtraPending"), domi18n.Int("index", i))
		}
	}
	return nil
}
