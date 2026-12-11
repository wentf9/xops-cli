package inventory

import (
	"encoding/json/jsontext"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
)

type SyncSourceSpec struct {
	Format     string
	SourceKey  string
	ExternalID string
	OriginFile string
}

//xops:opaque
//xops:failclosed
type SyncScope struct {
	format    string
	sourceKey string
	valid     bool
}

func NewSyncScope(format, sourceKey string) (SyncScope, error) {
	fmtName, err := validateSourceFormat(format, ErrInvalidID, ErrInvalidSyncSource)
	if err != nil {
		return SyncScope{}, err
	}
	key, err := validateSyncText(sourceKey, maxKeyPathBytes, true, "source_key", ErrInvalidSyncSource)
	if err != nil {
		return SyncScope{}, err
	}
	return SyncScope{format: fmtName, sourceKey: key, valid: true}, nil
}

func (s SyncScope) IsValid() bool     { return s.valid && s.format != "" && s.sourceKey != "" }
func (s SyncScope) IsZero() bool      { return !s.IsValid() }
func (s SyncScope) Format() string    { return algebraic.OrZero(s.IsValid(), s.format) }
func (s SyncScope) SourceKey() string { return algebraic.OrZero(s.IsValid(), s.sourceKey) }

func (s SyncScope) Equal(o SyncScope) bool {
	return s.IsValid() && o.IsValid() && s.format == o.format && s.sourceKey == o.sourceKey
}

func (s SyncScope) Matches(src SyncSource) bool {
	return s.IsValid() && src.IsValid() && s.format == src.format && s.sourceKey == src.sourceKey
}

type syncScopeWire struct {
	Format    string `json:"format"`
	SourceKey string `json:"source_key"`
}

func (s SyncScope) MarshalJSONTo(e *jsontext.Encoder) error {
	return marshalValidWire(e, s.IsValid(), ErrInvalidSyncSource, syncScopeWire{s.format, s.sourceKey})
}
func (s *SyncScope) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unmarshalJSONStrict(s, d, ErrInvalidSyncSource, func(w syncScopeWire) (SyncScope, error) {
		return NewSyncScope(w.Format, w.SourceKey)
	})
}

// SyncSource identity is (Format, SourceKey, ExternalID); OriginFile is display-only so moving entries across Include subfiles preserves SameOrigin and --prune scope.
//
//xops:opaque
//xops:failclosed
type SyncSource struct {
	format     string
	sourceKey  string
	externalID string
	originFile string
	valid      bool
}

func NewSyncSource(spec SyncSourceSpec) (SyncSource, error) {
	scope, err := NewSyncScope(spec.Format, spec.SourceKey)
	if err != nil {
		return SyncSource{}, err
	}
	extID, err := validateSyncText(spec.ExternalID, maxSyncExternalIDBytes, true, "external_id", ErrInvalidSyncSource)
	if err != nil {
		return SyncSource{}, err
	}
	originFile, err := validateSyncText(spec.OriginFile, maxKeyPathBytes, false, "origin_file", ErrInvalidSyncSource)
	if err != nil {
		return SyncSource{}, err
	}
	return SyncSource{scope.format, scope.sourceKey, extID, originFile, true}, nil
}

func (s SyncSource) IsValid() bool {
	return s.valid && s.format != "" && s.sourceKey != "" && s.externalID != ""
}
func (s SyncSource) IsZero() bool       { return !s.IsValid() }
func (s SyncSource) Format() string     { return algebraic.OrZero(s.IsValid(), s.format) }
func (s SyncSource) SourceKey() string  { return algebraic.OrZero(s.IsValid(), s.sourceKey) }
func (s SyncSource) ExternalID() string { return algebraic.OrZero(s.IsValid(), s.externalID) }
func (s SyncSource) OriginFile() string { return algebraic.OrZero(s.IsValid(), s.originFile) }

func (s SyncSource) Scope() SyncScope {
	if s.IsValid() {
		return SyncScope{s.format, s.sourceKey, true}
	}
	return SyncScope{}
}

func (s SyncSource) Equal(o SyncSource) bool {
	return s.IsValid() && o.IsValid() && s.format == o.format && s.sourceKey == o.sourceKey && s.externalID == o.externalID && s.originFile == o.originFile
}

func (s SyncSource) SameOrigin(o SyncSource) bool {
	return s.IsValid() && o.IsValid() && s.format == o.format && s.sourceKey == o.sourceKey && s.externalID == o.externalID
}

func (s SyncSource) MatchesScope(format, sourceKey string) bool {
	if !s.IsValid() || hasForbiddenText(format) || hasForbiddenText(sourceKey) {
		return false
	}
	f, k := strings.ToLower(strings.TrimSpace(format)), strings.TrimSpace(sourceKey)
	return f != "" && k != "" && s.format == f && s.sourceKey == k
}

func (s SyncSource) InScope(scope SyncScope) bool { return scope.Matches(s) }

type syncSourceWire struct {
	Format     string `json:"format"`
	SourceKey  string `json:"source_key"`
	ExternalID string `json:"external_id"`
	OriginFile string `json:"origin_file,omitzero"`
}

func (s SyncSource) MarshalJSONTo(e *jsontext.Encoder) error {
	return marshalValidWire(e, s.IsValid(), ErrInvalidSyncSource, syncSourceWire{s.format, s.sourceKey, s.externalID, s.originFile})
}
func (s *SyncSource) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unmarshalJSONStrict(s, d, ErrInvalidSyncSource, func(w syncSourceWire) (SyncSource, error) {
		return NewSyncSource(SyncSourceSpec(w))
	})
}
