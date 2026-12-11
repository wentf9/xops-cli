package inventory

import (
	"encoding/json/jsontext"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// ImportWarning holds a validated single-line diagnostic; optional localized Message is memory-only (excluded from JSON and Equal).
//
//xops:opaque
//xops:failclosed
type ImportWarning struct {
	code, subject, message string
	localized              algebraic.Option[domi18n.Message]
	valid                  bool
}

func NewImportWarning(code, subject, message string) (ImportWarning, error) {
	subj, msg, err := validateImportWarningRaw(code, subject, message, ErrInvalidID, ErrInvalidImportBundle)
	if err != nil {
		return ImportWarning{}, err
	}
	return ImportWarning{code: code, subject: subj, message: msg, valid: true}, nil
}

func NewLocalizedImportWarning(code, subject string, msg domi18n.Message) (ImportWarning, error) {
	if !msg.IsValid() {
		return ImportWarning{}, domi18n.EF(ErrInvalidImportBundle, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "message"))
	}
	w, err := NewImportWarning(code, subject, msg.Canonical())
	if err != nil {
		return ImportWarning{}, err
	}
	w.localized = algebraic.Some(msg)
	return w, nil
}

func (w ImportWarning) IsValid() bool   { return w.valid && w.code != "" && w.message != "" }
func (w ImportWarning) Code() string    { return w.code }
func (w ImportWarning) Subject() string { return w.subject }
func (w ImportWarning) Message() string { return w.message }

func (w ImportWarning) LocalizedMessage() algebraic.Option[domi18n.Message] {
	if !w.IsValid() {
		return algebraic.None[domi18n.Message]()
	}
	return w.localized
}

func (w ImportWarning) Equal(o ImportWarning) bool {
	return w.IsValid() && o.IsValid() && w.code == o.code && w.subject == o.subject && w.message == o.message
}

type importWarningWire struct {
	Code    string `json:"code"`
	Subject string `json:"subject,omitzero"`
	Message string `json:"message"`
}

func (w ImportWarning) MarshalJSONTo(e *jsontext.Encoder) error {
	return marshalValidWire(e, w.IsValid(), ErrInvalidImportBundle, importWarningWire{w.code, w.subject, w.message})
}

func (w *ImportWarning) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unmarshalJSON(w, d, ErrInvalidImportBundle, func(wire importWarningWire) (ImportWarning, error) {
		return NewImportWarning(wire.Code, wire.Subject, wire.Message)
	})
}

//xops:opaque
//xops:failclosed
type ImportActionKind uint8

const (
	ImportActionInvalid ImportActionKind = iota
	ImportActionAdd
	ImportActionUnchanged
	ImportActionConflict
	ImportActionUpdate
	ImportActionPrune
)

func ParseImportActionKind(raw string) (ImportActionKind, error) {
	return parseEnumByName(raw, ImportActionAdd, ImportActionPrune, ImportActionInvalid, ImportActionKind.String, ErrInvalidImportBundle)
}

func (k ImportActionKind) IsValid() bool { return k >= ImportActionAdd && k <= ImportActionPrune }
func (k ImportActionKind) IsZero() bool  { return k == ImportActionInvalid }
func (k ImportActionKind) String() string {
	return enumName(uint8(k), "invalid", "invalid", "add", "unchanged", "conflict", "update", "prune")
}
func (k ImportActionKind) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, k.IsValid(), k.String(), ErrInvalidImportBundle)
}
func (k ImportActionKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *ImportActionKind) UnmarshalText(b []byte) error {
	return unmarshalText(k, b, ParseImportActionKind)
}

//xops:opaque
//xops:failclosed
type ImportSyncMode uint8

const (
	ImportSyncInvalid ImportSyncMode = iota
	ImportSyncAddOnly
	ImportSyncUpsert
	ImportSyncPrune
)

func ParseImportSyncMode(raw string) (ImportSyncMode, error) {
	return parseEnumByName(raw, ImportSyncAddOnly, ImportSyncPrune, ImportSyncInvalid, ImportSyncMode.String, ErrInvalidImportBundle)
}

func (m ImportSyncMode) IsValid() bool { return m >= ImportSyncAddOnly && m <= ImportSyncPrune }
func (m ImportSyncMode) IsZero() bool  { return m == ImportSyncInvalid }
func (m ImportSyncMode) String() string {
	return enumName(uint8(m), "invalid", "invalid", "add_only", "upsert", "prune")
}
func (m ImportSyncMode) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, m.IsValid(), m.String(), ErrInvalidImportBundle)
}
func (m ImportSyncMode) MarshalText() ([]byte, error) { return m.AppendText(nil) }
func (m *ImportSyncMode) UnmarshalText(b []byte) error {
	return unmarshalText(m, b, ParseImportSyncMode)
}

//xops:opaque
//xops:failclosed
type ImportMergePolicy uint8

const (
	ImportMergeInvalid ImportMergePolicy = iota
	ImportMergePreserveManual
	ImportMergeSyncNativeMetadata
)

func ParseImportMergePolicy(raw string) (ImportMergePolicy, error) {
	return parseEnumByName(raw, ImportMergePreserveManual, ImportMergeSyncNativeMetadata, ImportMergeInvalid, ImportMergePolicy.String, ErrInvalidImportBundle)
}

func (p ImportMergePolicy) IsValid() bool {
	return p >= ImportMergePreserveManual && p <= ImportMergeSyncNativeMetadata
}
func (p ImportMergePolicy) IsZero() bool { return p == ImportMergeInvalid }
func (p ImportMergePolicy) String() string {
	return enumName(uint8(p), "invalid", "invalid", "preserve_manual", "sync_native_metadata")
}
func (p ImportMergePolicy) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, p.IsValid(), p.String(), ErrInvalidImportBundle)
}
func (p ImportMergePolicy) MarshalText() ([]byte, error) { return p.AppendText(nil) }
func (p *ImportMergePolicy) UnmarshalText(b []byte) error {
	return unmarshalText(p, b, ParseImportMergePolicy)
}

type (
	ImportEntry struct {
		AssetKind string           `json:"asset_kind"`
		AssetID   string           `json:"asset_id"`
		Action    ImportActionKind `json:"action"`
		Reason    string           `json:"reason,omitzero"`
	}
	ImportReport struct {
		SourceFormat   string          `json:"source_format"`
		AddCount       int             `json:"add_count"`
		UpdateCount    int             `json:"update_count"`
		PruneCount     int             `json:"prune_count"`
		UnchangedCount int             `json:"unchanged_count"`
		ConflictCount  int             `json:"conflict_count"`
		Entries        []ImportEntry   `json:"entries,omitzero"`
		Warnings       []ImportWarning `json:"warnings,omitzero"`
	}
)

func (r ImportReport) HasConflicts() bool { return r.ConflictCount > 0 }

func (r ImportReport) HasChanges() bool {
	return r.AddCount > 0 || r.UpdateCount > 0 || r.PruneCount > 0
}
