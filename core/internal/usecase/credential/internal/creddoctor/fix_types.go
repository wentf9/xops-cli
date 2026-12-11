package creddoctor

import (
	"encoding"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type DoctorFixClass uint8

const (
	DoctorFixClassInvalid DoctorFixClass = iota
	DoctorFixClassPermissions
	DoctorFixClassAuditReconcile
	DoctorFixClassVaultPrune
	DoctorFixClassKeyFingerprint
	DoctorFixClassOrphanPrune
)

func (c DoctorFixClass) IsValid() bool {
	return c >= DoctorFixClassPermissions && c <= DoctorFixClassOrphanPrune
}

func (c DoctorFixClass) IsZero() bool { return c == DoctorFixClassInvalid }

func (c DoctorFixClass) String() string {
	switch c {
	case DoctorFixClassPermissions:
		return "permissions"
	case DoctorFixClassAuditReconcile:
		return "audit_reconcile"
	case DoctorFixClassVaultPrune:
		return "vault_prune"
	case DoctorFixClassKeyFingerprint:
		return "key_fingerprint"
	case DoctorFixClassOrphanPrune:
		return "orphan_prune"
	default:
		return "invalid"
	}
}

func ParseDoctorFixClass(raw string) (DoctorFixClass, error) {
	switch strings.TrimSpace(raw) {
	case "permissions":
		return DoctorFixClassPermissions, nil
	case "audit_reconcile":
		return DoctorFixClassAuditReconcile, nil
	case "vault_prune":
		return DoctorFixClassVaultPrune, nil
	case "key_fingerprint":
		return DoctorFixClassKeyFingerprint, nil
	case "orphan_prune":
		return DoctorFixClassOrphanPrune, nil
	default:
		return DoctorFixClassInvalid, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "DoctorFixClass"), domi18n.BoundStr("value", raw))
	}
}

var (
	_ encoding.TextAppender    = DoctorFixClass(0)
	_ encoding.TextMarshaler   = DoctorFixClass(0)
	_ encoding.TextUnmarshaler = (*DoctorFixClass)(nil)
	_ encoding.TextAppender    = DoctorFixStatus(0)
	_ encoding.TextMarshaler   = DoctorFixStatus(0)
	_ encoding.TextUnmarshaler = (*DoctorFixStatus)(nil)
)

func (c DoctorFixClass) AppendText(b []byte) ([]byte, error) {
	if !c.IsValid() {
		return nil, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "DoctorFixClass"), domi18n.Uint64("value", uint64(c)))
	}
	return append(b, c.String()...), nil
}

func (c DoctorFixClass) MarshalText() ([]byte, error) { return c.AppendText(nil) }

func (c *DoctorFixClass) UnmarshalText(text []byte) error {
	if c == nil {
		return domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldNil, domi18n.Str("field", "DoctorFixClass"))
	}
	parsed, err := ParseDoctorFixClass(string(text))
	if err != nil {
		*c = DoctorFixClassInvalid
		return err
	}
	*c = parsed
	return nil
}

//xops:opaque
//xops:failclosed
type DoctorFixStatus uint8

const (
	DoctorFixStatusInvalid DoctorFixStatus = iota
	DoctorFixStatusPlanned
	DoctorFixStatusApplied
	DoctorFixStatusNoOp
	DoctorFixStatusSkipped
	DoctorFixStatusFailed
)

func (s DoctorFixStatus) IsValid() bool {
	return s >= DoctorFixStatusPlanned && s <= DoctorFixStatusFailed
}

func (s DoctorFixStatus) IsZero() bool { return s == DoctorFixStatusInvalid }

func (s DoctorFixStatus) String() string {
	switch s {
	case DoctorFixStatusPlanned:
		return "planned"
	case DoctorFixStatusApplied:
		return "applied"
	case DoctorFixStatusNoOp:
		return "noop"
	case DoctorFixStatusSkipped:
		return "skipped"
	case DoctorFixStatusFailed:
		return "failed"
	default:
		return "invalid"
	}
}

func ParseDoctorFixStatus(raw string) (DoctorFixStatus, error) {
	switch strings.TrimSpace(raw) {
	case "planned":
		return DoctorFixStatusPlanned, nil
	case "applied":
		return DoctorFixStatusApplied, nil
	case "noop":
		return DoctorFixStatusNoOp, nil
	case "skipped":
		return DoctorFixStatusSkipped, nil
	case "failed":
		return DoctorFixStatusFailed, nil
	default:
		return DoctorFixStatusInvalid, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "DoctorFixStatus"), domi18n.BoundStr("value", raw))
	}
}

func (s DoctorFixStatus) AppendText(b []byte) ([]byte, error) {
	if !s.IsValid() {
		return nil, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "DoctorFixStatus"), domi18n.Uint64("value", uint64(s)))
	}
	return append(b, s.String()...), nil
}

func (s DoctorFixStatus) MarshalText() ([]byte, error) { return s.AppendText(nil) }

func (s *DoctorFixStatus) UnmarshalText(text []byte) error {
	if s == nil {
		return domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldNil, domi18n.Str("field", "DoctorFixStatus"))
	}
	parsed, err := ParseDoctorFixStatus(string(text))
	if err != nil {
		*s = DoctorFixStatusInvalid
		return err
	}
	*s = parsed
	return nil
}

type VaultDirSpec struct {
	StoreName string
	Dir       pathalg.LocalDir
}

type KeyFingerprintBackfillTarget struct {
	IdentityID    inventory.IdentityID
	PassphraseRef secret.Ref
}

type DoctorFixAction struct {
	Class     DoctorFixClass                    `json:"class"`
	Status    DoctorFixStatus                   `json:"status"`
	Subject   string                            `json:"subject,omitzero"`
	Message   string                            `json:"message"`
	Localized algebraic.Option[domi18n.Message] `json:"-"`
	Cause     error                             `json:"-"`
}

func NewLocalizedDoctorFixAction(class DoctorFixClass, status DoctorFixStatus, subject string, msg domi18n.Message, cause error) DoctorFixAction {
	var locOpt algebraic.Option[domi18n.Message]
	if msg.IsValid() {
		locOpt = algebraic.Some(msg)
	}
	return DoctorFixAction{
		Class:     class,
		Status:    status,
		Subject:   security.SanitizePromptText(subject),
		Message:   security.SanitizePromptText(canonicalFindingText(msg, cause)),
		Localized: locOpt,
		Cause:     cause,
	}
}

type DoctorFixReport struct {
	DryRun            bool                                         `json:"dry_run"`
	Actions           []DoctorFixAction                            `json:"actions,omitzero"`
	PlannedCount      int                                          `json:"planned_count"`
	AppliedCount      int                                          `json:"applied_count"`
	NoOpCount         int                                          `json:"noop_count"`
	SkippedCount      int                                          `json:"skipped_count"`
	FailedCount       int                                          `json:"failed_count"`
	ReconcileReport   algebraic.Option[ports.CrashReconcileReport] `json:"reconcile_report,omitzero"`
	PruneReports      map[string]ports.VaultPruneReport            `json:"prune_reports,omitzero"`
	UpdatedIdentities []inventory.IdentityID                       `json:"updated_identities,omitzero"`
	PrunedHosts       []inventory.HostID                           `json:"pruned_hosts,omitzero"`
	PrunedIdentities  []inventory.IdentityID                       `json:"pruned_identities,omitzero"`
	PrunedProfiles    []inventory.ProfileID                        `json:"pruned_profiles,omitzero"`
	NewRevision       algebraic.Option[ports.Revision]             `json:"new_revision,omitzero"`
}

func (r *DoctorFixReport) RecordAction(act DoctorFixAction) {
	r.Actions = append(r.Actions, act)
	switch act.Status {
	case DoctorFixStatusPlanned:
		r.PlannedCount++
	case DoctorFixStatusApplied:
		r.AppliedCount++
	case DoctorFixStatusNoOp:
		r.NoOpCount++
	case DoctorFixStatusSkipped:
		r.SkippedCount++
	case DoctorFixStatusFailed:
		r.FailedCount++
	}
}

func DefaultDoctorFixClasses() []DoctorFixClass {
	return []DoctorFixClass{
		DoctorFixClassPermissions,
		DoctorFixClassAuditReconcile,
		DoctorFixClassVaultPrune,
		DoctorFixClassKeyFingerprint,
	}
}

func AllDoctorFixClasses() []DoctorFixClass {
	return []DoctorFixClass{
		DoctorFixClassPermissions,
		DoctorFixClassAuditReconcile,
		DoctorFixClassVaultPrune,
		DoctorFixClassKeyFingerprint,
		DoctorFixClassOrphanPrune,
	}
}

func ResolveFixClasses(raw []DoctorFixClass) ([]DoctorFixClass, error) {
	if len(raw) == 0 {
		return DefaultDoctorFixClasses(), nil
	}
	want := make(map[DoctorFixClass]bool, len(raw))
	for i, c := range raw {
		if !c.IsValid() {
			return nil, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonIndexInvalid,
				domi18n.Str("field", "Classes"), domi18n.Int("index", i))
		}
		want[c] = true
	}
	out := make([]DoctorFixClass, 0, len(want))
	for _, c := range AllDoctorFixClasses() {
		if want[c] {
			out = append(out, c)
		}
	}
	return out, nil
}

func ValidateBackfillTargets(raw []KeyFingerprintBackfillTarget) (map[inventory.IdentityID]secret.Ref, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make(map[inventory.IdentityID]secret.Ref, len(raw))
	for i, t := range raw {
		if !t.IdentityID.IsValid() || !t.PassphraseRef.IsValid() {
			return nil, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonIndexInvalid,
				domi18n.Str("field", "KeyFingerprintBackfills"), domi18n.Int("index", i))
		}
		if _, dup := out[t.IdentityID]; dup {
			return nil, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonDuplicateItem,
				domi18n.Str("kind", "identity"), domi18n.BoundStr("value", t.IdentityID.String()))
		}
		out[t.IdentityID] = t.PassphraseRef
	}
	return out, nil
}

func ValidateVaultDirSpecs(raw []VaultDirSpec, baseErr error) ([]VaultDirSpec, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]VaultDirSpec, 0, len(raw))
	for i, vd := range raw {
		if !vd.Dir.IsValid() {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonIndexInvalid,
				domi18n.Str("field", "VaultDirs"), domi18n.Int("index", i))
		}
		out = append(out, VaultDirSpec{StoreName: strings.TrimSpace(vd.StoreName), Dir: vd.Dir})
	}
	return slices.Clone(out), nil
}
