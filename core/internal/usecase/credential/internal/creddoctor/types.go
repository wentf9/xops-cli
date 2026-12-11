package creddoctor

import (
	"encoding"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type DoctorSeverity uint8

const (
	DoctorSeverityInvalid DoctorSeverity = iota
	DoctorSeverityInfo
	DoctorSeverityWarn
	DoctorSeverityError
)

func (s DoctorSeverity) IsValid() bool { return s >= DoctorSeverityInfo && s <= DoctorSeverityError }

func (s DoctorSeverity) IsZero() bool { return s == DoctorSeverityInvalid }

func (s DoctorSeverity) String() string {
	switch s {
	case DoctorSeverityInfo:
		return "info"
	case DoctorSeverityWarn:
		return "warn"
	case DoctorSeverityError:
		return "error"
	default:
		return "invalid"
	}
}

var (
	_ encoding.TextAppender    = DoctorSeverity(0)
	_ encoding.TextMarshaler   = DoctorSeverity(0)
	_ encoding.TextUnmarshaler = (*DoctorSeverity)(nil)
)

func (s DoctorSeverity) AppendText(b []byte) ([]byte, error) {
	if !s.IsValid() {
		return nil, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "DoctorSeverity"), domi18n.Uint64("value", uint64(s)))
	}
	return append(b, s.String()...), nil
}

func ParseDoctorSeverity(raw string) (DoctorSeverity, error) {
	switch strings.TrimSpace(raw) {
	case "info":
		return DoctorSeverityInfo, nil
	case "warn":
		return DoctorSeverityWarn, nil
	case "error":
		return DoctorSeverityError, nil
	default:
		return DoctorSeverityInvalid, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "DoctorSeverity"), domi18n.BoundStr("value", raw))
	}
}

func (s DoctorSeverity) MarshalText() ([]byte, error) { return s.AppendText(nil) }

func (s *DoctorSeverity) UnmarshalText(text []byte) error {
	if s == nil {
		return domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldNil, domi18n.Str("field", "DoctorSeverity"))
	}
	parsed, err := ParseDoctorSeverity(string(text))
	if err != nil {
		*s = DoctorSeverityInvalid
		return err
	}
	*s = parsed
	return nil
}

type DoctorFinding struct {
	Severity  DoctorSeverity                    `json:"severity"`
	Code      string                            `json:"code"`
	Subject   string                            `json:"subject,omitzero"`
	Message   string                            `json:"message"`
	Localized algebraic.Option[domi18n.Message] `json:"-"`
	Cause     error                             `json:"-"`
}

func NewLocalizedDoctorFinding(sev DoctorSeverity, code, subject string, msg domi18n.Message, cause error) DoctorFinding {
	var locOpt algebraic.Option[domi18n.Message]
	if msg.IsValid() {
		locOpt = algebraic.Some(msg)
	}
	return DoctorFinding{
		Severity:  sev,
		Code:      code,
		Subject:   subject,
		Message:   security.SanitizePromptText(canonicalFindingText(msg, cause)),
		Localized: locOpt,
		Cause:     cause,
	}
}

func canonicalFindingText(msg domi18n.Message, cause error) string {
	head := msg.Canonical()
	if cause == nil {
		return head
	}
	tail := cause.Error()
	if head == "" {
		return tail
	}
	if tail == "" {
		return head
	}
	return head + ": " + tail
}

type VaultSecretCheckSpec struct {
	Vault               ports.SecretVault
	VaultControl        ports.VaultControlPort
	VaultControlRouter  ports.VaultControlRouter
	AllRefs             []inventory.SecretReference
	GraphKnownStores    []string
	ExtraKnownStores    []string
	HasExtraKnownStores bool
	ProbeSecrets        bool
}

type VaultSecretCheckResult struct {
	VaultStatus   algebraic.Option[ports.VaultStatus]
	StoreStatuses map[string]ports.VaultStatus
	Findings      []DoctorFinding
}

type DoctorReport struct {
	Healthy            bool                                `json:"healthy"`
	VaultStatus        algebraic.Option[ports.VaultStatus] `json:"vault_status,omitzero"`
	StoreStatuses      map[string]ports.VaultStatus        `json:"store_statuses,omitzero"`
	ReferencedCount    int                                 `json:"referenced_count"`
	DistinctRefCount   int                                 `json:"distinct_ref_count"`
	ActivePendingCount int                                 `json:"active_pending_count"`
	Findings           []DoctorFinding                     `json:"findings,omitzero"`
}

type RunDoctorDeps struct {
	Vault              ports.SecretVault
	VaultControl       ports.VaultControlPort
	VaultControlRouter ports.VaultControlRouter
	Store              ports.InventoryStore
	KnownStores        []string
	HasKnownStores     bool
	Pending            []inventory.PendingSecretRef
	SkipSecretProbe    bool
}
