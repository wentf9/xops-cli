package security

import "strings"

//xops:opaque
//xops:failclosed
type AuditCommandMode uint8

const (
	AuditCommandModeInvalid  AuditCommandMode = 0
	AuditCommandModeRedacted AuditCommandMode = 1
	AuditCommandModeFull     AuditCommandMode = 2
	AuditCommandModeOff      AuditCommandMode = 3
)

func ParseAuditCommandMode(raw string) (AuditCommandMode, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	return parseEnumByName(norm, AuditCommandModeRedacted, AuditCommandModeOff, AuditCommandModeInvalid, AuditCommandMode.String, ErrInvalidAuditCommandMode)
}

func (m AuditCommandMode) IsValid() bool {
	return m >= AuditCommandModeRedacted && m <= AuditCommandModeOff
}

func (m AuditCommandMode) IsZero() bool { return m == AuditCommandModeInvalid }

func (m AuditCommandMode) String() string {
	return enumName(uint8(m), "invalid", "invalid", "redacted", "full", "off")
}

func (m AuditCommandMode) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, m.IsValid(), m.String(), ErrInvalidAuditCommandMode, uint8(m))
}

func (m AuditCommandMode) MarshalText() ([]byte, error) { return m.AppendText(nil) }

func (m *AuditCommandMode) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(m, AuditCommandModeInvalid, text, ParseAuditCommandMode)
}
