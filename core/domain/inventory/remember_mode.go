package inventory

//xops:opaque
//xops:failclosed
type RememberPromptedMode uint8

const (
	RememberInvalid RememberPromptedMode = iota
	RememberNever
	RememberAsk
	RememberAlways
)

func ParseRememberPromptedMode(raw string) (RememberPromptedMode, error) {
	return parseEnumByName(raw, RememberNever, RememberAlways, RememberInvalid, RememberPromptedMode.String, ErrInvalidNode)
}

func (m RememberPromptedMode) IsValid() bool {
	return m >= RememberNever && m <= RememberAlways
}

func (m RememberPromptedMode) IsZero() bool { return m == RememberInvalid }

func (m RememberPromptedMode) String() string {
	return enumName(uint8(m), "invalid", "invalid", "never", "ask", "always")
}

func (m RememberPromptedMode) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, m.IsValid(), m.String(), ErrInvalidNode)
}

func (m RememberPromptedMode) MarshalText() ([]byte, error) { return m.AppendText(nil) }

func (m *RememberPromptedMode) UnmarshalText(text []byte) error {
	return unmarshalText(m, text, ParseRememberPromptedMode)
}
