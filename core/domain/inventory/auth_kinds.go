package inventory

//xops:opaque
//xops:failclosed
type ChallengeRuleKind uint8

const (
	ChallengeRuleKindInvalid ChallengeRuleKind = iota
	ChallengeRuleKindTOTP
	ChallengeRuleKindSecretRef
	ChallengeRuleKindCommand
	ChallengeRuleKindLoginPassword
)

func ParseChallengeRuleKind(raw string) (ChallengeRuleKind, error) {
	return parseEnumByName(raw, ChallengeRuleKindTOTP, ChallengeRuleKindLoginPassword, ChallengeRuleKindInvalid, ChallengeRuleKind.String, ErrInvalidChallengeRule)
}
func (k ChallengeRuleKind) IsValid() bool {
	return k >= ChallengeRuleKindTOTP && k <= ChallengeRuleKindLoginPassword
}
func (k ChallengeRuleKind) IsZero() bool { return k == ChallengeRuleKindInvalid }
func (k ChallengeRuleKind) String() string {
	return enumName(uint8(k), "invalid", "invalid", "totp", "secret_ref", "command", "login_password")
}
func (k ChallengeRuleKind) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, k.IsValid(), k.String(), ErrInvalidChallengeRule)
}
func (k ChallengeRuleKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *ChallengeRuleKind) UnmarshalText(b []byte) error {
	return unmarshalText(k, b, ParseChallengeRuleKind)
}

//xops:opaque
//xops:failclosed
type AuthMethodKind uint8

const (
	AuthMethodKindInvalid AuthMethodKind = iota
	AuthMethodKindPassword
	AuthMethodKindPrivateKey
	AuthMethodKindAgent
	AuthMethodKindKeyboardInteractive
	AuthMethodKindComposite
)

func ParseAuthMethodKind(raw string) (AuthMethodKind, error) {
	return parseEnumByName(raw, AuthMethodKindPassword, AuthMethodKindComposite, AuthMethodKindInvalid, AuthMethodKind.String, ErrInvalidAuthMethod)
}
func (k AuthMethodKind) IsValid() bool {
	return k >= AuthMethodKindPassword && k <= AuthMethodKindComposite
}
func (k AuthMethodKind) IsZero() bool { return k == AuthMethodKindInvalid }
func (k AuthMethodKind) String() string {
	return enumName(uint8(k), "invalid", "invalid", "password", "private_key", "agent", "keyboard_interactive", "composite")
}
func (k AuthMethodKind) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, k.IsValid(), k.String(), ErrInvalidAuthMethod)
}
func (k AuthMethodKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *AuthMethodKind) UnmarshalText(text []byte) error {
	return unmarshalText(k, text, ParseAuthMethodKind)
}
