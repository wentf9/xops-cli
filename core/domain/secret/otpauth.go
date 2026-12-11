package secret

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	defaultOTPAuthDigits = 6
	minOTPAuthDigits     = 6
	maxOTPAuthDigits     = 10
	defaultOTPAuthPeriod = 30
	maxOTPAuthPeriod     = 86400
	maxOTPAuthLabelBytes = 256
	maxOTPAuthSeedBytes  = 4096
)

//xops:opaque
//xops:failclosed
type OTPAuthAlgorithm uint8

const (
	OTPAuthAlgoInvalid OTPAuthAlgorithm = iota
	OTPAuthSHA1
	OTPAuthSHA256
	OTPAuthSHA512
)

func ParseOTPAuthAlgorithm(raw string) (OTPAuthAlgorithm, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "SHA1":
		return OTPAuthSHA1, nil
	case "SHA256":
		return OTPAuthSHA256, nil
	case "SHA512":
		return OTPAuthSHA512, nil
	default:
		return OTPAuthAlgoInvalid, fmt.Errorf("%w: invalid algorithm: %s", ErrInvalidOTPAuth, raw)
	}
}

func (a OTPAuthAlgorithm) IsValid() bool {
	return a >= OTPAuthSHA1 && a <= OTPAuthSHA512
}

func (a OTPAuthAlgorithm) IsZero() bool { return a == OTPAuthAlgoInvalid }

func (a OTPAuthAlgorithm) String() string {
	switch a {
	case OTPAuthSHA1:
		return "SHA1"
	case OTPAuthSHA256:
		return "SHA256"
	case OTPAuthSHA512:
		return "SHA512"
	default:
		return "invalid"
	}
}

func (a OTPAuthAlgorithm) AppendText(dst []byte) ([]byte, error) {
	if !a.IsValid() {
		return nil, ErrInvalidOTPAuth
	}
	return append(dst, a.String()...), nil
}

func (a OTPAuthAlgorithm) MarshalText() ([]byte, error) { return a.AppendText(nil) }

func (a *OTPAuthAlgorithm) UnmarshalText(text []byte) error {
	if a == nil {
		return ErrNilReceiver
	}
	parsed, err := ParseOTPAuthAlgorithm(string(text))
	if err != nil {
		return err
	}
	*a = parsed
	return nil
}

// OTPAuthSpec configures TOTP URI metadata (Issuer forbids ':'; zero defaults: Algorithm=SHA1, Digits=6 [6..10], Period=30s [1..86400]).
type OTPAuthSpec struct {
	Issuer    string
	Account   string
	Algorithm OTPAuthAlgorithm
	Digits    int
	Period    int64
}

type resolvedOTPAuthSpec struct {
	encIssuer  string
	encAccount string
	algoName   string
	digits     int
	period     int64
}

//xops:syncclosure
//xops:borrowed
func WithCanonicalOTPAuthURI(
	//xops:borrowed
	seed *SecretBox,
	spec OTPAuthSpec,
	fn func(uriBox *SecretBox) error,
) error {
	if fn == nil {
		return ErrNilCallback
	}
	if err := checkSeedBoxReadable(seed); err != nil {
		return err
	}
	resolved, err := validateAndResolveOTPAuthSpec(spec)
	if err != nil {
		return err
	}
	var uriBytes []byte
	var buildErr error
	Do(func() {
		uriBytes, buildErr = buildCanonicalOTPAuthBytes(seed.raw, resolved)
	})
	defer clear(uriBytes)
	if buildErr != nil {
		return buildErr
	}
	return WithBytes(uriBytes, func(box *SecretBox) error { return fn(box) })
}

func checkSeedBoxReadable(seed *SecretBox) error {
	if seed == nil {
		return ErrSecretInvalid
	}
	if seed.wiped {
		return ErrSecretWiped
	}
	if !seed.valid {
		return ErrSecretInvalid
	}
	return nil
}

func validateAndResolveOTPAuthSpec(spec OTPAuthSpec) (resolvedOTPAuthSpec, error) {
	if err := validateOTPAuthLabelPart("account", spec.Account, false, false); err != nil {
		return resolvedOTPAuthSpec{}, err
	}
	if err := validateOTPAuthLabelPart("issuer", spec.Issuer, true, true); err != nil {
		return resolvedOTPAuthSpec{}, err
	}
	algo := spec.Algorithm
	if algo == OTPAuthAlgoInvalid {
		algo = OTPAuthSHA1
	} else if !algo.IsValid() {
		return resolvedOTPAuthSpec{}, fmt.Errorf("%w: invalid algorithm: %d", ErrInvalidOTPAuth, uint64(algo))
	}
	digits := spec.Digits
	if digits == 0 {
		digits = defaultOTPAuthDigits
	} else if digits < minOTPAuthDigits || digits > maxOTPAuthDigits {
		return resolvedOTPAuthSpec{}, fmt.Errorf("%w: digits value %d is out of range [%d, %d]", ErrInvalidOTPAuth, digits, minOTPAuthDigits, maxOTPAuthDigits)
	}
	period := spec.Period
	if period == 0 {
		period = defaultOTPAuthPeriod
	} else if period < 1 || period > maxOTPAuthPeriod {
		return resolvedOTPAuthSpec{}, fmt.Errorf("%w: period value %d is out of range [%d, %d]", ErrInvalidOTPAuth, period, 1, maxOTPAuthPeriod)
	}
	return resolvedOTPAuthSpec{
		encIssuer:  percentEncodeRFC3986(spec.Issuer),
		encAccount: percentEncodeRFC3986(spec.Account),
		algoName:   algo.String(),
		digits:     digits,
		period:     period,
	}, nil
}

func validateOTPAuthLabelPart(field, raw string, allowEmpty, forbidColon bool) error {
	if raw == "" {
		if allowEmpty {
			return nil
		}
		return fmt.Errorf("%w: %s must not be empty", ErrInvalidOTPAuth, field)
	}
	if len(raw) > maxOTPAuthLabelBytes || !utf8.ValidString(raw) {
		return fmt.Errorf("%w: %s is too long or contains invalid UTF-8 or control characters", ErrInvalidOTPAuth, field)
	}
	for i := range len(raw) {
		c := raw[i]
		if c < 0x20 || c == 0x7f || (forbidColon && c == ':') {
			return fmt.Errorf("%w: %s is too long or contains invalid UTF-8 or control characters", ErrInvalidOTPAuth, field)
		}
	}
	return nil
}

func buildCanonicalOTPAuthBytes(rawSeed []byte, spec resolvedOTPAuthSpec) ([]byte, error) {
	cleaned, err := normalizeBase32RFC4648(rawSeed)
	defer clear(cleaned)
	if err != nil {
		return nil, err
	}
	capHint := 80 + len(spec.encIssuer)*2 + len(spec.encAccount) + len(cleaned)
	out := make([]byte, 0, capHint)
	out = append(out, "otpauth://totp/"...)
	if spec.encIssuer != "" {
		out = append(out, spec.encIssuer...)
		out = append(out, ':')
	}
	out = append(out, spec.encAccount...)
	out = append(out, "?secret="...)
	out = append(out, cleaned...)
	if spec.encIssuer != "" {
		out = append(out, "&issuer="...)
		out = append(out, spec.encIssuer...)
	}
	out = append(out, "&algorithm="...)
	out = append(out, spec.algoName...)
	out = append(out, "&digits="...)
	out = strconv.AppendInt(out, int64(spec.digits), 10)
	out = append(out, "&period="...)
	out = strconv.AppendInt(out, spec.period, 10)
	return out, nil
}

func normalizeBase32RFC4648(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > maxOTPAuthSeedBytes {
		return nil, ErrInvalidBase32
	}
	cleaned := make([]byte, 0, len(raw))
	padCount := 0
	var lastVal byte
	for _, c := range raw {
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-' {
			continue
		}
		if c == '=' {
			padCount++
			continue
		}
		if padCount > 0 {
			clear(cleaned)
			return nil, ErrInvalidBase32
		}
		norm, val, ok := decodeBase32Symbol(c)
		if !ok {
			clear(cleaned)
			return nil, ErrInvalidBase32
		}
		cleaned = append(cleaned, norm)
		lastVal = val
	}
	if !isValidBase32Shape(len(cleaned), padCount, lastVal) {
		clear(cleaned)
		return nil, ErrInvalidBase32
	}
	return cleaned, nil
}

func decodeBase32Symbol(c byte) (norm byte, val byte, ok bool) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	switch {
	case c >= 'A' && c <= 'Z':
		idx := c - 'A'
		return alphabet[idx], idx, true
	case c >= 'a' && c <= 'z':
		idx := c - 'a'
		return alphabet[idx], idx, true
	case c >= '2' && c <= '7':
		idx := c - '2' + 26
		return alphabet[idx], idx, true
	default:
		return 0, 0, false
	}
}

func isValidBase32Shape(dataLen, padCount int, lastVal byte) bool {
	if dataLen == 0 {
		return false
	}
	if padCount > 0 && (dataLen+padCount)%8 != 0 {
		return false
	}
	switch dataLen % 8 {
	case 0:
		return padCount == 0
	case 2:
		return (padCount == 0 || padCount == 6) && lastVal&0x03 == 0
	case 4:
		return (padCount == 0 || padCount == 4) && lastVal&0x0F == 0
	case 5:
		return (padCount == 0 || padCount == 3) && lastVal&0x01 == 0
	case 7:
		return (padCount == 0 || padCount == 1) && lastVal&0x07 == 0
	default:
		return false
	}
}

func percentEncodeRFC3986(s string) string {
	const hexUpper = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		c := s[i]
		if isRFC3986Unreserved(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexUpper[c>>4])
		b.WriteByte(hexUpper[c&0x0f])
	}
	return b.String()
}

func isRFC3986Unreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '.' || c == '_' || c == '~'
}
