package option

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"strings"
	"time"
	"unicode"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	DefaultForwardX11Timeout = 20 * time.Minute
	MaxForwardX11Timeout     = 596 * time.Hour
)

func IsValidForwardX11Timeout(d algebraic.Duration) bool {
	return !d.IsNegative() && d.Std() <= MaxForwardX11Timeout && d.Std()%time.Second == 0
}

func ParseForwardX11Timeout(raw string) (algebraic.Duration, error) {
	d, err := parseNonNegativeOpenSSHDuration(raw, true, ErrInvalidOption)
	if err != nil {
		return algebraic.ZeroDuration(), err
	}
	if !IsValidForwardX11Timeout(d) {
		return algebraic.ZeroDuration(), domi18n.EF(
			ErrInvalidOption,
			domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "forward_x11_timeout"),
			domi18n.BoundStr("value", raw),
		)
	}
	return d, nil
}

//xops:opaque
//xops:failclosed
type XAuthLocationSpec struct{ textToken }

func ParseXAuthLocation(raw string) (XAuthLocationSpec, error) {
	t := strings.TrimSpace(raw)
	if !isValidXAuthLocation(raw, t) {
		return XAuthLocationSpec{}, domi18n.EF(
			ErrInvalidOption,
			domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "xauth_location"),
			domi18n.BoundStr("value", raw),
		)
	}
	return XAuthLocationSpec{textToken{t, true}}, nil
}

func isValidXAuthLocation(raw, trimmed string) bool {
	if hasForbiddenControlChar(raw) || trimmed == "" || len(raw) > maxTokenLen {
		return false
	}
	if isNoneKeyword(trimmed) || trimmed == "." || trimmed == ".." || trimmed[0] == '-' || strings.ContainsRune(trimmed, '%') {
		return false
	}
	if last := trimmed[len(trimmed)-1]; last == '/' || last == '\\' {
		return false
	}
	switch {
	case strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`):
		return len(trimmed) > 2 && !hasDotDotSegment(trimmed[2:])
	case strings.HasPrefix(trimmed, "/"):
		return len(trimmed) > 1 && !strings.HasPrefix(trimmed, "//") && !hasDotDotSegment(trimmed[1:])
	case isWindowsDriveAbsPath(trimmed):
		return len(trimmed) > 3 && !strings.ContainsRune(trimmed[2:], ':') && !hasDotDotSegment(trimmed[3:])
	default:
		return trimmed[0] != '~' && !strings.ContainsAny(trimmed, `/\:`) && !strings.ContainsFunc(trimmed, unicode.IsSpace)
	}
}

func isWindowsDriveAbsPath(s string) bool {
	if len(s) < 3 {
		return false
	}
	c := s[0]
	isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	return isAlpha && s[1] == ':' && (s[2] == '\\' || s[2] == '/')
}

func hasDotDotSegment(p string) bool {
	for seg := range strings.FieldsFuncSeq(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return true
		}
	}
	return false
}

func (x XAuthLocationSpec) Equal(o XAuthLocationSpec) bool {
	return x.valid && o.valid && x.raw == o.raw
}
func (x XAuthLocationSpec) AppendText(b []byte) ([]byte, error) { return x.app(b, ErrInvalidOption) }
func (x XAuthLocationSpec) MarshalText() ([]byte, error)        { return x.AppendText(nil) }
func (x *XAuthLocationSpec) UnmarshalText(t []byte) error       { return um(x, t, ParseXAuthLocation) }

func (x XAuthLocationSpec) MarshalJSONTo(enc *jsontext.Encoder) error {
	if enc == nil {
		return ErrNilReceiver
	}
	if !x.IsValid() {
		return ErrInvalidOption
	}
	return jsonv2.MarshalEncode(enc, x.raw)
}

func (x *XAuthLocationSpec) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if x == nil || dec == nil {
		return ErrNilReceiver
	}
	*x = XAuthLocationSpec{}
	if dec.PeekKind() != '"' {
		if _, err := dec.ReadValue(); err != nil {
			return err
		}
		return domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "xauth_location"))
	}
	var s string
	if err := jsonv2.UnmarshalDecode(dec, &s); err != nil {
		return err
	}
	v, err := ParseXAuthLocation(s)
	if err != nil {
		return err
	}
	*x = v
	return nil
}
