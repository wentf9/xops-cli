package option

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

//xops:failclosed
type ForwardAgentKind uint8

const (
	ForwardAgentUnset ForwardAgentKind = iota
	ForwardAgentDisabled
	ForwardAgentDefault
	ForwardAgentCustomPath
)

//xops:opaque
//xops:failclosed
type ForwardAgentSpec struct {
	kind ForwardAgentKind
	raw  string
}

func UnsetForwardAgent() ForwardAgentSpec    { return ForwardAgentSpec{} }
func DisabledForwardAgent() ForwardAgentSpec { return ForwardAgentSpec{ForwardAgentDisabled, "no"} }
func DefaultForwardAgent() ForwardAgentSpec  { return ForwardAgentSpec{ForwardAgentDefault, "yes"} }
func forwardAgentFromBool(v bool) ForwardAgentSpec {
	if v {
		return DefaultForwardAgent()
	}
	return DisabledForwardAgent()
}
func ParseForwardAgent(raw string) (ForwardAgentSpec, error) {
	k, canon, err := parseForwardAgentRaw(raw, ErrInvalidOption, ErrInvalidPercentInput)
	if err != nil {
		return ForwardAgentSpec{}, err
	}
	return ForwardAgentSpec{k, canon}, nil
}

func (f ForwardAgentSpec) Kind() ForwardAgentKind { return f.kind }
func (f ForwardAgentSpec) IsValid() bool {
	return f.kind >= ForwardAgentDisabled && f.kind <= ForwardAgentCustomPath && f.raw != ""
}
func (f ForwardAgentSpec) IsZero() bool       { return !f.IsValid() }
func (f ForwardAgentSpec) IsDisabled() bool   { return f.kind == ForwardAgentDisabled }
func (f ForwardAgentSpec) IsDefault() bool    { return f.kind == ForwardAgentDefault }
func (f ForwardAgentSpec) IsCustomPath() bool { return f.kind == ForwardAgentCustomPath }
func (f ForwardAgentSpec) IsEnabled() bool {
	return f.kind == ForwardAgentDefault || f.kind == ForwardAgentCustomPath
}
func (f ForwardAgentSpec) IsEnvVar() bool {
	return f.kind == ForwardAgentCustomPath && strings.HasPrefix(f.raw, "$") && !strings.HasPrefix(f.raw, "${")
}
func (f ForwardAgentSpec) EnvVarName() string {
	if f.IsEnvVar() && len(f.raw) > 1 {
		return f.raw[1:]
	}
	return ""
}
func (f ForwardAgentSpec) Path() string {
	if f.kind == ForwardAgentCustomPath {
		return f.raw
	}
	return ""
}
func (f ForwardAgentSpec) String() string { return f.raw }
func (f ForwardAgentSpec) Equal(o ForwardAgentSpec) bool {
	return f.IsValid() && o.IsValid() && f.kind == o.kind && f.raw == o.raw
}
func (f ForwardAgentSpec) AppendText(b []byte) ([]byte, error) { return appVal(b, f) }
func (f ForwardAgentSpec) MarshalText() ([]byte, error)        { return f.AppendText(nil) }
func (f *ForwardAgentSpec) UnmarshalText(t []byte) error       { return um(f, t, ParseForwardAgent) }

func (f ForwardAgentSpec) MarshalJSONTo(enc *jsontext.Encoder) error {
	if enc == nil {
		return ErrNilReceiver
	}
	if !f.IsValid() {
		return ErrInvalidOption
	}
	return jsonv2.MarshalEncode(enc, f.raw)
}

func (f *ForwardAgentSpec) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if f == nil || dec == nil {
		return ErrNilReceiver
	}
	*f = ForwardAgentSpec{}
	switch dec.PeekKind() {
	case 't', 'f':
		var b bool
		if err := jsonv2.UnmarshalDecode(dec, &b); err != nil {
			return err
		}
		if b {
			*f = DefaultForwardAgent()
		} else {
			*f = DisabledForwardAgent()
		}
		return nil
	case '"':
		var s string
		if err := jsonv2.UnmarshalDecode(dec, &s); err != nil {
			return err
		}
		v, err := ParseForwardAgent(s)
		if err != nil {
			return err
		}
		*f = v
		return nil
	default:
		if _, err := dec.ReadValue(); err != nil {
			return err
		}
		return domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "forward_agent"))
	}
}
