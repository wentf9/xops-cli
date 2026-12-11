package option

import (
	"encoding/json/jsontext"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type (
	//xops:failclosed
	IdentityAgentKind uint8
	//xops:failclosed
	EscapeCharKind uint8
	//xops:failclosed
	RemoteCommandKind uint8
)

const (
	IdentityAgentUnset IdentityAgentKind = iota
	IdentityAgentDisabled
	IdentityAgentSSHAuthSock
	IdentityAgentEnvVar
	IdentityAgentPath
)

const (
	EscapeCharUnset EscapeCharKind = iota
	EscapeCharDisabled
	EscapeCharByte
)

const (
	RemoteCommandUnset RemoteCommandKind = iota
	RemoteCommandDisabled
	RemoteCommandSet
)

//xops:opaque
//xops:failclosed
type IdentityAgentSpec struct {
	kind IdentityAgentKind
	raw  string
}

func DisabledIdentityAgent() IdentityAgentSpec {
	return IdentityAgentSpec{IdentityAgentDisabled, "none"}
}
func SSHAuthSockIdentityAgent() IdentityAgentSpec {
	return IdentityAgentSpec{IdentityAgentSSHAuthSock, "SSH_AUTH_SOCK"}
}
func ParseIdentityAgent(raw string) (IdentityAgentSpec, error) {
	k, canon, err := parseIdentityAgentRaw(raw, ErrInvalidOption, ErrInvalidPercentInput)
	if err != nil {
		return IdentityAgentSpec{}, err
	}
	return IdentityAgentSpec{k, canon}, nil
}
func (a IdentityAgentSpec) Kind() IdentityAgentKind { return a.kind }
func (a IdentityAgentSpec) IsValid() bool {
	return a.kind >= IdentityAgentDisabled && a.kind <= IdentityAgentPath && a.raw != ""
}
func (a IdentityAgentSpec) IsZero() bool        { return !a.IsValid() }
func (a IdentityAgentSpec) IsDisabled() bool    { return a.kind == IdentityAgentDisabled }
func (a IdentityAgentSpec) IsSSHAuthSock() bool { return a.kind == IdentityAgentSSHAuthSock }
func (a IdentityAgentSpec) EnvVarName() string {
	if a.kind == IdentityAgentEnvVar && len(a.raw) > 1 {
		return a.raw[1:]
	}
	return ""
}
func (a IdentityAgentSpec) String() string { return a.raw }
func (a IdentityAgentSpec) Equal(o IdentityAgentSpec) bool {
	return a.IsValid() && o.IsValid() && a.kind == o.kind && a.raw == o.raw
}
func (a IdentityAgentSpec) AppendText(b []byte) ([]byte, error) { return appVal(b, a) }
func (a IdentityAgentSpec) MarshalText() ([]byte, error)        { return a.AppendText(nil) }
func (a *IdentityAgentSpec) UnmarshalText(t []byte) error       { return um(a, t, ParseIdentityAgent) }

//xops:opaque
//xops:failclosed
type PreferredAuthList struct{ methods []string }

func ParsePreferredAuthentications(raw string) (PreferredAuthList, error) {
	ms, err := parsePreferredAuthsRaw(raw, ErrInvalidOption)
	return PreferredAuthList{ms}, err
}
func NewPreferredAuthentications(methods ...string) (PreferredAuthList, error) {
	ms, err := validatePreferredAuthSlice(methods, ErrInvalidOption)
	return PreferredAuthList{ms}, err
}
func (p PreferredAuthList) IsValid() bool     { return len(p.methods) > 0 }
func (p PreferredAuthList) IsZero() bool      { return len(p.methods) == 0 }
func (p PreferredAuthList) Methods() []string { return slices.Clone(p.methods) }

func (p PreferredAuthList) Clone() PreferredAuthList {
	return PreferredAuthList{slices.Clone(p.methods)}
}
func (p PreferredAuthList) String() string { return strings.Join(p.methods, ",") }
func (p PreferredAuthList) Equal(o PreferredAuthList) bool {
	return p.IsValid() && o.IsValid() && slices.Equal(p.methods, o.methods)
}
func (p PreferredAuthList) AppendText(b []byte) ([]byte, error) { return appVal(b, p) }
func (p PreferredAuthList) MarshalText() ([]byte, error)        { return p.AppendText(nil) }
func (p *PreferredAuthList) UnmarshalText(t []byte) error {
	return um(p, t, ParsePreferredAuthentications)
}

//xops:opaque
//xops:failclosed
type EscapeCharSpec struct {
	kind EscapeCharKind
	ch   byte
	raw  string
}

func DefaultEscapeCharSpec() EscapeCharSpec  { return EscapeCharSpec{EscapeCharByte, '~', "~"} }
func DisabledEscapeCharSpec() EscapeCharSpec { return EscapeCharSpec{EscapeCharDisabled, 0, "none"} }
func ParseEscapeChar(raw string) (EscapeCharSpec, error) {
	k, ch, canon, err := parseEscapeCharRaw(raw, ErrInvalidOption)
	if err != nil {
		return EscapeCharSpec{}, err
	}
	return EscapeCharSpec{k, ch, canon}, nil
}
func (e EscapeCharSpec) Kind() EscapeCharKind { return e.kind }
func (e EscapeCharSpec) IsValid() bool {
	return (e.kind == EscapeCharDisabled || e.kind == EscapeCharByte) && e.raw != ""
}
func (e EscapeCharSpec) IsZero() bool       { return !e.IsValid() }
func (e EscapeCharSpec) IsDisabled() bool   { return e.kind == EscapeCharDisabled }
func (e EscapeCharSpec) IsEnabled() bool    { return e.kind == EscapeCharByte }
func (e EscapeCharSpec) Byte() (byte, bool) { return e.ch, e.kind == EscapeCharByte }
func (e EscapeCharSpec) String() string     { return e.raw }
func (e EscapeCharSpec) Equal(o EscapeCharSpec) bool {
	return e.IsValid() && o.IsValid() && e.kind == o.kind && e.ch == o.ch && e.raw == o.raw
}
func (e EscapeCharSpec) AppendText(b []byte) ([]byte, error) { return appVal(b, e) }
func (e EscapeCharSpec) MarshalText() ([]byte, error)        { return e.AppendText(nil) }
func (e *EscapeCharSpec) UnmarshalText(t []byte) error       { return um(e, t, ParseEscapeChar) }

//xops:opaque
//xops:failclosed
type RemoteCommandSpec struct {
	kind RemoteCommandKind
	raw  string
}

func DisabledRemoteCommand() RemoteCommandSpec {
	return RemoteCommandSpec{RemoteCommandDisabled, "none"}
}
func ParseRemoteCommand(raw string) (RemoteCommandSpec, error) {
	k, cmd, err := parseRemoteCommandRaw(raw, ErrInvalidOption, ErrInvalidPercentInput)
	if err != nil {
		return RemoteCommandSpec{}, err
	}
	return RemoteCommandSpec{k, cmd}, nil
}
func (r RemoteCommandSpec) Kind() RemoteCommandKind { return r.kind }
func (r RemoteCommandSpec) IsValid() bool {
	return (r.kind == RemoteCommandDisabled || r.kind == RemoteCommandSet) && r.raw != ""
}
func (r RemoteCommandSpec) IsZero() bool     { return !r.IsValid() }
func (r RemoteCommandSpec) IsDisabled() bool { return r.kind == RemoteCommandDisabled }
func (r RemoteCommandSpec) IsEnabled() bool  { return r.kind == RemoteCommandSet && r.raw != "" }
func (r RemoteCommandSpec) String() string   { return r.raw }
func (r RemoteCommandSpec) Equal(o RemoteCommandSpec) bool {
	return r.IsValid() && o.IsValid() && r.kind == o.kind && r.raw == o.raw
}
func (r RemoteCommandSpec) AppendText(b []byte) ([]byte, error) { return appVal(b, r) }
func (r RemoteCommandSpec) MarshalText() ([]byte, error)        { return r.AppendText(nil) }
func (r *RemoteCommandSpec) UnmarshalText(t []byte) error       { return um(r, t, ParseRemoteCommand) }

//xops:opaque
//xops:failclosed
type EnvAssignment struct {
	data  envAssignmentData
	valid bool
}

func NewEnvAssignment(name, value string) (EnvAssignment, error) {
	err := validateEnvAssignment(name, value, ErrInvalidOption)
	if err != nil {
		return EnvAssignment{}, err
	}
	return EnvAssignment{envAssignmentData{Name: name, Value: value}, true}, nil
}
func (a EnvAssignment) IsValid() bool { return a.valid && isValidEnvName(a.data.Name) }
func (a EnvAssignment) IsZero() bool  { return !a.IsValid() }
func (a EnvAssignment) Name() string  { return a.data.Name }
func (a EnvAssignment) Value() string { return a.data.Value }
func (a EnvAssignment) String() string {
	if a.IsValid() {
		return a.data.Name + "=" + a.data.Value
	}
	return ""
}
func (a EnvAssignment) Equal(o EnvAssignment) bool {
	return a.IsValid() && o.IsValid() && a.data == o.data
}

//xops:opaque
//xops:failclosed
type EnvSet struct{ pairs []envAssignmentData }

func UnsetEnvSet() EnvSet { return EnvSet{} }
func NewEnvSet(items ...EnvAssignment) (EnvSet, error) {
	pairs := make([]envAssignmentData, len(items))
	for i, it := range items {
		if !it.IsValid() {
			return EnvSet{}, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "set_env"))
		}
		pairs[i] = it.data
	}
	norm, err := validateEnvSetPairs(pairs, ErrInvalidOption)
	return EnvSet{norm}, err
}
func ParseEnvSet(raw string) (EnvSet, error) {
	norm, err := parseEnvSetRaw(raw, ErrInvalidOption)
	return EnvSet{norm}, err
}
func ParseEnvSetTokens(tokens []string) (EnvSet, error) {
	norm, err := parseEnvSetTokensRaw(tokens, ErrInvalidOption)
	return EnvSet{norm}, err
}
func (s EnvSet) IsUnset() bool { return len(s.pairs) == 0 }
func (s EnvSet) IsZero() bool  { return len(s.pairs) == 0 }

func (s EnvSet) Clone() EnvSet       { return EnvSet{slices.Clone(s.pairs)} }
func (s EnvSet) Equal(o EnvSet) bool { return slices.Equal(s.pairs, o.pairs) }
func (s EnvSet) Compose(lo EnvSet) EnvSet {
	if s.IsUnset() {
		return lo.Clone()
	}
	return s.Clone()
}
func (s EnvSet) Map() map[string]string { return envAssignmentMap(s.pairs) }

func (s EnvSet) IsValidAll() bool { return allEnvAssignmentsValid(s.pairs) }
func FoldEnvSets(layers ...EnvSet) EnvSet {
	return foldMonoid(UnsetEnvSet(), EnvSet.Compose, layers)
}
func (s EnvSet) Items() []EnvAssignment {
	if len(s.pairs) == 0 {
		return nil
	}
	out := make([]EnvAssignment, len(s.pairs))
	for i, p := range s.pairs {
		out[i] = EnvAssignment{p, true}
	}
	return out
}

func (s EnvSet) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, s.IsUnset(), s.IsValidAll(), ErrInvalidOption, s.pairs)
}
func (s *EnvSet) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(s, d, UnsetEnvSet, decEnvSetWire)
}
func decEnvSetWire(w []envAssignmentData) (EnvSet, error) {
	norm, err := validateEnvSetPairs(w, ErrInvalidOption)
	return EnvSet{norm}, err
}
