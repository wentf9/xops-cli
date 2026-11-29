package optval

import (
	"encoding/json/jsontext"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
)

// IdentityAgentKind、EscapeCharKind 与 RemoteCommandKind 为认证与会话值对象分类枚举（由 optparse 单源派生）。
type (
	//xops:failclosed
	IdentityAgentKind uint8
	//xops:failclosed
	EscapeCharKind uint8
	//xops:failclosed
	RemoteCommandKind uint8
)

const (
	IdentityAgentUnset       IdentityAgentKind = IdentityAgentKind(optparse.IdentityAgentUnset)
	IdentityAgentDisabled    IdentityAgentKind = IdentityAgentKind(optparse.IdentityAgentDisabled)
	IdentityAgentSSHAuthSock IdentityAgentKind = IdentityAgentKind(optparse.IdentityAgentSSHAuthSock)
	IdentityAgentEnvVar      IdentityAgentKind = IdentityAgentKind(optparse.IdentityAgentEnvVar)
	IdentityAgentPath        IdentityAgentKind = IdentityAgentKind(optparse.IdentityAgentPath)

	EscapeCharUnset    EscapeCharKind = EscapeCharKind(optparse.EscapeCharUnset)
	EscapeCharDisabled EscapeCharKind = EscapeCharKind(optparse.EscapeCharDisabled)
	EscapeCharByte     EscapeCharKind = EscapeCharKind(optparse.EscapeCharByte)

	RemoteCommandUnset    RemoteCommandKind = RemoteCommandKind(optparse.RemoteCmdUnset)
	RemoteCommandDisabled RemoteCommandKind = RemoteCommandKind(optparse.RemoteCmdDisabled)
	RemoteCommandSet      RemoteCommandKind = RemoteCommandKind(optparse.RemoteCmdSet)
)

// IdentityAgentSpec 表示经校验的 OpenSSH IdentityAgent 规格（none / SSH_AUTH_SOCK / $ENV / 路径模板）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type IdentityAgentSpec struct {
	kind IdentityAgentKind
	raw  string
}

// DisabledIdentityAgent、SSHAuthSockIdentityAgent 与 ParseIdentityAgent 构造 IdentityAgentSpec。
func DisabledIdentityAgent() IdentityAgentSpec {
	return IdentityAgentSpec{IdentityAgentDisabled, "none"}
}
func SSHAuthSockIdentityAgent() IdentityAgentSpec {
	return IdentityAgentSpec{IdentityAgentSSHAuthSock, "SSH_AUTH_SOCK"}
}
func ParseIdentityAgent(raw string) (IdentityAgentSpec, error) {
	k, canon, err := optparse.ParseIdentityAgentRaw(raw, ErrInvalidOption, ErrInvalidPercentInput)
	return pickIf(err == nil, IdentityAgentSpec{IdentityAgentKind(k), canon}, IdentityAgentSpec{}), err
}
func (a IdentityAgentSpec) Kind() IdentityAgentKind { return a.kind }
func (a IdentityAgentSpec) IsValid() bool {
	return a.kind >= IdentityAgentDisabled && a.kind <= IdentityAgentPath && a.raw != ""
}
func (a IdentityAgentSpec) IsZero() bool        { return !a.IsValid() }
func (a IdentityAgentSpec) IsDisabled() bool    { return a.kind == IdentityAgentDisabled }
func (a IdentityAgentSpec) IsSSHAuthSock() bool { return a.kind == IdentityAgentSSHAuthSock }
func (a IdentityAgentSpec) EnvVarName() string {
	return pickIf(a.kind == IdentityAgentEnvVar && len(a.raw) > 1, a.raw[1:], "")
}
func (a IdentityAgentSpec) String() string { return a.raw }
func (a IdentityAgentSpec) Equal(o IdentityAgentSpec) bool {
	return a.IsValid() && o.IsValid() && a.kind == o.kind && a.raw == o.raw
}
func (a IdentityAgentSpec) AppendText(b []byte) ([]byte, error) { return appVal(b, a) }
func (a IdentityAgentSpec) MarshalText() ([]byte, error)        { return a.AppendText(nil) }
func (a *IdentityAgentSpec) UnmarshalText(t []byte) error       { return um(a, t, ParseIdentityAgent) }

// PreferredAuthList 表示经校验的 OpenSSH PreferredAuthentications 有序去重认证方法列表；零值恒无效。
//
//xops:opaque
//xops:failclosed
type PreferredAuthList struct{ methods []string }

// ParsePreferredAuthentications 与 NewPreferredAuthentications 构造有序去重认证方式列表。
func ParsePreferredAuthentications(raw string) (PreferredAuthList, error) {
	ms, err := optparse.ParsePreferredAuthsRaw(raw, ErrInvalidOption)
	return PreferredAuthList{ms}, err
}
func NewPreferredAuthentications(methods ...string) (PreferredAuthList, error) {
	ms, err := optparse.ValidatePreferredAuthSlice(methods, ErrInvalidOption)
	return PreferredAuthList{ms}, err
}
func (p PreferredAuthList) IsValid() bool     { return len(p.methods) > 0 }
func (p PreferredAuthList) IsZero() bool      { return len(p.methods) == 0 }
func (p PreferredAuthList) Methods() []string { return slices.Clone(p.methods) }

// Clone 返回认证方式列表的防御性深拷贝。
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

// EscapeCharSpec 表示经校验的 OpenSSH EscapeChar 规格（none / 单可打印字符 / ^X）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type EscapeCharSpec struct {
	kind EscapeCharKind
	ch   byte
	raw  string
}

// DefaultEscapeCharSpec、DisabledEscapeCharSpec 与 ParseEscapeChar 构造 EscapeCharSpec。
func DefaultEscapeCharSpec() EscapeCharSpec  { return EscapeCharSpec{EscapeCharByte, '~', "~"} }
func DisabledEscapeCharSpec() EscapeCharSpec { return EscapeCharSpec{EscapeCharDisabled, 0, "none"} }
func ParseEscapeChar(raw string) (EscapeCharSpec, error) {
	k, ch, canon, err := optparse.ParseEscapeCharRaw(raw, ErrInvalidOption)
	return pickIf(err == nil, EscapeCharSpec{EscapeCharKind(k), ch, canon}, EscapeCharSpec{}), err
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

// RemoteCommandSpec 表示经校验的 OpenSSH RemoteCommand 规格（"none" 禁用或整行命令模板）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type RemoteCommandSpec struct {
	kind RemoteCommandKind
	raw  string
}

// DisabledRemoteCommand 与 ParseRemoteCommand 构造 RemoteCommandSpec。
func DisabledRemoteCommand() RemoteCommandSpec {
	return RemoteCommandSpec{RemoteCommandDisabled, "none"}
}
func ParseRemoteCommand(raw string) (RemoteCommandSpec, error) {
	k, cmd, err := optparse.ParseRemoteCommandRaw(raw, ErrInvalidOption, ErrInvalidPercentInput)
	return pickIf(err == nil, RemoteCommandSpec{RemoteCommandKind(k), cmd}, RemoteCommandSpec{}), err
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

// EnvAssignment 表示单个经校验的 SetEnv KEY=VALUE 赋值对；零值恒无效。
//
//xops:opaque
//xops:failclosed
type EnvAssignment struct {
	data  optparse.EnvAssignmentData
	valid bool
}

// NewEnvAssignment 校验并构造单个 SetEnv KEY=VALUE 赋值对。
func NewEnvAssignment(name, value string) (EnvAssignment, error) {
	err := optparse.ValidateEnvAssignment(name, value, ErrInvalidOption)
	return pickIf(err == nil, EnvAssignment{optparse.EnvAssignmentData{Name: name, Value: value}, true}, EnvAssignment{}), err
}
func (a EnvAssignment) IsValid() bool  { return a.valid && optparse.IsValidEnvName(a.data.Name) }
func (a EnvAssignment) IsZero() bool   { return !a.IsValid() }
func (a EnvAssignment) Name() string   { return a.data.Name }
func (a EnvAssignment) Value() string  { return a.data.Value }
func (a EnvAssignment) String() string { return pickIf(a.IsValid(), a.data.Name+"="+a.data.Value, "") }
func (a EnvAssignment) Equal(o EnvAssignment) bool {
	return a.IsValid() && o.IsValid() && a.data == o.data
}

// EnvSet 表示 OpenSSH SetEnv 指令的不可变 FirstWins 幺半群（首条非空指令获胜，严格对齐 ssh -G）。
//
//xops:opaque
//xops:failclosed
type EnvSet struct{ pairs []optparse.EnvAssignmentData }

// UnsetEnvSet、NewEnvSet、ParseEnvSet 与 ParseEnvSetTokens 构造 SetEnv 集合。
func UnsetEnvSet() EnvSet { return EnvSet{} }
func NewEnvSet(items ...EnvAssignment) (EnvSet, error) {
	pairs := make([]optparse.EnvAssignmentData, len(items))
	for i, it := range items {
		if !it.IsValid() {
			return EnvSet{}, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "set_env"))
		}
		pairs[i] = it.data
	}
	norm, err := optparse.ValidateEnvSetPairs(pairs, ErrInvalidOption)
	return EnvSet{norm}, err
}
func ParseEnvSet(raw string) (EnvSet, error) {
	norm, err := optparse.ParseEnvSetRaw(raw, ErrInvalidOption)
	return EnvSet{norm}, err
}
func ParseEnvSetTokens(tokens []string) (EnvSet, error) {
	norm, err := optparse.ParseEnvSetTokensRaw(tokens, ErrInvalidOption)
	return EnvSet{norm}, err
}
func (s EnvSet) IsUnset() bool { return len(s.pairs) == 0 }
func (s EnvSet) IsZero() bool  { return len(s.pairs) == 0 }

// Clone 返回 EnvSet 的防御性深拷贝。
func (s EnvSet) Clone() EnvSet            { return EnvSet{slices.Clone(s.pairs)} }
func (s EnvSet) Equal(o EnvSet) bool      { return slices.Equal(s.pairs, o.pairs) }
func (s EnvSet) Compose(lo EnvSet) EnvSet { return pickIf(s.IsUnset(), lo.Clone(), s.Clone()) }
func (s EnvSet) Map() map[string]string   { return optparse.EnvAssignmentMap(s.pairs) }

// IsValidAll 校验集合内全部环境变量赋值对均合法。
func (s EnvSet) IsValidAll() bool { return optparse.AllEnvAssignmentsValid(s.pairs) }
func FoldEnvSets(layers ...EnvSet) EnvSet {
	return optparse.FoldMonoid(UnsetEnvSet(), EnvSet.Compose, layers)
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

// MarshalJSONTo 与 UnmarshalJSONFrom 实现 EnvSet 的 json/v2 确定性编解码。
func (s EnvSet) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, s.IsUnset(), s.IsValidAll(), ErrInvalidOption, s.pairs)
}
func (s *EnvSet) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(s, d, UnsetEnvSet, decEnvSetWire)
}
func decEnvSetWire(w []optparse.EnvAssignmentData) (EnvSet, error) {
	norm, err := optparse.ValidateEnvSetPairs(w, ErrInvalidOption)
	return EnvSet{norm}, err
}
