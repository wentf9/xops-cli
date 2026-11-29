package optval

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
)

// ForwardAgentKind 表示 OpenSSH ForwardAgent 四态类别枚举（零值 ForwardAgentUnset 失败关闭）。
//
//xops:failclosed
type ForwardAgentKind uint8

const (
	ForwardAgentUnset      ForwardAgentKind = ForwardAgentKind(optparse.ForwardAgentUnset)      // 未设置（零值失败关闭）
	ForwardAgentDisabled   ForwardAgentKind = ForwardAgentKind(optparse.ForwardAgentDisabled)   // 显式禁用（no）
	ForwardAgentDefault    ForwardAgentKind = ForwardAgentKind(optparse.ForwardAgentDefault)    // 默认启用（yes，继承 IdentityAgent）
	ForwardAgentCustomPath ForwardAgentKind = ForwardAgentKind(optparse.ForwardAgentCustomPath) // 自定义路径或 $ENV（覆写 IdentityAgent）
)

// ForwardAgentSpec 表示经校验的 4 态 OpenSSH ForwardAgent 不可变值对象（Unset / Disabled / Default / CustomPath）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type ForwardAgentSpec struct {
	kind ForwardAgentKind
	raw  string
}

// UnsetForwardAgent、DisabledForwardAgent、DefaultForwardAgent、ForwardAgentFromBool 与 ParseForwardAgent 构造 ForwardAgentSpec。
func UnsetForwardAgent() ForwardAgentSpec    { return ForwardAgentSpec{} }
func DisabledForwardAgent() ForwardAgentSpec { return ForwardAgentSpec{ForwardAgentDisabled, "no"} }
func DefaultForwardAgent() ForwardAgentSpec  { return ForwardAgentSpec{ForwardAgentDefault, "yes"} }
func ForwardAgentFromBool(v bool) ForwardAgentSpec {
	return pickIf(v, DefaultForwardAgent(), DisabledForwardAgent())
}
func ParseForwardAgent(raw string) (ForwardAgentSpec, error) {
	k, canon, err := optparse.ParseForwardAgentRaw(raw, ErrInvalidOption, ErrInvalidPercentInput)
	return pickIf(err == nil, ForwardAgentSpec{ForwardAgentKind(k), canon}, ForwardAgentSpec{}), err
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
	return pickIf(f.IsEnvVar() && len(f.raw) > 1, f.raw[1:], "")
}
func (f ForwardAgentSpec) Path() string   { return pickIf(f.kind == ForwardAgentCustomPath, f.raw, "") }
func (f ForwardAgentSpec) String() string { return f.raw }
func (f ForwardAgentSpec) Equal(o ForwardAgentSpec) bool {
	return f.IsValid() && o.IsValid() && f.kind == o.kind && f.raw == o.raw
}
func (f ForwardAgentSpec) AppendText(b []byte) ([]byte, error) { return appVal(b, f) }
func (f ForwardAgentSpec) MarshalText() ([]byte, error)        { return f.AppendText(nil) }
func (f *ForwardAgentSpec) UnmarshalText(t []byte) error       { return um(f, t, ParseForwardAgent) }

// MarshalJSONTo 将有效 ForwardAgentSpec 编码为确定性 JSON 字符串（零值或无效值失败关闭）。
func (f ForwardAgentSpec) MarshalJSONTo(enc *jsontext.Encoder) error {
	if enc == nil {
		return ErrNilReceiver
	}
	if !f.IsValid() {
		return ErrInvalidOption
	}
	return jsonv2.MarshalEncode(enc, f.raw)
}

// UnmarshalJSONFrom 兼容解码 JSON 布尔（true->Default / false->Disabled）与 JSON 字符串（no/yes/$ENV/路径），其余一律失败关闭。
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
		*f = pickIf(b, DefaultForwardAgent(), DisabledForwardAgent())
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
