package engineutil

import (
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
)

// RequestTTYMode 标识 SSH 会话的伪终端分配策略（auto/yes/no/force，对应 -t/-tt/-T）；零值按操作类型取确定性默认。
// 由父包 core/engine 以类型别名零拷贝重导出。
//
//xops:opaque
//xops:failclosed
type RequestTTYMode uint8

const (
	RequestTTYUnset RequestTTYMode = iota // 未显式设置（零值）
	RequestTTYAuto                        // 自动模式：仅交互 Shell 且本机为交互终端时分配 PTY
	RequestTTYYes                         // 本机为交互终端时分配 PTY（-t）
	RequestTTYNo                          // 禁止分配 PTY（-T）
	RequestTTYForce                       // 强制分配远端 PTY（-tt）
)

// ParseRequestTTYMode 严格解析公开 RequestTTYMode 枚举文本（零堆分配）。
func ParseRequestTTYMode(raw string) (RequestTTYMode, error) {
	return ParseEnumPairs(raw, RequestTTYUnset, ErrInvalidRequestTTY,
		EnumPair[RequestTTYMode]{Key: "auto", Val: RequestTTYAuto},
		EnumPair[RequestTTYMode]{Key: "yes", Val: RequestTTYYes},
		EnumPair[RequestTTYMode]{Key: "true", Val: RequestTTYYes},
		EnumPair[RequestTTYMode]{Key: "no", Val: RequestTTYNo},
		EnumPair[RequestTTYMode]{Key: "false", Val: RequestTTYNo},
		EnumPair[RequestTTYMode]{Key: "force", Val: RequestTTYForce})
}

// RequestTTYMode 只读校验与文本序列化方法。
func (m RequestTTYMode) IsValid() bool { return m >= RequestTTYAuto && m <= RequestTTYForce }
func (m RequestTTYMode) IsZero() bool  { return m == RequestTTYUnset }
func (m RequestTTYMode) String() string {
	return LookupEnumName(uint8(m), "unset", "unset", "auto", "yes", "no", "force")
}
func (m RequestTTYMode) AppendText(b []byte) ([]byte, error) {
	return AppendValidEnumText(b, m.IsValid(), m.String(), ErrInvalidRequestTTY, uint8(m))
}
func (m RequestTTYMode) MarshalText() ([]byte, error) { return m.AppendText(nil) }
func (m *RequestTTYMode) UnmarshalText(t []byte) error {
	return UnmarshalEnumText(m, RequestTTYUnset, t, ErrInvalidRequestTTY, ParseRequestTTYMode)
}

// RequestTTYToSession 将公开 RequestTTYMode 投影为会话用例层伪终端策略（越界失败关闭）。
func RequestTTYToSession(m RequestTTYMode) (ucsess.RequestTTYMode, error) {
	return MapEnum(m, m <= RequestTTYForce, ErrInvalidRequestTTY, ucsess.RequestTTYUnset, ucsess.RequestTTYAuto, ucsess.RequestTTYYes, ucsess.RequestTTYNo, ucsess.RequestTTYForce)
}

// RequestTTYFromSession 将会话用例层伪终端策略投影为公开 RequestTTYMode（越界回退 RequestTTYUnset）。
func RequestTTYFromSession(m ucsess.RequestTTYMode) RequestTTYMode {
	if out, err := MapEnum(m, m <= ucsess.RequestTTYForce, ErrInvalidRequestTTY, RequestTTYUnset, RequestTTYAuto, RequestTTYYes, RequestTTYNo, RequestTTYForce); err == nil {
		return out
	}
	return RequestTTYUnset
}
