package sessapi

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
)

// RequestTTYMode 标识 SSH 伪终端分配策略（对应 OpenSSH RequestTTY auto/yes/no/force 与 -t/-tt/-T）；
// 零值 RequestTTYUnset 失败关闭于文本编解码，运行期按操作类型取确定性默认策略（交互 Shell=auto，单命令=no）。
//
//xops:opaque
//xops:failclosed
type RequestTTYMode uint8

const (
	RequestTTYUnset RequestTTYMode = RequestTTYMode(sessplan.TTYUnset) // 未显式设置（零值）
	RequestTTYAuto  RequestTTYMode = RequestTTYMode(sessplan.TTYAuto)  // 自动：交互 Shell 且本机为 TTY 时分配 PTY
	RequestTTYYes   RequestTTYMode = RequestTTYMode(sessplan.TTYYes)   // 本机为 TTY 时分配 PTY（对应 -t）
	RequestTTYNo    RequestTTYMode = RequestTTYMode(sessplan.TTYNo)    // 禁止分配 PTY（对应 -T）
	RequestTTYForce RequestTTYMode = RequestTTYMode(sessplan.TTYForce) // 强制分配远端 PTY，即使本机非 TTY（对应 -tt）
)

// ParseRequestTTYMode 严格解析 RequestTTY 文本（auto/yes/no/force）。
func ParseRequestTTYMode(raw string) (RequestTTYMode, error) {
	m, err := sessplan.ParseTTYMode(raw)
	return RequestTTYMode(m), err
}

// IsValid / IsZero / String / TextAppender / TextMarshaler / TextUnmarshaler 实现 RequestTTYMode 值语义。
func (m RequestTTYMode) IsValid() bool  { return m >= RequestTTYAuto && m <= RequestTTYForce }
func (m RequestTTYMode) IsZero() bool   { return m == RequestTTYUnset }
func (m RequestTTYMode) String() string { return sessplan.TTYModeString(sessplan.TTYMode(m)) }
func (m RequestTTYMode) AppendText(b []byte) ([]byte, error) {
	if !m.IsValid() {
		return nil, domi18n.EF(sessplan.ErrInvalidRequestTTY, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "RequestTTYMode"), domi18n.Uint64("value", uint64(m)))
	}
	return append(b, m.String()...), nil
}
func (m RequestTTYMode) MarshalText() ([]byte, error) { return m.AppendText(nil) }
func (m *RequestTTYMode) UnmarshalText(text []byte) error {
	if m == nil {
		return sessplan.ErrInvalidRequestTTY
	}
	parsed, err := ParseRequestTTYMode(string(text))
	if err != nil {
		*m = RequestTTYUnset
		return err
	}
	*m = parsed
	return nil
}

// RequestTTYModeFrom 将内部规划层 sessplan.TTYMode 投影为同值 RequestTTYMode（供父包 session 在 //xops:opaque 边界外构造）。
func RequestTTYModeFrom(m sessplan.TTYMode) RequestTTYMode { return RequestTTYMode(m) }
