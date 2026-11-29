// Package session 实现 XOps v2 全量会话、提权、探测、持久 PTY、隧道转发与多路复用控制面用例服务
// （ADR-008 / ADR-009 / ADR-010 / ADR-011 / Plan P2.5-T2 & P3-T2）。
//
// 核心安全、并发与所有权不变量：
//   - 能力门控与连接池嵌套序恒为 gate.WithAuthorized[C] 包裹 pool.WithLease，严禁反序或绕过护栏，
//     并向 Authorized.ReportOutcome 上报强类型 ExecutionOutcome（确保 OutcomeUnknown 绝不降级）；
//   - 提权执行（sudo/su/doas）经 PrivilegeEscalationPort 与 security.CanonicalScopeEscalated 校验，
//     口令仅经 SecretVault.WithSecret 或 InteractionPort.PromptSecret 借用透传（本包 0 SecretBox.Use）；
//   - 两阶段远端 Shell 探针经 ShellProbePort 执行并严格失败关闭校验（拒绝非法/未知方言，零盲猜回退）；
//   - 跨请求持久 PTY、-L/-R/-D/StreamLocal/TUN 转发与 ControlMaster 一律经 pool.RegisterLeaseHandleWith
//     绑定池钉选可撤销 TransportConn，杜绝失效 *pool.Lease 复用与 //xops:borrowed 逃逸，吊销即止、0 泄漏；
//   - ControlMaster 控制面门控一律消费 ControlPolicy.EffectiveMaster() / EffectivePersist() 失败关闭投影；
//   - 全部后台协程受 core/conc.Nursery 监督（0 裸 go、0 goleak、0 time.Sleep），禁导 core/osfs 与 sshnet。
package session

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
)

// 本包导出的规范化哨兵错误（只读重导出自内部叶包 sessplan），供 core/engine 与上层测试以 errors.Is 精确区分故障类别。
var (
	ErrNilContext             = sessplan.ErrNilContext
	ErrInvalidConfig          = sessplan.ErrInvalidConfig
	ErrServiceNotInitialized  = sessplan.ErrServiceNotInitialized
	ErrInvalidRequest         = sessplan.ErrInvalidRequest
	ErrInvalidRequestTTY      = sessplan.ErrInvalidRequestTTY
	ErrPortUnavailable        = sessplan.ErrPortUnavailable
	ErrInvalidProbeResult     = sessplan.ErrInvalidProbeResult
	ErrEscalationScopeChanged = sessplan.ErrEscalationScopeChanged
	ErrPTYClosed              = sessplan.ErrPTYClosed
	ErrControlMasterDisabled  = sessplan.ErrControlMasterDisabled
	ErrMuxMasterUnavailable   = sessplan.ErrMuxMasterUnavailable
	ErrMuxPersistExpired      = sessplan.ErrMuxPersistExpired
	ErrEscapeDisconnected     = sessplan.ErrEscapeDisconnected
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
		return nil, domi18n.EF(ErrInvalidRequestTTY, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "RequestTTYMode"), domi18n.Uint64("value", uint64(m)))
	}
	return append(b, m.String()...), nil
}
func (m RequestTTYMode) MarshalText() ([]byte, error) { return m.AppendText(nil) }
func (m *RequestTTYMode) UnmarshalText(text []byte) error {
	if m == nil {
		return ErrInvalidRequestTTY
	}
	parsed, err := ParseRequestTTYMode(string(text))
	if err != nil {
		*m = RequestTTYUnset
		return err
	}
	*m = parsed
	return nil
}
