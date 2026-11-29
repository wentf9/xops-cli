package engine

import (
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/internal/gate"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
)

// PolicyProfile 标识 Engine 能力门控的安全策略配置档（RFC §3.1 / §4.2 / ADR-008）；零值恒失败关闭。
//
//xops:opaque
//xops:failclosed
type PolicyProfile uint8

const (
	PolicyProfileInvalid        PolicyProfile = iota // 零值无效配置档（失败关闭默认态）
	PolicyProfileDirectOperator                      // CLI 直接人工操作员模式（保留审计闭环与显式 Deny 拦截）
	PolicyProfileStrictOperator                      // CLI 严格护栏模式（--policy=strict）
	PolicyProfileStrictAgent                         // MCP / AI Agent 严格熔断模式（终态审计失败立即 Halted）
)

// NoElicitFallback 定义护栏要求人工审批但运行环境不可交互时的回退行为；零值恒为 Deny（失败关闭）。
//
//xops:opaque
//xops:failclosed
type NoElicitFallback uint8

const (
	NoElicitFallbackDeny      NoElicitFallback = iota // 零值失败关闭：不可交互时直接拒绝并写入审计
	NoElicitFallbackChallenge                         // 两步挑战模式：签发绑定审批信封供调用方二次提交核验
)

// RequestTTYMode 标识 SSH 会话的伪终端分配策略（auto/yes/no/force，对应 -t/-tt/-T）；零值按操作类型取确定性默认。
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

// ParsePolicyProfile / ParseNoElicitFallback / ParseRequestTTYMode 严格解析公开枚举文本（零堆分配）。
func ParsePolicyProfile(raw string) (PolicyProfile, error) {
	return engineutil.ParseEnumPairs(raw, PolicyProfileInvalid, ErrInvalidProfile,
		engineutil.EnumPair[PolicyProfile]{Key: "direct_operator", Val: PolicyProfileDirectOperator},
		engineutil.EnumPair[PolicyProfile]{Key: "strict", Val: PolicyProfileStrictOperator},
		engineutil.EnumPair[PolicyProfile]{Key: "strict_operator", Val: PolicyProfileStrictOperator},
		engineutil.EnumPair[PolicyProfile]{Key: "strict_agent", Val: PolicyProfileStrictAgent})
}
func ParseNoElicitFallback(raw string) (NoElicitFallback, error) {
	return engineutil.ParseEnumPairs(raw, NoElicitFallbackDeny, ErrInvalidFallback,
		engineutil.EnumPair[NoElicitFallback]{Key: "deny", Val: NoElicitFallbackDeny},
		engineutil.EnumPair[NoElicitFallback]{Key: "challenge", Val: NoElicitFallbackChallenge})
}
func ParseRequestTTYMode(raw string) (RequestTTYMode, error) {
	return engineutil.ParseEnumPairs(raw, RequestTTYUnset, ErrInvalidRequestTTY,
		engineutil.EnumPair[RequestTTYMode]{Key: "auto", Val: RequestTTYAuto},
		engineutil.EnumPair[RequestTTYMode]{Key: "yes", Val: RequestTTYYes},
		engineutil.EnumPair[RequestTTYMode]{Key: "true", Val: RequestTTYYes},
		engineutil.EnumPair[RequestTTYMode]{Key: "no", Val: RequestTTYNo},
		engineutil.EnumPair[RequestTTYMode]{Key: "false", Val: RequestTTYNo},
		engineutil.EnumPair[RequestTTYMode]{Key: "force", Val: RequestTTYForce})
}

// PolicyProfile / NoElicitFallback / RequestTTYMode 只读校验、文本序列化与内部映射方法。
func (p PolicyProfile) IsValid() bool {
	return p >= PolicyProfileDirectOperator && p <= PolicyProfileStrictAgent
}
func (p PolicyProfile) IsZero() bool { return p == PolicyProfileInvalid }
func (p PolicyProfile) String() string {
	return engineutil.LookupEnumName(uint8(p), "invalid", "invalid", "direct_operator", "strict_operator", "strict_agent")
}
func (p PolicyProfile) AppendText(b []byte) ([]byte, error) {
	return engineutil.AppendValidEnumText(b, p.IsValid(), p.String(), ErrInvalidProfile, uint8(p))
}
func (p PolicyProfile) MarshalText() ([]byte, error) { return p.AppendText(nil) }
func (p *PolicyProfile) UnmarshalText(t []byte) error {
	return engineutil.UnmarshalEnumText(p, PolicyProfileInvalid, t, ErrInvalidProfile, ParsePolicyProfile)
}
func (p PolicyProfile) toGateProfile() (gate.PolicyProfileKind, error) {
	return engineutil.MapEnum(p, p.IsValid(), ErrInvalidProfile, gate.PolicyProfileInvalid, gate.PolicyProfileDirectOperator, gate.PolicyProfileStrictOperator, gate.PolicyProfileStrictAgent)
}
func (f NoElicitFallback) IsValid() bool { return f <= NoElicitFallbackChallenge }
func (f NoElicitFallback) IsZero() bool  { return f == NoElicitFallbackDeny }
func (f NoElicitFallback) String() string {
	return engineutil.LookupEnumName(uint8(f), "deny(invalid)", "deny", "challenge")
}
func (f NoElicitFallback) AppendText(b []byte) ([]byte, error) {
	return engineutil.AppendValidEnumText(b, f.IsValid(), f.String(), ErrInvalidFallback, uint8(f))
}
func (f NoElicitFallback) MarshalText() ([]byte, error) { return f.AppendText(nil) }
func (f *NoElicitFallback) UnmarshalText(t []byte) error {
	return engineutil.UnmarshalEnumText(f, NoElicitFallbackDeny, t, ErrInvalidFallback, ParseNoElicitFallback)
}
func (f NoElicitFallback) toGateFallback() (gate.NoElicitFallback, error) {
	return engineutil.MapEnum(f, f.IsValid(), ErrInvalidFallback, gate.NoElicitFallbackDeny, gate.NoElicitFallbackChallenge)
}
func (m RequestTTYMode) IsValid() bool { return m >= RequestTTYAuto && m <= RequestTTYForce }
func (m RequestTTYMode) IsZero() bool  { return m == RequestTTYUnset }
func (m RequestTTYMode) String() string {
	return engineutil.LookupEnumName(uint8(m), "unset", "unset", "auto", "yes", "no", "force")
}
func (m RequestTTYMode) AppendText(b []byte) ([]byte, error) {
	return engineutil.AppendValidEnumText(b, m.IsValid(), m.String(), ErrInvalidRequestTTY, uint8(m))
}
func (m RequestTTYMode) MarshalText() ([]byte, error) { return m.AppendText(nil) }
func (m *RequestTTYMode) UnmarshalText(t []byte) error {
	return engineutil.UnmarshalEnumText(m, RequestTTYUnset, t, ErrInvalidRequestTTY, ParseRequestTTYMode)
}
func (m RequestTTYMode) toSessionTTYMode() (ucsess.RequestTTYMode, error) {
	return engineutil.MapEnum(m, m <= RequestTTYForce, ErrInvalidRequestTTY, ucsess.RequestTTYUnset, ucsess.RequestTTYAuto, ucsess.RequestTTYYes, ucsess.RequestTTYNo, ucsess.RequestTTYForce)
}
func fromSessionTTYMode(m ucsess.RequestTTYMode) RequestTTYMode {
	if out, err := engineutil.MapEnum(m, m <= ucsess.RequestTTYForce, ErrInvalidRequestTTY, RequestTTYUnset, RequestTTYAuto, RequestTTYYes, RequestTTYNo, RequestTTYForce); err == nil {
		return out
	}
	return RequestTTYUnset
}

// SSHPolicyPlan 封装从 option.EffectivePolicy 投影得到的不可变显式 CLI ssh 激活规划（零 core/internal 依赖）；
// 零值恒无效并严格失败关闭。
//
//xops:opaque
//xops:failclosed
type SSHPolicyPlan struct {
	inner ucsess.SSHPolicyPlan
	valid bool
}

func sshPolicyPlanFromSession(p ucsess.SSHPolicyPlan) SSHPolicyPlan {
	if !p.IsValid() {
		return SSHPolicyPlan{}
	}
	return SSHPolicyPlan{inner: p, valid: true}
}

// SSHPolicyPlan 零值安全只读访问器（切片与映射均返回防御性拷贝）。
func (p SSHPolicyPlan) IsValid() bool { return p.valid && p.inner.IsValid() }
func (p SSHPolicyPlan) IsZero() bool  { return !p.IsValid() }
func (p SSHPolicyPlan) Forwards() []ForwardSpec {
	return engineutil.ValidOrZero(p.IsValid(), p.inner.Forwards())
}
func (p SSHPolicyPlan) RemoteCommand() algebraic.Option[string] {
	return engineutil.ValidOrZero(p.IsValid(), p.inner.RemoteCommand())
}
func (p SSHPolicyPlan) RequestTTY() RequestTTYMode {
	if !p.IsValid() {
		return RequestTTYUnset
	}
	return fromSessionTTYMode(p.inner.RequestTTY())
}
func (p SSHPolicyPlan) SessionType() option.SessionTypeMode {
	if !p.IsValid() {
		return option.SessionTypeUnset
	}
	return p.inner.SessionType()
}
func (p SSHPolicyPlan) EscapeChar() option.EscapeCharSpec {
	if !p.IsValid() {
		return zeroVal[option.EscapeCharSpec]()
	}
	return p.inner.EscapeChar()
}
func (p SSHPolicyPlan) SetEnv() map[string]string {
	return engineutil.ValidOrZero(p.IsValid(), p.inner.SetEnv())
}
func (p SSHPolicyPlan) StdinNull() bool { return p.IsValid() && p.inner.StdinNull() }
func (p SSHPolicyPlan) ExitOnForwardFailure() bool {
	return p.IsValid() && p.inner.ExitOnForwardFailure()
}
func (p SSHPolicyPlan) ForkAfterAuth() bool { return p.IsValid() && p.inner.ForkAfterAuth() }
func (p SSHPolicyPlan) AutoSpawnControlMaster() bool {
	return p.IsValid() && p.inner.AutoSpawnControlMaster()
}

// HaltInfo 描述 Engine 底层安全门控首次进入不可逆 Halted 熔断态时的只读诊断快照（ADR-008）；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type HaltInfo struct {
	inner gate.HaltInfo
	valid bool
}

// OnHaltFunc 是 Engine 进入不可逆 Halted 熔断态且已通知连接池吊销全部句柄后触发至多一次的可选外部回调。
type OnHaltFunc func(info HaltInfo)

func haltInfoFromGate(info gate.HaltInfo) HaltInfo {
	if !info.IsValid() {
		return HaltInfo{}
	}
	return HaltInfo{inner: info, valid: true}
}

// HaltInfo 零值安全只读访问器。
func (h HaltInfo) IsValid() bool { return h.valid && h.inner.IsValid() }
func (h HaltInfo) IsZero() bool  { return !h.IsValid() }
func (h HaltInfo) ProcessID() string {
	return engineutil.ValidOrZero(h.IsValid(), h.inner.ProcessID().String())
}
func (h HaltInfo) Reason() string { return engineutil.ValidOrZero(h.IsValid(), h.inner.Reason()) }
func (h HaltInfo) Cause() error   { return engineutil.ValidOrZero(h.IsValid(), h.inner.Cause()) }
func (h HaltInfo) HaltedAt() time.Time {
	return engineutil.ValidOrZero(h.IsValid(), h.inner.HaltedAt())
}
func (h HaltInfo) OperationID() algebraic.Option[security.OperationID] {
	return engineutil.ValidOrZero(h.IsValid(), h.inner.OperationID())
}
