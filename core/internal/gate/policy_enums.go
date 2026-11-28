package gate

import "github.com/wentf9/xops-cli/core/internal/gate/internal/policyeval"

// PolicyProfileKind 标识能力门控运行时的安全策略配置档（RFC §3.1 / §4.2 / ADR-008）；
// 零值恒为 PolicyProfileInvalid 并严格失败关闭。
//
//xops:opaque
//xops:failclosed
type PolicyProfileKind uint8

const (
	// PolicyProfileInvalid 为零值无效配置档（失败关闭默认态）。
	PolicyProfileInvalid PolicyProfileKind = PolicyProfileKind(policyeval.ProfileInvalid)
	// PolicyProfileDirectOperator 表示 CLI / Playbook 直接人工操作员模式：
	// 仍执行完整审计闭环与显式 Deny 拦截，不因风险阈值对人工直接操作重复弹窗。
	PolicyProfileDirectOperator PolicyProfileKind = PolicyProfileKind(policyeval.ProfileDirectOperator)
	// PolicyProfileStrictOperator 表示 CLI 严格护栏模式（--policy=strict）：
	// 执行完整风险阈值、NodeOverrides、受保护路径与审批挑战，终态审计失败向调用方报错但不永久锁死短命 CLI。
	PolicyProfileStrictOperator PolicyProfileKind = PolicyProfileKind(policyeval.ProfileStrictOperator)
	// PolicyProfileStrictAgent 表示 MCP / AI Agent 严格熔断模式（ADR-008）：
	// 执行全量护栏与审批校验，任何 AuditPostWriteError 或终态审计写失败均立即不可逆进入 Halted 熔断态。
	PolicyProfileStrictAgent PolicyProfileKind = PolicyProfileKind(policyeval.ProfileStrictAgent)
)

// ParsePolicyProfileKind 严格解析规范小写策略配置档文本（"direct_operator"、"strict"、"strict_operator"、"strict_agent"）。
func ParsePolicyProfileKind(raw string) (PolicyProfileKind, error) {
	v, err := policyeval.ParsePolicyProfileKind(raw, ErrInvalidProfile)
	return PolicyProfileKind(v), err
}

// PolicyProfileKind 判定、文本编解码与严格失败关闭访问器。
func (p PolicyProfileKind) IsValid() bool {
	return p >= PolicyProfileDirectOperator && p <= PolicyProfileStrictAgent
}
func (p PolicyProfileKind) IsZero() bool { return p == PolicyProfileInvalid }

// EnforcesGuardrailThresholds 报告该配置档是否启用完整审批门控（无效零值失败关闭返回 true）。
func (p PolicyProfileKind) EnforcesGuardrailThresholds() bool {
	return p != PolicyProfileDirectOperator
}

// HaltsOnAuditPostWriteError 报告该配置档是否在终态审计写失败时立即不可逆熔断（ADR-008）。
func (p PolicyProfileKind) HaltsOnAuditPostWriteError() bool {
	return p == PolicyProfileStrictAgent || !p.IsValid()
}
func (p PolicyProfileKind) String() string { return policyeval.PolicyProfileKindString(uint8(p)) }
func (p PolicyProfileKind) AppendText(b []byte) ([]byte, error) {
	return policyeval.AppendValidEnumText(b, p.IsValid(), p.String(), ErrInvalidProfile, uint8(p))
}
func (p PolicyProfileKind) MarshalText() ([]byte, error) { return p.AppendText(nil) }
func (p *PolicyProfileKind) UnmarshalText(text []byte) error {
	return policyeval.UnmarshalEnumText(p, PolicyProfileInvalid, text, ErrInvalidProfile, ParsePolicyProfileKind)
}

// NoElicitFallback 定义当护栏要求审批挑战但当前环境不可交互时的回退行为；
// 零值恒为 NoElicitFallbackDeny（严格失败关闭，严禁静默放行）。
//
//xops:opaque
//xops:failclosed
type NoElicitFallback uint8

const (
	// NoElicitFallbackDeny 为零值失败关闭策略：无法交互确认时直接拒绝并记录审计。
	NoElicitFallbackDeny NoElicitFallback = NoElicitFallback(policyeval.FallbackDeny)
	// NoElicitFallbackChallenge 表示两步挑战模式：签发绑定 ApprovalEnvelope 供外部客户端展示并二次提交核验。
	NoElicitFallbackChallenge NoElicitFallback = NoElicitFallback(policyeval.FallbackChallenge)
)

// ParseNoElicitFallback 严格解析不可交互回退策略（"deny"、"challenge"），拒绝任何放行别名。
func ParseNoElicitFallback(raw string) (NoElicitFallback, error) {
	v, err := policyeval.ParseNoElicitFallback(raw, ErrInvalidFallback)
	return NoElicitFallback(v), err
}

// NoElicitFallback 判定与文本编解码访问器（越界非法值与解码失败均重置为 NoElicitFallbackDeny）。
func (f NoElicitFallback) IsValid() bool {
	return f == NoElicitFallbackDeny || f == NoElicitFallbackChallenge
}
func (f NoElicitFallback) IsZero() bool   { return f == NoElicitFallbackDeny }
func (f NoElicitFallback) String() string { return policyeval.NoElicitFallbackString(uint8(f)) }
func (f NoElicitFallback) AppendText(b []byte) ([]byte, error) {
	return policyeval.AppendValidEnumText(b, f.IsValid(), f.String(), ErrInvalidFallback, uint8(f))
}
func (f NoElicitFallback) MarshalText() ([]byte, error) { return f.AppendText(nil) }
func (f *NoElicitFallback) UnmarshalText(text []byte) error {
	return policyeval.UnmarshalEnumText(f, NoElicitFallbackDeny, text, ErrInvalidFallback, ParseNoElicitFallback)
}
