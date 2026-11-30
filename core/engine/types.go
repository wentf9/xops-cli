package engine

import (
	"github.com/wentf9/xops-cli/core/engine/internal/assembly"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
)

// 公开策略枚举、显式 CLI ssh 激活规划与熔断诊断值类型（定义与方法下沉至 internal/{assembly,engineutil}，此处类型别名零拷贝重导出）。
type (
	// PolicyProfile 标识 Engine 能力门控的安全策略配置档（RFC §3.1 / §4.2 / ADR-008）；零值恒失败关闭。
	PolicyProfile = assembly.PolicyProfile
	// NoElicitFallback 定义护栏要求人工审批但运行环境不可交互时的回退行为；零值恒为 Deny（失败关闭）。
	NoElicitFallback = assembly.NoElicitFallback
	// RequestTTYMode 标识 SSH 会话的伪终端分配策略（auto/yes/no/force，对应 -t/-tt/-T）；零值按操作类型取确定性默认。
	RequestTTYMode = engineutil.RequestTTYMode
	// SSHPolicyPlan 封装从 option.EffectivePolicy 投影得到的不可变显式 CLI ssh 激活规划；零值恒无效并严格失败关闭。
	SSHPolicyPlan = assembly.SSHPolicyPlan
	// HaltInfo 描述 Engine 底层安全门控首次进入不可逆 Halted 熔断态时的只读诊断快照（ADR-008）；零值恒无效并失败关闭。
	HaltInfo = assembly.HaltInfo
	// OnHaltFunc 是 Engine 进入不可逆 Halted 熔断态且已通知连接池吊销全部句柄后触发至多一次的可选外部回调。
	OnHaltFunc = assembly.OnHaltFunc
)

// PolicyProfile / NoElicitFallback / RequestTTYMode 公开枚举常量（零值恒为失败关闭默认态）。
const (
	PolicyProfileInvalid        = assembly.PolicyProfileInvalid        // 零值无效配置档（失败关闭默认态）
	PolicyProfileDirectOperator = assembly.PolicyProfileDirectOperator // CLI 直接人工操作员模式（保留审计闭环与显式 Deny 拦截）
	PolicyProfileStrictOperator = assembly.PolicyProfileStrictOperator // CLI 严格护栏模式（--policy=strict）
	PolicyProfileStrictAgent    = assembly.PolicyProfileStrictAgent    // MCP / AI Agent 严格熔断模式（终态审计失败立即 Halted）

	NoElicitFallbackDeny      = assembly.NoElicitFallbackDeny      // 零值失败关闭：不可交互时直接拒绝并写入审计
	NoElicitFallbackChallenge = assembly.NoElicitFallbackChallenge // 两步挑战模式：签发绑定审批信封供调用方二次提交核验

	RequestTTYUnset = engineutil.RequestTTYUnset // 未显式设置（零值）
	RequestTTYAuto  = engineutil.RequestTTYAuto  // 自动模式：仅交互 Shell 且本机为交互终端时分配 PTY
	RequestTTYYes   = engineutil.RequestTTYYes   // 本机为交互终端时分配 PTY（-t）
	RequestTTYNo    = engineutil.RequestTTYNo    // 禁止分配 PTY（-T）
	RequestTTYForce = engineutil.RequestTTYForce // 强制分配远端 PTY（-tt）
)

// ParsePolicyProfile / ParseNoElicitFallback / ParseRequestTTYMode 严格解析公开枚举文本（零堆分配）。
func ParsePolicyProfile(raw string) (PolicyProfile, error) { return assembly.ParsePolicyProfile(raw) }
func ParseNoElicitFallback(raw string) (NoElicitFallback, error) {
	return assembly.ParseNoElicitFallback(raw)
}
func ParseRequestTTYMode(raw string) (RequestTTYMode, error) {
	return engineutil.ParseRequestTTYMode(raw)
}
