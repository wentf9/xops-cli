package sessapi

import (
	"maps"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// SSHPolicyPlan 封装从 option.EffectivePolicy 投影得到的不可变显式 CLI ssh 激活规划；
// 零值恒无效并严格失败关闭。
//
//xops:opaque
//xops:failclosed
type SSHPolicyPlan struct {
	data  sessplan.SSHPolicyPlanData
	valid bool
}

// PlanSSHPolicyActivation 将持久化 EffectivePolicy 投影为显式 CLI ssh 转发/TUN/会话与后台化激活规划；
// 投影 ForkAfterAuth 与仅限显式 CLI 的 AutoSpawnControlMaster（ADR-019 D1），仅对无效策略失败关闭。
func PlanSSHPolicyActivation(policy option.EffectivePolicy, hasExplicitCommand bool) (SSHPolicyPlan, error) {
	data, err := sessplan.BuildSSHPolicyPlan(policy, hasExplicitCommand, algebraic.None[plan.HopSpec](), nil)
	if err != nil {
		return SSHPolicyPlan{}, err
	}
	return SSHPolicyPlan{data: data, valid: true}, nil
}

// SSHPolicyPlan 零值安全只读访问器（切片与映射均返回防御性拷贝）。
func (p SSHPolicyPlan) IsValid() bool { return p.valid }
func (p SSHPolicyPlan) IsZero() bool  { return !p.valid }
func (p SSHPolicyPlan) Forwards() []ports.ForwardSpec {
	if !p.valid || len(p.data.Forwards) == 0 {
		return nil
	}
	return slices.Clone(p.data.Forwards)
}
func (p SSHPolicyPlan) RemoteCommand() algebraic.Option[string] {
	if !p.valid {
		return algebraic.None[string]()
	}
	return p.data.RemoteCommand
}
func (p SSHPolicyPlan) RequestTTY() RequestTTYMode {
	if !p.valid {
		return RequestTTYUnset
	}
	return RequestTTYMode(p.data.RequestTTY)
}
func (p SSHPolicyPlan) SessionType() option.SessionTypeMode {
	if !p.valid {
		return option.SessionTypeUnset
	}
	return p.data.SessionType
}

// EscapeChar 返回经四层策略折叠后投影的会话转义字符策略；零值无效规划安全返回零值 EscapeCharSpec。
// 交互 PTY 会话在直连与 muxstream 模式下经 sessrt.EscapeFilter 解释 5 组序列，在原生 OpenSSH Master 下透传至协议层（ADR-019 C1）。
func (p SSHPolicyPlan) EscapeChar() option.EscapeCharSpec {
	if !p.valid {
		return sessplan.ZeroVal[option.EscapeCharSpec]()
	}
	return p.data.EscapeChar
}
func (p SSHPolicyPlan) SetEnv() map[string]string {
	if !p.valid || len(p.data.SetEnv) == 0 {
		return nil
	}
	return maps.Clone(p.data.SetEnv)
}
func (p SSHPolicyPlan) StdinNull() bool            { return p.valid && p.data.StdinNull }
func (p SSHPolicyPlan) ExitOnForwardFailure() bool { return p.valid && p.data.ExitOnForwardFailure }

// ForkAfterAuth 报告生效策略是否启用认证后后台脱离（-f / ForkAfterAuthentication=yes，仅限显式 CLI 路径交由后台守护处理）。
func (p SSHPolicyPlan) ForkAfterAuth() bool { return p.valid && p.data.ForkAfterAuth }

// AutoSpawnControlMaster 报告显式 CLI ssh 路径在无存活主进程时是否应自动拉起持久化后台 ControlMaster
// （ControlPath 启用、ControlMaster ∈ {auto, autoask, yes, ask} 且 ControlPersist 启用）。
func (p SSHPolicyPlan) AutoSpawnControlMaster() bool {
	return p.valid && p.data.AutoSpawnControlMaster
}

// ForwardActivationFailure 表示 ExitOnForwardFailure==false 模式下单条转发运行期绑定失败的不可变诊断记录；零值恒无效。
//
//xops:opaque
//xops:failclosed
type ForwardActivationFailure struct {
	spec  ports.ForwardSpec
	err   error
	valid bool
}

// IsValid 报告 ForwardActivationFailure 是否有效。
func (f ForwardActivationFailure) IsValid() bool { return f.valid && f.spec.IsValid() && f.err != nil }

// IsZero 报告 ForwardActivationFailure 是否处于零值无效态。
func (f ForwardActivationFailure) IsZero() bool { return !f.IsValid() }

// Spec 返回失败转发对应的规格快照；零值返回零值 ForwardSpec。
func (f ForwardActivationFailure) Spec() ports.ForwardSpec {
	if !f.IsValid() {
		return sessplan.ZeroVal[ports.ForwardSpec]()
	}
	return f.spec
}

// Err 返回运行期绑定或监听失败原因；零值返回 nil。
func (f ForwardActivationFailure) Err() error {
	if !f.IsValid() {
		return nil
	}
	return f.err
}

// NewForwardActivationFailure 构造单条转发运行期绑定失败的不可变诊断记录。
func NewForwardActivationFailure(spec ports.ForwardSpec, err error) ForwardActivationFailure {
	return ForwardActivationFailure{spec: spec, err: err, valid: true}
}

// SSHForwardsActivationResult 封装显式 CLI ssh 批量激活持久化转发的不可变结果（已启动句柄与运行期失败清单）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type SSHForwardsActivationResult struct {
	started []ForwardInfo
	failed  []ForwardActivationFailure
	valid   bool
}

// IsValid 报告 SSHForwardsActivationResult 是否经 ActivateSSHPolicyForwards 合法返回。
func (r SSHForwardsActivationResult) IsValid() bool { return r.valid }

// IsZero 报告 SSHForwardsActivationResult 是否处于零值无效态。
func (r SSHForwardsActivationResult) IsZero() bool { return !r.IsValid() }

// Started 返回成功启动的受管转发句柄切片副本。
func (r SSHForwardsActivationResult) Started() []ForwardInfo {
	if !r.valid || len(r.started) == 0 {
		return nil
	}
	return slices.Clone(r.started)
}

// Failed 返回 ExitOnForwardFailure==false 模式下记录的运行期绑定失败明细切片副本。
func (r SSHForwardsActivationResult) Failed() []ForwardActivationFailure {
	if !r.valid || len(r.failed) == 0 {
		return nil
	}
	return slices.Clone(r.failed)
}

// NewSSHForwardsActivationResult 构造有效的显式 CLI ssh 转发批量激活结果。
func NewSSHForwardsActivationResult(started []ForwardInfo, failed []ForwardActivationFailure) SSHForwardsActivationResult {
	return SSHForwardsActivationResult{started: started, failed: failed, valid: true}
}
