package resolver

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

// ResolveTargetRequest 描述一次目标解析请求（支持托管资产、临时主机路由规则、显式来源覆盖与只读 DNS 诊断探测）。
type ResolveTargetRequest struct {
	Target          string
	CLIOptions      option.OptionLayer
	ExplicitOrigin  algebraic.Option[option.OriginKind]
	ExplicitAuth    inventory.AuthMethod
	AllowDNSResolve bool // 显式允许网络 DNS 解析能力（零值 false 失败关闭，保证 MCP 与离线解析零 DNS 副作用）
	AllowAdHocRules bool // ADR-021 R-B4：正向失败关闭开关（零值 false），仅显式 CLI 入口允许末跳 OriginAdHoc 命中顶层只读 adhoc_rules（MCP 恒为 false）
	ProbeDNSAddress bool // 可选：面向 hosts resolve 等诊断入口开启非致命只读 A/AAAA 探测并写入 ResolutionTrace
}

// ResolveStagedTargetRequest 描述基于内存叠加图索引解析尚未落盘首连暂存资产目标的请求（不写入 InventoryStore）。
type ResolveStagedTargetRequest struct {
	Host         algebraic.Option[inventory.Host]
	Identity     algebraic.Option[inventory.Identity]
	Node         inventory.Node
	CLIOptions   option.OptionLayer
	ExplicitAuth inventory.AuthMethod
}

// ResolvedTargetSpec 是构造不可变 ResolvedTarget 的显式入参。
type ResolvedTargetSpec struct {
	NodeID                              string
	Origin                              inventory.NodeOrigin
	Aliases                             []inventory.Alias
	Tags                                []inventory.Tag
	ProfileTags                         []inventory.Tag
	HostID                              algebraic.Option[inventory.HostID]
	HostAliases                         []inventory.Alias
	HostTags                            []inventory.Tag
	MatchedAdHocProfile                 algebraic.Option[inventory.ProfileID]
	MatchedAdHocProfileProvidesIdentity bool
	NodeExecution                       algebraic.Option[execution.LaunchProfile]
	GlobalExecution                     algebraic.Option[execution.LaunchProfile]
	Privilege                           algebraic.Option[inventory.PrivilegePolicy]
	PrivilegePasswordRef                algebraic.Option[secret.Ref]
	Policy                              option.EffectivePolicy
	Plan                                plan.SealedConnectionPlan
	Trace                               domdns.ResolutionTrace
}

// ResolvedTarget 封装目标解析产出的不可变目标标识、来源、托管元数据快照、生效策略、解析溯源轨迹与多跳 Merkle 连接计划；零值恒无效。
//
//xops:opaque
//xops:failclosed
type ResolvedTarget struct {
	nodeID                              string
	origin                              inventory.NodeOrigin
	aliases                             []inventory.Alias
	tags                                []inventory.Tag
	profileTags                         []inventory.Tag
	hostID                              algebraic.Option[inventory.HostID]
	hostAliases                         []inventory.Alias
	hostTags                            []inventory.Tag
	matchedAdHocProfile                 algebraic.Option[inventory.ProfileID]
	matchedAdHocProfileProvidesIdentity bool
	nodeExecution                       algebraic.Option[execution.LaunchProfile]
	globalExecution                     algebraic.Option[execution.LaunchProfile]
	privilege                           algebraic.Option[inventory.PrivilegePolicy]
	privilegePasswordRef                algebraic.Option[secret.Ref]
	policy                              option.EffectivePolicy
	plan                                plan.SealedConnectionPlan
	policyBinding                       plan.TargetPolicyBinding
	trace                               domdns.ResolutionTrace
	valid                               bool
}

// NewResolvedTarget 校验核心必填字段与目标策略主体绑定不变量并构造不可变 ResolvedTarget。
func NewResolvedTarget(spec ResolvedTargetSpec) ResolvedTarget {
	if spec.NodeID == "" || spec.Origin == nil || !spec.Origin.IsValid() || !spec.Policy.IsValid() || !spec.Plan.IsValid() {
		return ResolvedTarget{}
	}
	if pid, ok := spec.MatchedAdHocProfile.Get(); ok && !pid.IsValid() {
		return ResolvedTarget{}
	}
	if spec.MatchedAdHocProfileProvidesIdentity && spec.MatchedAdHocProfile.IsNone() {
		return ResolvedTarget{}
	}
	tb, err := plan.DeriveTargetPolicyBinding(spec.NodeID, spec.Plan)
	if err != nil {
		return ResolvedTarget{}
	}
	return ResolvedTarget{
		nodeID:                              spec.NodeID,
		origin:                              spec.Origin,
		aliases:                             slices.Clone(spec.Aliases),
		tags:                                slices.Clone(spec.Tags),
		profileTags:                         slices.Clone(spec.ProfileTags),
		hostID:                              spec.HostID,
		hostAliases:                         slices.Clone(spec.HostAliases),
		hostTags:                            slices.Clone(spec.HostTags),
		matchedAdHocProfile:                 spec.MatchedAdHocProfile,
		matchedAdHocProfileProvidesIdentity: spec.MatchedAdHocProfileProvidesIdentity,
		nodeExecution:                       spec.NodeExecution,
		globalExecution:                     spec.GlobalExecution,
		privilege:                           spec.Privilege,
		privilegePasswordRef:                spec.PrivilegePasswordRef,
		policy:                              spec.Policy,
		plan:                                spec.Plan,
		policyBinding:                       tb,
		trace:                               spec.Trace,
		valid:                               true,
	}
}

func (r ResolvedTarget) IsValid() bool {
	if !r.valid || r.nodeID == "" || r.origin == nil || !r.origin.IsValid() || !r.policy.IsValid() || !r.plan.IsValid() || !r.policyBinding.IsValid() {
		return false
	}
	if pid, ok := r.matchedAdHocProfile.Get(); ok && !pid.IsValid() {
		return false
	}
	return !r.matchedAdHocProfileProvidesIdentity || r.matchedAdHocProfile.IsSome()
}
func (r ResolvedTarget) IsZero() bool                    { return !r.IsValid() }
func (r ResolvedTarget) NodeID() string                  { return r.nodeID }
func (r ResolvedTarget) Origin() inventory.NodeOrigin    { return r.origin }
func (r ResolvedTarget) Policy() option.EffectivePolicy  { return r.policy }
func (r ResolvedTarget) Plan() plan.SealedConnectionPlan { return r.plan }

// PolicyBinding 返回目标的不可变调度槽位与授权策略主体绑定投影；零值恒返回无效零绑定。
func (r ResolvedTarget) PolicyBinding() plan.TargetPolicyBinding {
	var zero plan.TargetPolicyBinding
	return pickIf(r.IsValid(), r.policyBinding, zero)
}

// PolicySubjects 返回送入 Gate node_overrides 求值的完整授权策略主体防御性拷贝；无效零值返回 nil。
func (r ResolvedTarget) PolicySubjects() []string {
	if !r.IsValid() {
		return nil
	}
	return r.policyBinding.PolicySubjects()
}
func (r ResolvedTarget) Aliases() []inventory.Alias {
	return pickIf(r.IsValid(), slices.Clone(r.aliases), nil)
}
func (r ResolvedTarget) Tags() []inventory.Tag { return pickIf(r.IsValid(), slices.Clone(r.tags), nil) }
func (r ResolvedTarget) ProfileTags() []inventory.Tag {
	return pickIf(r.IsValid(), slices.Clone(r.profileTags), nil)
}
func (r ResolvedTarget) HostTags() []inventory.Tag {
	return pickIf(r.IsValid(), slices.Clone(r.hostTags), nil)
}
func (r ResolvedTarget) HostAliases() []inventory.Alias {
	return pickIf(r.IsValid(), slices.Clone(r.hostAliases), nil)
}
func (r ResolvedTarget) EffectiveTags() []inventory.Tag {
	return pickIf(r.IsValid(), mergeSortedUniqueTagSlices(r.tags, r.profileTags, r.hostTags), nil)
}
func (r ResolvedTarget) HostID() algebraic.Option[inventory.HostID] {
	return pickIf(r.IsValid(), r.hostID, algebraic.None[inventory.HostID]())
}
func (r ResolvedTarget) MatchedAdHocProfile() algebraic.Option[inventory.ProfileID] {
	return pickIf(r.IsValid(), r.matchedAdHocProfile, algebraic.None[inventory.ProfileID]())
}

// MatchedAdHocProfileProvidesIdentity 报告命中的 AdHocRule Profile 是否实际提供了本次连接的认证身份
// （仅当命中含 IdentityRef 的模板、通过 INV-E2 且未被 ExplicitAuth 或 CLI IdentityFile 覆写时为 true；零值恒返回 false）。
func (r ResolvedTarget) MatchedAdHocProfileProvidesIdentity() bool {
	return r.IsValid() && r.matchedAdHocProfile.IsSome() && r.matchedAdHocProfileProvidesIdentity
}
func (r ResolvedTarget) NodeExecution() algebraic.Option[execution.LaunchProfile] {
	return pickIf(r.IsValid(), r.nodeExecution, algebraic.None[execution.LaunchProfile]())
}
func (r ResolvedTarget) DefaultProfile() algebraic.Option[execution.LaunchProfile] {
	if !r.IsValid() {
		return algebraic.None[execution.LaunchProfile]()
	}
	if r.nodeExecution.IsSome() {
		return r.nodeExecution
	}
	return r.globalExecution
}
func (r ResolvedTarget) EffectiveDefaultProfile() execution.LaunchProfile {
	if !r.IsValid() {
		var zero execution.LaunchProfile
		return zero
	}
	return r.DefaultProfile().OrElse(execution.DefaultServerLaunchProfile())
}
func (r ResolvedTarget) Privilege() algebraic.Option[inventory.PrivilegePolicy] {
	return pickIf(r.IsValid(), r.privilege, algebraic.None[inventory.PrivilegePolicy]())
}
func (r ResolvedTarget) PrivilegePasswordRef() algebraic.Option[secret.Ref] {
	return pickIf(r.IsValid(), r.privilegePasswordRef, algebraic.None[secret.Ref]())
}
func (r ResolvedTarget) OriginKind() option.OriginKind {
	if !r.IsValid() {
		return option.OriginInvalid
	}
	return r.origin.Kind()
}
func (r ResolvedTarget) Trace() domdns.ResolutionTrace {
	if !r.IsValid() {
		var zero domdns.ResolutionTrace
		return zero
	}
	return r.trace
}

// ToSelectionSummary 将已解析目标投影为统一多目标选择器消费的摘要结构。
func (r ResolvedTarget) ToSelectionSummary(rawInput string) ResolvedTargetSummary {
	return ResolvedTargetSummary{
		RawInput: rawInput, NodeLabel: r.NodeID(), OriginKind: r.OriginKind(), Aliases: r.Aliases(),
		Tags: r.EffectiveTags(), HostID: r.HostID(), HostAliases: r.HostAliases(),
		Plan: r.Plan(), Policy: r.Policy(), Trace: r.Trace(), Payload: r,
	}
}
