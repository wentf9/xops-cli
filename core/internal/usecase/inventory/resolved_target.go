package inventory

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
)

// ResolveTargetRequest 描述一次目标解析请求（兼容 Phase 2.5 只读切片并支持托管资产、显式来源覆盖与 ADR-019 E1/E2 显式安全开关）。
type ResolveTargetRequest struct {
	Target              string
	CLIOptions          option.OptionLayer
	ExplicitOrigin      algebraic.Option[option.OriginKind]
	ExplicitAuth        inventory.AuthMethod
	AllowDNSResolve     bool // ADR-019 E1：显式开启两轮 DNS 规范化（零值 false 失败关闭，保证 MCP 与离线解析零 DNS 副作用）
	AllowFullAdHocTier4 bool // ADR-019 E2：显式允许 CLI OriginAdHoc 完整继承 Tier-4 与非规范别名升级（零值 false 失败关闭，MCP 恒为 false）
}

// ResolveStagedTargetRequest 描述基于内存叠加图索引解析尚未落盘首连暂存资产目标的请求（不写入 InventoryStore）。
type ResolveStagedTargetRequest struct {
	Host         algebraic.Option[inventory.Host]
	Identity     algebraic.Option[inventory.Identity]
	Node         inventory.Node
	CLIOptions   option.OptionLayer
	ExplicitAuth inventory.AuthMethod
}

type resolvedLeafMeta struct {
	nodeLabel            string
	origin               inventory.NodeOrigin
	tags                 []inventory.Tag
	nodeExecution        algebraic.Option[execution.LaunchProfile]
	privilege            algebraic.Option[inventory.PrivilegePolicy]
	privilegePasswordRef algebraic.Option[secret.Ref]
	policy               option.EffectivePolicy
}

// ResolvedTarget 封装目标解析产出的不可变目标标识、来源、托管元数据快照、生效策略与多跳 Merkle 连接计划；零值恒无效。
// nodeExecution 严格记录受管/OpenSSH 派生节点自身声明的执行配置（AdHoc/OpenSSHVirtual 恒为 None），
// globalExecution 记录服务装配的全局默认执行配置（6 级继承链 Global 层），防止全局配置反向覆盖 PlaybookSettings 层。
//
//xops:opaque
//xops:failclosed
type ResolvedTarget struct {
	nodeID               string
	origin               inventory.NodeOrigin
	tags                 []inventory.Tag
	nodeExecution        algebraic.Option[execution.LaunchProfile]
	globalExecution      algebraic.Option[execution.LaunchProfile]
	privilege            algebraic.Option[inventory.PrivilegePolicy]
	privilegePasswordRef algebraic.Option[secret.Ref]
	policy               option.EffectivePolicy
	plan                 plan.SealedConnectionPlan
	valid                bool
}

// IsValid 报告 ResolvedTarget 是否经目标解析器合法构造。
func (r ResolvedTarget) IsValid() bool {
	return r.valid && r.nodeID != "" && r.origin != nil && r.origin.IsValid() && r.policy.IsValid() && r.plan.IsValid()
}

// IsZero 报告 ResolvedTarget 是否处于零值无效态。
func (r ResolvedTarget) IsZero() bool { return !r.IsValid() }

// NodeID 返回解析后的规范目标节点标识或标签。
func (r ResolvedTarget) NodeID() string { return r.nodeID }

// Origin 返回封闭目标来源值对象。
func (r ResolvedTarget) Origin() inventory.NodeOrigin { return r.origin }

// Policy 返回求解后的末跳生效策略快照。
func (r ResolvedTarget) Policy() option.EffectivePolicy { return r.policy }

// Plan 返回不可变多跳 Merkle 连接计划。
func (r ResolvedTarget) Plan() plan.SealedConnectionPlan { return r.plan }

// Tags 返回受管节点标签的防御性拷贝；非受管或零值返回 nil。
func (r ResolvedTarget) Tags() []inventory.Tag {
	return invresolve.PickIf(r.IsValid(), slices.Clone(r.tags), nil)
}

// NodeExecution 严格仅返回受管/OpenSSH 派生节点自身显式声明的启动配置（6 级执行继承链 Node 层）；
// AdHoc/OpenSSHVirtual 或未显式配置 Execution 的节点恒返回 None，避免 Global 层遮蔽 PlaybookSettings 层。
func (r ResolvedTarget) NodeExecution() algebraic.Option[execution.LaunchProfile] {
	return invresolve.PickIf(r.IsValid(), r.nodeExecution, algebraic.None[execution.LaunchProfile]())
}

// DefaultProfile 返回兼容组合启动配置（优先节点显式 NodeExecution，其次回退服务 Global 配置；均未设或零值返回 None）。
func (r ResolvedTarget) DefaultProfile() algebraic.Option[execution.LaunchProfile] {
	if !r.IsValid() {
		return algebraic.None[execution.LaunchProfile]()
	}
	if r.nodeExecution.IsSome() {
		return r.nodeExecution
	}
	return r.globalExecution
}

// EffectiveDefaultProfile 返回已折叠 Node > Global > server 默认兜底的生效启动配置；无效零值返回零值 LaunchProfile。
func (r ResolvedTarget) EffectiveDefaultProfile() execution.LaunchProfile {
	if !r.IsValid() {
		return invresolve.ZeroVal[execution.LaunchProfile]()
	}
	return r.DefaultProfile().OrElse(execution.DefaultServerLaunchProfile())
}

// Privilege 返回受管节点可选的持久化提权策略。
func (r ResolvedTarget) Privilege() algebraic.Option[inventory.PrivilegePolicy] {
	return invresolve.PickIf(r.IsValid(), r.privilege, algebraic.None[inventory.PrivilegePolicy]())
}

// PrivilegePasswordRef 返回受管节点可选的提权口令凭据引用（0 明文）。
func (r ResolvedTarget) PrivilegePasswordRef() algebraic.Option[secret.Ref] {
	return invresolve.PickIf(r.IsValid(), r.privilegePasswordRef, algebraic.None[secret.Ref]())
}

// OriginKind 返回目标来源枚举类别；无效零值失败关闭返回 option.OriginInvalid。
func (r ResolvedTarget) OriginKind() option.OriginKind {
	if !r.IsValid() {
		return option.OriginInvalid
	}
	return r.origin.Kind()
}
