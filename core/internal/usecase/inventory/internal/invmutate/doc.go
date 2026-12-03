// Package invmutate 为 core/internal/usecase/inventory 提供无副作用的纯资产变更算子：
// 涵盖 Host/Identity/Profile/DefaultIdentity/Node 变更、单/多节点原子重命名与 ProxyJump（含 Profile.Proxy）/OriginAdHoc.ParentNode 级联重写、
// 顶层 options.proxy 与只读 adhoc_rules 引用保护、Guardrail NodeOverrides 单调性与受影响节点守卫，
// 以及 Host/Identity/Bundle 变更时的派生 ID 自动同步、孤儿安全清理与失配告警生成。
package invmutate

import (
	"io"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

// RenamePair 描述单个节点的旧 ID -> 新 ID 重命名对。
type RenamePair struct {
	OldID inventory.NodeID
	NewID inventory.NodeID
}

// NodeRenameRecord 记录单次 CAS 变更中已完成的节点重命名及级联重写摘要（支持 JSON v2 往返）。
type NodeRenameRecord struct {
	OldID                 inventory.NodeID      `json:"old_id"`
	NewID                 inventory.NodeID      `json:"new_id"`
	KeptOldAlias          bool                  `json:"kept_old_alias,omitzero"`
	RewrittenJumpNodes    []inventory.NodeID    `json:"rewritten_jump_nodes,omitzero"`
	RewrittenJumpProfiles []inventory.ProfileID `json:"rewritten_jump_profiles,omitzero"`
	RewrittenParentNodes  []inventory.NodeID    `json:"rewritten_parent_nodes,omitzero"`
	PolicyDriftWarnings   []domi18n.Message     `json:"policy_drift_warnings,omitzero"`
}

// MutationWarning 描述非阻断结构化资产变更提示（例如未开启自动同步时的过期 NodeID 提醒）。
type MutationWarning struct {
	Code        string          `json:"code"`
	Subject     string          `json:"subject"`
	SuggestedID string          `json:"suggested_id,omitzero"`
	Endpoint    string          `json:"endpoint,omitzero"`
	Message     domi18n.Message `json:"message"`
}

// RenameNodeRequest 描述单次 CAS 原子重命名节点并级联更新下游引用的请求。
type RenameNodeRequest struct {
	OldID             inventory.NodeID
	NewID             inventory.NodeID
	KeepOldIDAsAlias  bool
	CascadeReferences bool
	StrictPolicyDrift bool
	ExpectedRevision  algebraic.Option[ports.Revision]
	ScopeSummary      string
	Risk              algebraic.Option[security.RiskLevel]
	Approval          algebraic.Option[gate.ApprovalSubmission]
	OperationStream   *events.OperationStream
}

// Host / Identity / Profile / DefaultIdentity / Node 乐观并发 CAS 增改删写请求及声明式导入请求
// （定义下沉至 invmutate，由主包类型别名统一导出）。
type (
	// HostMutationRequest 描述创建或更新 Host 的乐观并发 CAS 写请求（更新时支持可选派生 NodeID 自动同步）。
	HostMutationRequest struct {
		Host               inventory.Host
		SyncDerivedNodeIDs bool
		ExpectedRevision   algebraic.Option[ports.Revision]
		ScopeSummary       string
		Risk               algebraic.Option[security.RiskLevel]
		Approval           algebraic.Option[gate.ApprovalSubmission]
		OperationStream    *events.OperationStream
	}
	// DeleteHostRequest 描述删除 Host 的 CAS 写请求（受节点反向引用保护）。
	DeleteHostRequest struct {
		ID               inventory.HostID
		ExpectedRevision algebraic.Option[ports.Revision]
		ScopeSummary     string
		Risk             algebraic.Option[security.RiskLevel]
		Approval         algebraic.Option[gate.ApprovalSubmission]
		OperationStream  *events.OperationStream
	}
	// IdentityMutationRequest 描述创建或更新 Identity 的 CAS 写请求（可选回收旧凭据与同步派生 NodeID）。
	IdentityMutationRequest struct {
		Identity                 inventory.Identity
		SyncDerivedNodeIDs       bool
		ExpectedRevision         algebraic.Option[ports.Revision]
		GCUnreferencedOldSecrets bool
		ScopeSummary             string
		Risk                     algebraic.Option[security.RiskLevel]
		Approval                 algebraic.Option[gate.ApprovalSubmission]
		OperationStream          *events.OperationStream
	}
	// DeleteIdentityRequest 描述删除 Identity 的 CAS 写请求（受节点/Profile/DefaultIdentity 反向引用及 6 位置+Pending 凭据保护）。
	DeleteIdentityRequest struct {
		ID                                              inventory.IdentityID
		ExpectedRevision                                algebraic.Option[ports.Revision]
		DeleteUnusedSecrets, RequireSecretsUnreferenced bool
		ExtraPending                                    []inventory.PendingSecretRef
		ScopeSummary                                    string
		Risk                                            algebraic.Option[security.RiskLevel]
		Approval                                        algebraic.Option[gate.ApprovalSubmission]
		OperationStream                                 *events.OperationStream
	}
	// ProfileMutationRequest 描述创建、更新或 Upsert 复用模板 Profile 的乐观并发 CAS 写请求。
	ProfileMutationRequest struct {
		Profile                  inventory.Profile
		ExpectedRevision         algebraic.Option[ports.Revision]
		GCUnreferencedOldSecrets bool
		ScopeSummary             string
		Risk                     algebraic.Option[security.RiskLevel]
		Approval                 algebraic.Option[gate.ApprovalSubmission]
		OperationStream          *events.OperationStream
	}
	// DeleteProfileRequest 描述删除复用模板 Profile 的 CAS 写请求（受节点/adhoc_rules 反向引用及提权凭据保护）。
	DeleteProfileRequest struct {
		ID                                              inventory.ProfileID
		ExpectedRevision                                algebraic.Option[ports.Revision]
		DeleteUnusedSecrets, RequireSecretsUnreferenced bool
		ExtraPending                                    []inventory.PendingSecretRef
		ScopeSummary                                    string
		Risk                                            algebraic.Option[security.RiskLevel]
		Approval                                        algebraic.Option[gate.ApprovalSubmission]
		OperationStream                                 *events.OperationStream
	}
	// SetDefaultIdentityRequest 描述设置或清除资产图默认兜底身份 inventory.default_identity 的 CAS 写请求。
	SetDefaultIdentityRequest struct {
		IdentityID       algebraic.Option[inventory.IdentityID]
		ExpectedRevision algebraic.Option[ports.Revision]
		ScopeSummary     string
		Risk             algebraic.Option[security.RiskLevel]
		Approval         algebraic.Option[gate.ApprovalSubmission]
		OperationStream  *events.OperationStream
	}
	// NodeMutationRequest 描述创建或更新 Node 的 CAS 写请求（执行 Tarjan DAG 校验及可选别名移除级联）。
	NodeMutationRequest struct {
		Node                     inventory.Node
		CascadeRemovedAliasRefs  bool
		ExpectedRevision         algebraic.Option[ports.Revision]
		GCUnreferencedOldSecrets bool
		ScopeSummary             string
		Risk                     algebraic.Option[security.RiskLevel]
		Approval                 algebraic.Option[gate.ApprovalSubmission]
		OperationStream          *events.OperationStream
	}
	// DeleteNodeRequest 描述删除 Node 的 CAS 写请求（受 ProxyJump、Profile.Proxy、ParentNode、全局代理与在途租约保护）。
	DeleteNodeRequest struct {
		ID                                              inventory.NodeID
		ExpectedRevision                                algebraic.Option[ports.Revision]
		DeleteUnusedSecrets, RequireSecretsUnreferenced bool
		ExtraPending                                    []inventory.PendingSecretRef
		ScopeSummary                                    string
		Risk                                            algebraic.Option[security.RiskLevel]
		Approval                                        algebraic.Option[gate.ApprovalSubmission]
		OperationStream                                 *events.OperationStream
	}
	// ImportSourceRequest 描述格式无关导入与声明式同步源请求（支持直接 ImportBundle、只读流 Reader 或离线本地 FilePath，ADR-021 / R-B9）。
	ImportSourceRequest struct {
		Format, SourceName string
		Reader             io.Reader
		FilePath           algebraic.Option[pathalg.LocalSourcePath]
		FollowIncludes     bool
		SymlinkPolicy      pathalg.SymlinkPolicy
		SyncMode           inventory.ImportSyncMode
		SyncScope          algebraic.Option[inventory.SyncScope]
		MergePolicy        algebraic.Option[inventory.ImportMergePolicy]
		Bundle             algebraic.Option[inventory.ImportBundle]
		Risk               algebraic.Option[security.RiskLevel]
		Approval           algebraic.Option[gate.ApprovalSubmission]
		OperationStream    *events.OperationStream
	}
	// ApplyImportRequest 描述执行导入/声明式同步预检、节点门控校验与 CAS 提交的请求。
	ApplyImportRequest struct {
		Source           ImportSourceRequest
		ExpectedRevision algebraic.Option[ports.Revision]
		DryRun           bool
		ScopeSummary     string
	}
	// PendingEnrollmentRequest 描述「先验证后入库」首连暂存租约的授权请求参数。
	PendingEnrollmentRequest struct {
		Host             algebraic.Option[inventory.Host]
		Identity         algebraic.Option[inventory.Identity]
		Node             inventory.Node
		PinnedRefs       []secret.Ref
		ExtraPending     []inventory.PendingSecretRef
		ExpectedRevision algebraic.Option[ports.Revision]
		TTL              algebraic.Duration
		ScopeSummary     string
		Risk             algebraic.Option[security.RiskLevel]
		Approval         algebraic.Option[gate.ApprovalSubmission]
		OperationStream  *events.OperationStream
	}
)

// GuardInput 封装单次变更前置安全检查所需的不可变外层门控基线、全局代理、只读 adhoc_rules、MCP 沙箱标记与活跃首连目标节点集合。
type GuardInput struct {
	Baseline          gate.AuthorizedBaseline
	GlobalProxy       option.ProxyRoute
	AdHocRules        inventory.AdHocRuleSet
	ActiveEnrollNodes map[inventory.NodeID]bool
	MCPSandbox        bool
}

// BatchRenameSpec 描述同时重命名一个或多个节点及其级联策略的规格。
type BatchRenameSpec struct {
	Pairs             []RenamePair
	KeepOldIDAsAlias  bool
	CascadeReferences bool
	StrictPolicyDrift bool
	IndirectSync      bool
	Guard             GuardInput
}

// CloneRenameRecords 返回节点重命名记录切片的深拷贝副本。
func CloneRenameRecords(in []NodeRenameRecord) []NodeRenameRecord {
	if len(in) == 0 {
		return nil
	}
	out := make([]NodeRenameRecord, len(in))
	for i, r := range in {
		r.RewrittenJumpNodes = slices.Clone(r.RewrittenJumpNodes)
		r.RewrittenJumpProfiles = slices.Clone(r.RewrittenJumpProfiles)
		r.RewrittenParentNodes = slices.Clone(r.RewrittenParentNodes)
		r.PolicyDriftWarnings = slices.Clone(r.PolicyDriftWarnings)
		out[i] = r
	}
	return out
}

// CloneWarnings 返回变更提示切片的拷贝副本。
func CloneWarnings(in []MutationWarning) []MutationWarning {
	return slices.Clone(in)
}
