// Package invmutate 为 core/internal/usecase/inventory 提供无副作用的纯资产变更算子：
// 涵盖单/多节点同时原子重命名、ProxyJump/OriginAdHoc.ParentNode 级联重写、
// 顶层 options.proxy 与全量入站 ~/.ssh/config 跳板防线、Guardrail NodeOverrides 单调性校验，
// 以及 Host/Identity/Bundle 变更时的派生 ID 自动同步与失配告警生成。
package invmutate

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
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
	OldID                inventory.NodeID   `json:"old_id"`
	NewID                inventory.NodeID   `json:"new_id"`
	KeptOldAlias         bool               `json:"kept_old_alias,omitzero"`
	RewrittenJumpNodes   []inventory.NodeID `json:"rewritten_jump_nodes,omitzero"`
	RewrittenParentNodes []inventory.NodeID `json:"rewritten_parent_nodes,omitzero"`
	PolicyDriftWarnings  []domi18n.Message  `json:"policy_drift_warnings,omitzero"`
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

// HostMutationRequest、DeleteHostRequest、IdentityMutationRequest、DeleteIdentityRequest、NodeMutationRequest 与 DeleteNodeRequest
// 描述 Host / Identity / Node 乐观并发 CAS 增改删写请求（定义下沉至 invmutate，由主包类型别名统一导出）。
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
	// DeleteIdentityRequest 描述删除 Identity 的 CAS 写请求（受反向引用及 5 位置+Pending 凭据保护）。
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
	// NodeMutationRequest 描述创建或更新 Node 的 CAS 写请求（执行跨命名空间 Tarjan DAG 校验及可选别名移除级联）。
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
	// DeleteNodeRequest 描述删除 Node 的 CAS 写请求（受 ProxyJump、ParentNode、全局代理、入站 OpenSSH 与在途租约保护）。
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
)

// GuardInput 封装单次变更前置安全检查所需的门控配置档、护栏策略、全局代理、全量 OpenSSH 跳板与活跃首连目标节点集合。
type GuardInput struct {
	Profile           gate.PolicyProfileKind
	Policy            gate.GuardrailPolicy
	GlobalProxy       option.ProxyRoute
	OpenSSHNodes      []inventory.OpenSSHJumpNode
	ActiveEnrollNodes map[inventory.NodeID]bool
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
