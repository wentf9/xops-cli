// Package invmutate 提供无副作用的纯资产变更与引用更新算子。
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

type RenamePair struct {
	OldID inventory.NodeID
	NewID inventory.NodeID
}

type NodeRenameRecord struct {
	OldID                 inventory.NodeID      `json:"old_id"`
	NewID                 inventory.NodeID      `json:"new_id"`
	KeptOldAlias          bool                  `json:"kept_old_alias,omitzero"`
	RewrittenJumpNodes    []inventory.NodeID    `json:"rewritten_jump_nodes,omitzero"`
	RewrittenJumpProfiles []inventory.ProfileID `json:"rewritten_jump_profiles,omitzero"`
	RewrittenParentNodes  []inventory.NodeID    `json:"rewritten_parent_nodes,omitzero"`
	PolicyDriftWarnings   []domi18n.Message     `json:"policy_drift_warnings,omitzero"`
}

type MutationWarning struct {
	Code        string          `json:"code"`
	Subject     string          `json:"subject"`
	SuggestedID string          `json:"suggested_id,omitzero"`
	Endpoint    string          `json:"endpoint,omitzero"`
	Message     domi18n.Message `json:"message"`
}

type RenameNodeRequest struct {
	OldID             inventory.NodeID
	NewID             inventory.NodeID
	KeepOldIDAsAlias  bool
	CascadeReferences bool
	StrictPolicyDrift bool
	ExpectedRevision  algebraic.Option[ports.Revision]
	ScopeSummary      string
	Risk              algebraic.Option[security.RiskLevel]
	Approver          ports.ApprovalPort
	OperationStream   *events.OperationStream
}

type (
	HostMutationRequest struct {
		Host               inventory.Host
		SyncDerivedNodeIDs bool
		ExpectedRevision   algebraic.Option[ports.Revision]
		ScopeSummary       string
		Risk               algebraic.Option[security.RiskLevel]
		Approver           ports.ApprovalPort
		OperationStream    *events.OperationStream
	}
	DeleteHostRequest struct {
		ID               inventory.HostID
		ExpectedRevision algebraic.Option[ports.Revision]
		ScopeSummary     string
		Risk             algebraic.Option[security.RiskLevel]
		Approver         ports.ApprovalPort
		OperationStream  *events.OperationStream
	}
	IdentityMutationRequest struct {
		Identity                 inventory.Identity
		SyncDerivedNodeIDs       bool
		ExpectedRevision         algebraic.Option[ports.Revision]
		GCUnreferencedOldSecrets bool
		ScopeSummary             string
		Risk                     algebraic.Option[security.RiskLevel]
		Approver                 ports.ApprovalPort
		OperationStream          *events.OperationStream
	}
	DeleteIdentityRequest struct {
		ID                                              inventory.IdentityID
		ExpectedRevision                                algebraic.Option[ports.Revision]
		DeleteUnusedSecrets, RequireSecretsUnreferenced bool
		ExtraPending                                    []inventory.PendingSecretRef
		ScopeSummary                                    string
		Risk                                            algebraic.Option[security.RiskLevel]
		Approver                                        ports.ApprovalPort
		OperationStream                                 *events.OperationStream
	}
	ProfileMutationRequest struct {
		Profile                  inventory.Profile
		ExpectedRevision         algebraic.Option[ports.Revision]
		GCUnreferencedOldSecrets bool
		ScopeSummary             string
		Risk                     algebraic.Option[security.RiskLevel]
		Approver                 ports.ApprovalPort
		OperationStream          *events.OperationStream
	}
	DeleteProfileRequest struct {
		ID                                              inventory.ProfileID
		ExpectedRevision                                algebraic.Option[ports.Revision]
		DeleteUnusedSecrets, RequireSecretsUnreferenced bool
		ExtraPending                                    []inventory.PendingSecretRef
		ScopeSummary                                    string
		Risk                                            algebraic.Option[security.RiskLevel]
		Approver                                        ports.ApprovalPort
		OperationStream                                 *events.OperationStream
	}
	SetDefaultIdentityRequest struct {
		IdentityID       algebraic.Option[inventory.IdentityID]
		ExpectedRevision algebraic.Option[ports.Revision]
		ScopeSummary     string
		Risk             algebraic.Option[security.RiskLevel]
		Approver         ports.ApprovalPort
		OperationStream  *events.OperationStream
	}
	NodeMutationRequest struct {
		Node                     inventory.Node
		CascadeRemovedAliasRefs  bool
		ExpectedRevision         algebraic.Option[ports.Revision]
		GCUnreferencedOldSecrets bool
		ScopeSummary             string
		Risk                     algebraic.Option[security.RiskLevel]
		Approver                 ports.ApprovalPort
		OperationStream          *events.OperationStream
	}
	DeleteNodeRequest struct {
		ID                                              inventory.NodeID
		ExpectedRevision                                algebraic.Option[ports.Revision]
		PruneOrphanedEntities                           bool
		DeleteUnusedSecrets, RequireSecretsUnreferenced bool
		ExtraPending                                    []inventory.PendingSecretRef
		ScopeSummary                                    string
		Risk                                            algebraic.Option[security.RiskLevel]
		Approver                                        ports.ApprovalPort
		OperationStream                                 *events.OperationStream
	}
	BatchDeleteNodesRequest struct {
		IDs                                             []inventory.NodeID
		ExpectedRevision                                algebraic.Option[ports.Revision]
		PruneOrphanedEntities                           bool
		DeleteUnusedSecrets, RequireSecretsUnreferenced bool
		ExtraPending                                    []inventory.PendingSecretRef
		ScopeSummary                                    string
		Risk                                            algebraic.Option[security.RiskLevel]
		Approver                                        ports.ApprovalPort
		OperationStream                                 *events.OperationStream
	}
	ImportSourceRequest struct {
		Format, SourceName   string
		Reader               io.Reader
		FilePath             algebraic.Option[pathalg.LocalSourcePath]
		FollowIncludes       bool
		SymlinkPolicy        pathalg.SymlinkPolicy
		SyncMode             inventory.ImportSyncMode
		SyncScope            algebraic.Option[inventory.SyncScope]
		MergePolicy          algebraic.Option[inventory.ImportMergePolicy]
		Bundle               algebraic.Option[inventory.ImportBundle]
		IgnoreUnknownColumns bool
		ColumnMap            map[string]string
		DefaultProfiles      []inventory.ProfileID
		DefaultIdentity      algebraic.Option[inventory.IdentityID]
		DefaultAuthKind      string
		DefaultUser          algebraic.Option[option.Username]
		Sheet                string
		Risk                 algebraic.Option[security.RiskLevel]
		Approver             ports.ApprovalPort
		OperationStream      *events.OperationStream
	}
	ApplyImportRequest struct {
		Source           ImportSourceRequest
		ExpectedRevision algebraic.Option[ports.Revision]
		DryRun           bool
		ScopeSummary     string
	}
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
		Approver         ports.ApprovalPort
		OperationStream  *events.OperationStream
	}
)

type GuardInput struct {
	Baseline          gate.AuthorizedBaseline
	GlobalProxy       option.ProxyRoute
	AdHocRules        inventory.AdHocRuleSet
	ActiveEnrollNodes map[inventory.NodeID]bool
	MCPSandbox        bool
}

type BatchRenameSpec struct {
	Pairs             []RenamePair
	KeepOldIDAsAlias  bool
	CascadeReferences bool
	StrictPolicyDrift bool
	IndirectSync      bool
	Guard             GuardInput
}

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

func CloneWarnings(in []MutationWarning) []MutationWarning {
	return slices.Clone(in)
}
