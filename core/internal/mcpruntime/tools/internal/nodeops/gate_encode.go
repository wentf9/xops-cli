package nodeops

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	invalidTargetNodePlaceholder = "invalid-target"
	maxAuditTargetParamBytes     = 128
)

func BuildNodesResolveGateRequest(
	rawTarget, canonicalNodeID string,
	candidateNodeIDs []string,
	resolvedOK bool,
	qReq ucinv.QueryRequest,
) (gate.GateRequest[security.CapInspect], error) {
	zero := algebraic.Zero[gate.GateRequest[security.CapInspect]]()
	target := strings.TrimSpace(rawTarget)
	if target == "" {
		return zero, fmt.Errorf("%w: target must not be empty", protocol.ErrInvalidParams)
	}
	safeTarget := sanitizeBoundedTargetParam(target)
	validCands := filterValidSecurityNodeIDs(candidateNodeIDs)
	spec := security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapInspect](),
		Tool:       protocol.ToolNameNodes,
		Action:     "resolve",
	}
	var boundNode string
	if len(validCands) > 0 {
		spec.NodeIDs = validCands
		if trimmedCanon := strings.TrimSpace(canonicalNodeID); trimmedCanon != "" {
			boundNode = normalizeBoundNodeID(trimmedCanon, target)
			spec.NodeID = boundNode
		}
	} else {
		boundNode = normalizeBoundNodeID(canonicalNodeID, target)
		spec.NodeID = boundNode
	}
	if resolvedOK && boundNode != "" {
		spec.Parameters = map[string]string{"target": safeTarget, "resolved_node_id": boundNode}
		return buildInspectGateRequest(spec, "resolve target "+boundNode, qReq)
	}
	spec.Parameters = map[string]string{"target": safeTarget}
	return buildInspectGateRequest(spec, "resolve target "+safeTarget, qReq)
}

func BuildNodesGetNodeGateRequest(rawID, canonicalNodeID string, qReq ucinv.QueryRequest) (gate.GateRequest[security.CapInspect], error) {
	zero := algebraic.Zero[gate.GateRequest[security.CapInspect]]()
	id := strings.TrimSpace(rawID)
	if id == "" {
		return zero, fmt.Errorf("%w: id must not be empty", protocol.ErrInvalidParams)
	}
	boundNode := normalizeBoundNodeID(canonicalNodeID, id)
	safeID := sanitizeBoundedTargetParam(id)
	spec := security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapInspect](),
		Tool:       protocol.ToolNameNodes,
		Action:     "get_node",
		NodeID:     boundNode,
		Parameters: map[string]string{"id": safeID, "resolved_node_id": boundNode},
	}
	return buildInspectGateRequest(spec, "get node "+boundNode, qReq)
}

func buildInspectGateRequest(
	spec security.OperationBindingSpec,
	scopeSummary string,
	qReq ucinv.QueryRequest,
) (gate.GateRequest[security.CapInspect], error) {
	zero := algebraic.Zero[gate.GateRequest[security.CapInspect]]()
	binding, err := security.NewOperationBinding(spec)
	if err != nil {
		return zero, fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
	}
	gReq, err := gate.NewGateRequest[security.CapInspect](gate.GateRequestSpec[security.CapInspect]{
		Binding:      binding,
		Risk:         qReq.Risk.OrElse(security.RiskSafe),
		ScopeSummary: scopeSummary,
		Approver:     qReq.Approver,
	})
	if err != nil {
		return zero, fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
	}
	return gReq, nil
}

func normalizeBoundNodeID(canonicalNodeID, fallbackTarget string) string {
	boundNode := strings.TrimSpace(canonicalNodeID)
	if boundNode == "" {
		boundNode = fallbackTarget
	}
	if !security.IsValidNodeID(boundNode) {
		return invalidTargetNodePlaceholder
	}
	return boundNode
}

func filterValidSecurityNodeIDs(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, id := range in {
		trimmed := strings.TrimSpace(id)
		if security.IsValidNodeID(trimmed) {
			out = append(out, trimmed)
		}
	}
	return out
}

func sanitizeBoundedTargetParam(raw string) string {
	safe := security.SanitizePromptText(raw)
	if len(safe) <= maxAuditTargetParamBytes {
		return safe
	}
	cut := maxAuditTargetParamBytes
	for cut > 0 && !utf8.RuneStart(safe[cut]) {
		cut--
	}
	return safe[:cut]
}

func EncodeResolvedTarget(resolved ucinv.ResolvedTarget) (protocol.CallToolResult, error) {
	hops := resolved.Plan().Hops().Slice()
	endpoints := make([]string, 0, len(hops))
	for _, h := range hops {
		endpoints = append(endpoints, h.Endpoint().String())
	}
	var (
		user     string
		authKind inventory.AuthMethodKind
	)
	if len(hops) > 0 {
		lastHop := hops[len(hops)-1]
		user = lastHop.Username().String()
		authKind = lastHop.AuthKind()
	}
	return protocol.NewToolSuccessResult(struct {
		NodeID     string                                      `json:"node_id"`
		OriginKind option.OriginKind                           `json:"origin_kind"`
		PlanDigest string                                      `json:"plan_digest"`
		HopCount   int                                         `json:"hop_count"`
		Endpoints  []string                                    `json:"endpoints"`
		User       string                                      `json:"user,omitzero"`
		AuthKind   inventory.AuthMethodKind                    `json:"auth_kind,omitzero"`
		Execution  algebraic.Option[execution.LaunchProfile]   `json:"execution,omitzero"`
		Privilege  algebraic.Option[inventory.PrivilegePolicy] `json:"privilege,omitzero"`
		Trace      domdns.ResolutionTraceView                  `json:"trace,omitzero"`
	}{
		NodeID:     resolved.NodeID(),
		OriginKind: resolved.OriginKind(),
		PlanDigest: resolved.Plan().PlanDigest().String(),
		HopCount:   len(hops),
		Endpoints:  endpoints,
		User:       user,
		AuthKind:   authKind,
		Execution:  resolved.NodeExecution(),
		Privilege:  resolved.Privilege(),
		Trace:      resolved.Trace().ToView(),
	})
}

func EncodeMutationResult(res ucinv.MutationResult) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Revision       ports.Revision           `json:"revision"`
		Durability     ports.DurabilityOutcome  `json:"durability"`
		DeletedSecrets int                      `json:"deleted_secret_count"`
		RetainedCount  int                      `json:"retained_secret_count"`
		RenamedNodes   []ucinv.NodeRenameRecord `json:"renamed_nodes,omitzero"`
		Warnings       []ucinv.MutationWarning  `json:"warnings,omitzero"`
	}{res.Revision(), res.Durability(), len(res.DeletedSecrets()), len(res.RetainedSecrets()), res.RenamedNodes(), res.Warnings()})
}

func EncodeRenameNodeResult(res ucinv.RenameNodeResult) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		OldID                 inventory.NodeID        `json:"old_id"`
		NewID                 inventory.NodeID        `json:"new_id"`
		KeptOldAlias          bool                    `json:"kept_old_alias,omitzero"`
		RewrittenJumpNodes    []inventory.NodeID      `json:"rewritten_jump_nodes,omitzero"`
		RewrittenJumpProfiles []inventory.ProfileID   `json:"rewritten_jump_profiles,omitzero"`
		RewrittenParentNodes  []inventory.NodeID      `json:"rewritten_parent_nodes,omitzero"`
		PolicyDriftWarnings   []domi18n.Message       `json:"policy_drift_warnings,omitzero"`
		Revision              ports.Revision          `json:"revision"`
		Durability            ports.DurabilityOutcome `json:"durability"`
	}{
		res.OldID(), res.NewID(), res.KeptOldAlias(),
		res.RewrittenJumpNodes(), res.RewrittenJumpProfiles(), res.RewrittenParentNodes(),
		res.PolicyDriftWarnings(),
		res.Mutation().Revision(), res.Mutation().Durability(),
	})
}

func EncodeImportPreview(prev ucinv.ImportPreview) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		BaseRevision ports.Revision         `json:"base_revision"`
		Report       inventory.ImportReport `json:"report"`
	}{prev.BaseRevision(), prev.Report()})
}

func EncodeImportResult(res ucinv.ImportResult) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Applied    bool                                      `json:"applied"`
		Revision   ports.Revision                            `json:"revision"`
		Durability algebraic.Option[ports.DurabilityOutcome] `json:"durability,omitzero"`
		Report     inventory.ImportReport                    `json:"report"`
	}{res.Applied(), res.Revision(), res.Durability(), res.Report()})
}
