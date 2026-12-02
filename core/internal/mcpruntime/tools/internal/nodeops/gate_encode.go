package nodeops

import (
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	// invalidTargetNodePlaceholder 是非法/超长 nodes.resolve 目标在入 Gate 审计时使用的安全有界占位 NodeID。
	invalidTargetNodePlaceholder = "invalid-target"
	// maxAuditTargetParamBytes 限制写入 OperationBinding.Parameters 的脱敏目标长度上限。
	maxAuditTargetParamBytes = 128
)

// BuildNodesResolveGateRequest 校验 nodes.resolve 目标并绑定已归约的规范 NodeID 或歧义候选集合：
//   - 当 candidateNodeIDs 非空时，主 NodeID 置空并绑定全部合法候选至 NodeIDs（Parameters/ScopeSummary 绝不泄露候选清单）；
//   - 当目标既无候选集合又不满足 security.IsValidNodeID（超 128 字节或含空白/控制字符）时，
//     使用安全有界占位 NodeID "invalid-target" 与脱敏截断参数送入 Gate，保证探测行为必经审计；
//   - 正常托管/别名/端点目标绑定规范 NodeID，杜绝别名/端点/Host 别名绕过 guardrail.node_overrides。
func BuildNodesResolveGateRequest(
	rawTarget, canonicalNodeID string,
	candidateNodeIDs []string,
	qReq ucinv.QueryRequest,
) (gate.GateRequest[security.CapInspect], error) {
	zero := toolutil.ZeroVal[gate.GateRequest[security.CapInspect]]()
	target := strings.TrimSpace(rawTarget)
	if target == "" {
		return zero, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "target"))
	}
	safeTarget := sanitizeBoundedTargetParam(target)
	validCands := filterValidSecurityNodeIDs(candidateNodeIDs)
	spec := security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapInspect](),
		Tool:       protocol.ToolNameNodes,
		Action:     "resolve",
	}
	scopeSummary := ""
	if len(validCands) > 0 {
		spec.NodeIDs = validCands
		spec.Parameters = map[string]string{"target": safeTarget}
		scopeSummary = "resolve target " + safeTarget
	} else {
		boundNode := normalizeBoundNodeID(canonicalNodeID, target)
		spec.NodeID = boundNode
		spec.Parameters = map[string]string{"target": safeTarget, "resolved_node_id": boundNode}
		scopeSummary = "resolve target " + boundNode
	}
	return buildInspectGateRequest(spec, scopeSummary, qReq)
}

// BuildNodesGetNodeGateRequest 构造 nodes.get_node 的 CapInspect 门控请求，绑定归约后的规范 NodeID，
// 确保 guardrail.node_overrides 拒绝/审批规则与 nodes.resolve 对齐生效。
func BuildNodesGetNodeGateRequest(rawID, canonicalNodeID string, qReq ucinv.QueryRequest) (gate.GateRequest[security.CapInspect], error) {
	zero := toolutil.ZeroVal[gate.GateRequest[security.CapInspect]]()
	id := strings.TrimSpace(rawID)
	if id == "" {
		return zero, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "id"))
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
	zero := toolutil.ZeroVal[gate.GateRequest[security.CapInspect]]()
	binding, err := security.NewOperationBinding(spec)
	if err != nil {
		return zero, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	gReq, err := gate.NewGateRequest[security.CapInspect](gate.GateRequestSpec[security.CapInspect]{
		Binding:      binding,
		Risk:         qReq.Risk.OrElse(security.RiskSafe),
		ScopeSummary: scopeSummary,
		Approval:     qReq.Approval,
	})
	if err != nil {
		return zero, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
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

// EncodeResolvedTarget 将已授权解析的目标节点投影为规范 MCP CallToolResult（节点标识、来源类别、计划摘要与逐跳端点）。
func EncodeResolvedTarget(resolved ucinv.ResolvedTarget) (protocol.CallToolResult, error) {
	hops := resolved.Plan().Hops().Slice()
	endpoints := make([]string, 0, len(hops))
	for _, h := range hops {
		endpoints = append(endpoints, h.Endpoint().String())
	}
	return protocol.NewToolSuccessResult(struct {
		NodeID     string                     `json:"node_id"`
		OriginKind option.OriginKind          `json:"origin_kind"`
		PlanDigest string                     `json:"plan_digest"`
		HopCount   int                        `json:"hop_count"`
		Endpoints  []string                   `json:"endpoints"`
		Trace      domdns.ResolutionTraceView `json:"trace,omitzero"`
	}{resolved.NodeID(), resolved.OriginKind(), resolved.Plan().PlanDigest().String(), len(hops), endpoints, resolved.Trace().ToView()})
}

// EncodeMutationResult 将资产变更结果编码为规范 MCP CallToolResult（仅输出删除/保留凭据计数与联动改名/提醒，0 凭据引用泄露）。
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

// EncodeRenameNodeResult 将单次 CAS 节点重命名及级联重写结果（含 Profile.Proxy 级联）编码为规范 MCP CallToolResult。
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

// EncodeImportPreview 将导入与同步预演结果编码为规范 MCP CallToolResult。
func EncodeImportPreview(prev ucinv.ImportPreview) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		BaseRevision ports.Revision         `json:"base_revision"`
		Report       inventory.ImportReport `json:"report"`
	}{prev.BaseRevision(), prev.Report()})
}

// EncodeImportResult 将导入与同步落盘结果编码为规范 MCP CallToolResult。
func EncodeImportResult(res ucinv.ImportResult) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Applied    bool                                      `json:"applied"`
		Revision   ports.Revision                            `json:"revision"`
		Durability algebraic.Option[ports.DurabilityOutcome] `json:"durability,omitzero"`
		Report     inventory.ImportReport                    `json:"report"`
	}{res.Applied(), res.Revision(), res.Durability(), res.Report()})
}
