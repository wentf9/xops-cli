package toolutil

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

// NodesArgs 是 MCP nodes 工具的强类型入参 DTO（经 DecodeToolArgs 严格解码，未知字段拒绝）。
type NodesArgs struct {
	Action                     string                                           `json:"action"`
	ID                         string                                           `json:"id,omitzero"`
	Target                     string                                           `json:"target,omitzero"`
	Host                       algebraic.Option[inventory.Host]                 `json:"host,omitzero"`
	Identity                   algebraic.Option[inventory.Identity]             `json:"identity,omitzero"`
	Node                       algebraic.Option[inventory.Node]                 `json:"node,omitzero"`
	ExpectedRevision           string                                           `json:"expected_revision,omitzero"`
	GCUnreferencedOldSecrets   bool                                             `json:"gc_unreferenced_old_secrets,omitzero"`
	DeleteUnusedSecrets        bool                                             `json:"delete_unused_secrets,omitzero"`
	RequireSecretsUnreferenced bool                                             `json:"require_secrets_unreferenced,omitzero"`
	CheckVaultSecrets          bool                                             `json:"check_vault_secrets,omitzero"`
	CheckPrivateKeys           bool                                             `json:"check_private_keys,omitzero"`
	Format                     string                                           `json:"format,omitzero"`
	SourceName                 string                                           `json:"source_name,omitzero"`
	Content                    string                                           `json:"content,omitzero"`
	Bundle                     algebraic.Option[inventory.ImportBundle]         `json:"bundle,omitzero"`
	DryRun                     bool                                             `json:"dry_run,omitzero"`
	ScopeSummary               string                                           `json:"scope_summary,omitzero"`
	Risk                       algebraic.Option[security.RiskLevel]             `json:"risk,omitzero"`
	Approval                   algebraic.Option[protocol.ApprovalSubmissionDTO] `json:"approval,omitzero"`
}

// BuildNodesResolveGateRequest 校验 nodes.resolve 目标（去除首尾空白后非空），
// 并以规范化目标标识编译 CapInspect 门控请求（默认风险 RiskSafe，审计绑定与范围摘要均基于规范化标识）。
func BuildNodesResolveGateRequest(rawTarget string, qReq ucinv.QueryRequest) (gate.GateRequest[security.CapInspect], error) {
	zero := ZeroVal[gate.GateRequest[security.CapInspect]]()
	target := strings.TrimSpace(rawTarget)
	if target == "" {
		return zero, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "target"))
	}
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapInspect](),
		Tool:       protocol.ToolNameNodes,
		Action:     "resolve",
		NodeID:     target,
		Parameters: map[string]string{"target": target},
	})
	if err != nil {
		return zero, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	gReq, err := gate.NewGateRequest[security.CapInspect](gate.GateRequestSpec[security.CapInspect]{
		Binding:      binding,
		Risk:         qReq.Risk.OrElse(security.RiskSafe),
		ScopeSummary: "resolve target " + target,
		Approval:     qReq.Approval,
	})
	if err != nil {
		return zero, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	return gReq, nil
}

// EncodeResolvedTarget 将已授权解析的目标节点投影为规范 MCP CallToolResult（节点标识、来源类别、计划摘要与逐跳端点）。
func EncodeResolvedTarget(resolved ucinv.ResolvedTarget) (protocol.CallToolResult, error) {
	hops := resolved.Plan().Hops().Slice()
	endpoints := make([]string, 0, len(hops))
	for _, h := range hops {
		endpoints = append(endpoints, h.Endpoint().String())
	}
	return protocol.NewToolSuccessResult(struct {
		NodeID     string            `json:"node_id"`
		OriginKind option.OriginKind `json:"origin_kind"`
		PlanDigest string            `json:"plan_digest"`
		HopCount   int               `json:"hop_count"`
		Endpoints  []string          `json:"endpoints"`
	}{resolved.NodeID(), resolved.OriginKind(), resolved.Plan().PlanDigest().String(), len(hops), endpoints})
}

// EncodeMutationResult 将资产变更结果编码为规范 MCP CallToolResult（仅输出删除/保留凭据计数，0 凭据引用泄露）。
func EncodeMutationResult(res ucinv.MutationResult) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Revision       ports.Revision          `json:"revision"`
		Durability     ports.DurabilityOutcome `json:"durability"`
		DeletedSecrets int                     `json:"deleted_secret_count"`
		RetainedCount  int                     `json:"retained_secret_count"`
	}{res.Revision(), res.Durability(), len(res.DeletedSecrets()), len(res.RetainedSecrets())})
}

// BuildImportSourceRequest 由 nodes 入参编译外部格式导入源请求；非空 content 以内存只读 Reader 注入。
func BuildImportSourceRequest(
	args NodesArgs,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
) ucinv.ImportSourceRequest {
	srcReq := ucinv.ImportSourceRequest{
		Format:     args.Format,
		SourceName: args.SourceName,
		Bundle:     args.Bundle,
		Risk:       risk,
		Approval:   approval,
	}
	if args.Content != "" {
		srcReq.Reader = strings.NewReader(args.Content)
	}
	return srcReq
}

// EncodeImportPreview 将导入预演结果编码为规范 MCP CallToolResult。
func EncodeImportPreview(prev ucinv.ImportPreview) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		BaseRevision ports.Revision         `json:"base_revision"`
		Report       inventory.ImportReport `json:"report"`
	}{prev.BaseRevision(), prev.Report()})
}

// EncodeImportResult 将导入落盘结果编码为规范 MCP CallToolResult。
func EncodeImportResult(res ucinv.ImportResult) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Applied    bool                                      `json:"applied"`
		Revision   ports.Revision                            `json:"revision"`
		Durability algebraic.Option[ports.DurabilityOutcome] `json:"durability,omitzero"`
		Report     inventory.ImportReport                    `json:"report"`
	}{res.Applied(), res.Revision(), res.Durability(), res.Report()})
}
