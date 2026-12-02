package toolutil

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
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
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	// invalidTargetNodePlaceholder 是非法/超长 nodes.resolve 目标在入 Gate 审计时使用的安全有界占位 NodeID。
	invalidTargetNodePlaceholder = "invalid-target"
	// maxAuditTargetParamBytes 限制写入 OperationBinding.Parameters 的脱敏目标长度上限。
	maxAuditTargetParamBytes = 128
)

// NodesArgs 是 MCP nodes 工具的强类型入参 DTO（经 DecodeToolArgs 严格解码，未知字段拒绝）。
// Host 与 Node 保留为原始 jsontext.Value，供 update_host / update_node 先完成别名 -> 规范 ID 改写后再严格解码，
// 避免领域层 CanonicalizeAliases 在别名归约前因 alias == selfID 误拒合法更新。
type NodesArgs struct {
	Action                     string                                           `json:"action"`
	ID                         string                                           `json:"id,omitzero"`
	OldID                      string                                           `json:"old_id,omitzero"`
	NewID                      string                                           `json:"new_id,omitzero"`
	KeepOldIDAsAlias           bool                                             `json:"keep_old_id_as_alias,omitzero"`
	CascadeRefs                algebraic.Option[bool]                           `json:"cascade_refs,omitzero"`
	SyncDerivedNodeIDs         bool                                             `json:"sync_derived_node_ids,omitzero"`
	Target                     string                                           `json:"target,omitzero"`
	Host                       jsontext.Value                                   `json:"host,omitzero"`
	Identity                   algebraic.Option[inventory.Identity]             `json:"identity,omitzero"`
	Node                       jsontext.Value                                   `json:"node,omitzero"`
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

// HasRawJSONField 报告原始 JSON 字段片段是否已提供且非 null。
func HasRawJSONField(raw jsontext.Value) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

// DecodeStrictEntity 严格解码单个资产 JSON 对象片段（拒绝未知成员与空输入）。
func DecodeStrictEntity[T any](raw jsontext.Value) (T, error) {
	var out T
	if err := protocol.UnmarshalStrict([]byte(raw), &out); err != nil {
		return ZeroVal[T](), err
	}
	return out, nil
}

// DecodeCanonicalizedAsset 在领域反序列化前先读取原始 JSON 对象中的 "id" 字段执行别名归约：
// 若 "id" 命中规范资产 ID 且不同于原别名，则将 "id" 改写为规范 ID，并从 "aliases" 剔除与规范 ID 同名的条目
// （同时保留原别名及全部原始成员，由后续 protocol.UnmarshalStrict 统一执行严格校验）。
func DecodeCanonicalizedAsset[T any](
	raw jsontext.Value,
	resolveFn func(rawID string) (string, bool, error),
) (T, error) {
	payload, err := rewriteAssetPayloadIDAndAliases(raw, resolveFn)
	if err != nil {
		return ZeroVal[T](), err
	}
	return DecodeStrictEntity[T](payload)
}

func rewriteAssetPayloadIDAndAliases(
	raw jsontext.Value,
	resolveFn func(rawID string) (string, bool, error),
) (jsontext.Value, error) {
	if resolveFn == nil {
		return raw, nil
	}
	var obj map[string]jsontext.Value
	if err := jsonv2.Unmarshal([]byte(raw), &obj); err != nil || len(obj) == 0 {
		return raw, nil
	}
	rawID := extractRawObjectID(obj)
	if rawID == "" {
		return raw, nil
	}
	canon, ok, err := resolveFn(rawID)
	if err != nil {
		return nil, err
	}
	if !ok || canon == "" || canon == rawID {
		return raw, nil
	}
	canonJSON, err := jsonv2.Marshal(canon)
	if err != nil {
		return raw, nil
	}
	obj["id"] = jsontext.Value(canonJSON)
	if aliasesRaw, hasAliases := obj["aliases"]; hasAliases && HasRawJSONField(aliasesRaw) {
		obj["aliases"] = stripCanonicalAliasJSON(aliasesRaw, canon)
	}
	rewritten, err := jsonv2.Marshal(obj, jsonv2.Deterministic(true))
	if err != nil {
		return raw, nil
	}
	return jsontext.Value(rewritten), nil
}

func extractRawObjectID(obj map[string]jsontext.Value) string {
	idVal, hasID := obj["id"]
	if !hasID {
		return ""
	}
	var rawID string
	if err := jsonv2.Unmarshal([]byte(idVal), &rawID); err != nil {
		return ""
	}
	return strings.TrimSpace(rawID)
}

func stripCanonicalAliasJSON(raw jsontext.Value, canon string) jsontext.Value {
	var items []jsontext.Value
	if err := jsonv2.Unmarshal([]byte(raw), &items); err != nil {
		return raw
	}
	out := make([]jsontext.Value, 0, len(items))
	changed := false
	for _, it := range items {
		var s string
		if err := jsonv2.Unmarshal([]byte(it), &s); err == nil && s == canon {
			changed = true
			continue
		}
		out = append(out, it)
	}
	if !changed {
		return raw
	}
	enc, err := jsonv2.Marshal(out)
	if err != nil {
		return raw
	}
	return jsontext.Value(enc)
}

// ExtractTargetAliasCandidate 从目标输入剥离可选 managed: 命名空间前缀与 user@ 覆写前缀，
// 供预解析失败后离线补查托管节点规范 ID。
func ExtractTargetAliasCandidate(trimmed string) string {
	s := trimmed
	const managedPrefix = "managed:"
	if len(s) >= len(managedPrefix) && strings.EqualFold(s[:len(managedPrefix)], managedPrefix) {
		s = strings.TrimSpace(s[len(managedPrefix):])
	}
	if _, after, hasAt := strings.Cut(s, "@"); hasAt && strings.TrimSpace(after) != "" {
		s = strings.TrimSpace(after)
	}
	return s
}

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
	zero := ZeroVal[gate.GateRequest[security.CapInspect]]()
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
	zero := ZeroVal[gate.GateRequest[security.CapInspect]]()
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
	zero := ZeroVal[gate.GateRequest[security.CapInspect]]()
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

// EncodeRenameNodeResult 将单次 CAS 节点重命名及级联重写结果编码为规范 MCP CallToolResult。
func EncodeRenameNodeResult(res ucinv.RenameNodeResult) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		OldID                inventory.NodeID        `json:"old_id"`
		NewID                inventory.NodeID        `json:"new_id"`
		KeptOldAlias         bool                    `json:"kept_old_alias,omitzero"`
		RewrittenJumpNodes   []inventory.NodeID      `json:"rewritten_jump_nodes,omitzero"`
		RewrittenParentNodes []inventory.NodeID      `json:"rewritten_parent_nodes,omitzero"`
		PolicyDriftWarnings  []domi18n.Message       `json:"policy_drift_warnings,omitzero"`
		Revision             ports.Revision          `json:"revision"`
		Durability           ports.DurabilityOutcome `json:"durability"`
	}{
		res.OldID(), res.NewID(), res.KeptOldAlias(),
		res.RewrittenJumpNodes(), res.RewrittenParentNodes(),
		res.PolicyDriftWarnings(),
		res.Mutation().Revision(), res.Mutation().Durability(),
	})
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
