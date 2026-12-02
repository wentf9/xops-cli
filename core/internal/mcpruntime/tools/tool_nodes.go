package tools

import (
	"context"
	"encoding/json/jsontext"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

// nodesArgs 是 MCP nodes 工具入参 DTO 的包内别名（定义下沉至 toolutil.NodesArgs）。
type nodesArgs = toolutil.NodesArgs

func (r *Registry) callNodes(ctx context.Context, rawArgs jsontext.Value) (protocol.CallToolResult, error) {
	if r.inventory == nil {
		return protocol.CallToolResult{}, domi18n.EF(ErrServiceUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "InventoryService"))
	}
	args, err := toolutil.DecodeToolArgs[nodesArgs](rawArgs)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	risk, approval, err := toolutil.ValidateApprovalAndRisk(args.Risk, args.Approval)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	qReq := ucinv.QueryRequest{Risk: risk, Approval: approval}
	switch args.Action {
	case "list_hosts", "get_host", "list_identities", "get_identity", "list_nodes", "get_node":
		return r.nodesQuery(ctx, args, qReq)
	case "create_host", "update_host", "delete_host",
		"create_identity", "update_identity", "delete_identity",
		"create_node", "update_node", "delete_node":
		return r.nodesMutate(ctx, args, risk, approval)
	case "rename_node":
		return r.nodesRename(ctx, args, risk, approval)
	case "resolve", "validate_dag", "doctor":
		return r.nodesInspect(ctx, args, qReq)
	case "list_import_formats", "plan_import", "apply_import":
		return r.nodesImport(ctx, args, risk, approval)
	default:
		return protocol.CallToolResult{}, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyMCPUnknownToolAction, domi18n.Str("tool", protocol.ToolNameNodes), domi18n.BoundStr("action", args.Action))
	}
}

func (r *Registry) nodesQuery(ctx context.Context, args nodesArgs, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	switch args.Action {
	case "list_hosts", "get_host":
		return r.nodesQueryHost(ctx, args, qReq)
	case "list_identities", "get_identity":
		return r.nodesQueryIdentity(ctx, args, qReq)
	default:
		return r.nodesQueryNode(ctx, args, qReq)
	}
}

func (r *Registry) nodesQueryHost(ctx context.Context, args nodesArgs, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	if args.Action == "list_hosts" {
		items, rev, err := r.inventory.ListHosts(ctx, qReq)
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		return protocol.NewToolSuccessResult(struct {
			Revision ports.Revision   `json:"revision"`
			Hosts    []inventory.Host `json:"hosts"`
		}{rev, items})
	}
	if _, err := inventory.ParseHostID(args.ID); err != nil {
		return protocol.CallToolResult{}, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	h, rev, err := r.inventory.LookupHost(ctx, args.ID, qReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(struct {
		Revision ports.Revision `json:"revision"`
		Host     inventory.Host `json:"host"`
	}{rev, h})
}

func (r *Registry) nodesQueryIdentity(ctx context.Context, args nodesArgs, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	if args.Action == "list_identities" {
		items, rev, err := r.inventory.ListIdentities(ctx, qReq)
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		return protocol.NewToolSuccessResult(struct {
			Revision   ports.Revision       `json:"revision"`
			Identities []inventory.Identity `json:"identities"`
		}{rev, items})
	}
	id, err := inventory.ParseIdentityID(args.ID)
	if err != nil {
		return protocol.CallToolResult{}, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	ident, rev, err := r.inventory.GetIdentity(ctx, id, qReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(struct {
		Revision ports.Revision     `json:"revision"`
		Identity inventory.Identity `json:"identity"`
	}{rev, ident})
}

func (r *Registry) nodesQueryNode(ctx context.Context, args nodesArgs, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	if args.Action == "list_nodes" {
		items, rev, err := r.inventory.ListNodes(ctx, qReq)
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		return protocol.NewToolSuccessResult(struct {
			Revision ports.Revision   `json:"revision"`
			Nodes    []inventory.Node `json:"nodes"`
		}{rev, items})
	}
	return r.nodesGetNodeAuthorized(ctx, args.ID, qReq)
}

// nodesGetNodeAuthorized 将 MCP nodes.get_node 经单次离线预查与规范 NodeID 绑定收口进 gate.WithAuthorized[CapInspect]：
// 先查 IsHalted() 阻断熔断后存在性探测，再经 LookupNodeOffline 单次读取快照并归约规范 NodeID，
// 最后在单层门控闭包中直接返回同一离线快照或错误（零嵌套门控、零双写审计、零 TOCTOU），
// 使 guardrail.node_overrides 拒绝与 RiskSafe 两步审批均与 nodes.resolve 对齐生效。
func (r *Registry) nodesGetNodeAuthorized(ctx context.Context, rawID string, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	if r.gate.IsHalted() {
		return protocol.CallToolResult{}, gate.ErrGateHalted
	}
	if _, err := inventory.ParseNodeID(rawID); err != nil {
		return protocol.CallToolResult{}, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	n, rev, preErr := r.inventory.LookupNodeOffline(ctx, rawID)
	canonID := rawID
	if preErr == nil && n.IsValid() {
		canonID = n.ID().String()
	}
	gReq, err := toolutil.BuildNodesGetNodeGateRequest(rawID, canonID, qReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if err := gate.WithAuthorized[security.CapInspect](ctx, r.gate, gReq, func(context.Context, gate.Authorized[security.CapInspect]) error {
		return preErr
	}); err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(struct {
		Revision ports.Revision `json:"revision"`
		Node     inventory.Node `json:"node"`
	}{rev, n})
}

func (r *Registry) nodesMutate(ctx context.Context, args nodesArgs, risk algebraic.Option[security.RiskLevel], approval algebraic.Option[gate.ApprovalSubmission]) (protocol.CallToolResult, error) {
	expRev, err := toolutil.ParseOptionalRevision(args.ExpectedRevision)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	var res ucinv.MutationResult
	switch args.Action {
	case "create_host", "update_host", "delete_host":
		res, err = r.nodesMutateHost(ctx, args, expRev, risk, approval)
	case "create_identity", "update_identity", "delete_identity":
		res, err = r.nodesMutateIdentity(ctx, args, expRev, risk, approval)
	default:
		res, err = r.nodesMutateNode(ctx, args, expRev, risk, approval)
	}
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.EncodeMutationResult(res)
}

func (r *Registry) nodesMutateHost(ctx context.Context, args nodesArgs, expRev algebraic.Option[ports.Revision], risk algebraic.Option[security.RiskLevel], approval algebraic.Option[gate.ApprovalSubmission]) (ucinv.MutationResult, error) {
	zeroRes := toolutil.ZeroVal[ucinv.MutationResult]()
	if r.gate.IsHalted() {
		return zeroRes, gate.ErrGateHalted
	}
	if args.Action == "delete_host" {
		id, err := r.resolveMCPHostID(ctx, args.ID)
		if err != nil {
			return zeroRes, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
		}
		return r.inventory.DeleteHost(ctx, ucinv.DeleteHostRequest{
			ID: id, ExpectedRevision: expRev, ScopeSummary: args.ScopeSummary, Risk: risk, Approval: approval,
		})
	}
	if !toolutil.HasRawJSONField(args.Host) {
		return zeroRes, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "host"))
	}
	var (
		h    inventory.Host
		dErr error
	)
	if args.Action == "update_host" {
		h, dErr = toolutil.DecodeCanonicalizedAsset[inventory.Host](args.Host, func(rawID string) (string, bool, error) {
			return r.inventory.ResolveAssetCanonicalID(ctx, resolver.AssetKindHost, rawID)
		})
	} else {
		h, dErr = toolutil.DecodeStrictEntity[inventory.Host](args.Host)
	}
	if dErr != nil {
		return zeroRes, dErr
	}
	req := ucinv.HostMutationRequest{
		Host: h, SyncDerivedNodeIDs: args.SyncDerivedNodeIDs, ExpectedRevision: expRev,
		ScopeSummary: args.ScopeSummary, Risk: risk, Approval: approval,
	}
	if args.Action == "create_host" {
		return r.inventory.CreateHost(ctx, req)
	}
	return r.inventory.UpdateHost(ctx, req)
}

func (r *Registry) nodesMutateIdentity(ctx context.Context, args nodesArgs, expRev algebraic.Option[ports.Revision], risk algebraic.Option[security.RiskLevel], approval algebraic.Option[gate.ApprovalSubmission]) (ucinv.MutationResult, error) {
	zeroRes := toolutil.ZeroVal[ucinv.MutationResult]()
	if args.Action == "delete_identity" {
		id, err := inventory.ParseIdentityID(args.ID)
		if err != nil {
			return zeroRes, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
		}
		return r.inventory.DeleteIdentity(ctx, ucinv.DeleteIdentityRequest{
			ID: id, ExpectedRevision: expRev, DeleteUnusedSecrets: args.DeleteUnusedSecrets,
			RequireSecretsUnreferenced: args.RequireSecretsUnreferenced, ScopeSummary: args.ScopeSummary, Risk: risk, Approval: approval,
		})
	}
	ident, ok := args.Identity.Get()
	if !ok {
		return zeroRes, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "identity"))
	}
	req := ucinv.IdentityMutationRequest{
		Identity: ident, SyncDerivedNodeIDs: args.SyncDerivedNodeIDs, ExpectedRevision: expRev,
		GCUnreferencedOldSecrets: args.GCUnreferencedOldSecrets, ScopeSummary: args.ScopeSummary, Risk: risk, Approval: approval,
	}
	if args.Action == "create_identity" {
		return r.inventory.CreateIdentity(ctx, req)
	}
	return r.inventory.UpdateIdentity(ctx, req)
}

func (r *Registry) nodesMutateNode(ctx context.Context, args nodesArgs, expRev algebraic.Option[ports.Revision], risk algebraic.Option[security.RiskLevel], approval algebraic.Option[gate.ApprovalSubmission]) (ucinv.MutationResult, error) {
	zeroRes := toolutil.ZeroVal[ucinv.MutationResult]()
	if r.gate.IsHalted() {
		return zeroRes, gate.ErrGateHalted
	}
	if args.Action == "delete_node" {
		id, err := r.resolveMCPNodeID(ctx, args.ID)
		if err != nil {
			return zeroRes, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
		}
		return r.inventory.DeleteNode(ctx, ucinv.DeleteNodeRequest{
			ID: id, ExpectedRevision: expRev, DeleteUnusedSecrets: args.DeleteUnusedSecrets,
			RequireSecretsUnreferenced: args.RequireSecretsUnreferenced, ScopeSummary: args.ScopeSummary, Risk: risk, Approval: approval,
		})
	}
	if !toolutil.HasRawJSONField(args.Node) {
		return zeroRes, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "node"))
	}
	var (
		n    inventory.Node
		dErr error
	)
	if args.Action == "update_node" {
		n, dErr = toolutil.DecodeCanonicalizedAsset[inventory.Node](args.Node, func(rawID string) (string, bool, error) {
			return r.inventory.ResolveAssetCanonicalID(ctx, resolver.AssetKindNode, rawID)
		})
	} else {
		n, dErr = toolutil.DecodeStrictEntity[inventory.Node](args.Node)
	}
	if dErr != nil {
		return zeroRes, dErr
	}
	req := ucinv.NodeMutationRequest{
		Node: n, CascadeRemovedAliasRefs: args.CascadeRefs.OrElse(false), ExpectedRevision: expRev,
		GCUnreferencedOldSecrets: args.GCUnreferencedOldSecrets, ScopeSummary: args.ScopeSummary, Risk: risk, Approval: approval,
	}
	if args.Action == "create_node" {
		return r.inventory.CreateNode(ctx, req)
	}
	return r.inventory.UpdateNode(ctx, req)
}

func (r *Registry) nodesRename(ctx context.Context, args nodesArgs, risk algebraic.Option[security.RiskLevel], approval algebraic.Option[gate.ApprovalSubmission]) (protocol.CallToolResult, error) {
	if r.gate.IsHalted() {
		return protocol.CallToolResult{}, gate.ErrGateHalted
	}
	oldID, err := r.resolveMCPNodeID(ctx, args.OldID)
	if err != nil {
		return protocol.CallToolResult{}, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	newID, err := inventory.ParseNodeID(args.NewID)
	if err != nil {
		return protocol.CallToolResult{}, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	expRev, err := toolutil.ParseOptionalRevision(args.ExpectedRevision)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := r.inventory.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID:             oldID,
		NewID:             newID,
		KeepOldIDAsAlias:  args.KeepOldIDAsAlias,
		CascadeReferences: args.CascadeRefs.OrElse(true),
		ExpectedRevision:  expRev,
		ScopeSummary:      args.ScopeSummary,
		Risk:              risk,
		Approval:          approval,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.EncodeRenameNodeResult(res)
}

func (r *Registry) nodesInspect(ctx context.Context, args nodesArgs, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	switch args.Action {
	case "resolve":
		return r.nodesResolveAuthorized(ctx, args.Target, qReq)
	case "validate_dag":
		rep, err := r.inventory.ValidateDAG(ctx, qReq)
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		return protocol.NewToolSuccessResult(rep)
	default: // doctor
		rep, err := r.inventory.Doctor(ctx, ucinv.DoctorRequest{
			CheckVaultSecrets: args.CheckVaultSecrets,
			CheckPrivateKeys:  args.CheckPrivateKeys,
			Risk:              qReq.Risk,
			Approval:          qReq.Approval,
		})
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		return protocol.NewToolSuccessResult(rep)
	}
}

// nodesResolveAuthorized 将 MCP nodes.resolve 收口进 gate.WithAuthorized[CapInspect]：
//   - 先查 IsHalted() 阻断熔断后越权只读探测；
//   - 离线预解析一次（覆盖 NodeID / Node.Aliases / Host.ID / Host.Aliases / Endpoint），以规范 NodeID 绑定门控；
//   - 预解析命中歧义错误时绑定全部候选 NodeIDs（主 NodeID 置空，不泄露候选清单，任一候选被拒即 fail-closed）；
//   - 其余报错若可离线归约至托管节点规范 ID 则绑定规范 ID；非法或超长目标仍经安全占位 ID 进 Gate 审计；
//   - 闭包直接返回同一离线快照或原始错误（零 TOCTOU、零存在性预言机）。
func (r *Registry) nodesResolveAuthorized(ctx context.Context, rawTarget string, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	if r.gate.IsHalted() {
		return protocol.CallToolResult{}, gate.ErrGateHalted
	}
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" {
		return protocol.CallToolResult{}, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "target"))
	}
	preResolved, preErr := r.resolveTarget(ctx, trimmed, option.UnsetOptionLayer())
	authNodeID, authNodeIDs := r.resolveNodesAuthBinding(ctx, trimmed, preResolved, preErr)
	gReq, err := toolutil.BuildNodesResolveGateRequest(trimmed, authNodeID, authNodeIDs, qReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if err := gate.WithAuthorized[security.CapInspect](ctx, r.gate, gReq, func(context.Context, gate.Authorized[security.CapInspect]) error {
		return preErr
	}); err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.EncodeResolvedTarget(preResolved)
}

func (r *Registry) resolveNodesAuthBinding(
	ctx context.Context,
	trimmed string,
	preResolved ucinv.ResolvedTarget,
	preErr error,
) (string, []string) {
	if preErr == nil && preResolved.IsValid() {
		return preResolved.NodeID(), nil
	}
	if cands, ok := ucinv.AmbiguousTargetCandidates(preErr); ok && len(cands) > 0 {
		return "", cands
	}
	if canon, ok, err := r.inventory.ResolveAssetCanonicalID(ctx, resolver.AssetKindNode, trimmed); err == nil && ok {
		return canon, nil
	}
	if alt := toolutil.ExtractTargetAliasCandidate(trimmed); alt != "" && alt != trimmed {
		if canon, ok, err := r.inventory.ResolveAssetCanonicalID(ctx, resolver.AssetKindNode, alt); err == nil && ok {
			return canon, nil
		}
	}
	return trimmed, nil
}

func (r *Registry) resolveMCPNodeID(ctx context.Context, raw string) (inventory.NodeID, error) {
	if canon, ok, err := r.inventory.ResolveAssetCanonicalID(ctx, resolver.AssetKindNode, raw); err == nil && ok {
		return inventory.ParseNodeID(canon)
	}
	return inventory.ParseNodeID(strings.TrimSpace(raw))
}

func (r *Registry) resolveMCPHostID(ctx context.Context, raw string) (inventory.HostID, error) {
	if canon, ok, err := r.inventory.ResolveAssetCanonicalID(ctx, resolver.AssetKindHost, raw); err == nil && ok {
		return inventory.ParseHostID(canon)
	}
	return inventory.ParseHostID(strings.TrimSpace(raw))
}

func (r *Registry) nodesImport(
	ctx context.Context,
	args nodesArgs,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
) (protocol.CallToolResult, error) {
	if args.Action == "list_import_formats" {
		return protocol.NewToolSuccessResult(struct {
			Formats []string `json:"formats"`
		}{r.inventory.SupportedImportFormats()})
	}
	srcReq := toolutil.BuildImportSourceRequest(args, risk, approval)
	if args.Action == "plan_import" {
		prev, err := r.inventory.PlanImport(ctx, srcReq)
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		return toolutil.EncodeImportPreview(prev)
	}
	expRev, err := toolutil.ParseOptionalRevision(args.ExpectedRevision)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := r.inventory.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source:           srcReq,
		ExpectedRevision: expRev,
		DryRun:           args.DryRun,
		ScopeSummary:     args.ScopeSummary,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.EncodeImportResult(res)
}
