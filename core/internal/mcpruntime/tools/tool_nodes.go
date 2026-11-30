package tools

import (
	"context"
	"encoding/json/jsontext"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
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
	id, err := inventory.ParseHostID(args.ID)
	if err != nil {
		return protocol.CallToolResult{}, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	h, rev, err := r.inventory.GetHost(ctx, id, qReq)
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
	id, err := inventory.ParseNodeID(args.ID)
	if err != nil {
		return protocol.CallToolResult{}, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	n, rev, err := r.inventory.GetNode(ctx, id, qReq)
	if err != nil {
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
	if args.Action == "delete_host" {
		id, err := inventory.ParseHostID(args.ID)
		if err != nil {
			return zeroRes, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
		}
		return r.inventory.DeleteHost(ctx, ucinv.DeleteHostRequest{
			ID: id, ExpectedRevision: expRev, ScopeSummary: args.ScopeSummary, Risk: risk, Approval: approval,
		})
	}
	h, ok := args.Host.Get()
	if !ok {
		return zeroRes, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "host"))
	}
	req := ucinv.HostMutationRequest{Host: h, ExpectedRevision: expRev, ScopeSummary: args.ScopeSummary, Risk: risk, Approval: approval}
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
		Identity: ident, ExpectedRevision: expRev, GCUnreferencedOldSecrets: args.GCUnreferencedOldSecrets,
		ScopeSummary: args.ScopeSummary, Risk: risk, Approval: approval,
	}
	if args.Action == "create_identity" {
		return r.inventory.CreateIdentity(ctx, req)
	}
	return r.inventory.UpdateIdentity(ctx, req)
}

func (r *Registry) nodesMutateNode(ctx context.Context, args nodesArgs, expRev algebraic.Option[ports.Revision], risk algebraic.Option[security.RiskLevel], approval algebraic.Option[gate.ApprovalSubmission]) (ucinv.MutationResult, error) {
	zeroRes := toolutil.ZeroVal[ucinv.MutationResult]()
	if args.Action == "delete_node" {
		id, err := inventory.ParseNodeID(args.ID)
		if err != nil {
			return zeroRes, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
		}
		return r.inventory.DeleteNode(ctx, ucinv.DeleteNodeRequest{
			ID: id, ExpectedRevision: expRev, DeleteUnusedSecrets: args.DeleteUnusedSecrets,
			RequireSecretsUnreferenced: args.RequireSecretsUnreferenced, ScopeSummary: args.ScopeSummary, Risk: risk, Approval: approval,
		})
	}
	n, ok := args.Node.Get()
	if !ok {
		return zeroRes, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "node"))
	}
	req := ucinv.NodeMutationRequest{
		Node: n, ExpectedRevision: expRev, GCUnreferencedOldSecrets: args.GCUnreferencedOldSecrets,
		ScopeSummary: args.ScopeSummary, Risk: risk, Approval: approval,
	}
	if args.Action == "create_node" {
		return r.inventory.CreateNode(ctx, req)
	}
	return r.inventory.UpdateNode(ctx, req)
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

// nodesResolveAuthorized 将 MCP 暴露的 nodes.resolve 收口进 gate.WithAuthorized[CapInspect] 与审计闭环（ADR-008）。
func (r *Registry) nodesResolveAuthorized(ctx context.Context, rawTarget string, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	gReq, err := toolutil.BuildNodesResolveGateRequest(rawTarget, qReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	var resolved ucinv.ResolvedTarget
	if err := gate.WithAuthorized[security.CapInspect](ctx, r.gate, gReq, func(authCtx context.Context, _ gate.Authorized[security.CapInspect]) error {
		var rErr error
		resolved, rErr = r.resolveTarget(authCtx, rawTarget, option.UnsetOptionLayer())
		return rErr
	}); err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.EncodeResolvedTarget(resolved)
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
