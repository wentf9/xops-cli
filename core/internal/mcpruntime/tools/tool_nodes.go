package tools

import (
	"context"
	"encoding/json/jsontext"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/nodeops"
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
		return nodeops.Query(ctx, r.inventory, r.gate, args, qReq)
	case "create_host", "update_host", "delete_host",
		"create_identity", "update_identity", "delete_identity",
		"create_node", "update_node", "delete_node":
		return r.nodesMutate(ctx, args, risk, approval)
	case "rename_node":
		return r.nodesRename(ctx, args, risk, approval)
	case "resolve", "validate_dag", "doctor":
		return nodeops.Inspect(ctx, r.inventory, r.gate, r.resolveTarget, args, qReq)
	case "list_import_formats", "plan_import", "apply_import":
		return nodeops.Import(ctx, r.inventory, args, risk, approval)
	default:
		return protocol.CallToolResult{}, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyMCPUnknownToolAction, domi18n.Str("tool", protocol.ToolNameNodes), domi18n.BoundStr("action", args.Action))
	}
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
