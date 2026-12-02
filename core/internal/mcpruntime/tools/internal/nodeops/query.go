package nodeops

import (
	"context"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

// Query 执行 MCP nodes 工具的全部只读资产查询动作（list/get host、identity、node）。
func Query(
	ctx context.Context,
	inv *ucinv.Service,
	g gate.Authorizer,
	args toolutil.NodesArgs,
	qReq ucinv.QueryRequest,
) (protocol.CallToolResult, error) {
	switch args.Action {
	case "list_hosts", "get_host":
		return queryHost(ctx, inv, args, qReq)
	case "list_identities", "get_identity":
		return queryIdentity(ctx, inv, args, qReq)
	default:
		return queryNode(ctx, inv, g, args, qReq)
	}
}

func queryHost(ctx context.Context, inv *ucinv.Service, args toolutil.NodesArgs, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	if args.Action == "list_hosts" {
		items, rev, err := inv.ListHosts(ctx, qReq)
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
	h, rev, err := inv.LookupHost(ctx, args.ID, qReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(struct {
		Revision ports.Revision `json:"revision"`
		Host     inventory.Host `json:"host"`
	}{rev, h})
}

func queryIdentity(ctx context.Context, inv *ucinv.Service, args toolutil.NodesArgs, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	if args.Action == "list_identities" {
		items, rev, err := inv.ListIdentities(ctx, qReq)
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
	ident, rev, err := inv.GetIdentity(ctx, id, qReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(struct {
		Revision ports.Revision     `json:"revision"`
		Identity inventory.Identity `json:"identity"`
	}{rev, ident})
}

func queryNode(
	ctx context.Context,
	inv *ucinv.Service,
	g gate.Authorizer,
	args toolutil.NodesArgs,
	qReq ucinv.QueryRequest,
) (protocol.CallToolResult, error) {
	if args.Action == "list_nodes" {
		items, rev, err := inv.ListNodes(ctx, qReq)
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		return protocol.NewToolSuccessResult(struct {
			Revision ports.Revision   `json:"revision"`
			Nodes    []inventory.Node `json:"nodes"`
		}{rev, items})
	}
	return getNodeAuthorized(ctx, inv, g, args.ID, qReq)
}

// getNodeAuthorized 将 MCP nodes.get_node 经单次离线预查与规范 NodeID 绑定收口进 gate.WithAuthorized[CapInspect]：
// 先查 IsHalted() 阻断熔断后存在性探测，再经 LookupNodeOffline 单次读取快照并归约规范 NodeID，
// 最后在单层门控闭包中直接返回同一离线快照或错误（零嵌套门控、零双写审计、零 TOCTOU），
// 使 guardrail.node_overrides 拒绝与 RiskSafe 两步审批均与 nodes.resolve 对齐生效。
func getNodeAuthorized(
	ctx context.Context,
	inv *ucinv.Service,
	g gate.Authorizer,
	rawID string,
	qReq ucinv.QueryRequest,
) (protocol.CallToolResult, error) {
	if g.IsHalted() {
		return protocol.CallToolResult{}, gate.ErrGateHalted
	}
	if _, err := inventory.ParseNodeID(rawID); err != nil {
		return protocol.CallToolResult{}, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	n, rev, preErr := inv.LookupNodeOffline(ctx, rawID)
	canonID := rawID
	if preErr == nil && n.IsValid() {
		canonID = n.ID().String()
	}
	gReq, err := toolutil.BuildNodesGetNodeGateRequest(rawID, canonID, qReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if err := gate.WithAuthorized[security.CapInspect](ctx, g, gReq, func(context.Context, gate.Authorized[security.CapInspect]) error {
		return preErr
	}); err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(struct {
		Revision ports.Revision `json:"revision"`
		Node     inventory.Node `json:"node"`
	}{rev, n})
}
