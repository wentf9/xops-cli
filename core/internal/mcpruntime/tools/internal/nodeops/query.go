package nodeops

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

// Query 执行 MCP nodes 工具的全部只读资产查询动作（list/get host、identity、profile、node），
// 采用显式动作枚举与 fail-closed default 拒载，并对 inv/g 执行对称非空守卫。
func Query(
	ctx context.Context,
	inv *ucinv.Service,
	g gate.Authorizer,
	args Args,
	qReq ucinv.QueryRequest,
) (protocol.CallToolResult, error) {
	if err := requireInvGate(inv, g); err != nil {
		return protocol.CallToolResult{}, err
	}
	switch args.Action {
	case "list_hosts":
		return listHosts(ctx, inv, qReq)
	case "get_host":
		return getHost(ctx, inv, args.ID, qReq)
	case "list_identities":
		return listIdentities(ctx, inv, qReq)
	case "get_identity":
		return getIdentity(ctx, inv, args.ID, qReq)
	case "list_profiles":
		return listProfiles(ctx, inv, qReq)
	case "get_profile":
		return getProfile(ctx, inv, args.ID, qReq)
	case "list_nodes":
		return listNodes(ctx, inv, qReq)
	case "get_node":
		return getNodeAuthorized(ctx, inv, g, args.ID, qReq)
	default:
		return unknownNodesAction(args.Action)
	}
}

func listHosts(ctx context.Context, inv *ucinv.Service, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	items, rev, err := inv.ListHosts(ctx, qReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(struct {
		Revision ports.Revision   `json:"revision"`
		Hosts    []inventory.Host `json:"hosts"`
	}{rev, items})
}

func getHost(ctx context.Context, inv *ucinv.Service, rawID string, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	if _, err := inventory.ParseHostID(rawID); err != nil {
		return protocol.CallToolResult{}, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	h, rev, err := inv.LookupHost(ctx, rawID, qReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(struct {
		Revision ports.Revision `json:"revision"`
		Host     inventory.Host `json:"host"`
	}{rev, h})
}

func listIdentities(ctx context.Context, inv *ucinv.Service, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	snap, err := inv.GetSnapshot(ctx, qReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	g := snap.Graph()
	return protocol.NewToolSuccessResult(struct {
		Revision        ports.Revision                         `json:"revision"`
		DefaultIdentity algebraic.Option[inventory.IdentityID] `json:"default_identity,omitzero"`
		Identities      []inventory.Identity                   `json:"identities"`
	}{snap.Revision(), g.DefaultIdentity(), g.Identities()})
}

func getIdentity(ctx context.Context, inv *ucinv.Service, rawID string, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	id, err := inventory.ParseIdentityID(rawID)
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

func listProfiles(ctx context.Context, inv *ucinv.Service, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	items, rev, err := inv.ListProfiles(ctx, qReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(struct {
		Revision ports.Revision      `json:"revision"`
		Profiles []inventory.Profile `json:"profiles"`
	}{rev, items})
}

func getProfile(ctx context.Context, inv *ucinv.Service, rawID string, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	id, err := inventory.ParseProfileID(rawID)
	if err != nil {
		return protocol.CallToolResult{}, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	prof, rev, err := inv.GetProfile(ctx, id, qReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(struct {
		Revision ports.Revision    `json:"revision"`
		Profile  inventory.Profile `json:"profile"`
	}{rev, prof})
}

func listNodes(ctx context.Context, inv *ucinv.Service, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	items, rev, err := inv.ListNodes(ctx, qReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(struct {
		Revision ports.Revision   `json:"revision"`
		Nodes    []inventory.Node `json:"nodes"`
	}{rev, items})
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
	gReq, err := BuildNodesGetNodeGateRequest(rawID, canonID, qReq)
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
