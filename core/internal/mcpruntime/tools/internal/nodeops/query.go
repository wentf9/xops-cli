package nodeops

import (
	"context"
	"encoding/json/jsontext"
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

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
		return listNodes(ctx, inv, args, qReq)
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
		return protocol.CallToolResult{}, fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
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
		return protocol.CallToolResult{}, fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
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
		return protocol.CallToolResult{}, fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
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

type proxyRouteJSON struct{ route option.ProxyRoute }

func (p proxyRouteJSON) IsZero() bool {
	return p.route == nil || option.EqualProxyRoute(p.route, option.NewProxyUnset())
}

func (p proxyRouteJSON) MarshalJSONTo(enc *jsontext.Encoder) error {
	return option.MarshalProxyRouteTo(enc, p.route)
}

type nodeOriginJSON struct{ origin inventory.NodeOrigin }

func (o nodeOriginJSON) MarshalJSONTo(enc *jsontext.Encoder) error {
	return inventory.MarshalNodeOriginTo(enc, o.origin)
}

type resolvedNodeDTO struct {
	ID                   inventory.NodeID                            `json:"id"`
	HostRef              inventory.HostID                            `json:"host"`
	IdentityRef          algebraic.Option[inventory.IdentityID]      `json:"identity,omitzero"`
	Profiles             []inventory.ProfileID                       `json:"profiles,omitzero"`
	Aliases              []inventory.Alias                           `json:"aliases,omitzero"`
	Tags                 []inventory.Tag                             `json:"tags,omitzero"`
	Proxy                proxyRouteJSON                              `json:"proxy,omitzero"`
	Execution            algebraic.Option[execution.LaunchProfile]   `json:"execution,omitzero"`
	Options              option.OptionLayer                          `json:"options,omitzero"`
	Privilege            algebraic.Option[inventory.PrivilegePolicy] `json:"privilege,omitzero"`
	PrivilegePasswordRef algebraic.Option[secret.Ref]                `json:"privilege_password_ref,omitzero"`
	Origin               nodeOriginJSON                              `json:"origin"`
	SyncSource           algebraic.Option[inventory.SyncSource]      `json:"sync_source,omitzero"`
	Description          string                                      `json:"description,omitzero"`
	Endpoint             string                                      `json:"endpoint,omitzero"`
	User                 string                                      `json:"user,omitzero"`
}

func listNodes(ctx context.Context, inv *ucinv.Service, args Args, qReq ucinv.QueryRequest) (protocol.CallToolResult, error) {
	snap, err := inv.GetSnapshot(ctx, qReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	g := snap.Graph()
	filtered := filterNodes(g, g.Nodes(), args.Tag, args.Query)
	if !args.IncludeResolved {
		return protocol.NewToolSuccessResult(struct {
			Revision ports.Revision   `json:"revision"`
			Nodes    []inventory.Node `json:"nodes"`
		}{snap.Revision(), filtered})
	}
	return protocol.NewToolSuccessResult(struct {
		Revision ports.Revision    `json:"revision"`
		Nodes    []resolvedNodeDTO `json:"nodes"`
	}{snap.Revision(), projectResolvedNodes(g, filtered)})
}

func filterNodes(g inventory.Graph, nodes []inventory.Node, rawTag, rawQuery string) []inventory.Node {
	tag := strings.TrimSpace(rawTag)
	query := strings.ToLower(strings.TrimSpace(rawQuery))
	if tag == "" && query == "" {
		return nodes
	}
	out := make([]inventory.Node, 0, len(nodes))
	for _, n := range nodes {
		if tag != "" && !nodeHasTag(g, n, tag) {
			continue
		}
		if query != "" && !nodeMatchesQuery(g, n, query) {
			continue
		}
		out = append(out, n)
	}
	return out
}

func nodeHasTag(g inventory.Graph, n inventory.Node, wantTag string) bool {
	for _, t := range g.EffectiveNodeTags(n) {
		if t.String() == wantTag {
			return true
		}
	}
	return false
}

func nodeMatchesQuery(g inventory.Graph, n inventory.Node, lowerQuery string) bool {
	if strings.Contains(strings.ToLower(n.ID().String()), lowerQuery) ||
		strings.Contains(strings.ToLower(n.HostRef().String()), lowerQuery) ||
		strings.Contains(strings.ToLower(n.Description()), lowerQuery) {
		return true
	}
	if h, ok := g.LookupHost(n.HostRef().String()); ok &&
		strings.Contains(strings.ToLower(h.Endpoint().String()), lowerQuery) {
		return true
	}
	for _, a := range n.Aliases() {
		if strings.Contains(strings.ToLower(a.String()), lowerQuery) {
			return true
		}
	}
	return false
}

func projectResolvedNodes(g inventory.Graph, nodes []inventory.Node) []resolvedNodeDTO {
	idents := g.Identities()
	identByID := make(map[inventory.IdentityID]inventory.Identity, len(idents))
	for _, id := range idents {
		identByID[id.ID()] = id
	}
	out := make([]resolvedNodeDTO, 0, len(nodes))
	for _, n := range nodes {
		var endpoint, user string
		if h, ok := g.LookupHost(n.HostRef().String()); ok {
			endpoint = h.Endpoint().String()
		}
		if iid, ok := g.EffectiveNodeIdentity(n); ok {
			if ident, okI := identByID[iid]; okI {
				user = ident.User().String()
			}
		}
		out = append(out, resolvedNodeDTO{
			ID:                   n.ID(),
			HostRef:              n.HostRef(),
			IdentityRef:          n.IdentityRef(),
			Profiles:             n.Profiles(),
			Aliases:              n.Aliases(),
			Tags:                 n.Tags(),
			Proxy:                proxyRouteJSON{route: n.Proxy()},
			Execution:            n.Execution(),
			Options:              n.Options(),
			Privilege:            n.Privilege(),
			PrivilegePasswordRef: n.PrivilegePasswordRef(),
			Origin:               nodeOriginJSON{origin: n.Origin()},
			SyncSource:           n.SyncSource(),
			Description:          n.Description(),
			Endpoint:             endpoint,
			User:                 user,
		})
	}
	return out
}

func getNodeAuthorized(
	ctx context.Context,
	inv *ucinv.Service,
	g gate.Authorizer,
	rawID string,
	qReq ucinv.QueryRequest,
) (protocol.CallToolResult, error) {
	if g.IsHalted() {
		return protocol.CallToolResult{}, gateHaltedOrClientCancelErr(ctx)
	}
	if _, err := inventory.ParseNodeID(rawID); err != nil {
		return protocol.CallToolResult{}, fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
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
