package assetresolve

import (
	"context"
	"errors"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func PrepareBundleUpsertRequest(
	ctx context.Context,
	clients clikit.EngineClients,
	invClient InventoryReadClient,
	d NodeUpsertDraft,
	isUpdate bool,
) (engine.UpsertManagedNodeBundleRequest, error) {
	if !isUpdate {
		return buildCreateBundleReq(ctx, clients, invClient, d)
	}
	if invClient == nil {
		var err error
		if invClient, err = clikit.RequireCap[InventoryReadClient](clients.Inventory, "InventoryReadClient"); err != nil {
			return engine.UpsertManagedNodeBundleRequest{}, err
		}
	}
	g, nodes, err := loadGraphOrNodes(ctx, invClient)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	origNode, found := FindNodeByIDOrAlias(nodes, d.RawTargetID)
	if !found {
		return engine.UpsertManagedNodeBundleRequest{}, domi18n.WrapSentinelDetail(engine.ErrNotFound, nil, "node "+d.RawTargetID.String())
	}
	targetID, renameFrom, resolvedFromAlias := resolveBundleUpdateNodeTarget(d, origNode)
	if !d.HasBundle {
		return buildNonInlineUpdateBundleReq(ctx, clients, invClient, d, origNode, targetID, renameFrom, resolvedFromAlias)
	}
	return buildInlineUpdateBundleReq(ctx, clients, invClient, g, nodes, d, origNode, targetID, renameFrom, resolvedFromAlias)
}

func loadGraphOrNodes(ctx context.Context, invClient InventoryReadClient) (g inventory.Graph, nodes []inventory.Node, err error) {
	if snap, sErr := invClient.GetInventorySnapshot(ctx, engine.InventoryQueryRequest{}); sErr == nil && snap.IsValid() {
		g = snap.Graph()
		return g, g.Nodes(), nil
	}
	nodes, _, err = invClient.ListNodes(ctx, engine.InventoryQueryRequest{})
	return g, nodes, err
}

func buildCreateBundleReq(ctx context.Context, clients clikit.EngineClients, invClient InventoryReadClient, d NodeUpsertDraft) (engine.UpsertManagedNodeBundleRequest, error) {
	host, err := buildInlineHostEntity(d, d.RawHostID, algebraic.None[inventory.Host]())
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	identOpt, err := resolveCreateBundleIdentity(ctx, clients, invClient, d)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	node, err := buildNodeEntity(d.RawTargetID, d.RawHostID, createNodeFields(d))
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	return assembleBundleReq(d, host, identOpt, node, algebraic.None[inventory.NodeID](), false), nil
}

func resolveCreateBundleIdentity(ctx context.Context, clients clikit.EngineClients, invClient InventoryReadClient, d NodeUpsertDraft) (algebraic.Option[inventory.Identity], error) {
	identID, hasIdent := d.IdentID.Get()
	if !hasIdent {
		return algebraic.None[inventory.Identity](), nil
	}
	if d.HasInlineIdentity {
		ident, err := buildInlineIdentityEntity(d, identID, algebraic.None[inventory.Identity]())
		if err != nil {
			return algebraic.None[inventory.Identity](), err
		}
		return algebraic.Some(ident), nil
	}
	if invClient == nil {
		var err error
		if invClient, err = clikit.RequireCap[InventoryReadClient](clients.Inventory, "InventoryReadClient"); err != nil {
			return algebraic.None[inventory.Identity](), err
		}
	}
	ident, _, err := invClient.GetIdentity(ctx, identID, engine.InventoryQueryRequest{})
	if err != nil {
		return algebraic.None[inventory.Identity](), err
	}
	return algebraic.Some(ident), nil
}

func resolveBundleUpdateNodeTarget(d NodeUpsertDraft, origNode inventory.Node) (inventory.NodeID, algebraic.Option[inventory.NodeID], bool) {
	if newID, hasRename := d.NewID.Get(); hasRename {
		return newID, algebraic.Some(origNode.ID()), false
	}
	resolvedFromAlias := !origNode.ID().Equal(d.RawTargetID)
	return origNode.ID(), algebraic.None[inventory.NodeID](), resolvedFromAlias
}

func buildNonInlineUpdateBundleReq(
	ctx context.Context,
	clients clikit.EngineClients,
	invClient InventoryReadClient,
	d NodeUpsertDraft,
	origNode inventory.Node,
	targetID inventory.NodeID,
	renameFrom algebraic.Option[inventory.NodeID],
	resolvedFromAlias bool,
) (engine.UpsertManagedNodeBundleRequest, error) {
	canonHostID, err := resolveNodeUpdateHostID(ctx, clients, d, origNode)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	host, _, err := invClient.GetHost(ctx, canonHostID, engine.InventoryQueryRequest{})
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	fields, err := updateNodeFields(d, origNode, targetID.String(), resolvedFromAlias)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	identOpt, err := fetchOptionalIdentity(ctx, invClient, fields.identID)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	node, err := buildNodeEntity(targetID, canonHostID, fields)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	return assembleBundleReq(d, host, identOpt, node, renameFrom, false), nil
}

func buildInlineUpdateBundleReq(
	ctx context.Context,
	clients clikit.EngineClients,
	invClient InventoryReadClient,
	g inventory.Graph,
	nodes []inventory.Node,
	d NodeUpsertDraft,
	origNode inventory.Node,
	targetID inventory.NodeID,
	renameFrom algebraic.Option[inventory.NodeID],
	resolvedFromAlias bool,
) (engine.UpsertManagedNodeBundleRequest, error) {
	origHostOpt, hostID, err := resolveInlineUpdateHost(ctx, clients, invClient, g, d, origNode)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	fields, err := updateNodeFields(d, origNode, targetID.String(), resolvedFromAlias)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	checkIdent := algebraic.None[inventory.IdentityID]()
	if d.HasInlineIdentity {
		if fields.identID.IsNone() {
			derivedID, dErr := inventory.ParseIdentityID(inventory.FormatBoundedDerivedID("id-", targetID.String()))
			if dErr != nil {
				return engine.UpsertManagedNodeBundleRequest{}, domi18n.WrapSentinel(clikit.ErrUsage, dErr)
			}
			fields.identID = algebraic.Some(derivedID)
		}
		checkIdent = fields.identID
	}
	if err := checkSharedRef(g, nodes, origNode.ID(), hostID, checkIdent); err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	host, err := buildInlineHostEntity(d, hostID, origHostOpt)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	identOpt, err := resolveInlineUpdateIdentity(ctx, invClient, g, d, fields.identID)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	node, err := buildNodeEntity(targetID, hostID, fields)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	return assembleBundleReq(d, host, identOpt, node, renameFrom, true), nil
}

func resolveInlineUpdateHost(
	ctx context.Context,
	clients clikit.EngineClients,
	invClient InventoryReadClient,
	g inventory.Graph,
	d NodeUpsertDraft,
	origNode inventory.Node,
) (algebraic.Option[inventory.Host], inventory.HostID, error) {
	if d.ExplicitHost {
		return resolveExplicitInlineUpdateHost(ctx, clients, g, d.RawHostID)
	}
	hostID := origNode.HostRef()
	origHostOpt, err := lookupExistingHostForInlineUpdate(ctx, invClient, g, hostID)
	return origHostOpt, hostID, err
}

func resolveExplicitInlineUpdateHost(
	ctx context.Context,
	clients clikit.EngineClients,
	g inventory.Graph,
	rawHostID inventory.HostID,
) (algebraic.Option[inventory.Host], inventory.HostID, error) {
	origHost, canonID, _, rErr := ResolveCanonicalHost(ctx, clients, rawHostID, true)
	if rErr != nil {
		return algebraic.None[inventory.Host](), canonID, rErr
	}
	if origHost.IsValid() {
		return algebraic.Some(origHost), canonID, nil
	}
	if found, ok := lookupHostInGraph(g, canonID); ok {
		return algebraic.Some(found), canonID, nil
	}
	return algebraic.None[inventory.Host](), canonID, nil
}

func lookupExistingHostForInlineUpdate(
	ctx context.Context,
	invClient InventoryReadClient,
	g inventory.Graph,
	hostID inventory.HostID,
) (algebraic.Option[inventory.Host], error) {
	if found, ok := lookupHostInGraph(g, hostID); ok {
		return algebraic.Some(found), nil
	}
	if invClient == nil {
		return algebraic.None[inventory.Host](), nil
	}
	h, _, gErr := invClient.GetHost(ctx, hostID, engine.InventoryQueryRequest{})
	if gErr != nil {
		if errors.Is(gErr, engine.ErrNotFound) {
			return algebraic.None[inventory.Host](), nil
		}
		return algebraic.None[inventory.Host](), gErr
	}
	if !h.IsValid() {
		return algebraic.None[inventory.Host](), nil
	}
	return algebraic.Some(h), nil
}

func lookupHostInGraph(g inventory.Graph, hostID inventory.HostID) (zero inventory.Host, ok bool) {
	if !g.IsValid() {
		return zero, false
	}
	return g.LookupHost(hostID.String())
}

func checkSharedRef(g inventory.Graph, nodes []inventory.Node, selfID inventory.NodeID, hostID inventory.HostID, identID algebraic.Option[inventory.IdentityID]) error {
	if g.IsValid() {
		return CheckInlineSharedRefConflictInGraph(g, selfID, hostID, identID)
	}
	return CheckInlineSharedRefConflict(nodes, selfID, hostID, identID)
}

func resolveInlineUpdateIdentity(
	ctx context.Context,
	invClient InventoryReadClient,
	g inventory.Graph,
	d NodeUpsertDraft,
	identIDOpt algebraic.Option[inventory.IdentityID],
) (algebraic.Option[inventory.Identity], error) {
	if d.HasInlineIdentity {
		identID, _ := identIDOpt.Get()
		origIdentOpt, err := lookupExistingIdentityForInlineUpdate(ctx, invClient, g, identID)
		if err != nil {
			return algebraic.None[inventory.Identity](), err
		}
		ident, err := buildInlineIdentityEntity(d, identID, origIdentOpt)
		if err != nil {
			return algebraic.None[inventory.Identity](), err
		}
		return algebraic.Some(ident), nil
	}
	return fetchOptionalIdentity(ctx, invClient, identIDOpt)
}

func lookupExistingIdentityForInlineUpdate(
	ctx context.Context,
	invClient InventoryReadClient,
	g inventory.Graph,
	identID inventory.IdentityID,
) (algebraic.Option[inventory.Identity], error) {
	if g.IsValid() {
		idents := g.Identities()
		if idx := slices.IndexFunc(idents, func(item inventory.Identity) bool { return item.ID().Equal(identID) }); idx >= 0 {
			return algebraic.Some(idents[idx]), nil
		}
	}
	if invClient == nil {
		return algebraic.None[inventory.Identity](), nil
	}
	ident, _, gErr := invClient.GetIdentity(ctx, identID, engine.InventoryQueryRequest{})
	if gErr != nil {
		if errors.Is(gErr, engine.ErrNotFound) {
			return algebraic.None[inventory.Identity](), nil
		}
		return algebraic.None[inventory.Identity](), gErr
	}
	if !ident.IsValid() {
		return algebraic.None[inventory.Identity](), nil
	}
	return algebraic.Some(ident), nil
}

func fetchOptionalIdentity(ctx context.Context, invClient InventoryReadClient, identIDOpt algebraic.Option[inventory.IdentityID]) (algebraic.Option[inventory.Identity], error) {
	identID, hasIdent := identIDOpt.Get()
	if !hasIdent {
		return algebraic.None[inventory.Identity](), nil
	}
	ident, _, err := invClient.GetIdentity(ctx, identID, engine.InventoryQueryRequest{})
	if err != nil {
		return algebraic.None[inventory.Identity](), err
	}
	return algebraic.Some(ident), nil
}

func BuildUpdateNodeBundleFromGraph(
	g inventory.Graph,
	d NodeUpsertDraft,
	canonNodeID inventory.NodeID,
	resolvedFromAlias bool,
) (prevNode inventory.Node, host inventory.Host, ident inventory.Identity, nextNode inventory.Node, err error) {
	origNode, found := FindNodeByIDOrAlias(g.Nodes(), canonNodeID)
	if !found {
		return prevNode, host, ident, nextNode, domi18n.WrapSentinelDetail(engine.ErrNotFound, nil, "node "+canonNodeID.String())
	}
	hostID := origNode.HostRef()
	if d.ExplicitHost {
		if h, ok := g.LookupHost(d.RawHostID.String()); ok {
			hostID = h.ID()
		} else {
			hostID = d.RawHostID
		}
	}
	var origHostOpt algebraic.Option[inventory.Host]
	if h, ok := g.LookupHost(hostID.String()); ok {
		origHostOpt = algebraic.Some(h)
	}
	fields, err := updateNodeFields(d, origNode, origNode.ID().String(), resolvedFromAlias)
	if err != nil {
		return prevNode, host, ident, nextNode, err
	}
	if !d.HasInlineIdentity {
		return prevNode, host, ident, nextNode, i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsBundleIncomplete)
	}
	if fields.identID.IsNone() {
		derivedID, dErr := inventory.ParseIdentityID(inventory.FormatBoundedDerivedID("id-", origNode.ID().String()))
		if dErr != nil {
			return prevNode, host, ident, nextNode, domi18n.WrapSentinel(clikit.ErrUsage, dErr)
		}
		fields.identID = algebraic.Some(derivedID)
	}
	if err := CheckInlineSharedRefConflictInGraph(g, origNode.ID(), hostID, fields.identID); err != nil {
		return prevNode, host, ident, nextNode, err
	}
	host, err = buildInlineHostEntity(d, hostID, origHostOpt)
	if err != nil {
		return prevNode, host, ident, nextNode, err
	}
	identID, _ := fields.identID.Get()
	var origIdentOpt algebraic.Option[inventory.Identity]
	idents := g.Identities()
	if idx := slices.IndexFunc(idents, func(item inventory.Identity) bool { return item.ID().Equal(identID) }); idx >= 0 {
		origIdentOpt = algebraic.Some(idents[idx])
	}
	ident, err = buildInlineIdentityEntity(d, identID, origIdentOpt)
	if err != nil {
		return prevNode, host, ident, nextNode, err
	}
	nextNode, err = buildNodeEntity(origNode.ID(), hostID, fields)
	return origNode, host, ident, nextNode, err
}

func assembleBundleReq(
	d NodeUpsertDraft,
	host inventory.Host,
	ident algebraic.Option[inventory.Identity],
	node inventory.Node,
	renameFrom algebraic.Option[inventory.NodeID],
	pruneOrphans bool,
) engine.UpsertManagedNodeBundleRequest {
	return engine.UpsertManagedNodeBundleRequest{
		Host:                     host,
		Identity:                 ident,
		Node:                     node,
		RenameFrom:               renameFrom,
		SyncDerivedID:            d.SyncDerivedID,
		KeepOldIDAsAlias:         d.KeepOldIDAsAlias,
		CascadeReferences:        d.CascadeReferences,
		StrictPolicyDrift:        d.StrictPolicyDrift,
		PruneOrphanedEntities:    pruneOrphans,
		SharedRefPolicy:          engine.SharedRefPolicyReject,
		ExpectedRevision:         d.ExpectedRevision,
		GCUnreferencedOldSecrets: d.GCUnreferencedOldSecrets,
	}
}
