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
)

// PrepareBundleUpsertRequest 为新建内联包或更新态（内联 / --sync-id / --new-id）构造资产包 CAS 请求：
// 更新态先定位原节点规范 ID 并解析主机别名，再执行共享实体防覆盖检查并完整保留 Profiles/SyncSource/Options。
func PrepareBundleUpsertRequest(
	ctx context.Context,
	runner clikit.SessionRunner,
	invClient clikit.InventoryClient,
	d NodeUpsertDraft,
	isUpdate bool,
) (engine.UpsertManagedNodeBundleRequest, error) {
	if !isUpdate {
		return buildCreateBundleReq(ctx, invClient, d)
	}
	g, nodes, err := loadGraphOrNodes(ctx, invClient)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	origNode, found := FindNodeByIDOrAlias(nodes, d.RawTargetID)
	if !found {
		return engine.UpsertManagedNodeBundleRequest{}, domi18n.WrapSentinelDetail(engine.ErrNotFound, nil, "node "+d.RawTargetID.String())
	}
	targetID, renameFrom, aliases := resolveBundleUpdateNodeTarget(d, origNode)
	if !d.HasBundle {
		return buildNonInlineUpdateBundleReq(ctx, runner, invClient, d, origNode, targetID, renameFrom, aliases)
	}
	return buildInlineUpdateBundleReq(ctx, runner, invClient, g, nodes, d, origNode, targetID, renameFrom, aliases)
}

func loadGraphOrNodes(ctx context.Context, invClient clikit.InventoryClient) (g inventory.Graph, nodes []inventory.Node, err error) {
	if snap, sErr := invClient.GetInventorySnapshot(ctx, engine.InventoryQueryRequest{}); sErr == nil && snap.IsValid() {
		g = snap.Graph()
		return g, g.Nodes(), nil
	}
	nodes, _, err = invClient.ListNodes(ctx, engine.InventoryQueryRequest{})
	return g, nodes, err
}

func buildCreateBundleReq(ctx context.Context, invClient clikit.InventoryClient, d NodeUpsertDraft) (engine.UpsertManagedNodeBundleRequest, error) {
	host, err := buildInlineHostEntity(d, d.RawHostID, algebraic.None[inventory.Host]())
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	identOpt, err := resolveCreateBundleIdentity(ctx, invClient, d)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	node, err := buildNodeEntity(d, d.RawTargetID, d.RawHostID, d.Aliases, createNodeFields(d))
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	return assembleBundleReq(d, host, identOpt, node, algebraic.None[inventory.NodeID]()), nil
}

func resolveCreateBundleIdentity(ctx context.Context, invClient clikit.InventoryClient, d NodeUpsertDraft) (algebraic.Option[inventory.Identity], error) {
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
	ident, _, err := invClient.GetIdentity(ctx, identID, engine.InventoryQueryRequest{})
	if err != nil {
		return algebraic.None[inventory.Identity](), err
	}
	return algebraic.Some(ident), nil
}

func resolveBundleUpdateNodeTarget(d NodeUpsertDraft, origNode inventory.Node) (inventory.NodeID, algebraic.Option[inventory.NodeID], []inventory.Alias) {
	if newID, hasRename := d.NewID.Get(); hasRename {
		return newID, algebraic.Some(origNode.ID()), d.Aliases
	}
	resolvedFromAlias := !origNode.ID().Equal(d.RawTargetID)
	return origNode.ID(), algebraic.None[inventory.NodeID](), FilterCanonicalAlias(d.Aliases, origNode.ID().String(), resolvedFromAlias)
}

func buildNonInlineUpdateBundleReq(
	ctx context.Context,
	runner clikit.SessionRunner,
	invClient clikit.InventoryClient,
	d NodeUpsertDraft,
	origNode inventory.Node,
	targetID inventory.NodeID,
	renameFrom algebraic.Option[inventory.NodeID],
	aliases []inventory.Alias,
) (engine.UpsertManagedNodeBundleRequest, error) {
	canonHostID, _, err := ResolveCanonicalHostID(ctx, runner, d.RawHostID, false)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	host, _, err := invClient.GetHost(ctx, canonHostID, engine.InventoryQueryRequest{})
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	fields := updateNodeFields(d, origNode)
	identOpt, err := fetchOptionalIdentity(ctx, invClient, fields.identID)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	node, err := buildNodeEntity(d, targetID, canonHostID, aliases, fields)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	return assembleBundleReq(d, host, identOpt, node, renameFrom), nil
}

func buildInlineUpdateBundleReq(
	ctx context.Context,
	runner clikit.SessionRunner,
	invClient clikit.InventoryClient,
	g inventory.Graph,
	nodes []inventory.Node,
	d NodeUpsertDraft,
	origNode inventory.Node,
	targetID inventory.NodeID,
	renameFrom algebraic.Option[inventory.NodeID],
	aliases []inventory.Alias,
) (engine.UpsertManagedNodeBundleRequest, error) {
	origHostOpt, hostID, err := resolveInlineUpdateHost(ctx, runner, invClient, g, d, origNode)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	fields := updateNodeFields(d, origNode)
	checkIdent := algebraic.None[inventory.IdentityID]()
	if d.HasInlineIdentity {
		if fields.identID.IsNone() {
			derivedID, dErr := inventory.ParseIdentityID("id-" + targetID.String())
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
	node, err := buildNodeEntity(d, targetID, hostID, aliases, fields)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	return assembleBundleReq(d, host, identOpt, node, renameFrom), nil
}

func resolveInlineUpdateHost(
	ctx context.Context,
	runner clikit.SessionRunner,
	invClient clikit.InventoryClient,
	g inventory.Graph,
	d NodeUpsertDraft,
	origNode inventory.Node,
) (algebraic.Option[inventory.Host], inventory.HostID, error) {
	if d.ExplicitHost {
		return resolveExplicitInlineUpdateHost(ctx, runner, g, d.RawHostID)
	}
	hostID := origNode.HostRef()
	origHostOpt, err := lookupExistingHostForInlineUpdate(ctx, invClient, g, hostID)
	return origHostOpt, hostID, err
}

func resolveExplicitInlineUpdateHost(
	ctx context.Context,
	runner clikit.SessionRunner,
	g inventory.Graph,
	rawHostID inventory.HostID,
) (algebraic.Option[inventory.Host], inventory.HostID, error) {
	origHost, canonID, _, rErr := ResolveCanonicalHost(ctx, runner, rawHostID, true)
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
	invClient clikit.InventoryClient,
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
	invClient clikit.InventoryClient,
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
	invClient clikit.InventoryClient,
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

func fetchOptionalIdentity(ctx context.Context, invClient clikit.InventoryClient, identIDOpt algebraic.Option[inventory.IdentityID]) (algebraic.Option[inventory.Identity], error) {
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

func assembleBundleReq(
	d NodeUpsertDraft,
	host inventory.Host,
	ident algebraic.Option[inventory.Identity],
	node inventory.Node,
	renameFrom algebraic.Option[inventory.NodeID],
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
		ExpectedRevision:         d.ExpectedRevision,
		GCUnreferencedOldSecrets: d.GCUnreferencedOldSecrets,
	}
}
