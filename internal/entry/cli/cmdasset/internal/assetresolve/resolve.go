package assetresolve

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func ResolveCanonicalHost(ctx context.Context, clients clikit.EngineClients, raw inventory.HostID, allowNotFound bool) (zero inventory.Host, canonID inventory.HostID, matched bool, err error) {
	if resolver, ok := clikit.OptionalCap[assetRefResolver](clients.Inventory); ok {
		h, cid, hit, rErr := resolveHostViaUnified(ctx, resolver, raw, allowNotFound)
		if rErr != nil || hit {
			return h, cid, hit, rErr
		}
	}
	if legacy, ok := clikit.OptionalCap[legacyAssetLookupClient](clients.Inventory); ok {
		return resolveHostViaLegacyMgr(ctx, legacy, raw, allowNotFound)
	}
	return zero, raw, false, nil
}

func ResolveCanonicalHostID(ctx context.Context, clients clikit.EngineClients, raw inventory.HostID, allowNotFound bool) (inventory.HostID, bool, error) {
	_, canonID, matched, err := ResolveCanonicalHost(ctx, clients, raw, allowNotFound)
	return canonID, matched, err
}

func resolveHostViaUnified(ctx context.Context, urc assetRefResolver, raw inventory.HostID, allowNotFound bool) (zero inventory.Host, canonID inventory.HostID, matched bool, err error) {
	resolved, _, rErr := urc.ResolveAssetRef(ctx, engine.AssetKindHost, raw.String(), engine.InventoryQueryRequest{})
	if rErr != nil {
		return fallbackHostNotFound(raw, allowNotFound, rErr)
	}
	if h, valid := resolved.Host().Get(); valid && h.IsValid() {
		return h, h.ID(), true, nil
	}
	return zero, raw, false, nil
}

func resolveHostViaLegacyMgr(
	ctx context.Context,
	inv legacyAssetLookupClient,
	raw inventory.HostID,
	allowNotFound bool,
) (zero inventory.Host, canonID inventory.HostID, matched bool, err error) {
	h, _, lErr := inv.LookupHost(ctx, raw.String(), engine.InventoryQueryRequest{})
	if lErr != nil {
		return fallbackHostNotFound(raw, allowNotFound, lErr)
	}
	if h.IsValid() {
		return h, h.ID(), true, nil
	}
	return zero, raw, false, nil
}

func fallbackHostNotFound(raw inventory.HostID, allowNotFound bool, err error) (zero inventory.Host, canonID inventory.HostID, matched bool, retErr error) {
	if allowNotFound && errors.Is(err, engine.ErrNotFound) {
		return zero, raw, false, nil
	}
	return zero, raw, false, err
}

func ResolveCanonicalNode(ctx context.Context, clients clikit.EngineClients, raw inventory.NodeID) (zero inventory.Node, canonID inventory.NodeID, matched bool, err error) {
	if resolver, ok := clikit.OptionalCap[assetRefResolver](clients.Inventory); ok {
		n, cid, hit, rErr := resolveCanonicalNodeUnified(ctx, resolver, raw)
		if rErr != nil || hit {
			return n, cid, hit, rErr
		}
	}
	if legacy, ok := clikit.OptionalCap[legacyAssetLookupClient](clients.Inventory); ok {
		return resolveCanonicalNodeManaged(ctx, legacy, raw)
	}
	return zero, raw, false, nil
}

func resolveCanonicalNodeUnified(ctx context.Context, urc assetRefResolver, raw inventory.NodeID) (zero inventory.Node, canonID inventory.NodeID, matched bool, err error) {
	resolved, _, rErr := urc.ResolveAssetRef(ctx, engine.AssetKindNode, raw.String(), engine.InventoryQueryRequest{})
	if rErr != nil {
		return zero, raw, false, rErr
	}
	if n, valid := resolved.Node().Get(); valid && n.IsValid() {
		return n, n.ID(), true, nil
	}
	return zero, raw, false, nil
}

func resolveCanonicalNodeManaged(ctx context.Context, inv legacyAssetLookupClient, raw inventory.NodeID) (zero inventory.Node, canonID inventory.NodeID, matched bool, err error) {
	n, _, lErr := inv.LookupNode(ctx, raw.String(), engine.InventoryQueryRequest{})
	if lErr != nil {
		return zero, raw, false, lErr
	}
	if n.IsValid() {
		return n, n.ID(), true, nil
	}
	return zero, raw, false, nil
}

func LookupNodeWithRevision(
	ctx context.Context,
	clients clikit.EngineClients,
	client nodeGetter,
	rawID string,
	id inventory.NodeID,
) (item inventory.Node, rev engine.Revision, err error) {
	if resolver, ok := clikit.OptionalCap[assetRefResolver](clients.Inventory); ok {
		res, r, uErr := resolver.ResolveAssetRef(ctx, engine.AssetKindNode, rawID, engine.InventoryQueryRequest{})
		if uErr != nil {
			return item, r, uErr
		}
		if n, valid := res.Node().Get(); valid && n.IsValid() {
			return n, r, nil
		}
	}
	if legacy, ok := clikit.OptionalCap[legacyAssetLookupClient](clients.Inventory); ok {
		if n, r, lErr := legacy.LookupNode(ctx, rawID, engine.InventoryQueryRequest{}); lErr != nil || n.IsValid() {
			return n, r, lErr
		}
	}
	return client.GetNode(ctx, id, engine.InventoryQueryRequest{})
}

func LookupHostWithRevision(
	ctx context.Context,
	clients clikit.EngineClients,
	client hostGetter,
	rawID string,
	id inventory.HostID,
) (item inventory.Host, rev engine.Revision, err error) {
	if resolver, ok := clikit.OptionalCap[assetRefResolver](clients.Inventory); ok {
		res, r, uErr := resolver.ResolveAssetRef(ctx, engine.AssetKindHost, rawID, engine.InventoryQueryRequest{})
		if uErr != nil {
			return item, r, uErr
		}
		if h, valid := res.Host().Get(); valid && h.IsValid() {
			return h, r, nil
		}
	}
	if legacy, ok := clikit.OptionalCap[legacyAssetLookupClient](clients.Inventory); ok {
		if h, r, lErr := legacy.LookupHost(ctx, rawID, engine.InventoryQueryRequest{}); lErr != nil || h.IsValid() {
			return h, r, lErr
		}
	}
	return client.GetHost(ctx, id, engine.InventoryQueryRequest{})
}

func ResolveAssetCanonicalID(ctx context.Context, clients clikit.EngineClients, kind engine.AssetKind, rawID string) (string, error) {
	if resolver, ok := clikit.OptionalCap[assetRefResolver](clients.Inventory); ok {
		resolved, _, err := resolver.ResolveAssetRef(ctx, kind, rawID, engine.InventoryQueryRequest{})
		if err != nil {
			return rawID, err
		}
		if resolved.IsValid() && resolved.CanonicalID() != "" {
			return resolved.CanonicalID(), nil
		}
	}
	legacy, ok := clikit.OptionalCap[legacyAssetLookupClient](clients.Inventory)
	if !ok {
		return rawID, nil
	}
	return resolveAssetCanonicalIDLegacy(ctx, legacy, kind, rawID)
}

func resolveAssetCanonicalIDLegacy(ctx context.Context, inv legacyAssetLookupClient, kind engine.AssetKind, rawID string) (string, error) {
	switch kind {
	case engine.AssetKindNode:
		n, _, err := inv.LookupNode(ctx, rawID, engine.InventoryQueryRequest{})
		if err != nil || !n.IsValid() {
			return rawID, err
		}
		return n.ID().String(), nil
	case engine.AssetKindHost:
		h, _, err := inv.LookupHost(ctx, rawID, engine.InventoryQueryRequest{})
		if err != nil || !h.IsValid() {
			return rawID, err
		}
		return h.ID().String(), nil
	case engine.AssetKindIdentity, engine.AssetKindProfile:
		return rawID, nil
	default:
		return rawID, engine.ErrInvalidRequest
	}
}

func FilterCanonicalAlias(aliases []inventory.Alias, canonicalID string, resolvedFromAlias bool) []inventory.Alias {
	if !resolvedFromAlias || len(aliases) == 0 {
		return aliases
	}
	out := make([]inventory.Alias, 0, len(aliases))
	for _, a := range aliases {
		if a.String() != canonicalID {
			out = append(out, a)
		}
	}
	return out
}

func NodeHasAlias(n inventory.Node, raw string) bool {
	return slices.ContainsFunc(n.Aliases(), func(a inventory.Alias) bool { return a.String() == raw })
}

func FindNodeByIDOrAlias(nodes []inventory.Node, target inventory.NodeID) (inventory.Node, bool) {
	for _, n := range nodes {
		if n.ID().Equal(target) {
			return n, true
		}
	}
	raw := target.String()
	for _, n := range nodes {
		if NodeHasAlias(n, raw) {
			return n, true
		}
	}
	var zero inventory.Node
	return zero, false
}

func CheckInlineSharedRefConflict(
	nodes []inventory.Node,
	selfID inventory.NodeID,
	hostID inventory.HostID,
	identID algebraic.Option[inventory.IdentityID],
) error {
	wantIdent, hasIdent := identID.Get()
	for _, n := range nodes {
		if n.ID().Equal(selfID) {
			continue
		}
		if n.HostRef().Equal(hostID) {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsUpdateSharedRefConflict, i18n.Str("kind", "host"), i18n.BoundStr("id", hostID.String()))
		}
		if hasIdent {
			if nIdent, ok := n.IdentityRef().Get(); ok && nIdent.Equal(wantIdent) {
				return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsUpdateSharedRefConflict, i18n.Str("kind", "identity"), i18n.BoundStr("id", wantIdent.String()))
			}
		}
	}
	return nil
}

func CheckInlineSharedRefConflictInGraph(
	g inventory.Graph,
	selfID inventory.NodeID,
	hostID inventory.HostID,
	identID algebraic.Option[inventory.IdentityID],
) error {
	if !g.IsValid() {
		return nil
	}
	if slices.ContainsFunc(g.FindHostReferences(hostID), func(ref inventory.AssetReference) bool {
		return ref.Location != inventory.AssetRefNodeHost || !ref.FromNode.Equal(selfID)
	}) {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsUpdateSharedRefConflict, i18n.Str("kind", "host"), i18n.BoundStr("id", hostID.String()))
	}
	wantIdent, hasIdent := identID.Get()
	if !hasIdent {
		return nil
	}
	if slices.ContainsFunc(g.FindIdentityReferences(wantIdent), func(ref inventory.AssetReference) bool {
		return ref.Location != inventory.AssetRefNodeIdentity || !ref.FromNode.Equal(selfID)
	}) {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsUpdateSharedRefConflict, i18n.Str("kind", "identity"), i18n.BoundStr("id", wantIdent.String()))
	}
	return nil
}

func HasInlineTargetOverride(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if rest, ok := strings.CutPrefix(s, "managed:"); ok {
		s = rest
	}
	if strings.Contains(s, "@") {
		return true
	}
	if strings.HasPrefix(s, "[") {
		_, after, ok := strings.Cut(s, "]")
		return ok && strings.HasPrefix(after, ":") && len(after) > 1
	}
	return strings.Count(s, ":") == 1
}
