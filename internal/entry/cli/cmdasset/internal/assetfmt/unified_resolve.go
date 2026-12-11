package assetfmt

import (
	"context"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func FilterNodesByEffectiveTag(g inventory.Graph, nodes []inventory.Node, hosts []inventory.Host, filterTag string) []inventory.Node {
	if filterTag == "" {
		return nodes
	}
	if g.IsValid() {
		out := make([]inventory.Node, 0, len(nodes))
		for _, n := range nodes {
			if hasExactTag(g.EffectiveNodeTags(n), filterTag) {
				out = append(out, n)
			}
		}
		return out
	}
	hostTagHit := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if hasExactTag(h.Tags(), filterTag) {
			hostTagHit[h.ID().String()] = true
		}
	}
	out := make([]inventory.Node, 0, len(nodes))
	for _, n := range nodes {
		if hasExactTag(n.Tags(), filterTag) || hostTagHit[n.HostRef().String()] {
			out = append(out, n)
		}
	}
	return out
}

func FilterProfilesByTag(profiles []inventory.Profile, filterTag string) []inventory.Profile {
	return filterTaggedSlice(profiles, filterTag, func(p inventory.Profile) []inventory.Tag { return p.Tags() })
}

func FilterHostsByTag(hosts []inventory.Host, filterTag string) []inventory.Host {
	return filterTaggedSlice(hosts, filterTag, func(h inventory.Host) []inventory.Tag { return h.Tags() })
}

func FilterIdentitiesByTag(idents []inventory.Identity, filterTag string) []inventory.Identity {
	return filterTaggedSlice(idents, filterTag, func(id inventory.Identity) []inventory.Tag { return id.Tags() })
}

func filterTaggedSlice[T any](items []T, filterTag string, tagsOf func(T) []inventory.Tag) []T {
	if filterTag == "" {
		return items
	}
	out := make([]T, 0, len(items))
	for _, item := range items {
		if hasExactTag(tagsOf(item), filterTag) {
			out = append(out, item)
		}
	}
	return out
}

func hasExactTag(tags []inventory.Tag, want string) bool {
	return slices.ContainsFunc(tags, func(t inventory.Tag) bool { return t.String() == want })
}

func RenderFilteredAllAssetsList(rt *clikit.Runtime, snap engine.InventorySnapshot, filterTag string, wide, jsonOut bool) int {
	if filterTag == "" {
		return RenderAllAssetsList(rt, snap, wide, jsonOut)
	}
	g := snap.Graph()
	allHosts := g.Hosts()
	hosts := FilterHostsByTag(allHosts, filterTag)
	idents := FilterIdentitiesByTag(g.Identities(), filterTag)
	profiles := FilterProfilesByTag(g.Profiles(), filterTag)
	nodes := FilterNodesByEffectiveTag(g, g.Nodes(), allHosts, filterTag)
	return renderAllAssetsView(rt, snap.Revision(), g, hosts, idents, profiles, nodes, g.DefaultIdentity(), wide, jsonOut)
}

func ResolveCLIDeleteAssetID(ctx context.Context, clients clikit.EngineClients, kind string, req engine.DeleteAssetRequest) (engine.DeleteAssetRequest, error) {
	assetKind := deleteKindToAssetKind(kind)
	if !assetKind.IsValid() {
		return req, nil
	}
	canonID, err := assetresolve.ResolveAssetCanonicalID(ctx, clients, assetKind, req.ID)
	if err != nil {
		return req, err
	}
	req.ID = canonID
	return req, nil
}

func deleteKindToAssetKind(kind string) engine.AssetKind {
	switch kind {
	case "node":
		return engine.AssetKindNode
	case "host":
		return engine.AssetKindHost
	case "identity":
		return engine.AssetKindIdentity
	case "profile":
		return engine.AssetKindProfile
	default:
		return engine.AssetKindInvalid
	}
}

type ProbeTarget struct {
	Spec    string
	Display string
}

type selectionResolverClient interface {
	ResolveSelection(ctx context.Context, req engine.SelectionRequest) (engine.SelectionResult, error)
}

var _ selectionResolverClient = (*engine.InventoryFacade)(nil)

func ResolveHostsProbeTargets(ctx context.Context, clients clikit.EngineClients, f HostsProbeFlags) ([]ProbeTarget, error) {
	if !f.HasBatchSelector() {
		out := make([]ProbeTarget, len(f.Pos))
		for i, t := range f.Pos {
			out[i] = ProbeTarget{Spec: t, Display: t}
		}
		return out, nil
	}
	urc, err := clikit.RequireCap[selectionResolverClient](clients.Inventory, "UnifiedResolverClient")
	if err != nil {
		return nil, err
	}
	return resolveHostsProbeUnified(ctx, urc, f)
}

func resolveHostsProbeUnified(ctx context.Context, urc selectionResolverClient, f HostsProbeFlags) ([]ProbeTarget, error) {
	selRes, err := urc.ResolveSelection(ctx, engine.SelectionRequest{
		All:             f.AllNodes,
		Nodes:           f.Nodes,
		Tags:            f.Tags,
		ExcludeNodes:    f.ExcludeNodes,
		ExcludeTags:     f.ExcludeTags,
		CLIOptions:      f.CLIOpts,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	})
	if err != nil {
		return nil, err
	}
	items := selRes.Items()
	if len(items) == 0 {
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecSelectorInvalid)
	}
	out := make([]ProbeTarget, 0, len(items))
	for _, item := range items {
		out = append(out, probeTargetFromSelectionItem(item))
	}
	return out, nil
}

func probeTargetFromSelectionItem(item engine.SelectionItem) ProbeTarget {
	raw := strings.TrimSpace(item.Summary.RawInput)
	label := strings.TrimSpace(item.Summary.NodeLabel)
	canon := item.NodeID.String()

	spec := canon
	if item.Summary.OriginKind.IsPersistedInventory() {
		if assetresolve.HasInlineTargetOverride(raw) {
			spec = raw
		}
	} else if raw != "" {
		spec = raw
	} else if label != "" {
		spec = label
	}

	display := raw
	if display == "" {
		display = label
	}
	if display == "" {
		display = spec
	}
	return ProbeTarget{Spec: spec, Display: display}
}
