package tuiform

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// PlanPasswordNodeBundleGraph computes the next inventory graph and exclusive
// old secret refs to recycle purely from g, without re-entering inventory APIs.
func PlanPasswordNodeBundleGraph(
	g inventory.Graph,
	edited NodeBundle,
	auth inventory.AuthMethod,
) (inventory.Graph, []secret.Ref, error) {
	if !g.IsValid() {
		return algebraic.Zero[inventory.Graph](), nil, inventory.ErrInvalidGraph
	}
	if auth == nil || !auth.IsValid() {
		return algebraic.Zero[inventory.Graph](), nil, inventory.ErrInvalidAuthMethod
	}
	if edited.Identity.IsNone() {
		return algebraic.Zero[inventory.Graph](), nil, i18n.E(i18n.KeyTUIErrNodeFormField, i18n.Str("field", "user"))
	}
	edited.AuthTouched = true
	edited.IdentityChanged = true
	if edited.Mode == BundleModeEdit {
		return planPasswordEditGraph(g, edited, auth)
	}
	return planPasswordCreateOrBindGraph(g, edited, auth)
}

func planPasswordCreateOrBindGraph(
	g inventory.Graph,
	edited NodeBundle,
	auth inventory.AuthMethod,
) (inventory.Graph, []secret.Ref, error) {
	merged, err := MergeNodeBundle(edited, g)
	if err != nil {
		return algebraic.Zero[inventory.Graph](), nil, err
	}
	nextIdent, err := rebuildIdentityWithAuth(merged.Identity, auth)
	if err != nil {
		return algebraic.Zero[inventory.Graph](), nil, err
	}
	hosts := upsertHostSlice(g.Hosts(), merged.Host)
	idents := append(g.Identities(), nextIdent)
	nodes := append(g.Nodes(), merged.Node)
	nextGraph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           hosts,
		Identities:      idents,
		Profiles:        g.Profiles(),
		DefaultIdentity: g.DefaultIdentity(),
		Nodes:           nodes,
		KnownStores:     g.KnownStores(),
	})
	if err != nil {
		return algebraic.Zero[inventory.Graph](), nil, err
	}
	return nextGraph, nil, nil
}

func planPasswordEditGraph(
	g inventory.Graph,
	edited NodeBundle,
	auth inventory.AuthMethod,
) (inventory.Graph, []secret.Ref, error) {
	lookupID := edited.OrigNodeID.OrElse(edited.Node.ID())
	origNode, found := findNodeByID(g.Nodes(), lookupID)
	if !found {
		return algebraic.Zero[inventory.Graph](), nil, domi18n.WrapSentinelDetail(engine.ErrNotFound, nil, "node "+lookupID.String())
	}
	merged, err := MergeEditedNodeBundle(edited, g)
	if err != nil {
		return algebraic.Zero[inventory.Graph](), nil, err
	}
	if err := checkEditedNodeCollisions(g.Nodes(), origNode.ID(), merged.Node); err != nil {
		return algebraic.Zero[inventory.Graph](), nil, err
	}
	if err := checkPasswordEditReferences(g, origNode, merged.Node); err != nil {
		return algebraic.Zero[inventory.Graph](), nil, err
	}
	nextIdent, err := rebuildIdentityWithAuth(merged.Identity, auth)
	if err != nil {
		return algebraic.Zero[inventory.Graph](), nil, err
	}
	nodes := g.Nodes()
	replaceNodeSliceByID(nodes, origNode.ID(), merged.Node)
	_, origIdentShared := detectSharedRefs(g, origNode)
	hosts, idents, oldRefs := mergeEditedEntitiesAndCollectOldRefs(g, origNode, merged.Host, nextIdent, nodes, origIdentShared)
	nextGraph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           hosts,
		Identities:      idents,
		Profiles:        g.Profiles(),
		DefaultIdentity: g.DefaultIdentity(),
		Nodes:           nodes,
		KnownStores:     g.KnownStores(),
	})
	if err != nil {
		return algebraic.Zero[inventory.Graph](), nil, err
	}
	return nextGraph, oldRefs, nil
}

func rebuildIdentityWithAuth(identOpt algebraic.Option[inventory.Identity], auth inventory.AuthMethod) (inventory.Identity, error) {
	base, ok := identOpt.Get()
	if !ok {
		return algebraic.Zero[inventory.Identity](), i18n.E(i18n.KeyTUIErrNodeFormField, i18n.Str("field", "user"))
	}
	return inventory.NewIdentity(inventory.IdentitySpec{
		ID:          base.ID(),
		User:        base.User(),
		Auth:        auth,
		Tags:        base.Tags(),
		SyncSource:  base.SyncSource(),
		Description: base.Description(),
	})
}

func checkEditedNodeCollisions(nodes []inventory.Node, origID inventory.NodeID, nextNode inventory.Node) error {
	used := make(map[string]bool, len(nodes)*2)
	for _, n := range nodes {
		if n.ID().Equal(origID) {
			continue
		}
		used[n.ID().String()] = true
		for _, a := range n.Aliases() {
			used[a.String()] = true
		}
	}
	if used[nextNode.ID().String()] {
		return domi18n.EF(engine.ErrAlreadyExists, domi18n.KeyCommonDuplicateItem,
			domi18n.Str("kind", "node"), domi18n.BoundStr("value", nextNode.ID().String()))
	}
	for _, a := range nextNode.Aliases() {
		if used[a.String()] {
			return domi18n.EF(engine.ErrAlreadyExists, domi18n.KeyCommonDuplicateItem,
				domi18n.Str("kind", "node"), domi18n.BoundStr("value", a.String()))
		}
	}
	return nil
}

func checkPasswordEditReferences(g inventory.Graph, origNode, nextNode inventory.Node) error {
	keep := make(map[string]bool, len(nextNode.Aliases())+1)
	keep[nextNode.ID().String()] = true
	for _, a := range nextNode.Aliases() {
		keep[a.String()] = true
	}
	var blocking []inventory.AssetReference
	if !origNode.ID().Equal(nextNode.ID()) && !keep[origNode.ID().String()] {
		for _, ref := range g.FindNodeReferences(origNode.ID()) {
			if ref.ViaAlias == "" {
				blocking = append(blocking, ref)
			}
		}
	}
	var removed []inventory.Alias
	for _, a := range origNode.Aliases() {
		if !keep[a.String()] {
			removed = append(removed, a)
		}
	}
	if len(removed) > 0 {
		blocking = append(blocking, g.FindAliasReferences(origNode.ID(), removed)...)
	}
	if len(blocking) == 0 {
		return nil
	}
	return domi18n.EF(
		engine.ErrStillReferenced, domi18n.KeyUCInvAssetRefDetail,
		domi18n.Str("kind", "node"), domi18n.BoundStr("id", origNode.ID().String()),
		domi18n.BoundStr("refs", formatBlockingRefs(blocking)),
	)
}

func formatBlockingRefs(refs []inventory.AssetReference) string {
	parts := make([]string, 0, len(refs))
	for _, r := range refs {
		if r.FromNode.IsValid() {
			parts = append(parts, r.FromNode.String()+":"+r.Location.String())
			continue
		}
		if r.FromProfile.IsValid() {
			parts = append(parts, "profile:"+r.FromProfile.String()+":"+r.Location.String())
			continue
		}
		parts = append(parts, r.FromExternal+":"+r.Location.String())
	}
	return strings.Join(parts, ", ")
}

func mergeEditedEntitiesAndCollectOldRefs(
	g inventory.Graph,
	origNode inventory.Node,
	nextHost inventory.Host,
	nextIdent inventory.Identity,
	nextNodes []inventory.Node,
	origIdentShared bool,
) ([]inventory.Host, []inventory.Identity, []secret.Ref) {
	hosts := upsertHostSlice(g.Hosts(), nextHost)
	idents := g.Identities()
	var oldRefs []secret.Ref
	if idx := slices.IndexFunc(idents, func(it inventory.Identity) bool { return it.ID().Equal(nextIdent.ID()) }); idx >= 0 {
		idents[idx] = nextIdent
		if !origIdentShared {
			oldRefs = appendIdentitySecretRefs(oldRefs, g, nextIdent.ID())
		}
	} else {
		idents = append(idents, nextIdent)
	}
	if !origNode.HostRef().Equal(nextHost.ID()) && !anyNodeUsesHost(nextNodes, origNode.HostRef()) {
		hosts = slices.DeleteFunc(hosts, func(h inventory.Host) bool { return h.ID().Equal(origNode.HostRef()) })
	}
	if prevIdentID, hadPrev := origNode.IdentityRef().Get(); hadPrev && !prevIdentID.Equal(nextIdent.ID()) &&
		!origIdentShared && !isIdentityInUse(prevIdentID, nextNodes, g.Profiles(), g.DefaultIdentity()) {
		oldRefs = appendIdentitySecretRefs(oldRefs, g, prevIdentID)
		idents = slices.DeleteFunc(idents, func(it inventory.Identity) bool { return it.ID().Equal(prevIdentID) })
	}
	return hosts, idents, dedupSortedSecretRefs(oldRefs)
}

func appendIdentitySecretRefs(dst []secret.Ref, g inventory.Graph, id inventory.IdentityID) []secret.Ref {
	owner := id.String()
	for _, sr := range g.AllSecretReferences() {
		if sr.OwnerID != owner {
			continue
		}
		switch sr.Location {
		case inventory.SecretLocAuthPassword,
			inventory.SecretLocPrivateKeyPassphrase,
			inventory.SecretLocChallengeTOTP,
			inventory.SecretLocChallengeSecret:
			dst = append(dst, sr.Ref)
		}
	}
	return dst
}

func dedupSortedSecretRefs(refs []secret.Ref) []secret.Ref {
	if len(refs) == 0 {
		return nil
	}
	slices.SortFunc(refs, secret.Ref.Compare)
	return slices.CompactFunc(refs, secret.Ref.Equal)
}

func upsertHostSlice(hosts []inventory.Host, host inventory.Host) []inventory.Host {
	if idx := slices.IndexFunc(hosts, func(h inventory.Host) bool { return h.ID().Equal(host.ID()) }); idx >= 0 {
		hosts[idx] = host
		return hosts
	}
	return append(hosts, host)
}

func replaceNodeSliceByID(nodes []inventory.Node, targetID inventory.NodeID, next inventory.Node) {
	for i, n := range nodes {
		if n.ID().Equal(targetID) {
			nodes[i] = next
			return
		}
	}
}

func anyNodeUsesHost(nodes []inventory.Node, hostID inventory.HostID) bool {
	return slices.ContainsFunc(nodes, func(n inventory.Node) bool { return n.HostRef().Equal(hostID) })
}

func isIdentityInUse(
	id inventory.IdentityID,
	nodes []inventory.Node,
	profiles []inventory.Profile,
	defIdent algebraic.Option[inventory.IdentityID],
) bool {
	if def, ok := defIdent.Get(); ok && def.Equal(id) {
		return true
	}
	if slices.ContainsFunc(nodes, func(n inventory.Node) bool {
		nid, ok := n.IdentityRef().Get()
		return ok && nid.Equal(id)
	}) {
		return true
	}
	return slices.ContainsFunc(profiles, func(p inventory.Profile) bool {
		pid, ok := p.IdentityRef().Get()
		return ok && pid.Equal(id)
	})
}
