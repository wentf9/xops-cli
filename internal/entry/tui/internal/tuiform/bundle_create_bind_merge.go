package tuiform

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
)

type BundleMode uint8

const (
	BundleModeCreate BundleMode = iota
	BundleModeBindExistingHost
	BundleModeEdit
)

type NodeBundle struct {
	Host            inventory.Host
	Identity        algebraic.Option[inventory.Identity]
	Node            inventory.Node
	OrigNodeID      algebraic.Option[inventory.NodeID]
	Mode            BundleMode
	AuthTouched     bool
	PrivTouched     bool
	HostChanged     bool
	IdentityChanged bool
	ProfilesTouched bool
	EnrollPassword  bool
}

func MergeCreatedNodeBundle(created NodeBundle, g inventory.Graph) (NodeBundle, error) {
	if created.Mode != BundleModeCreate || !g.IsValid() {
		return created, nil
	}
	if err := checkNewNodeCollision(g.Nodes(), created.Node); err != nil {
		return NodeBundle{}, err
	}
	mergedHost, err := ensureUniqueNewHost(created.Host, created.Node.ID().String(), g.Hosts())
	if err != nil {
		return NodeBundle{}, err
	}
	mergedIdentOpt, err := ensureOptionalUniqueNewIdentity(created.Identity, created.Node.ID().String(), g.Identities())
	if err != nil {
		return NodeBundle{}, err
	}
	mergedIdentRef := optionalIdentityID(mergedIdentOpt)
	mergedNode := created.Node
	if !mergedHost.ID().Equal(created.Host.ID()) || !sameOptionalIdentityID(mergedIdentRef, created.Node.IdentityRef()) {
		mergedNode, err = rebuildNodeRefs(created.Node, mergedHost.ID(), mergedIdentRef)
		if err != nil {
			return NodeBundle{}, err
		}
	}
	created.Host = mergedHost
	created.Identity = mergedIdentOpt
	created.Node = mergedNode
	return created, nil
}

func MergeBoundHostBundle(bound NodeBundle, g inventory.Graph) (NodeBundle, error) {
	if bound.Mode != BundleModeBindExistingHost || !g.IsValid() {
		return bound, nil
	}
	if err := checkNewNodeCollision(g.Nodes(), bound.Node); err != nil {
		return NodeBundle{}, err
	}
	if hostHasReferencingNode(g.Nodes(), bound.Host.ID()) {
		return NodeBundle{}, domi18n.EF(engine.ErrAlreadyExists, domi18n.KeyCommonDuplicateItem,
			domi18n.Str("kind", "host"), domi18n.BoundStr("value", bound.Host.ID().String()))
	}
	mergedHost, err := mergeBoundHost(bound.Host, g.Hosts())
	if err != nil {
		return NodeBundle{}, err
	}
	mergedIdentOpt, mergedNode, err := mergeBoundIdentity(bound.Identity, bound.Node, g.Identities())
	if err != nil {
		return NodeBundle{}, err
	}
	bound.Host = mergedHost
	bound.Identity = mergedIdentOpt
	bound.Node = mergedNode
	return bound, nil
}

func hostHasReferencingNode(nodes []inventory.Node, hostID inventory.HostID) bool {
	return slices.ContainsFunc(nodes, func(n inventory.Node) bool { return n.HostRef().Equal(hostID) })
}

func checkNewNodeCollision(nodes []inventory.Node, target inventory.Node) error {
	used := make(map[string]bool, len(nodes)*2)
	for _, n := range nodes {
		used[n.ID().String()] = true
		for _, a := range n.Aliases() {
			used[a.String()] = true
		}
	}
	names := make([]string, 0, 1+len(target.Aliases()))
	names = append(names, target.ID().String())
	for _, a := range target.Aliases() {
		names = append(names, a.String())
	}
	for _, name := range names {
		if used[name] {
			return domi18n.EF(engine.ErrAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "node"), domi18n.BoundStr("value", name))
		}
	}
	return nil
}

func ensureUniqueNewHost(createdHost inventory.Host, nodeID string, allHosts []inventory.Host) (inventory.Host, error) {
	if !hostNameTaken(allHosts, createdHost.ID()) {
		return createdHost, nil
	}
	var zeroHost inventory.Host
	forkedID, err := allocateForkedHostID(nodeID, allHosts)
	if err != nil {
		return zeroHost, err
	}
	return inventory.NewHost(inventory.HostSpec{
		ID:          forkedID,
		Endpoint:    createdHost.Endpoint(),
		Aliases:     createdHost.Aliases(),
		Tags:        createdHost.Tags(),
		Description: createdHost.Description(),
	})
}

func hostNameTaken(hosts []inventory.Host, id inventory.HostID) bool {
	want := id.String()
	for _, h := range hosts {
		if h.ID().String() == want {
			return true
		}
		if slices.ContainsFunc(h.Aliases(), func(a inventory.Alias) bool { return a.String() == want }) {
			return true
		}
	}
	return false
}

func ensureOptionalUniqueNewIdentity(
	identOpt algebraic.Option[inventory.Identity],
	nodeID string,
	allIdents []inventory.Identity,
) (algebraic.Option[inventory.Identity], error) {
	ident, hasIdent := identOpt.Get()
	if !hasIdent {
		return identOpt, nil
	}
	return ensureUniqueNewIdentity(ident, nodeID, allIdents)
}

func mergeBoundHost(boundHost inventory.Host, allHosts []inventory.Host) (inventory.Host, error) {
	origHost, ok := findHostByID(allHosts, boundHost.ID())
	if !ok {
		return boundHost, nil
	}
	desc := origHost.Description()
	if desc == "" {
		desc = boundHost.Description()
	}
	return inventory.NewHost(inventory.HostSpec{
		ID:          origHost.ID(),
		Endpoint:    boundHost.Endpoint(),
		Aliases:     origHost.Aliases(),
		Tags:        origHost.Tags(),
		SyncSource:  origHost.SyncSource(),
		Description: desc,
	})
}

func mergeBoundIdentity(
	identOpt algebraic.Option[inventory.Identity],
	node inventory.Node,
	allIdents []inventory.Identity,
) (algebraic.Option[inventory.Identity], inventory.Node, error) {
	var zeroNode inventory.Node
	ident, hasIdent := identOpt.Get()
	if !hasIdent {
		return identOpt, node, nil
	}
	nextOpt, err := ensureUniqueNewIdentity(ident, node.ID().String(), allIdents)
	if err != nil {
		return algebraic.None[inventory.Identity](), zeroNode, err
	}
	if nextIdent, ok := nextOpt.Get(); ok && !nextIdent.ID().Equal(ident.ID()) {
		rebuilt, nErr := rebuildNodeRefs(node, node.HostRef(), algebraic.Some(nextIdent.ID()))
		if nErr != nil {
			return algebraic.None[inventory.Identity](), zeroNode, nErr
		}
		return nextOpt, rebuilt, nil
	}
	return nextOpt, node, nil
}

func rebuildNodeRefs(orig inventory.Node, hostRef inventory.HostID, identRef algebraic.Option[inventory.IdentityID]) (inventory.Node, error) {
	return inventory.NewNode(inventory.NodeSpec{
		ID:                   orig.ID(),
		HostRef:              hostRef,
		IdentityRef:          identRef,
		Profiles:             orig.Profiles(),
		Aliases:              orig.Aliases(),
		Tags:                 orig.Tags(),
		Proxy:                orig.Proxy(),
		Execution:            orig.Execution(),
		Options:              orig.Options(),
		Privilege:            orig.Privilege(),
		PrivilegePasswordRef: orig.PrivilegePasswordRef(),
		Origin:               orig.Origin(),
		SyncSource:           orig.SyncSource(),
		Description:          orig.Description(),
	})
}

func optionalIdentityID(identOpt algebraic.Option[inventory.Identity]) algebraic.Option[inventory.IdentityID] {
	if ident, ok := identOpt.Get(); ok {
		return algebraic.Some(ident.ID())
	}
	return algebraic.None[inventory.IdentityID]()
}

func sameOptionalIdentityID(a, b algebraic.Option[inventory.IdentityID]) bool {
	av, aOK := a.Get()
	bv, bOK := b.Get()
	if aOK != bOK {
		return false
	}
	return !aOK || av.Equal(bv)
}

func allocateForkedHostID(nodeID string, hosts []inventory.Host) (inventory.HostID, error) {
	used := make(map[string]bool, len(hosts)*2)
	for _, h := range hosts {
		used[h.ID().String()] = true
		for _, a := range h.Aliases() {
			used[a.String()] = true
		}
	}
	return inventory.ParseHostID(inventory.AllocateBoundedDerivedID("host-", nodeID, func(cand string) bool { return used[cand] }))
}

func allocateForkedIdentityID(nodeID string, idents []inventory.Identity) (inventory.IdentityID, error) {
	used := make(map[string]bool, len(idents))
	for _, id := range idents {
		used[id.ID().String()] = true
	}
	return inventory.ParseIdentityID(inventory.AllocateBoundedDerivedID("id-", nodeID, func(cand string) bool { return used[cand] }))
}
