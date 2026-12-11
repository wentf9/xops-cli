package invresolve

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:failclosed
type SharedRefPolicy uint8

const (
	SharedRefPolicyReject SharedRefPolicy = iota
	SharedRefPolicyForkDedicated
)

func (p SharedRefPolicy) IsValid() bool {
	return p == SharedRefPolicyReject || p == SharedRefPolicyForkDedicated
}

func (p SharedRefPolicy) String() string {
	switch p {
	case SharedRefPolicyReject:
		return "reject"
	case SharedRefPolicyForkDedicated:
		return "fork_dedicated"
	default:
		return "invalid"
	}
}

type UpsertManagedNodeBundleRequest struct {
	Host                     inventory.Host
	Identity                 algebraic.Option[inventory.Identity]
	Node                     inventory.Node
	CreateOnly               bool
	AllowBindExistingHost    bool
	SharedRefPolicy          SharedRefPolicy
	RenameFrom               algebraic.Option[inventory.NodeID]
	SyncDerivedID            bool
	KeepOldIDAsAlias         bool
	CascadeReferences        bool
	StrictPolicyDrift        bool
	PruneOrphanedEntities    bool
	ExpectedRevision         algebraic.Option[ports.Revision]
	GCUnreferencedOldSecrets bool
	ScopeSummary             string
	Risk                     algebraic.Option[security.RiskLevel]
	Approver                 ports.ApprovalPort
	OperationStream          *events.OperationStream
}

func ApplyManagedNodeBundle(
	g inventory.Graph,
	h inventory.Host,
	idOpt algebraic.Option[inventory.Identity],
	n inventory.Node,
) ([]inventory.Host, []inventory.Identity, []inventory.Node, []secret.Ref, error) {
	if err := ValidateManagedNodeBundle(h, idOpt, n); err != nil {
		return nil, nil, nil, nil, err
	}
	hosts := upsertSliceItem(g.Hosts(), h, func(x inventory.Host) bool { return x.ID().Equal(h.ID()) })
	idents := g.Identities()
	var oldRefs []secret.Ref
	if id, hasID := idOpt.Get(); hasID {
		var replacedIdent bool
		idents, replacedIdent = upsertSliceItemTracked(idents, id, func(x inventory.Identity) bool { return x.ID().Equal(id.ID()) })
		if replacedIdent {
			oldRefs = append(oldRefs, SecretRefsForIdentity(g, id.ID())...)
		}
	}
	nodes, replacedNode, prevNode := upsertSliceItemWithPrev(g.Nodes(), n, func(x inventory.Node) bool { return x.ID().Equal(n.ID()) })
	if replacedNode {
		oldRefs = append(oldRefs, NodePrivSecretRefs(prevNode)...)
	}
	return hosts, idents, nodes, DedupSortedRefs(oldRefs), nil
}

func ValidateManagedNodeBundle(h inventory.Host, idOpt algebraic.Option[inventory.Identity], n inventory.Node) error {
	id, hasID := idOpt.Get()
	if !h.IsValid() || !n.IsValid() || (hasID && !id.IsValid()) {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ManagedNodeBundle"))
	}
	nIdentRef, hasNIdent := n.IdentityRef().Get()
	if !n.HostRef().Equal(h.ID()) || hasNIdent != hasID || (hasID && !nIdentRef.Equal(id.ID())) {
		identLabel := "none"
		if hasID {
			identLabel = id.ID().String()
		}
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvBundleRefMismatch,
			domi18n.BoundStr("node", n.ID().String()),
			domi18n.BoundStr("host", h.ID().String()),
			domi18n.BoundStr("identity", identLabel))
	}
	if !n.Origin().Kind().IsPersistedInventory() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvOriginUnsupported, domi18n.Str("origin", n.Origin().Kind().String()))
	}
	return nil
}

func upsertSliceItem[T any](items []T, item T, match func(T) bool) []T {
	if idx := slices.IndexFunc(items, match); idx >= 0 {
		items[idx] = item
		return items
	}
	return append(items, item)
}

func upsertSliceItemTracked[T any](items []T, item T, match func(T) bool) ([]T, bool) {
	if idx := slices.IndexFunc(items, match); idx >= 0 {
		items[idx] = item
		return items, true
	}
	return append(items, item), false
}

func upsertSliceItemWithPrev[T any](items []T, item T, match func(T) bool) ([]T, bool, T) {
	if idx := slices.IndexFunc(items, match); idx >= 0 {
		prev := items[idx]
		items[idx] = item
		return items, true, prev
	}
	return append(items, item), false, algebraic.Zero[T]()
}

func DedupSortedRefs(refs []secret.Ref) []secret.Ref {
	if len(refs) <= 1 {
		return refs
	}
	slices.SortFunc(refs, secret.Ref.Compare)
	return slices.CompactFunc(refs, secret.Ref.Equal)
}

func canAutoReuseRememberHost(h inventory.Host, baseID string, ep netaddr.Endpoint, desc string, tags []inventory.Tag) bool {
	if h.ID().String() != baseID || !h.Endpoint().Equal(ep) || !h.SyncSource().IsNone() || len(h.Aliases()) > 0 {
		return false
	}
	if desc != "" && h.Description() != desc {
		return false
	}
	return allInventoryTagsPresent(h.Tags(), tags)
}

func canAutoReuseRememberIdentity(ident inventory.Identity, baseID string, user option.Username, auth inventory.AuthMethod, desc string, tags []inventory.Tag) bool {
	if ident.ID().String() != baseID || !ident.User().Equal(user) || !inventory.EqualAuthMethod(ident.Auth(), auth) || !ident.SyncSource().IsNone() {
		return false
	}
	if desc != "" && ident.Description() != desc {
		return false
	}
	return allInventoryTagsPresent(ident.Tags(), tags)
}

func allInventoryTagsPresent(existing, required []inventory.Tag) bool {
	for _, reqTag := range required {
		if !slices.ContainsFunc(existing, reqTag.Equal) {
			return false
		}
	}
	return true
}

func ResolveBundleSharedRefFork(g inventory.Graph, req UpsertManagedNodeBundleRequest) (UpsertManagedNodeBundleRequest, error) {
	if !req.SharedRefPolicy.IsValid() {
		return UpsertManagedNodeBundleRequest{}, domi18n.EF(ErrInvalidRequest,
			domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SharedRefPolicy"))
	}
	if req.SharedRefPolicy == SharedRefPolicyReject {
		return req, nil
	}
	if req.CreateOnly {
		return UpsertManagedNodeBundleRequest{}, domi18n.EF(ErrInvalidRequest,
			domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "CreateOnly"), domi18n.Str("second", "SharedRefPolicy"))
	}
	selfNodeID := req.RenameFrom.OrElse(req.Node.ID())
	nextHost, hostForked, err := forkSharedBundleHostIfNeeded(g, req.Host, req.Node.ID(), selfNodeID)
	if err != nil {
		return UpsertManagedNodeBundleRequest{}, err
	}
	nextIdentOpt, identForked, err := forkSharedBundleIdentityIfNeeded(g, req.Identity, req.Node.ID(), selfNodeID)
	if err != nil {
		return UpsertManagedNodeBundleRequest{}, err
	}
	if !hostForked && !identForked {
		return req, nil
	}
	var identRefOpt algebraic.Option[inventory.IdentityID]
	if nextIdent, hasIdent := nextIdentOpt.Get(); hasIdent {
		identRefOpt = algebraic.Some(nextIdent.ID())
	}
	rebuiltNode, err := inventory.NewNode(inventory.NodeSpec{
		ID: req.Node.ID(), HostRef: nextHost.ID(), IdentityRef: identRefOpt,
		Profiles: req.Node.Profiles(), Aliases: req.Node.Aliases(), Tags: req.Node.Tags(),
		Proxy: req.Node.Proxy(), Execution: req.Node.Execution(), Options: req.Node.Options(),
		Privilege: req.Node.Privilege(), PrivilegePasswordRef: req.Node.PrivilegePasswordRef(),
		Origin: req.Node.Origin(), SyncSource: req.Node.SyncSource(), Description: req.Node.Description(),
	})
	if err != nil {
		return UpsertManagedNodeBundleRequest{}, err
	}
	req.Host, req.Identity, req.Node = nextHost, nextIdentOpt, rebuiltNode
	return req, nil
}

func forkSharedBundleHostIfNeeded(
	g inventory.Graph,
	cand inventory.Host,
	targetNodeID, selfNodeID inventory.NodeID,
) (inventory.Host, bool, error) {
	idx := slices.IndexFunc(g.Hosts(), func(h inventory.Host) bool { return h.ID().Equal(cand.ID()) })
	if idx < 0 {
		return cand, false, nil
	}
	same, err := sameBundleEntityPayload(g.Hosts()[idx], cand)
	if err != nil || same {
		return cand, false, err
	}
	if !isBundleHostShared(g.Nodes(), cand.ID(), selfNodeID) {
		return cand, false, nil
	}
	forkedID, err := inventory.ParseHostID(nextUnusedDerivedID("host-", targetNodeID.String(), false, indexRememberHostNames(g.Hosts())))
	if err != nil {
		return algebraic.Zero[inventory.Host](), false, err
	}
	forked, err := inventory.NewHost(inventory.HostSpec{
		ID:          forkedID,
		Endpoint:    cand.Endpoint(),
		Tags:        cand.Tags(),
		Description: cand.Description(),
	})
	return forked, err == nil, err
}

func forkSharedBundleIdentityIfNeeded(
	g inventory.Graph,
	candOpt algebraic.Option[inventory.Identity],
	targetNodeID, selfNodeID inventory.NodeID,
) (algebraic.Option[inventory.Identity], bool, error) {
	cand, hasCand := candOpt.Get()
	if !hasCand {
		return candOpt, false, nil
	}
	idx := slices.IndexFunc(g.Identities(), func(i inventory.Identity) bool { return i.ID().Equal(cand.ID()) })
	if idx < 0 {
		return candOpt, false, nil
	}
	same, err := sameBundleEntityPayload(g.Identities()[idx], cand)
	if err != nil || same {
		return candOpt, false, err
	}
	if !shouldForkBundleIdentity(g, cand.ID(), selfNodeID) {
		return candOpt, false, nil
	}
	forkedID, err := inventory.ParseIdentityID(nextUnusedDerivedID("id-", targetNodeID.String(), false, indexRememberIdentNames(g.Identities())))
	if err != nil {
		return algebraic.None[inventory.Identity](), false, err
	}
	forked, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID:          forkedID,
		User:        cand.User(),
		Auth:        cand.Auth(),
		Tags:        cand.Tags(),
		Description: cand.Description(),
	})
	if err != nil {
		return algebraic.None[inventory.Identity](), false, err
	}
	return algebraic.Some(forked), true, nil
}

func CheckBundleSharedRefReject(
	g inventory.Graph,
	nextHost inventory.Host,
	nextIdentOpt algebraic.Option[inventory.Identity],
	selfNodeID inventory.NodeID,
) error {
	if err := checkSharedHostReject(g, nextHost, selfNodeID); err != nil {
		return err
	}
	return checkSharedIdentReject(g, nextIdentOpt, selfNodeID)
}

func checkSharedHostReject(g inventory.Graph, nextHost inventory.Host, selfNodeID inventory.NodeID) error {
	idx := slices.IndexFunc(g.Hosts(), func(h inventory.Host) bool { return h.ID().Equal(nextHost.ID()) })
	if idx < 0 {
		return nil
	}
	same, err := sameBundleEntityPayload(g.Hosts()[idx], nextHost)
	if err != nil || same || !isBundleHostShared(g.Nodes(), nextHost.ID(), selfNodeID) {
		return err
	}
	return NewAssetReferencedError("host", nextHost.ID().String(), g.FindHostReferences(nextHost.ID()))
}

func checkSharedIdentReject(g inventory.Graph, nextIdentOpt algebraic.Option[inventory.Identity], selfNodeID inventory.NodeID) error {
	nextIdent, hasIdent := nextIdentOpt.Get()
	if !hasIdent {
		return nil
	}
	idx := slices.IndexFunc(g.Identities(), func(i inventory.Identity) bool { return i.ID().Equal(nextIdent.ID()) })
	if idx < 0 {
		return nil
	}
	same, err := sameBundleEntityPayload(g.Identities()[idx], nextIdent)
	if err != nil || same || !isBundleIdentityShared(g, nextIdent.ID(), selfNodeID) {
		return err
	}
	return NewAssetReferencedError("identity", nextIdent.ID().String(), g.FindIdentityReferences(nextIdent.ID()))
}

func isBundleHostShared(nodes []inventory.Node, hostID inventory.HostID, selfNodeID inventory.NodeID) bool {
	return slices.ContainsFunc(nodes, func(n inventory.Node) bool {
		return !n.ID().Equal(selfNodeID) && n.HostRef().Equal(hostID)
	})
}

func isBundleIdentityShared(g inventory.Graph, identID inventory.IdentityID, selfNodeID inventory.NodeID) bool {
	if defID, hasDef := g.DefaultIdentity().Get(); hasDef && defID.Equal(identID) {
		return true
	}
	if slices.ContainsFunc(g.Profiles(), func(p inventory.Profile) bool {
		pid, has := p.IdentityRef().Get()
		return has && pid.Equal(identID)
	}) {
		return true
	}
	return slices.ContainsFunc(g.Nodes(), func(n inventory.Node) bool {
		if n.ID().Equal(selfNodeID) {
			return false
		}
		nid, has := n.IdentityRef().Get()
		return has && nid.Equal(identID)
	})
}

func shouldForkBundleIdentity(g inventory.Graph, identID inventory.IdentityID, selfNodeID inventory.NodeID) bool {
	if isBundleIdentityShared(g, identID, selfNodeID) {
		return true
	}
	for _, n := range g.Nodes() {
		if n.ID().Equal(selfNodeID) {
			curID, hasCur := n.IdentityRef().Get()
			return !hasCur || !curID.Equal(identID)
		}
	}
	return false
}

func sameBundleEntityPayload[T any](a, b T) (bool, error) {
	ra, err := jsonv2.Marshal(a, jsonv2.Deterministic(true))
	if err != nil {
		return false, err
	}
	rb, err := jsonv2.Marshal(b, jsonv2.Deterministic(true))
	if err != nil {
		return false, err
	}
	return bytes.Equal(ra, rb), nil
}
