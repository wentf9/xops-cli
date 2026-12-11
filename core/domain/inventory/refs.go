package inventory

import (
	"cmp"
	"maps"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

type GraphSpec struct {
	Hosts           []Host
	Identities      []Identity
	Profiles        []Profile
	DefaultIdentity algebraic.Option[IdentityID]
	Nodes           []Node
	KnownStores     []string
	MaxJumpDepth    int
}

//xops:opaque
//xops:failclosed
type Graph struct {
	hosts           []Host
	hostIndex       map[string]int
	identities      []Identity
	profiles        []Profile
	profileIndex    map[ProfileID]int
	defaultIdentity algebraic.Option[IdentityID]
	nodes           []Node
	knownStores     []string
	valid           bool
}

func EmptyGraph() Graph { return Graph{valid: true} }

// NewGraph validates full-graph uniqueness, refs, ProxyJump Tarjan DAG, and 6-location secret stores; MaxJumpDepth==0 uses DefaultMaxJumpDepth, <0 fails closed.
func NewGraph(spec GraphSpec) (Graph, error) {
	if spec.MaxJumpDepth < 0 {
		return Graph{}, domi18n.EF(ErrInvalidGraph, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "max_jump_depth"))
	}
	hosts, hostSet, hostLookup, err := validateUniqueHosts(spec.Hosts)
	if err != nil {
		return Graph{}, err
	}
	idents, identSet, err := indexUnique(spec.Identities, Identity.IsValid, Identity.ID, IdentityID.Compare, ErrInvalidIdentity)
	if err != nil {
		return Graph{}, err
	}
	profiles, profileIdx, err := validateGraphProfiles(
		spec.Profiles, identSet, Profile.IsValid, Profile.ID,
		func(p Profile) (IdentityID, bool) { return p.IdentityRef().Get() }, IdentityID.String,
		ProfileID.Compare, ErrInvalidProfile, ErrDuplicateAssetID, ErrMissingAssetRef,
	)
	if err != nil {
		return Graph{}, err
	}
	defID, hasDef := spec.DefaultIdentity.Get()
	if err := validateDefaultIdentity(hasDef, defID.IsValid(), defID, defID.String(), identSet, ErrInvalidGraph, ErrMissingAssetRef); err != nil {
		return Graph{}, err
	}
	nodes, err := validateAndSortGraphNodes(
		spec.Nodes, hostSet, identSet, profileIdx,
		func(n Node) (IdentityID, bool) {
			return resolveEffectiveIdentityFromSlices(n, profiles, profileIdx, spec.DefaultIdentity)
		},
	)
	if err != nil {
		return Graph{}, err
	}
	if err := validateAdHocParentRefs(nodes, Node.ID, NodeID.String, adHocParentOf, ErrInvalidNodeOrigin, ErrMissingAssetRef); err != nil {
		return Graph{}, err
	}
	if _, err := ValidateProxyDAG(nodes, profiles, cmp.Or(spec.MaxJumpDepth, DefaultMaxJumpDepth)); err != nil {
		return Graph{}, err
	}
	stores, err := canonicalizeStores(spec.KnownStores, ErrInvalidGraph)
	if err != nil {
		return Graph{}, err
	}
	g := Graph{hosts, hostLookup, idents, profiles, profileIdx, spec.DefaultIdentity, nodes, stores, true}
	if len(stores) > 0 {
		if err := g.ValidateSecretStores(stores); err != nil {
			return Graph{}, err
		}
	}
	return g, nil
}

func validateUniqueHosts(raw []Host) ([]Host, map[HostID]bool, map[string]int, error) {
	return indexUniqueWithAliases(raw, Host.IsValid, Host.ID, HostID.String, HostID.Compare,
		func(h Host) []string { return aliasStrings(h.aliases) }, "host.aliases", ErrInvalidHost, ErrDuplicateAssetID)
}

func (g Graph) IsValid() bool          { return g.valid }
func (g Graph) Hosts() []Host          { return slices.Clone(g.hosts) }
func (g Graph) Identities() []Identity { return slices.Clone(g.identities) }
func (g Graph) Nodes() []Node          { return slices.Clone(g.nodes) }
func (g Graph) KnownStores() []string  { return slices.Clone(g.knownStores) }

func (g Graph) LookupHost(idOrAlias string) (Host, bool) {
	if !g.valid || idOrAlias == "" {
		return Host{}, false
	}
	pos, ok := g.hostIndex[idOrAlias]
	if !ok || pos < 0 || pos >= len(g.hosts) {
		return Host{}, false
	}
	return g.hosts[pos], true
}

func (g Graph) HostIndex() HostIndex {
	if g.valid {
		return HostIndex{hosts: slices.Clone(g.hosts), lookup: maps.Clone(g.hostIndex), valid: true}
	}
	return HostIndex{}
}

func (g Graph) FindHostReferences(id HostID) []AssetReference {
	return g.findDirectNodeRefs(id.IsValid(), AssetRefNodeHost, id.String(), func(n Node) bool { return n.hostRef.Equal(id) })
}
func (g Graph) FindIdentityReferences(id IdentityID) []AssetReference {
	if !g.valid || !id.IsValid() {
		return nil
	}
	target := id.String()
	out := g.findDirectNodeRefs(true, AssetRefNodeIdentity, target, func(n Node) bool { nid, ok := n.identityRef.Get(); return ok && nid.Equal(id) })
	for _, p := range g.profiles {
		if pid, ok := p.IdentityRef().Get(); ok && pid.Equal(id) {
			out = append(out, AssetReference{Location: AssetRefProfileIdentity, FromProfile: p.ID(), Target: target})
		}
	}
	if defID, ok := g.defaultIdentity.Get(); ok && defID.Equal(id) {
		out = append(out, AssetReference{Location: AssetRefGraphDefaultIdentity, FromExternal: "inventory.default_identity", Target: target})
	}
	return out
}
func (g Graph) FindProfileReferences(id ProfileID, extraAdHocRules ...AdHocRuleSet) []AssetReference {
	if !g.valid || !id.IsValid() {
		return nil
	}
	target := id.String()
	out := g.findDirectNodeRefs(true, AssetRefNodeProfile, target, func(n Node) bool { return slices.ContainsFunc(n.profiles, id.Equal) })
	for _, rs := range extraAdHocRules {
		for _, ruleName := range rs.ReferencesProfile(id) {
			out = append(out, AssetReference{Location: AssetRefAdHocRuleProfile, FromExternal: "adhoc_rule:" + ruleName, Target: target})
		}
	}
	return out
}
func (g Graph) findDirectNodeRefs(idValid bool, loc AssetRefLocation, target string, match func(Node) bool) []AssetReference {
	if !g.valid || !idValid {
		return nil
	}
	var out []AssetReference
	for _, n := range g.nodes {
		if match(n) {
			out = append(out, AssetReference{Location: loc, FromNode: n.id, Target: target})
		}
	}
	return out
}
func (g Graph) FindNodeReferences(id NodeID) []AssetReference {
	if !g.valid || !id.IsValid() {
		return nil
	}
	aliasSet := make(map[string]bool)
	if idx := slices.IndexFunc(g.nodes, func(n Node) bool { return n.id.Equal(id) }); idx >= 0 {
		for _, a := range g.nodes[idx].aliases {
			aliasSet[a.String()] = true
		}
	}
	out := g.collectProxyJumpRefs(id.String(), aliasSet)
	for _, n := range g.nodes {
		if pid, has := adHocParentOf(n); has && pid.Equal(id) {
			out = append(out, AssetReference{Location: AssetRefNodeParent, FromNode: n.id, Target: id.String()})
		}
	}
	return out
}

func (g Graph) FindAliasReferences(nodeID NodeID, removedAliases []Alias) []AssetReference {
	if !g.valid || !nodeID.IsValid() || len(removedAliases) == 0 {
		return nil
	}
	removed := make(map[string]bool, len(removedAliases))
	for _, a := range removedAliases {
		if a.IsValid() {
			removed[a.String()] = true
		}
	}
	if len(removed) == 0 {
		return nil
	}
	out := g.collectProxyJumpRefs("", removed)
	for i := range out {
		out[i].Target = nodeID.String()
	}
	return out
}

func (g Graph) collectProxyJumpRefs(targetID string, aliasSet map[string]bool) []AssetReference {
	var out []AssetReference
	var zeroNode NodeID
	var zeroProf ProfileID
	for _, n := range g.nodes {
		appendRouteJumpRefs(AssetRefNodeProxyJump, n.id, zeroProf, n.Proxy(), targetID, aliasSet, &out)
	}
	for _, p := range g.profiles {
		appendRouteJumpRefs(AssetRefProfileProxyJump, zeroNode, p.ID(), p.Proxy(), targetID, aliasSet, &out)
	}
	return out
}

func appendRouteJumpRefs(loc AssetRefLocation, fromNode NodeID, fromProfile ProfileID, route option.ProxyRoute, targetID string, aliasSet map[string]bool, out *[]AssetReference) {
	for _, h := range routeHopHosts(route) {
		if (targetID != "" && h == targetID) || aliasSet[h] {
			viaAlias := h
			if h == targetID {
				viaAlias = ""
			}
			*out = append(*out, AssetReference{Location: loc, FromNode: fromNode, FromProfile: fromProfile, Target: targetID, ViaAlias: viaAlias})
		}
	}
}

func (g Graph) AllSecretReferences(extraPending ...PendingSecretRef) []SecretReference {
	refs, ok := g.collectAllSecretReferences(extraPending...)
	if !ok {
		return nil
	}
	return refs
}
func (g Graph) FindSecretReferences(target secret.Ref, extraPending ...PendingSecretRef) []SecretReference {
	refs, _ := g.filterSecretRefs(target.IsValid(), func(sr SecretReference) bool { return sr.Ref.Equal(target) }, extraPending...)
	return refs
}
func (g Graph) FindStoreReferences(storeID string, extraPending ...PendingSecretRef) []SecretReference {
	refs, _ := g.filterSecretRefs(storeID != "", func(sr SecretReference) bool { return sr.Ref.Store() == storeID }, extraPending...)
	return refs
}
func (g Graph) filterSecretRefs(cond bool, keep func(SecretReference) bool, extraPending ...PendingSecretRef) ([]SecretReference, bool) {
	all, ok := g.collectAllSecretReferences(extraPending...)
	if !cond || !ok {
		return nil, false
	}
	return slices.DeleteFunc(all, func(sr SecretReference) bool { return !keep(sr) }), true
}
func (g Graph) ValidateSecretStores(knownStores []string, extraPending ...PendingSecretRef) error {
	all, ok := g.collectAllSecretReferences(extraPending...)
	if !ok {
		return ErrInvalidGraph
	}
	return validateKnownStores(knownStores, mapSlice(all, func(sr SecretReference) string { return sr.Ref.Store() }), ErrUnknownSecretStore)
}

func (g Graph) CanDeleteHost(id HostID) (bool, []AssetReference) {
	return canDeleteAsset(g.valid, id, g.FindHostReferences)
}
func (g Graph) CanDeleteIdentity(id IdentityID) (bool, []AssetReference) {
	return canDeleteAsset(g.valid, id, g.FindIdentityReferences)
}
func (g Graph) CanDeleteNode(id NodeID) (bool, []AssetReference) {
	return canDeleteAsset(g.valid, id, g.FindNodeReferences)
}
func (g Graph) CanDeleteProfile(id ProfileID, extraAdHocRules ...AdHocRuleSet) (bool, []AssetReference) {
	if !g.valid || !id.IsValid() || slices.ContainsFunc(extraAdHocRules, func(rs AdHocRuleSet) bool { return !rs.IsValid() }) {
		return false, nil
	}
	refs := g.FindProfileReferences(id, extraAdHocRules...)
	return len(refs) == 0, refs
}
func canDeleteAsset[ID validatable](valid bool, id ID, find func(ID) []AssetReference) (bool, []AssetReference) {
	if !valid || !id.IsValid() {
		return false, nil
	}
	refs := find(id)
	return len(refs) == 0, refs
}
func (g Graph) CanGCSecret(ref secret.Ref, extraPending ...PendingSecretRef) (bool, []SecretReference) {
	refs, ok := g.filterSecretRefs(ref.IsValid(), func(sr SecretReference) bool { return sr.Ref.Equal(ref) }, extraPending...)
	return ok && len(refs) == 0, refs
}

func (g Graph) collectAllSecretReferences(extraPending ...PendingSecretRef) ([]SecretReference, bool) {
	if !g.valid {
		return nil, false
	}
	out, _, ok := collectEntitySecretRefs(g.identities, g.profiles, g.nodes)
	if !ok {
		return nil, false
	}
	for _, p := range extraPending {
		if !p.Ref.IsValid() {
			return nil, false
		}
		out = append(out, SecretReference{Location: SecretLocPending, OwnerID: p.OwnerID, Ref: p.Ref})
	}
	slices.SortFunc(out, func(a, b SecretReference) int {
		return cmp.Or(cmp.Compare(a.Location, b.Location), cmp.Compare(a.OwnerID, b.OwnerID), cmp.Compare(a.RuleName, b.RuleName), a.Ref.Compare(b.Ref))
	})
	return out, true
}
func collectEntitySecretRefs(identities []Identity, profiles []Profile, nodes []Node) ([]SecretReference, string, bool) {
	var out []SecretReference
	for _, id := range identities {
		if !collectAuthSecretRefs(id.id.String(), id.auth, &out) {
			return nil, id.id.String(), false
		}
	}
	for _, n := range nodes {
		if ref, ok := n.privilegePasswordRef.Get(); ok && ref.IsValid() {
			out = append(out, SecretReference{Location: SecretLocNodePrivilege, OwnerID: n.id.String(), Ref: ref})
		}
	}
	for _, p := range profiles {
		if ref, ok := p.PrivilegePasswordRef().Get(); ok && ref.IsValid() {
			out = append(out, SecretReference{Location: SecretLocProfilePrivilege, OwnerID: p.ID().String(), Ref: ref})
		}
	}
	return out, "", true
}
func collectAuthSecretRefs(ownerID string, auth AuthMethod, out *[]SecretReference) bool {
	if auth == nil || !auth.IsValid() {
		return false
	}
	switch v := auth.(type) {
	case *AuthPassword:
		if ref, ok := v.passwordRef.Get(); ok && ref.IsValid() {
			*out = append(*out, SecretReference{Location: SecretLocAuthPassword, OwnerID: ownerID, Ref: ref})
		}
		return true
	case *AuthPrivateKey:
		if pb, ok := v.passphrase.Get(); ok && pb.IsValid() {
			*out = append(*out, SecretReference{Location: SecretLocPrivateKeyPassphrase, OwnerID: ownerID, Ref: pb.PassphraseRef()})
		}
		return true
	case *AuthAgent:
		return true
	case *AuthKeyboardInteractive:
		return allMatch(v.rules.Slice(), func(r ChallengeRule) bool { return collectChallengeSecretRefs(ownerID, r, out) })
	case *AuthComposite:
		return allMatch(v.methods.Slice(), func(sub AuthMethod) bool { return collectAuthSecretRefs(ownerID, sub, out) })
	default:
		return false
	}
}
func collectChallengeSecretRefs(ownerID string, r ChallengeRule, out *[]SecretReference) bool {
	if r == nil || !r.IsValid() {
		return false
	}
	switch v := r.(type) {
	case *RuleTOTP:
		*out = append(*out, SecretReference{Location: SecretLocChallengeTOTP, OwnerID: ownerID, RuleName: v.meta.name, Ref: v.totpSecretRef})
		return true
	case *RuleSecretRef:
		*out = append(*out, SecretReference{Location: SecretLocChallengeSecret, OwnerID: ownerID, RuleName: v.meta.name, Ref: v.secretRef})
		return true
	case *RuleCommand, *RuleLoginPassword:
		return true
	default:
		return false
	}
}

func CollectAuthSecretStores(auth AuthMethod) []string {
	var refs []SecretReference
	if !collectAuthSecretRefs("", auth, &refs) || len(refs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(refs))
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		if store := r.Ref.Store(); store != "" {
			if _, dup := seen[store]; !dup {
				seen[store] = struct{}{}
				out = append(out, store)
			}
		}
	}
	slices.Sort(out)
	return out
}
