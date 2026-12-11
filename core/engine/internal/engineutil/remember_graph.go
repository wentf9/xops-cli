package engineutil

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

func ValidateRememberOverrides(modeOpt algebraic.Option[inventory.RememberPromptedMode], allowNonInteractive bool, rawAlias string) (string, error) {
	mode, hasMode := modeOpt.Get()
	if hasMode && !mode.IsValid() {
		return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RememberMode"))
	}
	if allowNonInteractive && (!hasMode || mode != inventory.RememberAlways) {
		return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RememberAllowNonInteractive"))
	}
	alias := strings.TrimSpace(rawAlias)
	if alias != "" {
		if _, err := inventory.ParseNodeID(alias); err != nil {
			return "", domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RememberAlias"))
		}
	}
	return alias, nil
}

func BuildUnsecretAdHocAuth(meta ports.VerifiedConnectionMeta, hopAuth inventory.AuthMethod, explicitIdentityFiles bool) (inventory.AuthMethod, error) {
	if meta.KeyPath != "" {
		kp, err := inventory.ParseKeyPathSpec(meta.KeyPath)
		if err != nil {
			return nil, err
		}
		return inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	}
	if hopAuth != nil && !meta.KeyFingerprint.IsValid() {
		pkAuth, ok, err := extractFallbackSafePrivateKey(hopAuth, explicitIdentityFiles)
		if err != nil {
			return nil, err
		}
		if ok {
			return pkAuth, nil
		}
	}
	return inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
}

func extractFallbackSafePrivateKey(auth inventory.AuthMethod, explicitIdentityFiles bool) (inventory.AuthMethod, bool, error) {
	var pks []inventory.AuthMethod
	var hasAgent bool
	if err := collectSafeAdHocMethods(auth, &pks, &hasAgent); err != nil {
		return nil, false, err
	}
	if len(pks) == 0 || (hasAgent && !explicitIdentityFiles) {
		return nil, false, nil
	}
	if len(pks) == 1 {
		return pks[0], true, nil
	}
	comp, err := inventory.NewAuthComposite(algebraic.NewNonEmpty(pks[0], pks[1:]...))
	return comp, err == nil, err
}

func collectSafeAdHocMethods(auth inventory.AuthMethod, pks *[]inventory.AuthMethod, hasAgent *bool) error {
	switch v := auth.(type) {
	case *inventory.AuthPrivateKey:
		if v != nil && v.IsValid() {
			*pks = append(*pks, v)
		}
	case *inventory.AuthAgent:
		*hasAgent = *hasAgent || (v != nil && v.IsValid())
	case *inventory.AuthComposite:
		return collectCompositeSafeAdHocMethods(v, pks, hasAgent)
	case *inventory.AuthPassword, *inventory.AuthKeyboardInteractive:
	default:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "AuthMethod"))
	}
	return nil
}

func collectCompositeSafeAdHocMethods(comp *inventory.AuthComposite, pks *[]inventory.AuthMethod, hasAgent *bool) error {
	if comp != nil && comp.IsValid() {
		for _, sub := range comp.Methods() {
			if err := collectSafeAdHocMethods(sub, pks, hasAgent); err != nil {
				return err
			}
		}
	}
	return nil
}

func BuildVerifiedSecretAuth(meta ports.VerifiedConnectionMeta, newRef secret.Ref) (inventory.AuthMethod, error) {
	if meta.AuthKind == ports.VerifiedAuthKeyPassphrase {
		kp, err := inventory.ParseKeyPathSpec(meta.KeyPath)
		if err != nil {
			return nil, err
		}
		pb, err := inventory.NewKeyPassphraseBinding(newRef, meta.KeyFingerprint)
		if err != nil {
			return nil, err
		}
		return inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.Some(pb), nil)
	}
	return inventory.NewAuthPassword(newRef)
}

func ResolveUpdatedPrivilegePolicy(curOpt algebraic.Option[inventory.PrivilegePolicy], method ports.PrivilegeMethod) (inventory.PrivilegePolicy, error) {
	if cur, ok := curOpt.Get(); ok && cur.IsValid() && cur.Method() != inventory.PrivilegePolicyNone && !cur.NonInteractive() {
		return cur, nil
	}
	kind, err := mapPortPrivilegeMethod(method)
	if err != nil {
		return algebraic.Zero[inventory.PrivilegePolicy](), err
	}
	return inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: kind})
}

func mapPortPrivilegeMethod(method ports.PrivilegeMethod) (inventory.PrivilegePolicyKind, error) {
	switch method {
	case ports.PrivilegeMethodSudo:
		return inventory.PrivilegePolicySudo, nil
	case ports.PrivilegeMethodSu:
		return inventory.PrivilegePolicySu, nil
	case ports.PrivilegeMethodDoas:
		return inventory.PrivilegePolicyDoas, nil
	default:
		return inventory.PrivilegePolicyInvalid, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegeMethod"))
	}
}

func RebuildIdentityWithAuth(base inventory.Identity, id inventory.IdentityID, auth inventory.AuthMethod) (inventory.Identity, error) {
	return inventory.NewIdentity(inventory.IdentitySpec{
		ID: id, User: base.User(), Auth: auth,
		Description: base.Description(), Tags: base.Tags(), SyncSource: base.SyncSource(),
	})
}

func RebuildNodeWithIdentityRef(node inventory.Node, identRef algebraic.Option[inventory.IdentityID]) (inventory.Node, error) {
	return inventory.NewNode(inventory.NodeSpec{
		ID: node.ID(), HostRef: node.HostRef(), IdentityRef: identRef,
		Profiles: node.Profiles(), Aliases: node.Aliases(), Tags: node.Tags(),
		Proxy: node.Proxy(), Execution: node.Execution(), Options: node.Options(),
		Privilege: node.Privilege(), PrivilegePasswordRef: node.PrivilegePasswordRef(),
		Origin: node.Origin(), SyncSource: node.SyncSource(), Description: node.Description(),
	})
}

func FindNodeIndex(nodes []inventory.Node, idOrAlias string) int {
	if idx := slices.IndexFunc(nodes, func(n inventory.Node) bool { return n.ID().String() == idOrAlias }); idx >= 0 {
		return idx
	}
	return slices.IndexFunc(nodes, func(n inventory.Node) bool {
		return slices.ContainsFunc(n.Aliases(), func(a inventory.Alias) bool { return a.String() == idOrAlias })
	})
}

func AllocateDedicatedIdentityID(idents []inventory.Identity, nodeID string) (inventory.IdentityID, error) {
	return AllocateAdHocIdentityID(idents, nodeID, false)
}

func collectUsedNamesWithAliases[T any](items []T, idOf func(T) string, aliasesOf func(T) []inventory.Alias) map[string]bool {
	used := make(map[string]bool, len(items)*2)
	for _, it := range items {
		used[idOf(it)] = true
		if aliasesOf != nil {
			for _, a := range aliasesOf(it) {
				used[a.String()] = true
			}
		}
	}
	return used
}
func collectUsedHostNames(hosts []inventory.Host) map[string]bool {
	return collectUsedNamesWithAliases(hosts, func(h inventory.Host) string { return h.ID().String() }, inventory.Host.Aliases)
}
func collectUsedIdentityNames(idents []inventory.Identity) map[string]bool {
	return collectUsedNamesWithAliases(idents, func(id inventory.Identity) string { return id.ID().String() }, nil)
}

func derivedNodeBody(nodeID string, stripNodePrefix bool) string {
	if stripNodePrefix {
		if trimmed, ok := strings.CutPrefix(nodeID, "node-"); ok && trimmed != "" {
			return trimmed
		}
	}
	return nodeID
}

func FormatDerivedAssetID(prefix, nodeID string, stripNodePrefix bool) string {
	return inventory.FormatBoundedDerivedID(prefix, derivedNodeBody(nodeID, stripNodePrefix))
}

func nextUnusedDerivedID(prefix, nodeID string, isOpaque bool, used map[string]bool) string {
	return inventory.AllocateBoundedDerivedID(prefix, derivedNodeBody(nodeID, isOpaque), func(cand string) bool { return used[cand] })
}

func ManagedCredentialScopeMatches(g inventory.Graph, nodeID string, ep netaddr.Endpoint, user option.Username, hasDNSOverride bool) (inventory.Node, inventory.Identity, bool, error) {
	zNode, zIdent := algebraic.Zero[inventory.Node](), algebraic.Zero[inventory.Identity]()
	nodes := g.Nodes()
	nodeIdx := FindNodeIndex(nodes, nodeID)
	if nodeIdx < 0 {
		return zNode, zIdent, false, domi18n.EF(ErrNotFound, domi18n.KeyUCInvNodeNotFound, domi18n.BoundStr("node", nodeID))
	}
	node := nodes[nodeIdx]
	host, hasHost := g.LookupHost(node.HostRef().String())
	if !hasHost {
		return zNode, zIdent, false, ErrNotFound
	}
	effIdentID, ok := g.EffectiveNodeIdentity(node)
	if !ok {
		return zNode, zIdent, false, domi18n.EF(ErrNotFound, domi18n.KeyInventoryNodeNoEffectiveIdentity, domi18n.BoundStr("node", nodeID))
	}
	idents := g.Identities()
	identIdx := slices.IndexFunc(idents, func(i inventory.Identity) bool { return i.ID().Equal(effIdentID) })
	if identIdx < 0 {
		return zNode, zIdent, false, ErrNotFound
	}
	baseIdent := idents[identIdx]
	return node, baseIdent, ep.Equal(host.Endpoint()) && user.Equal(baseIdent.User()) && (!hasDNSOverride || host.Endpoint().Host().IsIP()), nil
}

func CanMutateIdentityInPlace(g inventory.Graph, node inventory.Node, identID inventory.IdentityID) bool {
	directID, hasDirect := node.IdentityRef().Get()
	if !g.IsValid() || !node.IsValid() || !identID.IsValid() || !hasDirect || !directID.Equal(identID) {
		return false
	}
	refs := g.FindIdentityReferences(identID)
	return len(refs) > 0 && !slices.ContainsFunc(refs, func(ref inventory.AssetReference) bool {
		return ref.Location != inventory.AssetRefNodeIdentity || !ref.FromNode.Equal(node.ID())
	})
}

func ResolveRememberProxy(resolved ucinv.ResolvedTarget, cliOpts option.OptionLayer, hasMatchedProfile bool) (option.ProxyRoute, error) {
	if hasMatchedProfile {
		if cliProxy := cliOpts.Proxy(); cliProxy == nil || option.EqualProxyRoute(cliProxy, option.NewProxyUnset()) {
			return nil, nil
		}
	}
	proxy := resolved.Policy().Proxy()
	jc, ok := proxy.(*option.ProxyJumpChain)
	if !ok || !jc.IsValid() {
		return proxy, nil
	}
	planHops, jcHops := resolved.Plan().Hops().Slice(), jc.Hops().Slice()
	if len(planHops) <= len(jcHops) {
		return proxy, nil
	}
	aligned, pos := planHops[len(planHops)-1-len(jcHops):len(planHops)-1], 0
	rewritten, _, err := option.RewriteProxyJumpHops(jc, func(host string) (string, bool) {
		if pos >= len(aligned) {
			return "", false
		}
		ph := aligned[pos]
		pos++
		label := ph.NodeID()
		if label == "" || label == host || inventory.IsBareIPLiteral(label) || !ph.Origin().IsPersistedInventory() {
			return "", false
		}
		return label, true
	})
	return rewritten, err
}

func ResolveOrAllocateAdHocHost(hosts []inventory.Host, nodeID inventory.NodeID, isOpaque bool, ep netaddr.Endpoint) ([]inventory.Host, inventory.HostID, error) {
	base := FormatDerivedAssetID("host-", nodeID.String(), isOpaque)
	if idx := slices.IndexFunc(hosts, func(h inventory.Host) bool {
		return h.ID().String() == base && h.Endpoint().Equal(ep) && h.SyncSource().IsNone() && len(h.Aliases()) == 0
	}); idx >= 0 {
		return hosts, hosts[idx].ID(), nil
	}
	hostID, err := inventory.ParseHostID(nextUnusedDerivedID("host-", nodeID.String(), isOpaque, collectUsedHostNames(hosts)))
	if err != nil {
		return nil, algebraic.Zero[inventory.HostID](), err
	}
	host, err := inventory.NewHost(inventory.HostSpec{ID: hostID, Endpoint: ep})
	if err != nil {
		return nil, algebraic.Zero[inventory.HostID](), err
	}
	return append(hosts, host), hostID, nil
}

func AllocateAdHocIdentityID(idents []inventory.Identity, nodeID string, isOpaque bool) (inventory.IdentityID, error) {
	return inventory.ParseIdentityID(nextUnusedDerivedID("id-", nodeID, isOpaque, collectUsedIdentityNames(idents)))
}
