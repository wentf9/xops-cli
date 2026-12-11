package credutil

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

func RebuildGraphWithKnownStores(g inventory.Graph, knownStores []string) (z inventory.Graph, err error) {
	if !g.IsValid() {
		return z, inventory.ErrInvalidGraph
	}
	nodes := g.Nodes()
	profiles := g.Profiles()
	return inventory.NewGraph(inventory.GraphSpec{
		Hosts:           g.Hosts(),
		Identities:      g.Identities(),
		Profiles:        profiles,
		DefaultIdentity: g.DefaultIdentity(),
		Nodes:           nodes,
		KnownStores:     knownStores,
		MaxJumpDepth:    effectiveRebuildMaxJumpDepth(nodes, profiles),
	})
}

func RebuildGraphWithIdentities(g inventory.Graph, idents []inventory.Identity, knownStores []string) (z inventory.Graph, err error) {
	return RebuildGraphEntities(g, g.Hosts(), idents, g.Profiles(), knownStores)
}

func RebuildGraphEntities(
	g inventory.Graph,
	hosts []inventory.Host,
	idents []inventory.Identity,
	profiles []inventory.Profile,
	knownStores []string,
) (z inventory.Graph, err error) {
	if !g.IsValid() {
		return z, inventory.ErrInvalidGraph
	}
	nodes := g.Nodes()
	return inventory.NewGraph(inventory.GraphSpec{
		Hosts:           hosts,
		Identities:      idents,
		Profiles:        profiles,
		DefaultIdentity: g.DefaultIdentity(),
		Nodes:           nodes,
		KnownStores:     knownStores,
		MaxJumpDepth:    effectiveRebuildMaxJumpDepth(nodes, profiles),
	})
}

func EnforceGraphKnownStores(g inventory.Graph, knownStores []string) (z inventory.Graph, err error) {
	if !g.IsValid() {
		return z, inventory.ErrInvalidGraph
	}
	if err := g.ValidateSecretStores(knownStores); err != nil {
		return z, err
	}
	if !slices.Equal(g.KnownStores(), knownStores) {
		return RebuildGraphWithKnownStores(g, knownStores)
	}
	return g, nil
}

func PrepareMutateSnapshot(snap ports.InventorySnapshot, knownStores []string) ports.InventorySnapshot {
	if !snap.IsValid() {
		return snap
	}
	g := snap.Graph()
	if slices.Equal(g.KnownStores(), knownStores) {
		return snap
	}
	if rebuilt, err := RebuildGraphWithKnownStores(g, knownStores); err == nil {
		if nextSnap, sErr := ports.NewInventorySnapshot(snap.Revision(), rebuilt); sErr == nil {
			return nextSnap
		}
	}
	if len(g.KnownStores()) > 0 {
		merged := MergeSortedUniqueStrings(g.KnownStores(), knownStores)
		if rebuilt, err := RebuildGraphWithKnownStores(g, merged); err == nil {
			if nextSnap, sErr := ports.NewInventorySnapshot(snap.Revision(), rebuilt); sErr == nil {
				return nextSnap
			}
		}
	}
	return snap
}

func ReplaceSecretRefInGraph(g inventory.Graph, oldRef, newRef secret.Ref, invalidErr error) (z inventory.Graph, count int, err error) {
	if !g.IsValid() || !oldRef.IsValid() || !newRef.IsValid() || oldRef.Equal(newRef) {
		return z, 0, domi18n.EF(invalidErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "graph/oldRef/newRef"))
	}
	return ReplaceSecretRefsInGraph(g, map[secret.Ref]secret.Ref{oldRef: newRef}, invalidErr)
}

func ReplaceSecretRefsInGraph(
	g inventory.Graph,
	replacements map[secret.Ref]secret.Ref,
	invalidErr error,
) (z inventory.Graph, count int, err error) {
	if err := validateGraphReplacements(g, replacements, invalidErr); err != nil {
		return z, 0, err
	}
	nextIdents, identCount, err := replaceSecretInIdentities(g.Identities(), replacements)
	if err != nil {
		return z, 0, err
	}
	nextProfiles, profCount, err := replaceSecretInProfiles(g.Profiles(), replacements)
	if err != nil {
		return z, 0, err
	}
	nextNodes, nodeCount, err := replaceSecretInNodes(g.Nodes(), replacements)
	if err != nil {
		return z, 0, err
	}
	nextGraph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           g.Hosts(),
		Identities:      nextIdents,
		Profiles:        nextProfiles,
		DefaultIdentity: g.DefaultIdentity(),
		Nodes:           nextNodes,
		KnownStores:     g.KnownStores(),
		MaxJumpDepth:    effectiveRebuildMaxJumpDepth(nextNodes, nextProfiles),
	})
	if err != nil {
		return z, 0, err
	}
	return nextGraph, identCount + profCount + nodeCount, nil
}

func validateGraphReplacements(g inventory.Graph, replacements map[secret.Ref]secret.Ref, invalidErr error) error {
	if !g.IsValid() || len(replacements) == 0 {
		return domi18n.EF(invalidErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "graph/replacements"))
	}
	keys := make([]secret.Ref, 0, len(replacements))
	for oldRef, newRef := range replacements {
		if !oldRef.IsValid() || !newRef.IsValid() || oldRef.Equal(newRef) {
			return domi18n.EF(invalidErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "graph/replacements"))
		}
		keys = append(keys, oldRef)
	}
	knownStores := g.KnownStores()
	if len(knownStores) == 0 {
		return nil
	}
	slices.SortFunc(keys, secret.Ref.Compare)
	for _, oldRef := range keys {
		newRef := replacements[oldRef]
		if !slices.Contains(knownStores, newRef.Store()) {
			return domi18n.EF(inventory.ErrUnknownSecretStore, domi18n.KeyUCCredStoreUnknown, domi18n.BoundStr("store", newRef.Store()))
		}
	}
	return nil
}

func effectiveRebuildMaxJumpDepth(nodes []inventory.Node, profiles []inventory.Profile) int {
	return max(inventory.DefaultMaxJumpDepth, len(nodes)+len(profiles))
}

func replaceSecretInIdentities(idents []inventory.Identity, replacements map[secret.Ref]secret.Ref) ([]inventory.Identity, int, error) {
	out := make([]inventory.Identity, len(idents))
	replaced := 0
	for i, id := range idents {
		nextAuth, n, err := replaceSecretInAuth(id.Auth(), replacements)
		if err != nil {
			return nil, 0, err
		}
		if n == 0 {
			out[i] = id
			continue
		}
		updated, err := inventory.NewIdentity(inventory.IdentitySpec{
			ID: id.ID(), User: id.User(), Auth: nextAuth, Description: id.Description(),
			Tags: id.Tags(), SyncSource: id.SyncSource(),
		})
		if err != nil {
			return nil, 0, err
		}
		out[i] = updated
		replaced += n
	}
	return out, replaced, nil
}

func replaceSecretInAuth(auth inventory.AuthMethod, replacements map[secret.Ref]secret.Ref) (inventory.AuthMethod, int, error) {
	switch v := auth.(type) {
	case *inventory.AuthPassword:
		ref, ok := v.PasswordRef().Get()
		if !ok {
			return v, 0, nil
		}
		newRef, hit := replacements[ref]
		if !hit {
			return v, 0, nil
		}
		next, err := inventory.NewAuthPassword(newRef)
		return next, 1, err
	case *inventory.AuthPrivateKey:
		return replaceSecretInPrivateKey(v, replacements)
	case *inventory.AuthAgent:
		return v, 0, nil
	case *inventory.AuthKeyboardInteractive:
		return replaceSecretInKI(v, replacements)
	case *inventory.AuthComposite:
		return replaceSecretInComposite(v, replacements)
	default:
		return nil, 0, inventory.ErrInvalidAuthMethod
	}
}

func replaceSecretInPrivateKey(v *inventory.AuthPrivateKey, replacements map[secret.Ref]secret.Ref) (inventory.AuthMethod, int, error) {
	pb, ok := v.Passphrase().Get()
	if !ok {
		return v, 0, nil
	}
	newRef, hit := replacements[pb.PassphraseRef()]
	if !hit {
		return v, 0, nil
	}
	nextBind, err := inventory.NewKeyPassphraseBinding(newRef, pb.KeyFingerprint())
	if err != nil {
		return nil, 0, err
	}
	next, err := inventory.NewAuthPrivateKey(v.KeyPaths(), algebraic.Some(nextBind), v.CertPaths())
	return next, 1, err
}

func replaceSecretInKI(v *inventory.AuthKeyboardInteractive, replacements map[secret.Ref]secret.Ref) (inventory.AuthMethod, int, error) {
	rules := v.Rules()
	nextRules := make([]inventory.ChallengeRule, len(rules))
	replaced := 0
	for i, r := range rules {
		nr, n, err := replaceSecretInRule(r, replacements)
		if err != nil {
			return nil, 0, err
		}
		nextRules[i] = nr
		replaced += n
	}
	if replaced == 0 {
		return v, 0, nil
	}
	ne, err := algebraic.NonEmptyFromSlice(nextRules)
	if err != nil {
		return nil, 0, err
	}
	next, err := inventory.NewAuthKeyboardInteractive(ne)
	return next, replaced, err
}

func replaceSecretInRule(r inventory.ChallengeRule, replacements map[secret.Ref]secret.Ref) (inventory.ChallengeRule, int, error) {
	meta := inventory.ChallengeRuleMeta{
		Name: r.Name(), PromptPattern: r.PromptPattern(), InstructionPattern: r.InstructionPattern(),
	}
	switch v := r.(type) {
	case *inventory.RuleTOTP:
		newRef, hit := replacements[v.TOTPSecretRef()]
		if !hit {
			return v, 0, nil
		}
		next, err := inventory.NewRuleTOTP(meta, newRef)
		return next, 1, err
	case *inventory.RuleSecretRef:
		newRef, hit := replacements[v.SecretRef()]
		if !hit {
			return v, 0, nil
		}
		next, err := inventory.NewRuleSecretRef(meta, newRef)
		return next, 1, err
	case *inventory.RuleCommand, *inventory.RuleLoginPassword:
		return v, 0, nil
	default:
		return nil, 0, inventory.ErrInvalidChallengeRule
	}
}

func replaceSecretInComposite(v *inventory.AuthComposite, replacements map[secret.Ref]secret.Ref) (inventory.AuthMethod, int, error) {
	subs := v.Methods()
	nextSubs := make([]inventory.AuthMethod, len(subs))
	replaced := 0
	for i, sub := range subs {
		ns, n, err := replaceSecretInAuth(sub, replacements)
		if err != nil {
			return nil, 0, err
		}
		nextSubs[i] = ns
		replaced += n
	}
	if replaced == 0 {
		return v, 0, nil
	}
	ne, err := algebraic.NonEmptyFromSlice(nextSubs)
	if err != nil {
		return nil, 0, err
	}
	next, err := inventory.NewAuthComposite(ne)
	return next, replaced, err
}

func replaceSecretInProfiles(profiles []inventory.Profile, replacements map[secret.Ref]secret.Ref) ([]inventory.Profile, int, error) {
	out := make([]inventory.Profile, len(profiles))
	replaced := 0
	for i, p := range profiles {
		ref, ok := p.PrivilegePasswordRef().Get()
		if !ok {
			out[i] = p
			continue
		}
		newRef, hit := replacements[ref]
		if !hit {
			out[i] = p
			continue
		}
		updated, err := inventory.NewProfile(inventory.ProfileSpec{
			ID: p.ID(), IdentityRef: p.IdentityRef(), Proxy: p.Proxy(), Options: p.Options(),
			Execution: p.Execution(), Privilege: p.Privilege(), PrivilegePasswordRef: algebraic.Some(newRef),
			Tags: p.Tags(), Description: p.Description(),
		})
		if err != nil {
			return nil, 0, err
		}
		out[i] = updated
		replaced++
	}
	return out, replaced, nil
}

func replaceSecretInNodes(nodes []inventory.Node, replacements map[secret.Ref]secret.Ref) ([]inventory.Node, int, error) {
	out := make([]inventory.Node, len(nodes))
	replaced := 0
	for i, n := range nodes {
		ref, ok := n.PrivilegePasswordRef().Get()
		if !ok {
			out[i] = n
			continue
		}
		newRef, hit := replacements[ref]
		if !hit {
			out[i] = n
			continue
		}
		updated, err := inventory.NewNode(inventory.NodeSpec{
			ID: n.ID(), HostRef: n.HostRef(), IdentityRef: n.IdentityRef(), Profiles: n.Profiles(),
			Aliases: n.Aliases(), Tags: n.Tags(), Proxy: n.Proxy(), Execution: n.Execution(),
			Options: n.Options(), Privilege: n.Privilege(), PrivilegePasswordRef: algebraic.Some(newRef),
			Origin: n.Origin(), SyncSource: n.SyncSource(), Description: n.Description(),
		})
		if err != nil {
			return nil, 0, err
		}
		out[i] = updated
		replaced++
	}
	return out, replaced, nil
}
