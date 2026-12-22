package inventory

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// resolvePreferProfileIdentity rewrites nodes flagged with PreferProfileIdentityNodes
// against the authoritative graph snapshot: when a mounted profile provides an identity,
// the node inherits it instead of creating a shadowing fallback identity, and any
// unused fallback identity is dropped from the staged bundle.
func resolvePreferProfileIdentity(existing Graph, bundle ImportBundle) (ImportBundle, error) {
	if len(bundle.preferProfileIdentityNodes) == 0 || len(bundle.nodes) == 0 {
		return bundle, nil
	}
	preferSet := make(map[NodeID]bool, len(bundle.preferProfileIdentityNodes))
	for _, nid := range bundle.preferProfileIdentityNodes {
		preferSet[nid] = true
	}
	existingIdents := indexByKey(existing.identities, 0, Identity.ID)
	bundleIdents := indexByKey(bundle.identities, 0, Identity.ID)

	nodes := slices.Clone(bundle.nodes)
	warnings := slices.Clone(bundle.warnings)
	dropped := make(map[IdentityID]bool)
	changed := false

	for i, n := range nodes {
		if !preferSet[n.id] || len(n.profiles) == 0 {
			continue
		}
		fbIID, hasFB := n.identityRef.Get()
		if !hasFB {
			continue
		}
		profID, profIID, found := firstMountedProfileIdentity(n.profiles, existing)
		if !found {
			continue
		}
		rewritten, err := cloneNodeWithoutIdentity(n)
		if err != nil {
			continue
		}
		nodes[i] = rewritten
		dropped[fbIID] = true
		changed = true
		w, err := buildProfileOverrideWarning(n.id, profID, profIID, fbIID, existingIdents, bundleIdents)
		if err != nil {
			return ImportBundle{}, err
		}
		if w.IsValid() {
			warnings = append(warnings, w)
		}
	}
	if !changed {
		return bundle, nil
	}
	// Retain any fallback identity still referenced by another node in the bundle.
	for _, n := range nodes {
		if iid, has := n.identityRef.Get(); has {
			delete(dropped, iid)
		}
	}
	idents := make([]Identity, 0, len(bundle.identities))
	for _, id := range bundle.identities {
		if !dropped[id.id] {
			idents = append(idents, id)
		}
	}
	next := bundle
	next.nodes = nodes
	next.identities = idents
	next.warnings = warnings
	return next, nil
}

func firstMountedProfileIdentity(profiles []ProfileID, existing Graph) (ProfileID, IdentityID, bool) {
	var zeroP ProfileID
	var zeroI IdentityID
	for _, pid := range profiles {
		pos, ok := existing.profileIndex[pid]
		if !ok || pos < 0 || pos >= len(existing.profiles) {
			return zeroP, zeroI, false
		}
		if iid, has := existing.profiles[pos].IdentityRef().Get(); has && iid.IsValid() {
			return pid, iid, true
		}
	}
	return zeroP, zeroI, false
}

func cloneNodeWithoutIdentity(n Node) (Node, error) {
	return NewNode(NodeSpec{
		ID: n.id, HostRef: n.hostRef, IdentityRef: algebraic.None[IdentityID](),
		Profiles: n.profiles, Aliases: n.aliases, Tags: n.tags,
		Proxy: n.proxy, Execution: n.execution, Options: n.options,
		Privilege: n.privilege, PrivilegePasswordRef: n.privilegePasswordRef,
		Origin: n.origin, SyncSource: n.syncSource, Description: n.description,
	})
}

func buildProfileOverrideWarning(
	nid NodeID,
	profID ProfileID,
	profIID, fbIID IdentityID,
	existingIdents, bundleIdents map[IdentityID]Identity,
) (ImportWarning, error) {
	profIdent, okP := existingIdents[profIID]
	fbIdent, okF := bundleIdents[fbIID]
	if !okP || !okF || profIdent.User().Equal(fbIdent.User()) {
		return ImportWarning{}, nil
	}
	msg := domi18n.NewMessage(
		domi18n.KeyInventoryWarnProfileIdentOverrideUser,
		domi18n.BoundStr("profile", profID.String()),
		domi18n.BoundStr("profile_identity", profIID.String()),
		domi18n.BoundStr("profile_user", profIdent.User().String()),
		domi18n.BoundStr("row_user", fbIdent.User().String()),
	)
	return NewLocalizedImportWarning("table_profile_identity_overrides_user", nid.String(), msg)
}
