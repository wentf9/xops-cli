package invmutate

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/gate"
)

func rewriteProfilesForBatchRename(
	profiles []inventory.Profile,
	strMap, oldByStr map[string]inventory.NodeID,
	cascadeRefs bool,
	guard GuardInput,
) ([]inventory.Profile, map[inventory.NodeID][]inventory.ProfileID, error) {
	if !cascadeRefs || len(profiles) == 0 {
		return profiles, nil, nil
	}
	profHits := make(map[inventory.NodeID][]inventory.ProfileID)
	next := make([]inventory.Profile, 0, len(profiles))
	for _, p := range profiles {
		rebuilt, err := rewriteSingleProfileForRename(p, strMap, oldByStr, guard, profHits)
		if err != nil {
			return nil, nil, err
		}
		next = append(next, rebuilt)
	}
	return next, profHits, nil
}

func rewriteSingleProfileForRename(
	p inventory.Profile,
	strMap, oldByStr map[string]inventory.NodeID,
	guard GuardInput,
	profHits map[inventory.NodeID][]inventory.ProfileID,
) (inventory.Profile, error) {
	hitOlds := make(map[inventory.NodeID]bool)
	rewritten, changed, err := option.RewriteProxyJumpHops(p.Proxy(), func(host string) (string, bool) {
		newID, ok := strMap[host]
		if !ok {
			return "", false
		}
		hitOlds[oldByStr[host]] = true
		return newID.String(), true
	})
	if err != nil {
		return algebraic.Zero[inventory.Profile](), err
	}
	if !changed {
		return p, nil
	}
	if guard.IsStrictAgentOrMCP() && len(guard.AdHocRules.ReferencesProfile(p.ID())) > 0 {
		return algebraic.Zero[inventory.Profile](), domi18n.EF(gate.ErrAuthorizationDenied,
			domi18n.KeyUCInvAdHocRuleProfileProtected, domi18n.BoundStr("profile", p.ID().String()))
	}
	rebuilt, err := rebuildProfileWithProxy(p, rewritten)
	if err != nil {
		return algebraic.Zero[inventory.Profile](), err
	}
	for oldID := range hitOlds {
		profHits[oldID] = append(profHits[oldID], p.ID())
	}
	return rebuilt, nil
}

func rewriteProfileAliasHopsToCanonical(
	profiles []inventory.Profile,
	removedSet map[string]bool,
	targetID inventory.NodeID,
	guard GuardInput,
) ([]inventory.Profile, []inventory.ProfileID, error) {
	if len(profiles) == 0 {
		return profiles, nil, nil
	}
	out := make([]inventory.Profile, 0, len(profiles))
	var rewrittenIDs []inventory.ProfileID
	for _, p := range profiles {
		proxy, changed, err := option.RewriteProxyJumpHops(p.Proxy(), func(host string) (string, bool) {
			if removedSet[host] {
				return targetID.String(), true
			}
			return "", false
		})
		if err != nil {
			return nil, nil, err
		}
		if !changed {
			out = append(out, p)
			continue
		}
		if guard.IsStrictAgentOrMCP() && len(guard.AdHocRules.ReferencesProfile(p.ID())) > 0 {
			return nil, nil, domi18n.EF(gate.ErrAuthorizationDenied,
				domi18n.KeyUCInvAdHocRuleProfileProtected, domi18n.BoundStr("profile", p.ID().String()))
		}
		rebuilt, err := rebuildProfileWithProxy(p, proxy)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, rebuilt)
		rewrittenIDs = append(rewrittenIDs, p.ID())
	}
	return out, rewrittenIDs, nil
}

func rebuildProfileWithProxy(orig inventory.Profile, proxy option.ProxyRoute) (inventory.Profile, error) {
	return inventory.NewProfile(inventory.ProfileSpec{
		ID:                   orig.ID(),
		IdentityRef:          orig.IdentityRef(),
		Proxy:                proxy,
		Options:              orig.Options(),
		Execution:            orig.Execution(),
		Privilege:            orig.Privilege(),
		PrivilegePasswordRef: orig.PrivilegePasswordRef(),
		Tags:                 orig.Tags(),
		Description:          orig.Description(),
	})
}

func sortDedupProfileIDs(in []inventory.ProfileID) []inventory.ProfileID {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.SortFunc(out, inventory.ProfileID.Compare)
	return slices.CompactFunc(out, inventory.ProfileID.Equal)
}
