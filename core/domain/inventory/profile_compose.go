package inventory

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

func (g Graph) Profiles() []Profile {
	if g.valid {
		return slices.Clone(g.profiles)
	}
	return nil
}
func (g Graph) DefaultIdentity() algebraic.Option[IdentityID] {
	return algebraic.OrZero(g.valid, g.defaultIdentity)
}
func (g Graph) LookupProfile(id ProfileID) (Profile, bool) {
	var zero Profile
	if !g.valid || !id.IsValid() {
		return zero, false
	}
	pos, ok := g.profileIndex[id]
	if !ok || pos < 0 || pos >= len(g.profiles) {
		return zero, false
	}
	return g.profiles[pos], true
}

func (g Graph) resolveNodeProfiles(n Node) ([]Profile, bool) {
	if !g.valid || !n.IsValid() {
		return nil, false
	}
	if len(n.profiles) == 0 {
		return nil, true
	}
	out := make([]Profile, len(n.profiles))
	for i, pid := range n.profiles {
		p, ok := g.LookupProfile(pid)
		if !ok {
			return nil, false
		}
		out[i] = p
	}
	return out, true
}

func resolveEffectiveIdentityFromSlices(n Node, profiles []Profile, profileIdx map[ProfileID]int, defIdent algebraic.Option[IdentityID]) (IdentityID, bool) {
	var zeroID IdentityID
	if id, ok := n.identityRef.Get(); ok {
		return id, id.IsValid()
	}
	for _, pid := range n.profiles {
		pos, ok := profileIdx[pid]
		if !ok || pos < 0 || pos >= len(profiles) {
			return zeroID, false
		}
		if id, has := profiles[pos].IdentityRef().Get(); has {
			return id, id.IsValid()
		}
	}
	return defIdent.Get()
}

func (g Graph) EffectiveNodeIdentity(n Node) (IdentityID, bool) {
	var zeroID IdentityID
	if !g.valid || !n.IsValid() {
		return zeroID, false
	}
	return resolveEffectiveIdentityFromSlices(n, g.profiles, g.profileIndex, g.defaultIdentity)
}

func (g Graph) EffectiveNodeProxy(n Node) option.ProxyRoute {
	profs, ok := g.resolveNodeProfiles(n)
	if !ok {
		return option.NewProxyDisabled()
	}
	if len(profs) == 0 {
		return n.Proxy()
	}
	layers := make([]option.ProxyRoute, 0, len(profs)+1)
	layers = append(layers, n.Proxy())
	for _, p := range profs {
		layers = append(layers, p.Proxy())
	}
	return option.FoldProxyRoutes(layers...)
}

func foldProfileOptions(profs []Profile) option.OptionLayer {
	if len(profs) == 0 {
		return option.UnsetOptionLayer()
	}
	layers := make([]option.OptionLayer, len(profs))
	for i, p := range profs {
		layers[i] = p.Options()
	}
	return option.FoldOptionLayers(layers...)
}

func (g Graph) EffectiveNodeProfileOptions(n Node) option.OptionLayer {
	profs, ok := g.resolveNodeProfiles(n)
	if !ok {
		return option.UnsetOptionLayer()
	}
	return foldProfileOptions(profs)
}

func (g Graph) EffectiveNodeOptions(n Node) option.OptionLayer {
	profs, ok := g.resolveNodeProfiles(n)
	if !ok {
		return option.UnsetOptionLayer()
	}
	return n.Options().Compose(foldProfileOptions(profs))
}

func (g Graph) EffectiveNodeExecution(n Node) algebraic.Option[execution.LaunchProfile] {
	profs, ok := g.resolveNodeProfiles(n)
	if !ok {
		return algebraic.None[execution.LaunchProfile]()
	}
	if n.execution.IsSome() {
		return n.execution
	}
	for _, p := range profs {
		if p.Execution().IsSome() {
			return p.Execution()
		}
	}
	return algebraic.None[execution.LaunchProfile]()
}

func (g Graph) EffectiveNodePrivilege(n Node) (algebraic.Option[PrivilegePolicy], algebraic.Option[secret.Ref]) {
	profs, ok := g.resolveNodeProfiles(n)
	if !ok {
		return algebraic.None[PrivilegePolicy](), algebraic.None[secret.Ref]()
	}
	if priv, has := n.privilege.Get(); has {
		if priv.Method() == PrivilegePolicyNone {
			return n.privilege, algebraic.None[secret.Ref]()
		}
		return n.privilege, n.privilegePasswordRef
	}
	for _, p := range profs {
		if pPriv, has := p.Privilege().Get(); has {
			if pPriv.Method() == PrivilegePolicyNone {
				return p.Privilege(), algebraic.None[secret.Ref]()
			}
			if n.privilegePasswordRef.IsSome() {
				return p.Privilege(), n.privilegePasswordRef
			}
			return p.Privilege(), p.PrivilegePasswordRef()
		}
	}
	return algebraic.None[PrivilegePolicy](), n.privilegePasswordRef
}

func (g Graph) EffectiveNodeTags(n Node) []Tag {
	profs, ok := g.resolveNodeProfiles(n)
	if !ok {
		return nil
	}
	out := slices.Clone(n.tags)
	for _, p := range profs {
		out = append(out, p.Tags()...)
	}
	if h, found := g.LookupHost(n.hostRef.String()); found {
		out = append(out, h.tags...)
	}
	if len(out) == 0 {
		return nil
	}
	slices.SortFunc(out, Tag.Compare)
	return slices.CompactFunc(out, Tag.Equal)
}
