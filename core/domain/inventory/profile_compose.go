package inventory

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

// Profiles、DefaultIdentity 与 LookupProfile 提供资产图模板与默认兜底身份的只读访问。
func (g Graph) Profiles() []Profile { return pickIf(g.valid, slices.Clone(g.profiles), nil) }
func (g Graph) DefaultIdentity() algebraic.Option[IdentityID] {
	return pickIf(g.valid, g.defaultIdentity, algebraic.None[IdentityID]())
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

// EffectiveNodeIdentity 按 Node > Profiles[0..k-1] > Graph.DefaultIdentity 顺序解析节点有效身份；失败关闭返回 false。
func (g Graph) EffectiveNodeIdentity(n Node) (IdentityID, bool) {
	var zeroID IdentityID
	if !g.valid || !n.IsValid() {
		return zeroID, false
	}
	return resolveEffectiveIdentityFromSlices(n, g.profiles, g.profileIndex, g.defaultIdentity)
}

// EffectiveNodeProxy 折叠 [Node.Proxy, Profiles[0..k-1].Proxy]（区分 ProxyDisabled 与 ProxyJumpDisabled）；无效返回 NewProxyDisabled()。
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

// EffectiveNodeProfileOptions 仅折叠 [Profiles[0..k-1].Options]，供 4 槽选项求解器第 3 槽位使用。
func (g Graph) EffectiveNodeProfileOptions(n Node) option.OptionLayer {
	profs, ok := g.resolveNodeProfiles(n)
	if !ok || len(profs) == 0 {
		return option.UnsetOptionLayer()
	}
	layers := make([]option.OptionLayer, len(profs))
	for i, p := range profs {
		layers[i] = p.Options()
	}
	return option.FoldOptionLayers(layers...)
}

// EffectiveNodeOptions 按 [Node.Options, Profiles[0..k-1].Options] 折叠节点及模板全部选项层。
func (g Graph) EffectiveNodeOptions(n Node) option.OptionLayer {
	if !g.valid || !n.IsValid() {
		return option.UnsetOptionLayer()
	}
	return n.Options().Compose(g.EffectiveNodeProfileOptions(n))
}

// EffectiveNodeExecution 在 [Node, Profiles[0..k-1]] 中选取首个声明 Execution 的层。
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

// EffectiveNodePrivilege 按 ADR-021 R-M1 成对原子组合节点及有序模板的提权策略与提权凭据：
// 首个声明 Privilege 的层原子决定 (Privilege, Ref)，绝不从更低层拼接 Ref；若 Node 未设 Privilege 仅设 Ref
// 而胜出模板为 PrivilegePolicyNone，强制清零 Ref；若 Node 自身为 PrivilegePolicyNone 亦清零 Ref。
func (g Graph) EffectiveNodePrivilege(n Node) (algebraic.Option[PrivilegePolicy], algebraic.Option[secret.Ref]) {
	profs, ok := g.resolveNodeProfiles(n)
	if !ok {
		return algebraic.None[PrivilegePolicy](), algebraic.None[secret.Ref]()
	}
	if priv, has := n.privilege.Get(); has {
		return n.privilege, pickIf(priv.Method() == PrivilegePolicyNone, algebraic.None[secret.Ref](), n.privilegePasswordRef)
	}
	for _, p := range profs {
		if pPriv, has := p.Privilege().Get(); has {
			if pPriv.Method() == PrivilegePolicyNone {
				return p.Privilege(), algebraic.None[secret.Ref]()
			}
			return p.Privilege(), pickIf(n.privilegePasswordRef.IsSome(), n.privilegePasswordRef, p.PrivilegePasswordRef())
		}
	}
	return algebraic.None[PrivilegePolicy](), n.privilegePasswordRef
}

// EffectiveNodeTags 计算节点有效标签并集 Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags（字典序去重）。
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
