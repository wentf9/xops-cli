package invresolve

import (
	"maps"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/targetparse"
	"github.com/wentf9/xops-cli/core/ports"
)

// ManagedGraphIndex 为单次目标解析缓存只读资产图的一等 O(1) 内存索引：
// 覆盖主机 ID/别名、身份、复用模板 Profile、默认兜底身份、节点 ID/别名以及按 NodeID 预排序的主机与端点反查切片。
type ManagedGraphIndex struct {
	hosts           map[inventory.HostID]inventory.Host
	identities      map[inventory.IdentityID]inventory.Identity
	profiles        map[inventory.ProfileID]inventory.Profile
	defaultIdentity algebraic.Option[inventory.IdentityID]
	byID, byAlias   map[string]inventory.Node
	hostByKey       map[string]inventory.HostID
	nodesByHost     map[inventory.HostID][]inventory.Node
	nodesByEndpoint map[string][]inventory.Node
}

// HydratedManagedNode 承载单个托管节点经 Profiles 与 DefaultIdentity 组合水化后的完整有效实体与属性快照（ADR-021 R-B7）。
type HydratedManagedNode struct {
	Node                 inventory.Node
	Host                 inventory.Host
	Identity             inventory.Identity
	ProfileTags          []inventory.Tag
	EffectiveProxy       option.ProxyRoute
	ProfileOptions       option.OptionLayer
	EffectiveExecution   algebraic.Option[execution.LaunchProfile]
	EffectivePrivilege   algebraic.Option[inventory.PrivilegePolicy]
	EffectivePrivPassRef algebraic.Option[secret.Ref]
}

// AdHocProfileMatch 承载末跳 OriginAdHoc 命中顶层只读 AdHocRule 并加载对应 Profile 后的纯内存解析产物（ADR-021 R-B3）。
type AdHocProfileMatch struct {
	Rule           inventory.AdHocRule
	Profile        inventory.Profile
	Identity       algebraic.Option[inventory.Identity]
	MatchedHost    netaddr.CanonicalHost
	BoundEndpoint  netaddr.Endpoint
	Layer          option.OptionLayer
	NeedsCredGuard bool
}

// BuildManagedGraphIndex 从资产图快照构建目标解析一等内存索引（同步索引 Profiles 与 DefaultIdentity）。
func BuildManagedGraphIndex(g inventory.Graph) *ManagedGraphIndex {
	idx := &ManagedGraphIndex{
		hosts:           make(map[inventory.HostID]inventory.Host, len(g.Hosts())),
		identities:      make(map[inventory.IdentityID]inventory.Identity, len(g.Identities())),
		profiles:        make(map[inventory.ProfileID]inventory.Profile, len(g.Profiles())),
		defaultIdentity: g.DefaultIdentity(),
		byID:            make(map[string]inventory.Node, len(g.Nodes())),
		byAlias:         make(map[string]inventory.Node, len(g.Nodes())),
	}
	for _, h := range g.Hosts() {
		idx.hosts[h.ID()] = h
	}
	for _, id := range g.Identities() {
		idx.identities[id.ID()] = id
	}
	for _, p := range g.Profiles() {
		idx.profiles[p.ID()] = p
	}
	for _, n := range g.Nodes() {
		idx.byID[n.ID().String()] = n
	}
	idx.rebuildSecondaryIndexes()
	return idx
}

// OverlayStagedEntities 在内存索引上叠加未落盘首连暂存的 Host/Identity/Node 实体并同步透传 Profiles 与 DefaultIdentity（零写盘）。
func OverlayStagedEntities(idx *ManagedGraphIndex, stagedHost algebraic.Option[inventory.Host], stagedIdent algebraic.Option[inventory.Identity], stagedNode inventory.Node) *ManagedGraphIndex {
	next := &ManagedGraphIndex{
		hosts:      map[inventory.HostID]inventory.Host{},
		identities: map[inventory.IdentityID]inventory.Identity{},
		profiles:   map[inventory.ProfileID]inventory.Profile{},
		byID:       map[string]inventory.Node{},
		byAlias:    map[string]inventory.Node{},
	}
	if idx != nil {
		maps.Copy(next.hosts, idx.hosts)
		maps.Copy(next.identities, idx.identities)
		maps.Copy(next.profiles, idx.profiles)
		next.defaultIdentity = idx.defaultIdentity
		maps.Copy(next.byID, idx.byID)
	}
	if h, ok := stagedHost.Get(); ok {
		next.hosts[h.ID()] = h
	}
	if id, ok := stagedIdent.Get(); ok {
		next.identities[id.ID()] = id
	}
	next.byID[stagedNode.ID().String()] = stagedNode
	next.rebuildSecondaryIndexes()
	return next
}

func (idx *ManagedGraphIndex) rebuildSecondaryIndexes() {
	idx.byAlias = make(map[string]inventory.Node, len(idx.byID))
	idx.hostByKey = make(map[string]inventory.HostID, len(idx.hosts)*2)
	idx.nodesByHost = make(map[inventory.HostID][]inventory.Node, len(idx.hosts))
	idx.nodesByEndpoint = make(map[string][]inventory.Node, len(idx.hosts))

	for _, h := range idx.hosts {
		idx.hostByKey[h.ID().String()] = h.ID()
		for _, a := range h.Aliases() {
			idx.hostByKey[a.String()] = h.ID()
		}
	}
	sortedNodes := make([]inventory.Node, 0, len(idx.byID))
	for _, n := range idx.byID {
		sortedNodes = append(sortedNodes, n)
	}
	slices.SortFunc(sortedNodes, func(a, b inventory.Node) int { return a.ID().Compare(b.ID()) })
	for _, n := range sortedNodes {
		for _, a := range n.Aliases() {
			idx.byAlias[a.String()] = n
		}
		idx.nodesByHost[n.HostRef()] = append(idx.nodesByHost[n.HostRef()], n)
		if h, ok := idx.hosts[n.HostRef()]; ok && h.IsValid() {
			epKey := h.Endpoint().String()
			idx.nodesByEndpoint[epKey] = append(idx.nodesByEndpoint[epKey], n)
		}
	}
}

// HasManagedSymbol 报告原始符号名是否精确命中当前托管资产图中的任意 NodeID、Node.Aliases、HostID 或 Host.Aliases。
func (idx *ManagedGraphIndex) HasManagedSymbol(name string) bool {
	if idx == nil || name == "" {
		return false
	}
	if _, ok := idx.byID[name]; ok {
		return true
	}
	if _, ok := idx.byAlias[name]; ok {
		return true
	}
	_, ok := idx.hostByKey[name]
	return ok
}

// LookupProfile 在内存索引中按 ProfileID 检索复用模板；索引为空或未命中返回 false。
func (idx *ManagedGraphIndex) LookupProfile(id inventory.ProfileID) (inventory.Profile, bool) {
	if idx == nil || !id.IsValid() {
		return ZeroVal[inventory.Profile](), false
	}
	p, ok := idx.profiles[id]
	return p, ok && p.IsValid()
}

// LookupIdentity 在内存索引中按 IdentityID 检索认证身份；索引为空或未命中返回 false。
func (idx *ManagedGraphIndex) LookupIdentity(id inventory.IdentityID) (inventory.Identity, bool) {
	if idx == nil || !id.IsValid() {
		return ZeroVal[inventory.Identity](), false
	}
	ident, ok := idx.identities[id]
	return ident, ok && ident.IsValid()
}

// ManagedCredentialScopeMatches 校验最终求解策略与有效用户是否严格保持在托管 Host/Identity 或 AdHocRule Profile 的凭据作用域内（INV-E2 / ADR-021 R-B3）：
//   - 若启用运行期 --dns-server / XOPS_DNS_SERVERS 覆写且绑定端点主机为 DNS 域名，须在任何主机相等早返回之前立即失败关闭；
//   - 最终端点（主机与端口）必须与绑定端点完全一致；
//   - 绑定用户为全量 fail-closed 必填项（无绑定用户或最终有效用户与绑定用户不等均返回 false）。
func ManagedCredentialScopeMatches(
	boundEP netaddr.Endpoint,
	boundUser algebraic.Option[option.Username],
	finalPolicy option.EffectivePolicy,
	effUser option.Username,
	hasDNSOverride bool,
) bool {
	if !boundEP.IsValid() || !finalPolicy.IsValid() || !effUser.IsValid() {
		return false
	}
	if hasDNSOverride && boundEP.Host().IsDNS() {
		return false
	}
	if !finalPolicy.Endpoint().Equal(boundEP) {
		return false
	}
	bu, hasUser := boundUser.Get()
	return hasUser && effUser.Equal(bu)
}

// ResolveBaselineAdHocUser 解析仅携带 PrivilegePasswordRef（无 IdentityRef）的 AdHocRule Profile 在无 CLI 覆写下的基线绑定用户：
// 优先采用全局 options.user，其次回退本机 EnvPort.LookupLocalIdentity().LocalUser()；两者均缺失时返回 None，由 INV-E2 守卫失败关闭剥离。
func ResolveBaselineAdHocUser(globalOpts option.OptionLayer, env ports.EnvPort) algebraic.Option[option.Username] {
	if u, ok := globalOpts.User().Get(); ok && u.IsValid() {
		return algebraic.Some(u)
	}
	if env != nil {
		if id, err := env.LookupLocalIdentity(); err == nil && id.IsValid() {
			if u, uErr := option.ParseUsername(id.LocalUser()); uErr == nil {
				return algebraic.Some(u)
			}
		}
	}
	return algebraic.None[option.Username]()
}

// Lookup 按节点 ID（优先）或别名检索受管节点并经 Profiles/DefaultIdentity 水化。
func (idx *ManagedGraphIndex) Lookup(name string) (HydratedManagedNode, bool, error) {
	if idx == nil {
		return HydratedManagedNode{}, false, nil
	}
	node, found := idx.byID[name]
	if !found {
		node, found = idx.byAlias[name]
	}
	if !found {
		return HydratedManagedNode{}, false, nil
	}
	hy, err := idx.hydrateNode(node)
	return hy, err == nil, err
}

func (idx *ManagedGraphIndex) hydrateNode(node inventory.Node) (HydratedManagedNode, error) {
	host, okH := idx.hosts[node.HostRef()]
	if !okH || !host.IsValid() {
		return HydratedManagedNode{}, domi18n.EF(inventory.ErrMissingAssetRef, domi18n.KeyInvNodeMissingAssetRef, domi18n.BoundStr("node", node.ID().String()))
	}
	profs, err := idx.resolveNodeProfiles(node)
	if err != nil {
		return HydratedManagedNode{}, err
	}
	ident, err := idx.resolveEffectiveIdentity(node, profs)
	if err != nil {
		return HydratedManagedNode{}, err
	}
	priv, privRef := composeEffectivePrivilege(node, profs)
	return HydratedManagedNode{
		Node:                 node,
		Host:                 host,
		Identity:             ident,
		ProfileTags:          collectProfileTags(profs),
		EffectiveProxy:       composeEffectiveProxy(node, profs),
		ProfileOptions:       composeProfileOptions(profs),
		EffectiveExecution:   composeEffectiveExecution(node, profs),
		EffectivePrivilege:   priv,
		EffectivePrivPassRef: privRef,
	}, nil
}

func (idx *ManagedGraphIndex) resolveNodeProfiles(node inventory.Node) ([]inventory.Profile, error) {
	ids := node.Profiles()
	if len(ids) == 0 {
		return nil, nil
	}
	out := make([]inventory.Profile, len(ids))
	for i, pid := range ids {
		p, ok := idx.LookupProfile(pid)
		if !ok {
			return nil, domi18n.EF(inventory.ErrMissingAssetRef, domi18n.KeyInventoryNodeMissingProfile,
				domi18n.BoundStr("node", node.ID().String()), domi18n.BoundStr("profile", pid.String()))
		}
		out[i] = p
	}
	return out, nil
}

func (idx *ManagedGraphIndex) resolveEffectiveIdentity(node inventory.Node, profs []inventory.Profile) (inventory.Identity, error) {
	effID, ok := resolveEffectiveIdentityID(node, profs, idx.defaultIdentity)
	if !ok {
		return ZeroVal[inventory.Identity](), domi18n.EF(inventory.ErrMissingAssetRef, domi18n.KeyInventoryNodeNoEffectiveIdentity, domi18n.BoundStr("node", node.ID().String()))
	}
	ident, found := idx.LookupIdentity(effID)
	if !found {
		return ZeroVal[inventory.Identity](), domi18n.EF(inventory.ErrMissingAssetRef, domi18n.KeyInvNodeMissingAssetRef, domi18n.BoundStr("node", node.ID().String()))
	}
	return ident, nil
}

func resolveEffectiveIdentityID(node inventory.Node, profs []inventory.Profile, defIdent algebraic.Option[inventory.IdentityID]) (inventory.IdentityID, bool) {
	if iid, ok := node.IdentityRef().Get(); ok && iid.IsValid() {
		return iid, true
	}
	for _, p := range profs {
		if iid, ok := p.IdentityRef().Get(); ok && iid.IsValid() {
			return iid, true
		}
	}
	iid, ok := defIdent.Get()
	return iid, ok && iid.IsValid()
}

func composeEffectiveProxy(node inventory.Node, profs []inventory.Profile) option.ProxyRoute {
	if len(profs) == 0 {
		return node.Proxy()
	}
	layers := make([]option.ProxyRoute, 0, len(profs)+1)
	layers = append(layers, node.Proxy())
	for _, p := range profs {
		layers = append(layers, p.Proxy())
	}
	return option.FoldProxyRoutes(layers...)
}

func composeProfileOptions(profs []inventory.Profile) option.OptionLayer {
	if len(profs) == 0 {
		return option.UnsetOptionLayer()
	}
	layers := make([]option.OptionLayer, len(profs))
	for i, p := range profs {
		layers[i] = p.Options()
	}
	return option.FoldOptionLayers(layers...)
}

func composeEffectiveExecution(node inventory.Node, profs []inventory.Profile) algebraic.Option[execution.LaunchProfile] {
	if node.Execution().IsSome() {
		return node.Execution()
	}
	for _, p := range profs {
		if p.Execution().IsSome() {
			return p.Execution()
		}
	}
	return algebraic.None[execution.LaunchProfile]()
}

func composeEffectivePrivilege(node inventory.Node, profs []inventory.Profile) (algebraic.Option[inventory.PrivilegePolicy], algebraic.Option[secret.Ref]) {
	if priv, has := node.Privilege().Get(); has {
		return node.Privilege(), PickIf(priv.Method() == inventory.PrivilegePolicyNone, algebraic.None[secret.Ref](), node.PrivilegePasswordRef())
	}
	for _, p := range profs {
		if pPriv, has := p.Privilege().Get(); has {
			if pPriv.Method() == inventory.PrivilegePolicyNone {
				return p.Privilege(), algebraic.None[secret.Ref]()
			}
			return p.Privilege(), PickIf(node.PrivilegePasswordRef().IsSome(), node.PrivilegePasswordRef(), p.PrivilegePasswordRef())
		}
	}
	return algebraic.None[inventory.PrivilegePolicy](), node.PrivilegePasswordRef()
}

func collectProfileTags(profs []inventory.Profile) []inventory.Tag {
	var out []inventory.Tag
	for _, p := range profs {
		out = append(out, p.Tags()...)
	}
	if len(out) == 0 {
		return nil
	}
	slices.SortFunc(out, inventory.Tag.Compare)
	return slices.CompactFunc(out, inventory.Tag.Equal)
}

// MatchAdHocRuleProfile 对末跳 OriginAdHoc 执行顶层只读 AdHocRules 纯内存匹配并加载关联 Profile（ADR-021 R-B3）：
//   - Profile 缺失时严格失败关闭返回 inventory.ErrMissingAssetRef（KeyUCInvAdHocProfileMissing）；
//   - Profile 未设 IdentityRef 时严禁回落 Graph.DefaultIdentity；
//   - t3Profile 显式合成 Profile.Options、Profile.Proxy 与可选 Identity.User；
//   - 凡携带 IdentityRef 或 PrivilegePasswordRef 均置 NeedsCredGuard=true，交由下游 INV-E2 守卫检验。
func MatchAdHocRuleProfile(rules inventory.AdHocRuleSet, idx *ManagedGraphIndex, origHost option.OriginalHostSpec) (AdHocProfileMatch, bool, error) {
	matchedHost, isCanon := origHost.CanonicalHost()
	if !isCanon || !rules.IsValid() || rules.Len() == 0 {
		return AdHocProfileMatch{}, false, nil
	}
	rule, matched := rules.Match(matchedHost)
	if !matched {
		return AdHocProfileMatch{}, false, nil
	}
	prof, ok := idx.LookupProfile(rule.Profile())
	if !ok {
		return AdHocProfileMatch{}, false, domi18n.EF(inventory.ErrMissingAssetRef, domi18n.KeyUCInvAdHocProfileMissing,
			domi18n.BoundStr("rule", rule.Name()), domi18n.BoundStr("host", matchedHost.String()), domi18n.BoundStr("profile", rule.Profile().String()))
	}
	var identOpt algebraic.Option[inventory.Identity]
	t3Profile := prof.Options()
	if !option.EqualProxyRoute(prof.Proxy(), option.NewProxyUnset()) {
		t3Profile = t3Profile.WithProxyRoute(prof.Proxy())
	}
	if iid, hasIID := prof.IdentityRef().Get(); hasIID {
		ident, okI := idx.LookupIdentity(iid)
		if !okI {
			return AdHocProfileMatch{}, false, domi18n.EF(inventory.ErrMissingAssetRef, domi18n.KeyInvNodeMissingAssetRef, domi18n.BoundStr("node", prof.ID().String()))
		}
		identOpt = algebraic.Some(ident)
		t3Profile = t3Profile.WithUser(ident.User())
	}
	boundEP, err := netaddr.NewEndpoint(matchedHost, netaddr.DefaultSSHPort)
	if err != nil {
		return AdHocProfileMatch{}, false, err
	}
	return AdHocProfileMatch{
		Rule:           rule,
		Profile:        prof,
		Identity:       identOpt,
		MatchedHost:    matchedHost,
		BoundEndpoint:  boundEP,
		Layer:          t3Profile,
		NeedsCredGuard: identOpt.IsSome() || prof.PrivilegePasswordRef().IsSome(),
	}, true, nil
}

// BuildHopTier1 根据跳板深度组装单跳 Tier1 覆盖层（末跳保留完整 CLI 选项，中间跳仅透传安全跳板策略与 AdHoc 认证兜底）。
func BuildHopTier1(pt targetparse.ParsedTarget, cliOpts, cliJumpPolicy, cliJumpAuthFallback option.OptionLayer, originKind option.OriginKind, depth int) option.OptionLayer {
	if depth == 0 {
		return cliOpts.Compose(pt.InlineLayer())
	}
	base := cliOpts.Compose(pt.InlineLayer()).Compose(cliJumpPolicy)
	return PickIf(originKind == option.OriginAdHoc, base.Compose(cliJumpAuthFallback), base)
}

// BuildNodeOrigin 为非受管跳构造封闭的 NodeOrigin 值对象（仅支持 OriginAdHoc）。
func BuildNodeOrigin(kind option.OriginKind) (inventory.NodeOrigin, error) {
	switch kind {
	case option.OriginAdHoc:
		return inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	default:
		return nil, domi18n.EF(ErrUnsupportedOrigin, domi18n.KeyUCInvOriginUnsupported, domi18n.Str("origin", kind.String()))
	}
}

// BuildPrefixJumpLayer 将多跳 ProxyJump 链的前缀跳包装为递归上游解析所需的 OptionLayer。
func BuildPrefixJumpLayer(prefix []option.HopTarget) (option.OptionLayer, error) {
	if len(prefix) == 0 {
		return option.UnsetOptionLayer(), nil
	}
	ne, err := algebraic.NonEmptyFromSlice(prefix)
	if err != nil {
		return option.UnsetOptionLayer(), domi18n.WrapSentinel(ErrInvalidTarget, err)
	}
	r, err := option.NewProxyJumpChain(ne)
	if err != nil {
		return option.UnsetOptionLayer(), domi18n.WrapSentinel(ErrInvalidTarget, err)
	}
	return option.UnsetOptionLayer().WithProxyRoute(r), nil
}

// ResolveHopUsername 按 EffectivePolicy.User > 本地 EnvPort 用户顺序求解单跳登录用户名。
func ResolveHopUsername(policy option.EffectivePolicy, env ports.EnvPort) (option.Username, error) {
	if u, ok := policy.User().Get(); ok && u.IsValid() {
		return u, nil
	}
	if env != nil {
		if id, err := env.LookupLocalIdentity(); err == nil && id.IsValid() {
			if u, uErr := option.ParseUsername(id.LocalUser()); uErr == nil {
				return u, nil
			}
		}
	}
	return ZeroVal[option.Username](), domi18n.EF(ErrMissingUsername, domi18n.KeyUCInvUsernameHint)
}
