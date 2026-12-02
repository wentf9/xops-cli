package invresolve

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/targetparse"
	"github.com/wentf9/xops-cli/core/ports"
)

// ManagedGraphIndex 为单次目标解析缓存只读资产图的一等 O(1) 内存索引：
// 覆盖主机 ID/别名、身份、节点 ID/别名以及按 NodeID 预排序的主机反查与端点反查切片。
type ManagedGraphIndex struct {
	hosts           map[inventory.HostID]inventory.Host
	identities      map[inventory.IdentityID]inventory.Identity
	byID, byAlias   map[string]inventory.Node
	hostByKey       map[string]inventory.HostID
	nodesByHost     map[inventory.HostID][]inventory.Node
	nodesByEndpoint map[string][]inventory.Node
}

// BuildManagedGraphIndex 从资产图快照构建目标解析一等内存索引。
func BuildManagedGraphIndex(g inventory.Graph) *ManagedGraphIndex {
	idx := &ManagedGraphIndex{
		hosts:      make(map[inventory.HostID]inventory.Host, len(g.Hosts())),
		identities: make(map[inventory.IdentityID]inventory.Identity, len(g.Identities())),
		byID:       make(map[string]inventory.Node, len(g.Nodes())),
		byAlias:    make(map[string]inventory.Node, len(g.Nodes())),
	}
	for _, h := range g.Hosts() {
		idx.hosts[h.ID()] = h
	}
	for _, id := range g.Identities() {
		idx.identities[id.ID()] = id
	}
	for _, n := range g.Nodes() {
		idx.byID[n.ID().String()] = n
	}
	idx.rebuildSecondaryIndexes()
	return idx
}

// OverlayStagedEntities 在内存索引上叠加未落盘首连暂存的 Host/Identity/Node 实体并同步重建次级索引（零写盘）。
func OverlayStagedEntities(idx *ManagedGraphIndex, stagedHost algebraic.Option[inventory.Host], stagedIdent algebraic.Option[inventory.Identity], stagedNode inventory.Node) *ManagedGraphIndex {
	if idx == nil {
		idx = &ManagedGraphIndex{
			hosts:      map[inventory.HostID]inventory.Host{},
			identities: map[inventory.IdentityID]inventory.Identity{},
			byID:       map[string]inventory.Node{},
			byAlias:    map[string]inventory.Node{},
		}
	}
	if h, ok := stagedHost.Get(); ok {
		idx.hosts[h.ID()] = h
	}
	if id, ok := stagedIdent.Get(); ok {
		idx.identities[id.ID()] = id
	}
	idx.byID[stagedNode.ID().String()] = stagedNode
	idx.rebuildSecondaryIndexes()
	return idx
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

// ManagedCredentialScopeMatches 校验托管节点在 Pass-1 与 Pass-2 求解后是否严格保持在托管 Host/Identity 凭据作用域内（INV-E2）：
//   - Pass-1 端点与用户必须与托管绑定完全一致；
//   - Pass-2 端口与最终有效用户必须与托管绑定完全一致；
//   - 若 Pass-2 主机名经规范化变为 canonHost，仅当 CLI Tier-1 未改写任何 Canonicalize* 选项且未启用运行期
//     --dns-server / XOPS_DNS_SERVERS 覆写时方放行，彻底阻断 CLI 选项或临时 DNS 服务器诱导窃取 Vault 凭据。
func ManagedCredentialScopeMatches(
	boundEP netaddr.Endpoint,
	boundUser option.Username,
	pass1Policy, finalPolicy option.EffectivePolicy,
	effUser option.Username,
	canonHost algebraic.Option[netaddr.CanonicalHost],
	cliOpts option.OptionLayer,
	hasDNSOverride bool,
) bool {
	p1User, hasP1User := pass1Policy.User().Get()
	if !hasP1User || !pass1Policy.Endpoint().Equal(boundEP) || !p1User.Equal(boundUser) {
		return false
	}
	if finalPolicy.Endpoint().Port() != boundEP.Port() || !effUser.Equal(boundUser) {
		return false
	}
	finalHost := finalPolicy.Endpoint().Host()
	if finalHost.Equal(boundEP.Host()) {
		return true
	}
	if cliModifiedCanonicalize(cliOpts) || hasDNSOverride {
		return false
	}
	ch, hasCanon := canonHost.Get()
	return hasCanon && finalHost.Equal(ch)
}

func cliModifiedCanonicalize(cliOpts option.OptionLayer) bool {
	return cliOpts.CanonicalizeHostname().IsSome() ||
		!cliOpts.CanonicalDomains().IsUnset() ||
		cliOpts.CanonicalizeMaxDots().IsSome() ||
		!cliOpts.CanonicalizePermittedCNAMEs().IsUnset()
}

// Lookup 按节点 ID（优先）或别名检索受管节点及其引用的 Host 与 Identity 实体。
func (idx *ManagedGraphIndex) Lookup(name string) (node inventory.Node, host inventory.Host, ident inventory.Identity, found bool, err error) {
	if idx == nil {
		return node, host, ident, false, nil
	}
	if node, found = idx.byID[name]; !found {
		node, found = idx.byAlias[name]
	}
	if !found {
		return node, host, ident, false, nil
	}
	return idx.hydrateNode(node)
}

func (idx *ManagedGraphIndex) hydrateNode(node inventory.Node) (inventory.Node, inventory.Host, inventory.Identity, bool, error) {
	host, okH := idx.hosts[node.HostRef()]
	ident, okI := idx.identities[node.IdentityRef()]
	if !okH || !okI {
		return ZeroVal[inventory.Node](), ZeroVal[inventory.Host](), ZeroVal[inventory.Identity](), false, domi18n.EF(inventory.ErrMissingAssetRef, domi18n.KeyInvNodeMissingAssetRef, domi18n.BoundStr("node", node.ID().String()))
	}
	return node, host, ident, true, nil
}

// BuildVirtualHostIndex 将 OpenSSH 虚拟主机切片按首个有效别名构建 O(1) 查找索引。
func BuildVirtualHostIndex(hosts []ports.OpenSSHVirtualHost) map[string]ports.OpenSSHVirtualHost {
	if len(hosts) == 0 {
		return nil
	}
	idx := make(map[string]ports.OpenSSHVirtualHost, len(hosts))
	for _, h := range hosts {
		if _, exists := idx[h.Alias()]; h.IsValid() && !exists {
			idx[h.Alias()] = h
		}
	}
	return idx
}

// BuildHopTier1 根据跳板深度组装单跳 Tier1 覆盖层（末跳保留完整 CLI 选项，中间跳仅透传安全跳板策略与 AdHoc 认证兜底）。
func BuildHopTier1(pt targetparse.ParsedTarget, cliOpts, cliJumpPolicy, cliJumpAuthFallback option.OptionLayer, originKind option.OriginKind, depth int) option.OptionLayer {
	if depth == 0 {
		return cliOpts.Compose(pt.InlineLayer())
	}
	base := cliOpts.Compose(pt.InlineLayer()).Compose(cliJumpPolicy)
	return PickIf(originKind == option.OriginAdHoc, base.Compose(cliJumpAuthFallback), base)
}

// DeriveTier4CandidateEndpoint 推导送入 OpenSSH ResolveTier4 的候选远端端点（用于 Match host/final 判定）。
func DeriveTier4CandidateEndpoint(origHost option.OriginalHostSpec, originKind option.OriginKind, probe option.OptionLayer) algebraic.Option[netaddr.Endpoint] {
	var host netaddr.CanonicalHost
	var ok bool
	if hn, hasHN := probe.HostName().Get(); hasHN {
		resolved, err := hn.ResolveHostFor(origHost)
		host, ok = resolved, err == nil
	} else if originKind == option.OriginAdHoc {
		host, ok = origHost.CanonicalHost()
	}
	if ep, err := netaddr.NewEndpoint(host, probe.Port().OrElse(netaddr.DefaultSSHPort)); ok && err == nil {
		return algebraic.Some(ep)
	}
	return algebraic.None[netaddr.Endpoint]()
}

// BuildNodeOrigin 为非受管跳构造封闭的 NodeOrigin 值对象（OpenSSHVirtual 或 AdHoc）。
func BuildNodeOrigin(kind option.OriginKind, origHost option.OriginalHostSpec, sourceFile string) (inventory.NodeOrigin, error) {
	switch kind {
	case option.OriginOpenSSHVirtual:
		return inventory.NewOriginOpenSSHVirtual(origHost.String(), sourceFile)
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
