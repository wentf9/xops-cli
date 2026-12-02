package invresolve

import (
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/targetparse"
)

// ManagedTargetQuery 描述在托管资产图中解析目标节点所需的完整请求上下文。
// 原始端点省略端口时恒使用标准 SSH 端口 22（严守 Tier-2 托管节点 > Tier-3 全局选项优先级）。
type ManagedTargetQuery struct {
	Parsed         targetparse.ParsedTarget
	CLIOptions     option.OptionLayer
	ExplicitOrigin algebraic.Option[option.OriginKind]
}

// ManagedTargetMatch 封装在托管资产图中唯一命中的 Node、Host、Identity 实体三元组及精确命中类别。
type ManagedTargetMatch struct {
	Node      inventory.Node
	Host      inventory.Host
	Identity  inventory.Identity
	MatchKind domdns.MatchKind
}

// LookupTarget 按一等 O(1) 索引执行「节点 ID/别名优先，端点/主机标识兜底」的唯一托管节点检索：
//   - 若节点 ID/别名直接命中且无显式 user/port 冲突，直接返回该托管节点；
//   - 若存在显式 user/port 冲突（且未覆写 CLI HostName），优先通过一等端点/Host 别名索引检索精确兄弟节点
//     （解决同 Host 别名兄弟节点 ops@vm -> vm-ops 及同 FQDN 多用户节点遮蔽问题）；
//     若无兄弟节点命中且原始主机名等同该节点主机 FQDN，则让渡回非托管路径，否则返回原符号节点交由下游 INV-E2 守卫剥离凭据；
//   - 端点匹配阶段严格按标准默认端口 22 与 (CanonicalHost, Port) 相等性检索；多候选时严格失败关闭返回 ErrAmbiguousTarget。
func (idx *ManagedGraphIndex) LookupTarget(q ManagedTargetQuery) (ManagedTargetMatch, bool, error) {
	tier1 := q.CLIOptions.Compose(q.Parsed.InlineLayer())
	reqUser, hasReqUser := tier1.User().Get()
	reqPort, hasReqPort := tier1.Port().Get()
	rawHost := q.Parsed.OrigHost.String()
	label := formatTargetLookupLabel(rawHost, reqUser, hasReqUser, reqPort, hasReqPort)

	if idx == nil {
		return ManagedTargetMatch{}, false, explicitOriginNotFound(q.ExplicitOrigin, label)
	}
	if match, handled, err := idx.tryLookupByNodeName(q, rawHost, label, reqUser, hasReqUser, reqPort, hasReqPort); handled || err != nil {
		return match, handled && err == nil, err
	}
	// 当 CLI 显式覆写 -o HostName=... 时，仅允许符号 Host.ID/Host.Aliases 命中托管节点（后续走 INV-E2 剥离凭据），
	// 严格跳过 nodesByEndpoint 索引，防止 -o HostName=newip <oldip> 劫持旧 IP 节点配置。
	if q.CLIOptions.HostName().IsSome() {
		return idx.lookupByHostKeyOnly(q, rawHost, label, reqUser, hasReqUser)
	}
	return idx.lookupByHostEndpoint(q, rawHost, label, reqUser, hasReqUser, reqPort, hasReqPort)
}

func (idx *ManagedGraphIndex) tryLookupByNodeName(
	q ManagedTargetQuery,
	rawHost, label string,
	reqUser option.Username,
	hasReqUser bool,
	reqPort uint16,
	hasReqPort bool,
) (ManagedTargetMatch, bool, error) {
	node, host, ident, found, err := idx.Lookup(rawHost)
	if err != nil || !found {
		return ManagedTargetMatch{}, false, err
	}
	userConflict := hasReqUser && !ident.User().Equal(reqUser)
	portConflict := hasReqPort && host.Endpoint().Port() != reqPort
	if (userConflict || portConflict) && !q.CLIOptions.HostName().IsSome() {
		if sibling, handled, sErr := idx.tryDeferToExactSibling(q, rawHost, label, node, host, ident, reqUser, hasReqUser, reqPort, hasReqPort); handled || sErr != nil {
			return sibling, handled && sErr == nil, sErr
		}
		if origMatchesHostEndpointAddr(q.Parsed.OrigHost, host) {
			return ManagedTargetMatch{}, false, nil
		}
	}
	if exp, hasExp := q.ExplicitOrigin.Get(); hasExp && node.Origin().Kind() != exp {
		return ManagedTargetMatch{}, true, nodeOriginMismatchErr(node, exp)
	}
	return ManagedTargetMatch{Node: node, Host: host, Identity: ident, MatchKind: PickIf(node.ID().String() == rawHost, domdns.MatchNodeID, domdns.MatchNodeAlias)}, true, nil
}

// tryDeferToExactSibling 在命中节点发生显式 user/port 冲突时，严格遵守「宿主锚定 + 用户单调」不变量检索精确兄弟节点：
//   - 有效用户恒为显式 reqUser（或沿用原节点 ident.User()，严禁仅改 -p 时静默切换到其他用户的凭据）；
//   - 优先锚定在 matchedNode 所在主机（matchedHost.Endpoint().Host()），严禁因无关 Host 声明同名别名而跨主机串台；
//   - 仅当输入本身即为该主机端点 FQDN 且未命中同宿主兄弟时，才按端点索引补充检索。
func (idx *ManagedGraphIndex) tryDeferToExactSibling(
	q ManagedTargetQuery,
	rawHost, label string,
	matchedNode inventory.Node,
	matchedHost inventory.Host,
	matchedIdent inventory.Identity,
	reqUser option.Username,
	hasReqUser bool,
	reqPort uint16,
	hasReqPort bool,
) (ManagedTargetMatch, bool, error) {
	effUser := matchedIdent.User()
	if hasReqUser {
		effUser = reqUser
	}
	matches, err := idx.collectMatchedNodeHostSiblings(matchedNode, matchedHost, effUser, reqPort, hasReqPort)
	if err != nil {
		return ManagedTargetMatch{}, false, err
	}
	if len(matches) == 0 && origMatchesHostEndpointAddr(q.Parsed.OrigHost, matchedHost) {
		matches, err = idx.collectIndexedEndpointMatches(q.Parsed.OrigHost, rawHost, effUser, true, reqPort, hasReqPort)
		if err != nil {
			return ManagedTargetMatch{}, false, err
		}
	}
	if len(matches) == 0 {
		return ManagedTargetMatch{}, false, nil
	}
	match, ok, err := selectUniqueManagedMatch(matches, q.ExplicitOrigin, label)
	return match, ok || err != nil, err
}

func (idx *ManagedGraphIndex) collectMatchedNodeHostSiblings(
	matchedNode inventory.Node,
	matchedHost inventory.Host,
	effUser option.Username,
	reqPort uint16,
	hasReqPort bool,
) ([]ManagedTargetMatch, error) {
	effPort := matchedHost.Endpoint().Port()
	if hasReqPort {
		effPort = reqPort
	}
	ep, err := netaddr.NewEndpoint(matchedHost.Endpoint().Host(), effPort)
	if err != nil {
		return nil, err
	}
	cands := idx.nodesByEndpoint[ep.String()]
	if !hasReqPort {
		cands = mergeSortedUniqueNodes(cands, idx.nodesByHost[matchedNode.HostRef()])
	}
	var matches []ManagedTargetMatch
	for _, n := range cands {
		if n.ID().Equal(matchedNode.ID()) {
			continue
		}
		_, h, id, _, hErr := idx.hydrateNode(n)
		if hErr != nil {
			return nil, hErr
		}
		if !id.User().Equal(effUser) {
			continue
		}
		matches = append(matches, ManagedTargetMatch{Node: n, Host: h, Identity: id, MatchKind: domdns.MatchEndpoint})
	}
	return matches, nil
}

func (idx *ManagedGraphIndex) lookupByHostKeyOnly(
	q ManagedTargetQuery,
	rawHost, label string,
	reqUser option.Username,
	hasReqUser bool,
) (ManagedTargetMatch, bool, error) {
	hid, ok := idx.hostByKey[rawHost]
	if !ok {
		return ManagedTargetMatch{}, false, explicitOriginNotFound(q.ExplicitOrigin, label)
	}
	cands := idx.nodesByHost[hid]
	var matches []ManagedTargetMatch
	for _, n := range cands {
		_, h, id, _, hErr := idx.hydrateNode(n)
		if hErr != nil {
			return ManagedTargetMatch{}, false, hErr
		}
		if hasReqUser && !id.User().Equal(reqUser) {
			continue
		}
		mk := domdns.MatchHostAlias
		if h.ID().String() == rawHost {
			mk = domdns.MatchHostID
		}
		matches = append(matches, ManagedTargetMatch{Node: n, Host: h, Identity: id, MatchKind: mk})
	}
	return selectUniqueManagedMatch(matches, q.ExplicitOrigin, label)
}

func mergeSortedUniqueNodes(a, b []inventory.Node) []inventory.Node {
	if len(b) == 0 {
		return a
	}
	if len(a) == 0 {
		return b
	}
	merged := make([]inventory.Node, 0, len(a)+len(b))
	merged = append(merged, a...)
	merged = append(merged, b...)
	slices.SortFunc(merged, func(x, y inventory.Node) int { return x.ID().Compare(y.ID()) })
	return slices.CompactFunc(merged, func(x, y inventory.Node) bool { return x.ID().Equal(y.ID()) })
}

func (idx *ManagedGraphIndex) lookupByHostEndpoint(
	q ManagedTargetQuery,
	rawHost, label string,
	reqUser option.Username,
	hasReqUser bool,
	reqPort uint16,
	hasReqPort bool,
) (ManagedTargetMatch, bool, error) {
	matches, err := idx.collectIndexedEndpointMatches(q.Parsed.OrigHost, rawHost, reqUser, hasReqUser, reqPort, hasReqPort)
	if err != nil {
		return ManagedTargetMatch{}, false, err
	}
	return selectUniqueManagedMatch(matches, q.ExplicitOrigin, label)
}

func (idx *ManagedGraphIndex) collectIndexedEndpointMatches(
	orig option.OriginalHostSpec,
	rawHost string,
	reqUser option.Username,
	hasReqUser bool,
	reqPort uint16,
	hasReqPort bool,
) ([]ManagedTargetMatch, error) {
	reqCanonHost, isCanonHost := orig.CanonicalHost()
	targetEPOpt, err := buildLookupEndpoint(reqCanonHost, isCanonHost, reqPort, hasReqPort)
	if err != nil {
		return nil, err
	}
	candidates := idx.gatherCandidateNodes(rawHost, targetEPOpt, reqPort, hasReqPort)
	if len(candidates) == 0 {
		return nil, nil
	}
	var matches []ManagedTargetMatch
	for _, node := range candidates {
		_, host, ident, _, hErr := idx.hydrateNode(node)
		if hErr != nil {
			return nil, hErr
		}
		if hasReqUser && !ident.User().Equal(reqUser) {
			continue
		}
		mk := domdns.MatchEndpoint
		if hid, okH := idx.hostByKey[rawHost]; okH && host.ID().Equal(hid) {
			mk = domdns.MatchHostAlias
			if host.ID().String() == rawHost {
				mk = domdns.MatchHostID
			}
		}
		matches = append(matches, ManagedTargetMatch{Node: node, Host: host, Identity: ident, MatchKind: mk})
	}
	return matches, nil
}

func (idx *ManagedGraphIndex) gatherCandidateNodes(
	rawHost string,
	targetEPOpt algebraic.Option[netaddr.Endpoint],
	reqPort uint16,
	hasReqPort bool,
) []inventory.Node {
	var epNodes []inventory.Node
	if ep, ok := targetEPOpt.Get(); ok {
		epNodes = idx.nodesByEndpoint[ep.String()]
	}
	var hostNodes []inventory.Node
	if hid, ok := idx.hostByKey[rawHost]; ok {
		if h, okH := idx.hosts[hid]; okH && (!hasReqPort || h.Endpoint().Port() == reqPort) {
			hostNodes = idx.nodesByHost[hid]
		}
	}
	if len(hostNodes) == 0 {
		return epNodes
	}
	if len(epNodes) == 0 {
		return hostNodes
	}
	merged := make([]inventory.Node, 0, len(epNodes)+len(hostNodes))
	merged = append(merged, epNodes...)
	merged = append(merged, hostNodes...)
	slices.SortFunc(merged, func(a, b inventory.Node) int { return a.ID().Compare(b.ID()) })
	return slices.CompactFunc(merged, func(a, b inventory.Node) bool { return a.ID().Equal(b.ID()) })
}

func selectUniqueManagedMatch(
	matches []ManagedTargetMatch,
	explicitOrigin algebraic.Option[option.OriginKind],
	label string,
) (ManagedTargetMatch, bool, error) {
	if exp, hasExp := explicitOrigin.Get(); hasExp {
		return selectManagedMatchWithExplicitOrigin(matches, exp, label)
	}
	switch len(matches) {
	case 0:
		return ManagedTargetMatch{}, false, nil
	case 1:
		return matches[0], true, nil
	default:
		return ManagedTargetMatch{}, false, ambiguousTargetErr(label, matches)
	}
}

func selectManagedMatchWithExplicitOrigin(
	matches []ManagedTargetMatch,
	exp option.OriginKind,
	label string,
) (ManagedTargetMatch, bool, error) {
	filtered := make([]ManagedTargetMatch, 0, len(matches))
	for _, m := range matches {
		if m.Node.Origin().Kind() == exp {
			filtered = append(filtered, m)
		}
	}
	switch len(filtered) {
	case 1:
		return filtered[0], true, nil
	case 0:
		if len(matches) == 1 {
			return ManagedTargetMatch{}, false, nodeOriginMismatchErr(matches[0].Node, exp)
		}
		return ManagedTargetMatch{}, false, domi18n.EF(ErrAssetNotFound, domi18n.KeyUCInvNodeNotFound, domi18n.BoundStr("node", label))
	default:
		return ManagedTargetMatch{}, false, ambiguousTargetErr(label, filtered)
	}
}

func origMatchesHostEndpointAddr(orig option.OriginalHostSpec, host inventory.Host) bool {
	ch, ok := orig.CanonicalHost()
	return ok && host.Endpoint().Host().Equal(ch)
}

func buildLookupEndpoint(
	canonHost netaddr.CanonicalHost,
	isCanonHost bool,
	reqPort uint16,
	hasReqPort bool,
) (algebraic.Option[netaddr.Endpoint], error) {
	if !isCanonHost {
		return algebraic.None[netaddr.Endpoint](), nil
	}
	port := netaddr.DefaultSSHPort
	if hasReqPort {
		port = reqPort
	}
	ep, err := netaddr.NewEndpoint(canonHost, port)
	if err != nil {
		return algebraic.None[netaddr.Endpoint](), err
	}
	return algebraic.Some(ep), nil
}

func explicitOriginNotFound(explicitOrigin algebraic.Option[option.OriginKind], label string) error {
	if explicitOrigin.IsNone() {
		return nil
	}
	return domi18n.EF(ErrAssetNotFound, domi18n.KeyUCInvNodeNotFound, domi18n.BoundStr("node", label))
}

func nodeOriginMismatchErr(node inventory.Node, exp option.OriginKind) error {
	return domi18n.EF(
		ErrUnsupportedOrigin,
		domi18n.KeyUCInvNodeOriginMismatch,
		domi18n.BoundStr("node", node.ID().String()),
		domi18n.Str("expected", exp.String()),
		domi18n.Str("actual", node.Origin().Kind().String()),
	)
}

func ambiguousTargetErr(label string, matches []ManagedTargetMatch) error {
	ids := make([]string, len(matches))
	for i, m := range matches {
		ids[i] = m.Node.ID().String()
	}
	return NewAmbiguousTargetError(label, ids)
}

func formatTargetLookupLabel(rawHost string, reqUser option.Username, hasReqUser bool, reqPort uint16, hasReqPort bool) string {
	var b strings.Builder
	if hasReqUser {
		b.WriteString(reqUser.String())
		b.WriteByte('@')
	}
	if hasReqPort && strings.ContainsRune(rawHost, ':') {
		b.WriteByte('[')
		b.WriteString(rawHost)
		b.WriteByte(']')
	} else {
		b.WriteString(rawHost)
	}
	if hasReqPort {
		b.WriteByte(':')
		b.WriteString(strconv.FormatUint(uint64(reqPort), 10))
	}
	return b.String()
}
