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

type ManagedTargetQuery struct {
	Parsed         targetparse.ParsedTarget
	CLIOptions     option.OptionLayer
	ExplicitOrigin algebraic.Option[option.OriginKind]
}

type ManagedTargetMatch struct {
	Hydrated  HydratedManagedNode
	MatchKind domdns.MatchKind
}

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
	hy, found, err := idx.Lookup(rawHost)
	if err != nil || !found {
		return ManagedTargetMatch{}, false, err
	}
	userConflict := hasReqUser && !hy.Identity.User().Equal(reqUser)
	portConflict := hasReqPort && hy.Host.Endpoint().Port() != reqPort
	if (userConflict || portConflict) && !q.CLIOptions.HostName().IsSome() {
		if sibling, handled, sErr := idx.tryDeferToExactSibling(q, rawHost, label, hy, reqUser, hasReqUser, reqPort, hasReqPort); handled || sErr != nil {
			return sibling, handled && sErr == nil, sErr
		}
		if origMatchesHostEndpointAddr(q.Parsed.OrigHost, hy.Host) {
			return ManagedTargetMatch{}, false, nil
		}
	}
	if exp, hasExp := q.ExplicitOrigin.Get(); hasExp && hy.Node.Origin().Kind() != exp {
		return ManagedTargetMatch{}, true, nodeOriginMismatchErr(hy.Node, exp)
	}
	return ManagedTargetMatch{Hydrated: hy, MatchKind: managedNodeMatchKind(hy.Node.ID().String(), rawHost)}, true, nil
}

func managedNodeMatchKind(nodeID, rawHost string) domdns.MatchKind {
	if nodeID == rawHost {
		return domdns.MatchNodeID
	}
	return domdns.MatchNodeAlias
}

func (idx *ManagedGraphIndex) tryDeferToExactSibling(
	q ManagedTargetQuery,
	rawHost, label string,
	matched HydratedManagedNode,
	reqUser option.Username,
	hasReqUser bool,
	reqPort uint16,
	hasReqPort bool,
) (ManagedTargetMatch, bool, error) {
	effUser := matched.Identity.User()
	if hasReqUser {
		effUser = reqUser
	}
	matches, err := idx.collectMatchedNodeHostSiblings(matched.Node, matched.Host, effUser, reqPort, hasReqPort)
	if err != nil {
		return ManagedTargetMatch{}, false, err
	}
	if len(matches) == 0 && origMatchesHostEndpointAddr(q.Parsed.OrigHost, matched.Host) {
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
		hy, hErr := idx.hydrateNode(n)
		if hErr != nil {
			return nil, hErr
		}
		if !hy.Identity.User().Equal(effUser) {
			continue
		}
		matches = append(matches, ManagedTargetMatch{Hydrated: hy, MatchKind: domdns.MatchEndpoint})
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
		hy, hErr := idx.hydrateNode(n)
		if hErr != nil {
			return ManagedTargetMatch{}, false, hErr
		}
		if hasReqUser && !hy.Identity.User().Equal(reqUser) {
			continue
		}
		mk := domdns.MatchHostAlias
		if hy.Host.ID().String() == rawHost {
			mk = domdns.MatchHostID
		}
		matches = append(matches, ManagedTargetMatch{Hydrated: hy, MatchKind: mk})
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
		hy, hErr := idx.hydrateNode(node)
		if hErr != nil {
			return nil, hErr
		}
		if hasReqUser && !hy.Identity.User().Equal(reqUser) {
			continue
		}
		mk := domdns.MatchEndpoint
		if hid, okH := idx.hostByKey[rawHost]; okH && hy.Host.ID().Equal(hid) {
			mk = domdns.MatchHostAlias
			if hy.Host.ID().String() == rawHost {
				mk = domdns.MatchHostID
			}
		}
		matches = append(matches, ManagedTargetMatch{Hydrated: hy, MatchKind: mk})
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
		if m.Hydrated.Node.Origin().Kind() == exp {
			filtered = append(filtered, m)
		}
	}
	switch len(filtered) {
	case 1:
		return filtered[0], true, nil
	case 0:
		if len(matches) == 1 {
			return ManagedTargetMatch{}, false, nodeOriginMismatchErr(matches[0].Hydrated.Node, exp)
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
		ids[i] = m.Hydrated.Node.ID().String()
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
