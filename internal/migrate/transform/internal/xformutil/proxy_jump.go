package xformutil

import (
	"maps"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
)

type LegacyNodeEndpoint struct {
	OldNodeID   string
	NewNodeID   string
	OldHostID   string
	HostAliases []string
	HostAddr    string
	Port        uint16
	User        string
}

type ProxyJumpLookup struct {
	NodeMap         map[string]string
	NodeAliasMap    map[ScopedAliasKey]string
	NodeAliasOwners map[string][]string
	Endpoints       []LegacyNodeEndpoint
}

type ProxyJumpRewriteIssue struct {
	Hop           string
	Kind          string
	CanonicalHop  string
	CanonicalHost string
}

func BuildLegacyNodeEndpoints(
	legacy legacyschema.LegacyConfig,
	nodeMap map[string]string,
	hostAliasOwners map[string][]string,
) []LegacyNodeEndpoint {
	if len(legacy.Nodes) == 0 {
		return nil
	}
	out := make([]LegacyNodeEndpoint, 0, len(legacy.Nodes))
	for _, oldNodeID := range slices.Sorted(maps.Keys(legacy.Nodes)) {
		node := legacy.Nodes[oldNodeID]
		oldHostID, ok := resolveLegacyHostIDForEndpoint(node.HostRef, legacy.Hosts, hostAliasOwners)
		if !ok {
			continue
		}
		h := legacy.Hosts[oldHostID]
		port := netaddr.DefaultSSHPort
		if h.HasPort && h.Port > 0 {
			port = h.Port
		}
		user := ""
		if ident, hasIdent := legacy.Identities[node.IdentityRef]; hasIdent {
			user = strings.TrimSpace(ident.User)
		}
		out = append(out, LegacyNodeEndpoint{
			OldNodeID:   oldNodeID,
			NewNodeID:   nodeMap[oldNodeID],
			OldHostID:   oldHostID,
			HostAliases: slices.Clone(h.Alias),
			HostAddr:    strings.TrimSpace(h.Address),
			Port:        port,
			User:        user,
		})
	}
	return out
}

func resolveLegacyHostIDForEndpoint(
	rawHostRef string,
	hosts map[string]legacyschema.LegacyHost,
	hostAliasOwners map[string][]string,
) (string, bool) {
	if _, ok := hosts[rawHostRef]; ok {
		return rawHostRef, true
	}
	if owners := hostAliasOwners[rawHostRef]; len(owners) == 1 {
		if _, ok := hosts[owners[0]]; ok {
			return owners[0], true
		}
	}
	return "", false
}

func RemapProxyJumpHost(
	host string,
	nodeMap map[string]string,
	nodeAliasMap map[ScopedAliasKey]string,
	nodeAliasOwners map[string][]string,
) string {
	mapped, matched, _ := resolveExactNodeOrAlias(host, ProxyJumpLookup{
		NodeMap:         nodeMap,
		NodeAliasMap:    nodeAliasMap,
		NodeAliasOwners: nodeAliasOwners,
	})
	if matched {
		return mapped
	}
	return host
}

func RewriteProxyJumpHops(raw string, remapHost func(string) string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "none") || remapHost == nil {
		return trimmed
	}
	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		out = append(out, rewriteSingleJumpHopFunc(strings.TrimSpace(part), remapHost))
	}
	return strings.Join(out, ",")
}

func rewriteSingleJumpHopFunc(hop string, remapHost func(string) string) string {
	if hop == "" {
		return hop
	}
	if mapped := remapHost(hop); mapped != "" && mapped != hop {
		return mapped
	}
	if parsed, err := option.ParseHopTarget(hop); err == nil {
		mapped := remapHost(parsed.Host())
		if mapped == "" || mapped == parsed.Host() {
			return hop
		}
		return formatHopParts(parsed.User(), mapped, parsed.Port)
	}
	return rewriteUnparsedHopWithFunc(hop, remapHost)
}

func rewriteUnparsedHopWithFunc(hop string, remapHost func(string) string) string {
	user, rest, hasUser := strings.Cut(hop, "@")
	if !hasUser {
		rest = hop
		user = ""
	}
	if mapped := remapHost(rest); mapped != "" && mapped != rest {
		return joinUserHostPort(user, mapped, "")
	}
	if hostPart, portStr, hasPort := cutTrailingPort(rest); hasPort {
		if mapped := remapHost(hostPart); mapped != "" && mapped != hostPart {
			return joinUserHostPort(user, mapped, portStr)
		}
	}
	return hop
}

func RewriteProxyJumpChain(raw string, lookup ProxyJumpLookup) (string, []ProxyJumpRewriteIssue) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return trimmed, nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	var issues []ProxyJumpRewriteIssue
	for _, part := range parts {
		rewritten, issue := rewriteSingleJumpHopLookup(strings.TrimSpace(part), lookup)
		out = append(out, rewritten)
		if issue != nil {
			issues = append(issues, *issue)
		}
	}
	return strings.Join(out, ","), issues
}

func rewriteSingleJumpHopLookup(hop string, lookup ProxyJumpLookup) (string, *ProxyJumpRewriteIssue) {
	if hop == "" {
		return hop, nil
	}
	if mapped, matched, amb := resolveExactNodeOrAlias(hop, lookup); amb {
		return hop, &ProxyJumpRewriteIssue{Hop: hop, Kind: "node_alias"}
	} else if matched {
		return mapped, nil
	}
	if parsed, err := option.ParseHopTarget(hop); err == nil {
		return rewriteParsedHopLookup(hop, parsed, lookup)
	}
	return rewriteUnparsedHopLookup(hop, lookup)
}

func rewriteParsedHopLookup(hop string, parsed option.HopTarget, lookup ProxyJumpLookup) (string, *ProxyJumpRewriteIssue) {
	if mapped, matched, amb := resolveExactNodeOrAlias(parsed.Host(), lookup); amb {
		return hop, &ProxyJumpRewriteIssue{
			Hop:           parsed.Host(),
			Kind:          "node_alias",
			CanonicalHop:  parsed.String(),
			CanonicalHost: parsed.Host(),
		}
	} else if matched {
		return formatHopParts(parsed.User(), mapped, parsed.Port), nil
	}
	port, hasPort := parsed.Port()
	if matchedID, matched, amb := matchUniqueEndpointNode(parsed.User(), parsed.Host(), port, hasPort, lookup.Endpoints); amb {
		return hop, &ProxyJumpRewriteIssue{
			Hop:           hop,
			Kind:          "proxy_jump",
			CanonicalHop:  parsed.String(),
			CanonicalHost: parsed.Host(),
		}
	} else if matched {
		return matchedID, nil
	}
	return hop, nil
}

func rewriteUnparsedHopLookup(hop string, lookup ProxyJumpLookup) (string, *ProxyJumpRewriteIssue) {
	user, rest, hasUser := strings.Cut(hop, "@")
	if !hasUser {
		rest = hop
		user = ""
	}
	if mapped, matched, amb := resolveExactNodeOrAlias(rest, lookup); amb {
		return hop, &ProxyJumpRewriteIssue{Hop: rest, Kind: "node_alias"}
	} else if matched {
		return joinUserHostPort(user, mapped, ""), nil
	}
	if hostPart, portStr, hasPort := cutTrailingPort(rest); hasPort {
		if mapped, matched, amb := resolveExactNodeOrAlias(hostPart, lookup); amb {
			return hop, &ProxyJumpRewriteIssue{Hop: hostPart, Kind: "node_alias"}
		} else if matched {
			return joinUserHostPort(user, mapped, portStr), nil
		}
	}
	return hop, nil
}

func resolveExactNodeOrAlias(token string, lookup ProxyJumpLookup) (mapped string, matched, ambiguous bool) {
	if newID, ok := lookup.NodeMap[token]; ok && newID != "" {
		return newID, true, false
	}
	owners := lookup.NodeAliasOwners[token]
	if len(owners) > 1 {
		return "", false, true
	}
	if len(owners) == 1 {
		oldOwner := owners[0]
		if mappedAlias := lookup.NodeAliasMap[ScopedAliasKey{OwnerID: oldOwner, RawAlias: token}]; mappedAlias != "" {
			return mappedAlias, true, false
		}
		if newOwner := lookup.NodeMap[oldOwner]; newOwner != "" {
			return newOwner, true, false
		}
	}
	return "", false, false
}

func matchUniqueEndpointNode(
	hopUser, hopHost string,
	hopPort uint16,
	hasPort bool,
	endpoints []LegacyNodeEndpoint,
) (newNodeID string, matched, ambiguous bool) {
	if len(endpoints) == 0 || hopHost == "" {
		return "", false, false
	}
	var matchID string
	matchCount := 0
	for _, ep := range endpoints {
		if ep.NewNodeID == "" || !endpointMatchesHop(ep, hopUser, hopHost, hopPort, hasPort) {
			continue
		}
		matchID = ep.NewNodeID
		matchCount++
		if matchCount > 1 {
			return "", false, true
		}
	}
	return matchID, matchCount == 1, false
}

func endpointMatchesHop(ep LegacyNodeEndpoint, hopUser, hopHost string, hopPort uint16, hasPort bool) bool {
	if hasPort && ep.Port != hopPort {
		return false
	}
	if hopUser != "" && ep.User != hopUser {
		return false
	}
	if hopHost == ep.OldHostID || slices.Contains(ep.HostAliases, hopHost) {
		return true
	}
	return canonicalHostMatches(ep.HostAddr, hopHost)
}

func canonicalHostMatches(addrA, addrB string) bool {
	if netaddr.EqualFoldASCII(addrA, addrB) {
		return true
	}
	return normalizeCanonicalHostText(addrA) == normalizeCanonicalHostText(addrB)
}

func normalizeCanonicalHostText(raw string) string {
	ch, err := netaddr.ParseCanonicalHost(raw)
	if err != nil {
		return netaddr.ToLowerASCII(strings.TrimSpace(raw))
	}
	return ch.String()
}

func cutTrailingPort(raw string) (hostPart, portStr string, ok bool) {
	idx := strings.LastIndexByte(raw, ':')
	if idx <= 0 || idx >= len(raw)-1 {
		return "", "", false
	}
	portText := raw[idx+1:]
	if len(portText) > 5 {
		return "", "", false
	}
	var port uint32
	for i := range len(portText) {
		c := portText[i]
		if c < '0' || c > '9' {
			return "", "", false
		}
		port = port*10 + uint32(c-'0')
	}
	if port == 0 || port > 65535 {
		return "", "", false
	}
	return raw[:idx], portText, true
}

func joinUserHostPort(user, host, portStr string) string {
	var b strings.Builder
	if user != "" {
		b.WriteString(user)
		b.WriteByte('@')
	}
	b.WriteString(host)
	if portStr != "" {
		b.WriteByte(':')
		b.WriteString(portStr)
	}
	return b.String()
}

func BuildNodeProxyDTO(rawProxyJump string, remapHost func(string) string) (*yamlcodec.ProxyRouteDTO, error) {
	trimmed := strings.TrimSpace(rawProxyJump)
	if trimmed == "" {
		return nil, nil
	}
	return parseProxyJumpToDTO(RewriteProxyJumpHops(trimmed, remapHost))
}

func BuildNodeProxyDTOWithLookup(rawProxyJump string, lookup ProxyJumpLookup) (*yamlcodec.ProxyRouteDTO, []ProxyJumpRewriteIssue, error) {
	trimmed := strings.TrimSpace(rawProxyJump)
	if trimmed == "" {
		return nil, nil, nil
	}
	rewritten, issues := RewriteProxyJumpChain(trimmed, lookup)
	dto, err := parseProxyJumpToDTO(rewritten)
	return dto, issues, err
}

func parseProxyJumpToDTO(rewritten string) (*yamlcodec.ProxyRouteDTO, error) {
	route, err := option.ParseProxyJump(rewritten)
	if err != nil {
		return nil, err
	}
	switch v := route.(type) {
	case *option.ProxyDisabled:
		return &yamlcodec.ProxyRouteDTO{Kind: "disabled", Scope: "jump_only"}, nil
	case *option.ProxyJumpChain:
		hops := v.Hops().Slice()
		out := make([]string, len(hops))
		for i, h := range hops {
			out[i] = h.String()
		}
		return &yamlcodec.ProxyRouteDTO{Kind: "jump", Hops: out}, nil
	case *option.ProxyCommandSpec, *option.ProxyUnset:
		return nil, nil
	default:
		return nil, option.ErrInvalidOption
	}
}

func ExtractLocalizedErrorMessage(err error) (domi18n.Message, bool) {
	return extractLocalizedMsgBounded(err, 0)
}

func extractLocalizedMsgBounded(err error, depth int) (zero domi18n.Message, ok bool) {
	if err == nil || depth >= 32 {
		return zero, false
	}
	if view, hasNode := domi18n.InspectNode(err); hasNode {
		if msg, found := extractLocalizedMsgBounded(view.Cause, depth+1); found {
			return msg, true
		}
		if view.Message.IsValid() {
			return view.Message, true
		}
		if msg, found := extractLocalizedMsgBounded(view.Sentinel, depth+1); found {
			return msg, true
		}
	}
	for _, child := range domi18n.UnwrapDirect(err) {
		if msg, found := extractLocalizedMsgBounded(child, depth+1); found {
			return msg, true
		}
	}
	return zero, false
}
