package resolver

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/targetparse"
)

type endpointExcludeRule struct {
	expr      string
	rawHost   string
	canonHost algebraic.Option[netaddr.CanonicalHost]
	user      algebraic.Option[option.Username]
	port      algebraic.Option[uint16]
	matched   bool
}

type exclusionSet struct {
	globs         []string
	endpointRules []endpointExcludeRule
	excludeTags   map[string]bool
}

func compileExclusionSet(g inventory.Graph, rawNodes []string, excludeTags []inventory.Tag, extraManagedSym func(string) bool) (*exclusionSet, error) {
	es := &exclusionSet{
		excludeTags: make(map[string]bool, len(excludeTags)),
	}
	for _, t := range excludeTags {
		if t.IsValid() {
			es.excludeTags[t.String()] = true
		}
	}
	seenExpr := make(map[string]bool, len(rawNodes))
	for _, raw := range rawNodes {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || seenExpr[trimmed] {
			continue
		}
		seenExpr[trimmed] = true
		if err := es.addExcludeExpr(g, trimmed, extraManagedSym); err != nil {
			return nil, err
		}
	}
	return es, nil
}

func (es *exclusionSet) addExcludeExpr(g inventory.Graph, expr string, extraManagedSym func(string) bool) error {
	if strings.ContainsAny(expr, "*?") {
		if isMalformedBracketedAddrExpr(expr) {
			return invalidExcludeExprErr(expr, nil)
		}
		return es.addGlobExcludeExpr(expr)
	}
	parsed, err := targetparse.ParseSpecWithManaged(expr, func(sym string) bool {
		return hasManagedSymbolInGraph(g, sym) || (extraManagedSym != nil && extraManagedSym(sym))
	}, ErrInvalidTarget)
	if err != nil {
		if strings.ContainsRune(expr, '[') && !isMalformedBracketedAddrExpr(expr) && !hasSingleColonOutsideBrackets(expr) {
			return es.addGlobExcludeExpr(expr)
		}
		return err
	}
	rule := endpointExcludeRule{
		expr:    expr,
		rawHost: parsed.OrigHost.String(),
		user:    parsed.User,
		port:    parsed.Port,
	}
	if ch, ok := parsed.OrigHost.CanonicalHost(); ok {
		rule.canonHost = algebraic.Some(ch)
	}
	es.endpointRules = append(es.endpointRules, rule)
	return nil
}

func invalidExcludeExprErr(expr string, cause error) error {
	return domi18n.WrapS(ErrInvalidTarget, cause, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "exclude_nodes"), domi18n.BoundStr("value", expr))
}

func (es *exclusionSet) addGlobExcludeExpr(expr string) error {
	if err := security.ValidateGlob(expr); err != nil {
		return invalidExcludeExprErr(expr, err)
	}
	if userGlob, hostGlob, ok := splitUserHostGlob(expr); ok {
		if err := security.ValidateGlob(userGlob); err != nil {
			return invalidExcludeExprErr(expr, err)
		}
		if err := security.ValidateGlob(hostGlob); err != nil {
			return invalidExcludeExprErr(expr, err)
		}
	}
	es.globs = append(es.globs, expr)
	return nil
}

func isMalformedBracketedAddrExpr(expr string) bool {
	hostPart, badAt := splitExcludeHostForValidation(expr)
	if badAt {
		return true
	}
	if len(hostPart) == 0 || hostPart[0] != '[' {
		return false
	}
	closeIdx := strings.IndexByte(hostPart, ']')
	if closeIdx < 0 {
		return false
	}
	inner := hostPart[1:closeIdx]
	after := hostPart[closeIdx+1:]
	return strings.ContainsRune(inner, ':') ||
		strings.HasPrefix(after, ":") ||
		(after == "" && strings.ContainsRune(inner, '.'))
}

func hasSingleColonOutsideBrackets(expr string) bool {
	hostPart, badAt := splitExcludeHostForValidation(expr)
	if badAt {
		return true
	}
	inClass, classStart, colons := false, 0, 0
	for i := range len(hostPart) {
		switch c := hostPart[i]; {
		case inClass:
			if c == ']' && i > classStart {
				inClass = false
			}
		case c == '[':
			inClass, classStart = true, i+1
			if i+1 < len(hostPart) && (hostPart[i+1] == '^' || hostPart[i+1] == '!') {
				classStart = i + 2
			}
		case c == ':':
			colons++
		}
	}
	return colons == 1
}

func splitExcludeHostForValidation(expr string) (string, bool) {
	atIdx, count := scanTopLevelAt(expr)
	if count > 1 {
		return "", true
	}
	if count == 1 {
		if atIdx == 0 || atIdx == len(expr)-1 {
			return "", true
		}
		return expr[atIdx+1:], false
	}
	return expr, false
}

func matchGlobWithOptionalUser(glob, effUser string, names []string) (bool, error) {
	if userGlob, hostGlob, ok := splitUserHostGlob(glob); ok {
		if effUser == "" {
			return false, nil
		}
		uHit, err := security.MatchGlob(userGlob, effUser)
		if err != nil {
			return false, domi18n.WrapSentinel(ErrInvalidTarget, err)
		}
		if !uHit {
			return false, nil
		}
		return anyNameMatchesGlob(hostGlob, names)
	}
	return anyNameMatchesGlob(glob, names)
}

func splitUserHostGlob(glob string) (userGlob, hostGlob string, ok bool) {
	atIdx, count := scanTopLevelAt(glob)
	if count != 1 || atIdx <= 0 || atIdx >= len(glob)-1 {
		return "", "", false
	}
	return glob[:atIdx], glob[atIdx+1:], true
}

func scanTopLevelAt(glob string) (atIdx, count int) {
	inClass, classStart := false, 0
	atIdx = -1
	for i := range len(glob) {
		switch c := glob[i]; {
		case inClass:
			if c == ']' && i > classStart {
				inClass = false
			}
		case c == '[':
			inClass, classStart = true, i+1
			if i+1 < len(glob) && (glob[i+1] == '^' || glob[i+1] == '!') {
				classStart = i + 2
			}
		case c == '@':
			count++
			atIdx = i
		}
	}
	return atIdx, count
}

func collectImmutableManagedNames(g inventory.Graph, n inventory.Node) []string {
	aliases := n.Aliases()
	out := make([]string, 0, 4+len(aliases))
	out = append(out, n.ID().String())
	for _, a := range aliases {
		out = append(out, a.String())
	}
	if h, ok := findHostByID(g, n.HostRef()); ok {
		out = append(out, h.ID().String())
		for _, a := range h.Aliases() {
			out = append(out, a.String())
		}
	}
	return out
}

func anyNameMatchesGlob(glob string, names []string) (bool, error) {
	for _, name := range names {
		ok, err := security.MatchGlob(glob, name)
		if err != nil {
			return false, domi18n.WrapSentinel(ErrInvalidTarget, err)
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

func nodeMatchesRawHost(n inventory.Node, rawHost string) bool {
	if n.ID().String() == rawHost {
		return true
	}
	for _, a := range n.Aliases() {
		if a.String() == rawHost {
			return true
		}
	}
	return false
}

// UnconditionallyExcludesManagedNode reports whether n is excluded solely by
// immutable managed metadata (tags, node/host IDs, or node/host aliases) under
// rules/globs that carry no user or port predicate. User-, port-, or endpoint-
// scoped rules are deferred to ExcludesResolvedSummary on the effective plan.
func (es *exclusionSet) UnconditionallyExcludesManagedNode(g inventory.Graph, n inventory.Node) (bool, error) {
	if es == nil {
		return false, nil
	}
	excluded := hasAnyTag(EffectiveNodeTags(g, n), es.excludeTags)
	names := collectImmutableManagedNames(g, n)
	for i := range es.endpointRules {
		r := &es.endpointRules[i]
		if r.user.IsSome() || r.port.IsSome() {
			continue
		}
		if slices.Contains(names, r.rawHost) {
			r.matched = true
			excluded = true
		}
	}
	if excluded {
		return true, nil
	}
	for _, glob := range es.globs {
		if _, _, hasUser := splitUserHostGlob(glob); hasUser {
			continue
		}
		hit, err := anyNameMatchesGlob(glob, names)
		if err != nil {
			return false, err
		}
		if hit {
			return true, nil
		}
	}
	return false, nil
}

func (es *exclusionSet) ExcludesResolvedSummary(nodeID inventory.NodeID, s ResolvedTargetSummary) (bool, error) {
	if es == nil {
		return false, nil
	}
	excluded := hasAnyTag(s.Tags, es.excludeTags)
	globHit, err := es.matchesAnyGlob(nodeID, s)
	if err != nil {
		return false, err
	}
	ruleHit := es.markMatchingEndpointRules(nodeID, s)
	return excluded || globHit || ruleHit, nil
}

func (es *exclusionSet) matchesAnyGlob(nodeID inventory.NodeID, s ResolvedTargetSummary) (bool, error) {
	if len(es.globs) == 0 {
		return false, nil
	}
	names := collectSummaryNames(nodeID, s)
	effUser := lastHopUsername(s)
	for _, glob := range es.globs {
		ok, err := matchGlobWithOptionalUser(glob, effUser, names)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

func (es *exclusionSet) markMatchingEndpointRules(nodeID inventory.NodeID, s ResolvedTargetSummary) bool {
	if len(es.endpointRules) == 0 {
		return false
	}
	effUser, effEP, origHost := extractLastHopExcludeInfo(s)
	names := collectSummaryNames(nodeID, s)
	matched := false
	for i := range es.endpointRules {
		if summaryMatchesEndpointRule(es.endpointRules[i], names, origHost, effUser, effEP) {
			es.endpointRules[i].matched = true
			matched = true
		}
	}
	return matched
}

func extractLastHopExcludeInfo(s ResolvedTargetSummary) (option.Username, netaddr.Endpoint, string) {
	hops := s.Plan.Hops().Slice()
	if len(hops) == 0 {
		var zeroU option.Username
		var zeroEP netaddr.Endpoint
		return zeroU, zeroEP, ""
	}
	last := hops[len(hops)-1]
	return last.Username(), last.Endpoint(), last.OriginalHost().String()
}

func (es *exclusionSet) unmatchedWarnings() []SelectionWarning {
	if es == nil || len(es.endpointRules) == 0 {
		return nil
	}
	var out []SelectionWarning
	for _, rule := range es.endpointRules {
		if !rule.matched {
			out = append(out, SelectionWarning{Code: "unmatched_exclude_node", Subject: rule.expr})
		}
	}
	return out
}

func summaryMatchesEndpointRule(rule endpointExcludeRule, names []string, origHost string, effUser option.Username, effEP netaddr.Endpoint) bool {
	if u, hasU := rule.user.Get(); hasU && !effUser.Equal(u) {
		return false
	}
	if p, hasP := rule.port.Get(); hasP && effEP.Port() != p {
		return false
	}
	if origHost != "" && origHost == rule.rawHost {
		return true
	}
	if slices.Contains(names, rule.rawHost) {
		return true
	}
	if ch, ok := rule.canonHost.Get(); ok && effEP.IsValid() && effEP.Host().Equal(ch) {
		return true
	}
	return false
}

func collectSummaryNames(nodeID inventory.NodeID, s ResolvedTargetSummary) []string {
	out := make([]string, 0, 8+len(s.Aliases)+len(s.HostAliases))
	if nodeID.IsValid() {
		out = append(out, nodeID.String())
	}
	if s.NodeLabel != "" && s.NodeLabel != nodeID.String() {
		out = append(out, s.NodeLabel)
	}
	for _, a := range s.Aliases {
		if a.IsValid() {
			out = append(out, a.String())
		}
	}
	if hid, ok := s.HostID.Get(); ok && hid.IsValid() {
		out = append(out, hid.String())
	}
	for _, a := range s.HostAliases {
		if a.IsValid() {
			out = append(out, a.String())
		}
	}
	if hops := s.Plan.Hops().Slice(); len(hops) > 0 {
		lastHop := hops[len(hops)-1]
		if epHost := lastHop.Endpoint().Host().String(); epHost != "" {
			out = append(out, epHost)
		}
		if origHost := lastHop.OriginalHost().String(); origHost != "" {
			out = append(out, origHost)
		}
		if rep, ok := lastHop.ResolvedEndpoint().Get(); ok && rep.Host().String() != "" {
			out = append(out, rep.Host().String())
		}
	}
	return out
}

func hasManagedSymbolInGraph(g inventory.Graph, sym string) bool {
	if !g.IsValid() || sym == "" {
		return false
	}
	if _, ok := g.LookupHost(sym); ok {
		return true
	}
	for _, n := range g.Nodes() {
		if n.ID().String() == sym {
			return true
		}
		for _, a := range n.Aliases() {
			if a.String() == sym {
				return true
			}
		}
	}
	return false
}
