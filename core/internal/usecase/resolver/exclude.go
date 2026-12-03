package resolver

import (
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

// exclusionSet 表示由 ExcludeNodes + ExcludeTags 编译得到的零 DNS 确定性集合排除器：
//   - 统一复用 core/domain/security.{ValidateGlob,MatchGlob} 单一 UTF-8 码点通配引擎（支持 '*'、'?' 与 '[...]' 字符类），非法语法严格失败关闭；
//   - 对非通配排除项绝不调用网络 DNS，直接在托管快照上展开全部匹配节点（覆盖 Node.ID/Node.Aliases/Host.ID/Host.Aliases
//     及同主机 IP/端口的全部兄弟节点，绝不对多用户同 IP 报错 ErrAmbiguousTarget）；
//   - 同时生成端点/原主机谓词，精确排除临时 AdHoc 目标，并跨两阶段追踪命中状态以消除误报 unmatched_exclude_node。
type exclusionSet struct {
	managedNodeIDs map[string]bool
	globs          []string
	endpointRules  []endpointExcludeRule
	excludeTags    map[string]bool
}

func compileExclusionSet(g inventory.Graph, rawNodes []string, excludeTags []inventory.Tag, extraManagedSym func(string) bool) (*exclusionSet, error) {
	es := &exclusionSet{
		managedNodeIDs: make(map[string]bool),
		excludeTags:    make(map[string]bool, len(excludeTags)),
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
		return es.addGlobExcludeExpr(g, expr)
	}
	parsed, err := targetparse.ParseSpecWithManaged(expr, func(sym string) bool {
		return hasManagedSymbolInGraph(g, sym) || (extraManagedSym != nil && extraManagedSym(sym))
	}, ErrInvalidTarget)
	if err != nil {
		// 支持不含 '*'/'?' 但使用 '[...]' 字符类的通配模式（如 web-[12]、prod-[a-z]），
		// 同时优先放行合法方括号 IPv6 目标（如 [2001:db8::1]:2222）走端点排除分支。
		if strings.ContainsRune(expr, '[') {
			return es.addGlobExcludeExpr(g, expr)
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
	rule.matched = es.expandRuleOnManaged(g, rule)
	es.endpointRules = append(es.endpointRules, rule)
	return nil
}

func (es *exclusionSet) addGlobExcludeExpr(g inventory.Graph, expr string) error {
	if err := security.ValidateGlob(expr); err != nil {
		return domi18n.WrapS(ErrInvalidTarget, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "exclude_nodes"), domi18n.BoundStr("value", expr))
	}
	es.globs = append(es.globs, expr)
	return es.expandGlobOnManaged(g, expr)
}

func (es *exclusionSet) expandGlobOnManaged(g inventory.Graph, glob string) error {
	if !g.IsValid() {
		return nil
	}
	for _, n := range g.Nodes() {
		matched, err := managedNodeMatchesGlob(g, n, glob)
		if err != nil {
			return err
		}
		if matched {
			es.managedNodeIDs[n.ID().String()] = true
		}
	}
	return nil
}

func (es *exclusionSet) expandRuleOnManaged(g inventory.Graph, rule endpointExcludeRule) bool {
	if !g.IsValid() {
		return false
	}
	matchedAny := false
	for _, n := range g.Nodes() {
		if managedNodeMatchesRule(g, n, rule) {
			es.managedNodeIDs[n.ID().String()] = true
			matchedAny = true
		}
	}
	return matchedAny
}

func managedNodeMatchesGlob(g inventory.Graph, n inventory.Node, glob string) (bool, error) {
	names := collectManagedNodeNames(g, n)
	var effUser string
	if u, ok := effectiveManagedNodeUser(g, n); ok {
		effUser = u.String()
	}
	return matchGlobWithOptionalUser(glob, effUser, names)
}

func matchGlobWithOptionalUser(glob, effUser string, names []string) (bool, error) {
	if userGlob, hostGlob, ok := splitUserHostGlob(glob); ok && effUser != "" {
		uHit, err := security.MatchGlob(userGlob, effUser)
		if err != nil {
			return false, domi18n.WrapSentinel(ErrInvalidTarget, err)
		}
		if uHit {
			hHit, hErr := anyNameMatchesGlob(hostGlob, names)
			if hErr != nil || hHit {
				return hHit, hErr
			}
		}
	}
	return anyNameMatchesGlob(glob, names)
}

func splitUserHostGlob(glob string) (userGlob, hostGlob string, ok bool) {
	atIdx := findTopLevelAt(glob)
	if atIdx <= 0 || atIdx >= len(glob)-1 {
		return "", "", false
	}
	return glob[:atIdx], glob[atIdx+1:], true
}

func findTopLevelAt(glob string) int {
	inClass, classStart, atIdx := false, 0, -1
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
			if atIdx >= 0 {
				return -1
			}
			atIdx = i
		}
	}
	return atIdx
}

func effectiveManagedNodeUser(g inventory.Graph, n inventory.Node) (z option.Username, ok bool) {
	effID, hasID := g.EffectiveNodeIdentity(n)
	if !hasID {
		return z, false
	}
	id, found := findIdentityByID(g, effID)
	if !found {
		return z, false
	}
	return id.User(), true
}

func collectManagedNodeNames(g inventory.Graph, n inventory.Node) []string {
	aliases := n.Aliases()
	out := make([]string, 0, 4+len(aliases))
	out = append(out, n.ID().String())
	for _, a := range aliases {
		out = append(out, a.String())
	}
	if h, ok := findHostByID(g, n.HostRef()); ok {
		out = append(out, h.ID().String(), h.Endpoint().Host().String())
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

func managedNodeMatchesRule(g inventory.Graph, n inventory.Node, rule endpointExcludeRule) bool {
	h, hasH := findHostByID(g, n.HostRef())
	if !managedNodeMatchesUserPort(g, n, h, hasH, rule) {
		return false
	}
	if nodeMatchesRawHost(n, rule.rawHost) {
		return true
	}
	return hasH && hostMatchesRule(h, rule)
}

func managedNodeMatchesUserPort(g inventory.Graph, n inventory.Node, h inventory.Host, hasH bool, rule endpointExcludeRule) bool {
	if u, hasU := rule.user.Get(); hasU {
		effUser, ok := effectiveManagedNodeUser(g, n)
		if !ok || !effUser.Equal(u) {
			return false
		}
	}
	if p, hasP := rule.port.Get(); hasP && (!hasH || h.Endpoint().Port() != p) {
		return false
	}
	return true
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

func hostMatchesRule(h inventory.Host, rule endpointExcludeRule) bool {
	if h.ID().String() == rule.rawHost {
		return true
	}
	for _, a := range h.Aliases() {
		if a.String() == rule.rawHost {
			return true
		}
	}
	ch, ok := rule.canonHost.Get()
	return ok && h.Endpoint().Host().Equal(ch)
}

// ExcludesManagedNode 判断托管节点是否被排除（检查已展开节点 ID 与 Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags）。
func (es *exclusionSet) ExcludesManagedNode(g inventory.Graph, n inventory.Node) bool {
	if es == nil {
		return false
	}
	if es.managedNodeIDs[n.ID().String()] {
		return true
	}
	return hasAnyTag(EffectiveNodeTags(g, n), es.excludeTags)
}

// ExcludesResolvedSummary 判断任意已解析目标（托管 / 临时 AdHoc）是否被排除，
// 并同步标记命中的端点排除规则，避免对实际命中 AdHoc 目标的排除表达式误报 unmatched_exclude_node。
func (es *exclusionSet) ExcludesResolvedSummary(nodeID inventory.NodeID, s ResolvedTargetSummary) (bool, error) {
	if es == nil {
		return false, nil
	}
	excluded := es.managedNodeIDs[nodeID.String()] || es.managedNodeIDs[s.NodeLabel] || hasAnyTag(s.Tags, es.excludeTags)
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
	for _, n := range names {
		if n == rule.rawHost {
			return true
		}
	}
	if ch, ok := rule.canonHost.Get(); ok && effEP.IsValid() && effEP.Host().Equal(ch) {
		return true
	}
	return false
}

func collectSummaryNames(nodeID inventory.NodeID, s ResolvedTargetSummary) []string {
	out := make([]string, 0, 8+len(s.Aliases)+len(s.HostAliases))
	out = append(out, nodeID.String())
	if s.NodeLabel != "" && s.NodeLabel != nodeID.String() {
		out = append(out, s.NodeLabel)
	}
	if s.RawInput != "" {
		out = append(out, s.RawInput)
	}
	for _, a := range s.Aliases {
		out = append(out, a.String())
	}
	if hid, ok := s.HostID.Get(); ok {
		out = append(out, hid.String())
	}
	for _, a := range s.HostAliases {
		out = append(out, a.String())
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
