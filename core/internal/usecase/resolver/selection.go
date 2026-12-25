package resolver

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
)

func HasExplicitInclude(req SelectionRequest) bool {
	return req.All || hasNonBlankExpr(req.Nodes) || hasValidTag(req.Tags) || hasNonBlankExpr(req.Targets)
}

func hasNonBlankExpr(exprs []string) bool {
	return slices.ContainsFunc(exprs, func(raw string) bool {
		return strings.TrimSpace(raw) != ""
	})
}

func hasValidTag(tags []inventory.Tag) bool {
	return slices.ContainsFunc(tags, func(t inventory.Tag) bool {
		return t.IsValid()
	})
}

func ResolveSelection(
	ctx context.Context,
	g inventory.Graph,
	req SelectionRequest,
	resolveFn TargetResolveFunc,
) (SelectionResult, error) {
	if ctx == nil {
		return SelectionResult{}, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return SelectionResult{}, err
	}
	if resolveFn == nil {
		return SelectionResult{}, ErrInvalidRequest
	}
	eff, err := mergePlaybookBaseSelector(req)
	if err != nil {
		return SelectionResult{}, err
	}
	exSet, err := compileExclusionSet(g, eff.ExcludeNodes, eff.ExcludeTags, nil)
	if err != nil {
		return SelectionResult{}, err
	}
	collected, err := collectSelectionCandidates(ctx, g, eff, exSet, resolveFn)
	if err != nil {
		return SelectionResult{}, err
	}
	items, err := dedupExcludeAndSort(collected, exSet)
	if err != nil {
		return SelectionResult{}, err
	}
	if len(items) == 0 {
		return SelectionResult{}, ErrNoTargets
	}
	return SelectionResult{items: items, warnings: exSet.unmatchedWarnings(), valid: true}, nil
}

func mergePlaybookBaseSelector(req SelectionRequest) (SelectionRequest, error) {
	pbSel, hasPB := req.PlaybookSelector.Get()
	if !hasPB {
		return req, nil
	}
	if !pbSel.IsValid() {
		return SelectionRequest{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PlaybookSelector"))
	}
	out := req
	out.Nodes = slices.Clone(req.Nodes)
	out.Tags = slices.Clone(req.Tags)
	out.ExcludeNodes = slices.Clone(req.ExcludeNodes)
	out.ExcludeTags = slices.Clone(req.ExcludeTags)
	if !HasExplicitInclude(req) {
		out.All = pbSel.All()
		for _, nid := range pbSel.Nodes() {
			out.Nodes = append(out.Nodes, nid.String())
		}
		out.Tags = append(out.Tags, pbSel.Tags()...)
	}
	for _, exID := range pbSel.ExcludeNodes() {
		out.ExcludeNodes = append(out.ExcludeNodes, exID.String())
	}
	out.ExcludeNodes = CanonicalizeExcludeExprs(out.ExcludeNodes)
	out.ExcludeTags = MergeSortedUniqueTags(out.ExcludeTags, pbSel.ExcludeTags())
	return out, nil
}

func collectSelectionCandidates(
	ctx context.Context,
	g inventory.Graph,
	req SelectionRequest,
	exSet *exclusionSet,
	resolveFn TargetResolveFunc,
) ([]ResolvedTargetSummary, error) {
	out, err := collectManagedInventoryCandidates(ctx, g, req, exSet, resolveFn)
	if err != nil {
		return nil, err
	}
	exprs := make([]string, 0, len(req.Nodes)+len(req.Targets))
	exprs = append(exprs, req.Nodes...)
	exprs = append(exprs, req.Targets...)
	return appendExplicitExprCandidates(ctx, g, req, exprs, resolveFn, out)
}

func collectManagedInventoryCandidates(
	ctx context.Context,
	g inventory.Graph,
	req SelectionRequest,
	exSet *exclusionSet,
	resolveFn TargetResolveFunc,
) ([]ResolvedTargetSummary, error) {
	if !g.IsValid() || (!req.All && !hasValidTag(req.Tags)) {
		return nil, nil
	}
	selectedNodes := g.Nodes()
	if !req.All {
		selectedNodes = FilterNodesByTags(g, req.Tags)
	}
	var out []ResolvedTargetSummary
	for _, n := range selectedNodes {
		excluded, err := exSet.UnconditionallyExcludesManagedNode(g, n)
		if err != nil {
			return nil, err
		}
		if excluded {
			continue
		}
		sum, err := resolveFn(ctx, n.ID().String(), req.CLIOptions, req.AllowDNSResolve, req.AllowAdHocRules)
		if err != nil {
			return nil, err
		}
		enrichManagedSummaryFromNode(g, n, &sum)
		out = append(out, sum)
	}
	return out, nil
}

func appendExplicitExprCandidates(
	ctx context.Context,
	g inventory.Graph,
	req SelectionRequest,
	exprs []string,
	resolveFn TargetResolveFunc,
	out []ResolvedTargetSummary,
) ([]ResolvedTargetSummary, error) {
	for _, raw := range exprs {
		spec := strings.TrimSpace(raw)
		if spec == "" {
			continue
		}
		sum, err := resolveFn(ctx, spec, req.CLIOptions, req.AllowDNSResolve, req.AllowAdHocRules)
		if err != nil {
			return nil, err
		}
		sum.RawInput = spec
		if sum.OriginKind.IsPersistedInventory() {
			enrichManagedSummaryMetadata(g, &sum)
		}
		out = append(out, sum)
	}
	return out, nil
}

func enrichManagedSummaryMetadata(g inventory.Graph, sum *ResolvedTargetSummary) {
	if !g.IsValid() {
		return
	}
	if nid, err := inventory.ParseNodeID(sum.NodeLabel); err == nil {
		if n, ok := findNodeByID(g, nid); ok {
			enrichManagedSummaryFromNode(g, n, sum)
		}
	}
}

func enrichManagedSummaryFromNode(g inventory.Graph, n inventory.Node, sum *ResolvedTargetSummary) {
	sum.Tags = MergeSortedUniqueTags(sum.Tags, EffectiveNodeTags(g, n))
	sum.Aliases = mergeUniqueAliases(sum.Aliases, n.Aliases())
	if h, ok := findHostByID(g, n.HostRef()); ok {
		if sum.HostID.IsNone() {
			sum.HostID = algebraic.Some(h.ID())
		}
		sum.HostAliases = mergeUniqueAliases(sum.HostAliases, h.Aliases())
	}
}

func mergeUniqueAliases(a, b []inventory.Alias) []inventory.Alias {
	if len(b) == 0 {
		return a
	}
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]inventory.Alias, 0, len(a)+len(b))
	for _, list := range [2][]inventory.Alias{a, b} {
		for _, al := range list {
			if !al.IsValid() || seen[al.String()] {
				continue
			}
			seen[al.String()] = true
			out = append(out, al)
		}
	}
	return out
}

type nonPersistedCollisionStats struct {
	usersByBase      map[string]map[string]bool
	endpointsByLabel map[string]map[string]bool
	hostsByLabelPort map[string]map[string]bool
}

type managedEffectiveKey struct {
	user string
	host string
	port string
}

func dedupExcludeAndSort(candidates []ResolvedTargetSummary, exSet *exclusionSet) ([]SelectionItem, error) {
	surviving, err := filterExcludedCandidates(candidates, exSet)
	if err != nil {
		return nil, err
	}
	items, reservedManaged, err := buildSurvivingManagedItems(surviving)
	if err != nil {
		return nil, err
	}
	stats := collectNonPersistedCollisionStats(surviving)
	items, err = appendSurvivingNonPersistedItems(items, surviving, stats, reservedManaged)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(items, func(a, b SelectionItem) int {
		return a.NodeID.Compare(b.NodeID)
	})
	return items, nil
}

func filterExcludedCandidates(candidates []ResolvedTargetSummary, exSet *exclusionSet) ([]ResolvedTargetSummary, error) {
	surviving := make([]ResolvedTargetSummary, 0, len(candidates))
	for _, s := range candidates {
		baseID, err := SynthesizeTargetNodeID(s.NodeLabel, s.OriginKind, s.Plan)
		if err != nil {
			return nil, err
		}
		excluded, err := exSet.ExcludesResolvedSummary(baseID, s)
		if err != nil {
			return nil, err
		}
		if !excluded {
			surviving = append(surviving, s)
		}
	}
	return surviving, nil
}

func buildSurvivingManagedItems(surviving []ResolvedTargetSummary) ([]SelectionItem, map[string]bool, error) {
	items := make([]SelectionItem, 0, len(surviving))
	seenManaged := make(map[string]managedEffectiveKey)
	reserved := make(map[string]bool)
	for _, s := range surviving {
		if !s.OriginKind.IsPersistedInventory() {
			continue
		}
		nid, err := inventory.ParseNodeID(s.NodeLabel)
		if err != nil {
			return nil, nil, err
		}
		epHost, epPort := lastHopCanonicalHostPort(s)
		effKey := managedEffectiveKey{user: lastHopUsername(s), host: epHost, port: epPort}
		if prev, exists := seenManaged[nid.String()]; exists {
			if prev != effKey {
				return nil, nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyUCAutoDupTargetNode, domi18n.BoundStr("node", nid.String()))
			}
			continue
		}
		tb, err := plan.DeriveTargetPolicyBinding(nid.String(), s.Plan)
		if err != nil {
			return nil, nil, err
		}
		seenManaged[nid.String()] = effKey
		reserved[nid.String()] = true
		items = append(items, SelectionItem{
			NodeID:         nid,
			TargetBinding:  tb,
			PolicySubjects: tb.PolicySubjects(),
			Summary:        s,
		})
	}
	return items, reserved, nil
}

func appendSurvivingNonPersistedItems(
	items []SelectionItem,
	surviving []ResolvedTargetSummary,
	stats nonPersistedCollisionStats,
	reservedManaged map[string]bool,
) ([]SelectionItem, error) {
	seenKey := make(map[string]bool, len(surviving))
	for _, s := range surviving {
		if s.OriginKind.IsPersistedInventory() {
			continue
		}
		opts := synthOptionsForCandidate(s, stats)
		nid, err := synthesizeNonPersistedDisambiguated(s, opts, reservedManaged)
		if err != nil {
			return nil, err
		}
		if seenKey[nid.String()] {
			continue
		}
		tb, err := plan.DeriveTargetPolicyBinding(nid.String(), s.Plan)
		if err != nil {
			return nil, err
		}
		seenKey[nid.String()] = true
		items = append(items, SelectionItem{
			NodeID:         nid,
			TargetBinding:  tb,
			PolicySubjects: tb.PolicySubjects(),
			Summary:        s,
		})
	}
	return items, nil
}

func synthOptionsForCandidate(s ResolvedTargetSummary, stats nonPersistedCollisionStats) synthIDOptions {
	if s.OriginKind.IsPersistedInventory() {
		return synthIDOptions{}
	}
	return synthIDOptions{
		forceUser:     len(stats.usersByBase[nonPersistedBaseKey(s)]) > 1,
		forcePort:     len(stats.endpointsByLabel[nonPersistedLabelKey(s)]) > 1,
		forceHostHash: len(stats.hostsByLabelPort[nonPersistedLabelPortKey(s)]) > 1,
	}
}

func collectNonPersistedCollisionStats(candidates []ResolvedTargetSummary) nonPersistedCollisionStats {
	stats := nonPersistedCollisionStats{
		usersByBase:      make(map[string]map[string]bool),
		endpointsByLabel: make(map[string]map[string]bool),
		hostsByLabelPort: make(map[string]map[string]bool),
	}
	for _, s := range candidates {
		if s.OriginKind.IsPersistedInventory() {
			continue
		}
		addSetEntry(stats.usersByBase, nonPersistedBaseKey(s), lastHopUsername(s))
		epHost, epPort := lastHopCanonicalHostPort(s)
		if epHost != "" {
			addSetEntry(stats.endpointsByLabel, nonPersistedLabelKey(s), epHost+":"+epPort)
			addSetEntry(stats.hostsByLabelPort, nonPersistedLabelPortKey(s), epHost)
		}
	}
	return stats
}

func addSetEntry(m map[string]map[string]bool, key, val string) {
	if m[key] == nil {
		m[key] = make(map[string]bool)
	}
	m[key][val] = true
}

func nonPersistedBaseKey(s ResolvedTargetSummary) string {
	epHost, epPort := lastHopCanonicalHostPort(s)
	if epHost == "" {
		return s.OriginKind.String() + ":" + netaddr.ToLowerASCII(s.NodeLabel)
	}
	return s.OriginKind.String() + ":" + epHost + ":" + epPort
}

func nonPersistedLabelKey(s ResolvedTargetSummary) string {
	return s.OriginKind.String() + ":" + netaddr.ToLowerASCII(s.NodeLabel)
}

func nonPersistedLabelPortKey(s ResolvedTargetSummary) string {
	_, epPort := lastHopCanonicalHostPort(s)
	return s.OriginKind.String() + ":" + netaddr.ToLowerASCII(s.NodeLabel) + ":" + epPort
}

func lastHopCanonicalHostPort(s ResolvedTargetSummary) (string, string) {
	hops := s.Plan.Hops().Slice()
	if len(hops) == 0 {
		return "", ""
	}
	ep := hops[len(hops)-1].Endpoint()
	return netaddr.ToLowerASCII(ep.Host().String()), strconv.Itoa(int(ep.Port()))
}

func lastHopUsername(s ResolvedTargetSummary) string {
	hops := s.Plan.Hops().Slice()
	if len(hops) == 0 {
		return ""
	}
	return hops[len(hops)-1].Username().String()
}

func IsValidPlaybookSelector(sel playbook.TargetSelector) bool { return sel.IsValid() }
