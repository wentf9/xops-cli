package resolver

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
)

// ResolveSelection 执行全仓唯一多目标选择与排除求值代数：
//   - 合并包含来源（并集语义）：All ∪ Tags（匹配 Node.Tags ∪ Host.Tags）∪ Nodes（全四级解析，不受 All/Tags 阻断）∪ Targets；
//   - Playbook 语义：当提供 PlaybookSelector 时，若 CLI 显式指定了任意包含项（All/Nodes/Tags/Targets）则覆写其包含条件，
//     同时无条件保留并叠加 PlaybookSelector 的 ExcludeNodes / ExcludeTags；
//   - 规范去重与防碰撞：持久化节点按规范 NodeID 去重，非持久化节点按规范端点/端口与用户防碰撞，同时完整计算 PolicySubjects；
//   - 终态排除恒最高优先级，跨托管展开与已解析摘要两阶段追踪命中状态，仅对真正未命中的排除项产出告警。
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
	eff := mergePlaybookBaseSelector(req)
	exSet, err := compileExclusionSet(g, eff.ExcludeNodes, eff.ExcludeTags)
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

func mergePlaybookBaseSelector(req SelectionRequest) SelectionRequest {
	pbSel, hasPB := req.PlaybookSelector.Get()
	if !hasPB || !pbSel.IsValid() {
		return req
	}
	out := req
	out.Nodes = slices.Clone(req.Nodes)
	out.Tags = slices.Clone(req.Tags)
	out.ExcludeNodes = slices.Clone(req.ExcludeNodes)
	out.ExcludeTags = slices.Clone(req.ExcludeTags)
	hasExplicitInclude := req.All || len(req.Nodes) > 0 || len(req.Tags) > 0 || len(req.Targets) > 0
	if !hasExplicitInclude {
		out.All = pbSel.All()
		for _, nid := range pbSel.Nodes() {
			out.Nodes = append(out.Nodes, nid.String())
		}
		out.Tags = append(out.Tags, pbSel.Tags()...)
	}
	// Playbook 内置排除规则恒强制叠加生效，绝不可被 CLI/MCP --target 绕过。
	for _, exID := range pbSel.ExcludeNodes() {
		out.ExcludeNodes = append(out.ExcludeNodes, exID.String())
	}
	out.ExcludeTags = append(out.ExcludeTags, pbSel.ExcludeTags()...)
	return out
}

func collectSelectionCandidates(
	ctx context.Context,
	g inventory.Graph,
	req SelectionRequest,
	exSet *exclusionSet,
	resolveFn TargetResolveFunc,
) ([]ResolvedTargetSummary, error) {
	seenManaged := make(map[string]bool)
	out, err := collectManagedInventoryCandidates(ctx, g, req, exSet, seenManaged, resolveFn)
	if err != nil {
		return nil, err
	}
	exprs := make([]string, 0, len(req.Nodes)+len(req.Targets))
	exprs = append(exprs, req.Nodes...)
	exprs = append(exprs, req.Targets...)
	return appendExplicitExprCandidates(ctx, g, req, exprs, seenManaged, resolveFn, out)
}

func collectManagedInventoryCandidates(
	ctx context.Context,
	g inventory.Graph,
	req SelectionRequest,
	exSet *exclusionSet,
	seenManaged map[string]bool,
	resolveFn TargetResolveFunc,
) ([]ResolvedTargetSummary, error) {
	if !g.IsValid() || (!req.All && len(req.Tags) == 0) {
		return nil, nil
	}
	selectedNodes := g.Nodes()
	if !req.All {
		selectedNodes = FilterNodesByTags(g, req.Tags)
	}
	var out []ResolvedTargetSummary
	for _, n := range selectedNodes {
		if exSet.ExcludesManagedNode(g, n) {
			continue
		}
		sum, err := resolveFn(ctx, n.ID().String(), req.CLIOptions, req.AllowDNSResolve, req.AllowFullAdHocTier4)
		if err != nil {
			return nil, err
		}
		sum.Tags = MergeSortedUniqueTags(sum.Tags, EffectiveNodeTags(g, n))
		out = append(out, sum)
		seenManaged[n.ID().String()] = true
	}
	return out, nil
}

func appendExplicitExprCandidates(
	ctx context.Context,
	g inventory.Graph,
	req SelectionRequest,
	exprs []string,
	seenManaged map[string]bool,
	resolveFn TargetResolveFunc,
	out []ResolvedTargetSummary,
) ([]ResolvedTargetSummary, error) {
	for _, raw := range exprs {
		spec := strings.TrimSpace(raw)
		if spec == "" {
			continue
		}
		sum, err := resolveFn(ctx, spec, req.CLIOptions, req.AllowDNSResolve, req.AllowFullAdHocTier4)
		if err != nil {
			return nil, err
		}
		sum.RawInput = spec
		if sum.OriginKind.IsPersistedInventory() {
			enrichManagedSummaryTags(g, &sum)
			if seenManaged[sum.NodeLabel] {
				continue
			}
			seenManaged[sum.NodeLabel] = true
		}
		out = append(out, sum)
	}
	return out, nil
}

func enrichManagedSummaryTags(g inventory.Graph, sum *ResolvedTargetSummary) {
	if !g.IsValid() {
		return
	}
	if nid, err := inventory.ParseNodeID(sum.NodeLabel); err == nil {
		if n, ok := findNodeByID(g, nid); ok {
			sum.Tags = MergeSortedUniqueTags(sum.Tags, EffectiveNodeTags(g, n))
		}
	}
}

type nonPersistedCollisionStats struct {
	usersByBase      map[string]map[string]bool
	endpointsByLabel map[string]map[string]bool
	hostsByLabelPort map[string]map[string]bool
}

func dedupExcludeAndSort(candidates []ResolvedTargetSummary, exSet *exclusionSet) ([]SelectionItem, error) {
	// 按规范目标（Origin + lower(EndpointHost) + Port）检测多用户碰撞，并按 (Origin, lower(NodeLabel)) 检测多端点/多端口碰撞，
	// 确保不同用户、不同端口或不同终点的非持久化目标永不静默合并。
	stats := collectNonPersistedCollisionStats(candidates)
	seenKey := make(map[string]bool, len(candidates))
	items := make([]SelectionItem, 0, len(candidates))
	for _, s := range candidates {
		opts := synthOptionsForCandidate(s, stats)
		nid, err := synthesizeTargetNodeIDWithOpts(s.NodeLabel, s.OriginKind, s.Plan, opts)
		if err != nil {
			return nil, err
		}
		excluded, err := exSet.ExcludesResolvedSummary(nid, s)
		if err != nil {
			return nil, err
		}
		if excluded || seenKey[nid.String()] {
			continue
		}
		seenKey[nid.String()] = true
		items = append(items, SelectionItem{
			NodeID:         nid,
			PolicySubjects: buildPolicySubjects(nid, s),
			Summary:        s,
		})
	}
	slices.SortFunc(items, func(a, b SelectionItem) int {
		return a.NodeID.Compare(b.NodeID)
	})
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
		return s.OriginKind.String() + ":" + strings.ToLower(s.NodeLabel)
	}
	return s.OriginKind.String() + ":" + epHost + ":" + epPort
}

func nonPersistedLabelKey(s ResolvedTargetSummary) string {
	return s.OriginKind.String() + ":" + strings.ToLower(s.NodeLabel)
}

func nonPersistedLabelPortKey(s ResolvedTargetSummary) string {
	_, epPort := lastHopCanonicalHostPort(s)
	return s.OriginKind.String() + ":" + strings.ToLower(s.NodeLabel) + ":" + epPort
}

func lastHopCanonicalHostPort(s ResolvedTargetSummary) (string, string) {
	hops := s.Plan.Hops().Slice()
	if len(hops) == 0 {
		return "", ""
	}
	ep := hops[len(hops)-1].Endpoint()
	return strings.ToLower(ep.Host().String()), strconv.Itoa(int(ep.Port()))
}

func lastHopUsername(s ResolvedTargetSummary) string {
	hops := s.Plan.Hops().Slice()
	if len(hops) == 0 {
		return ""
	}
	return hops[len(hops)-1].Username().String()
}

// buildPolicySubjects 计算送入 Gate OperationBinding.NodeIDs 的策略求值主体列表：
//   - 持久化节点（OriginManaged / OriginOpenSSHDerived）恒返回 [CanonicalNodeID]；
//   - 非持久化节点聚合 SlotNodeID、小写/原始 NodeLabel、末跳 OriginalHost 与规范 EndpointHost（及冻结 ResolvedEndpointHost），
//     全部经 security.IsValidNodeID 过滤并确定性去重，防止多用户合成 ID、非 22 端口或大写域名绕过 guardrail.node_overrides。
func buildPolicySubjects(nid inventory.NodeID, s ResolvedTargetSummary) []string {
	if s.OriginKind.IsPersistedInventory() {
		return []string{nid.String()}
	}
	seen := make(map[string]bool, 6)
	out := make([]string, 0, 6)
	appendValidSubject := func(cand string) {
		if cand == "" || seen[cand] || !security.IsValidNodeID(cand) {
			return
		}
		seen[cand] = true
		out = append(out, cand)
	}
	appendValidSubject(nid.String())
	appendValidSubject(strings.ToLower(s.NodeLabel))
	appendValidSubject(s.NodeLabel)
	if hops := s.Plan.Hops().Slice(); len(hops) > 0 {
		last := hops[len(hops)-1]
		orig := last.OriginalHost().String()
		appendValidSubject(strings.ToLower(orig))
		appendValidSubject(orig)
		appendValidSubject(last.Endpoint().Host().String())
		if rep, ok := last.ResolvedEndpoint().Get(); ok {
			appendValidSubject(rep.Host().String())
		}
	}
	return out
}

// CompilePlaybookSelectorForCheck 保留给需要显式校验 playbook.TargetSelector 有效性的调用点。
func IsValidPlaybookSelector(sel playbook.TargetSelector) bool { return sel.IsValid() }
