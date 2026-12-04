package autoplan

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
)

// SelectionMergeSpec 封装将顶层自动化请求选项与 SelectionRequest 无损合并所需的纯内存入参。
type SelectionMergeSpec struct {
	Selection            resolver.SelectionRequest
	Selector             algebraic.Option[playbook.TargetSelector]
	CLIOptions           option.OptionLayer
	ExcludeNodes         []inventory.NodeID
	ExcludeTags          []inventory.Tag
	ClipForwardAgent     bool
	DisallowForwardAgent bool
	AllowDNSResolve      bool
	AllowAdHocRules      bool
}

// HasDirectSelectionInclusion 报告 SelectionRequest 是否包含调用方直接指定的正向包含条件（All/Nodes/Tags/Targets）。
func HasDirectSelectionInclusion(req resolver.SelectionRequest) bool {
	return req.All || len(req.Nodes) > 0 || len(req.Tags) > 0 || len(req.Targets) > 0
}

// HasCallerSelectionInclusion 报告调用方原始 SelectionRequest 是否指定了任意正向包含条件
// （直接 All/Nodes/Tags/Targets 或内嵌 PlaybookSelector），用于与外层 Playbook/BatchExec 默认选择器解耦。
func HasCallerSelectionInclusion(req resolver.SelectionRequest) bool {
	return HasDirectSelectionInclusion(req) || req.PlaybookSelector.IsSome()
}

// MergeUnifiedSelectionRequest 将顶层 ExcludeNodes、ExcludeTags、Selector、非空 CLIOptions 与 DNS/AdHocRules 开关
// 按左偏包含覆写（调用方已有 PlaybookSelector 绝不被外层宽选择器覆写）与排除并半格（排序去重幂等）
// 无损合并进全新的 resolver.SelectionRequest 副本（克隆全部切片，绝不篡改调用方输入），
// 并在 DisallowForwardAgent=true（MCP 沙箱视图）下强制将 AllowDNSResolve 与 AllowAdHocRules 钳位关断为 false（ADR-021 R-B4）。
func MergeUnifiedSelectionRequest(in SelectionMergeSpec) (resolver.SelectionRequest, error) {
	if err := validateUnifiedCLIOptions(in.Selection.CLIOptions, in.CLIOptions, in.ClipForwardAgent); err != nil {
		return resolver.SelectionRequest{}, err
	}
	exNodes, err := CanonicalizeNodeIDs(in.ExcludeNodes)
	if err != nil {
		return resolver.SelectionRequest{}, err
	}
	exTags, err := CanonicalizeTags(in.ExcludeTags)
	if err != nil {
		return resolver.SelectionRequest{}, err
	}
	selExTags, err := CanonicalizeTags(in.Selection.ExcludeTags)
	if err != nil {
		return resolver.SelectionRequest{}, err
	}
	pbSel, hasPB := in.Selection.PlaybookSelector.Get()
	if hasPB && !pbSel.IsValid() {
		return resolver.SelectionRequest{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PlaybookSelector"))
	}
	sel, hasSel := in.Selector.Get()
	if hasSel && !sel.IsValid() {
		return resolver.SelectionRequest{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetSelector"))
	}
	out := cloneSelectionSlices(in.Selection)
	out.ExcludeTags = selExTags
	for _, ex := range exNodes {
		out.ExcludeNodes = append(out.ExcludeNodes, ex.String())
	}
	out.ExcludeTags = append(out.ExcludeTags, exTags...)
	if hasPB {
		out = appendSelectorExcludes(out, pbSel)
	}
	out.CLIOptions = in.Selection.CLIOptions.Compose(in.CLIOptions)
	out.AllowDNSResolve = !in.DisallowForwardAgent && (in.Selection.AllowDNSResolve || in.AllowDNSResolve)
	out.AllowAdHocRules = !in.DisallowForwardAgent && (in.Selection.AllowAdHocRules || in.AllowAdHocRules)
	if hasSel {
		out = applyMergedPlaybookSelector(out, sel)
	}
	out.ExcludeNodes = resolver.CanonicalizeExcludeExprs(out.ExcludeNodes)
	out.ExcludeTags = resolver.MergeSortedUniqueTags(out.ExcludeTags, nil)
	return out, nil
}

func cloneSelectionSlices(in resolver.SelectionRequest) resolver.SelectionRequest {
	out := in
	out.Nodes = slices.Clone(in.Nodes)
	out.Tags = slices.Clone(in.Tags)
	out.Targets = slices.Clone(in.Targets)
	out.ExcludeNodes = slices.Clone(in.ExcludeNodes)
	out.ExcludeTags = slices.Clone(in.ExcludeTags)
	return out
}

func appendSelectorExcludes(out resolver.SelectionRequest, sel playbook.TargetSelector) resolver.SelectionRequest {
	for _, ex := range sel.ExcludeNodes() {
		out.ExcludeNodes = append(out.ExcludeNodes, ex.String())
	}
	out.ExcludeTags = append(out.ExcludeTags, sel.ExcludeTags()...)
	return out
}

// applyMergedPlaybookSelector 实现左偏包含覆写与排除单调并半格：
// 若 out.PlaybookSelector 已有调用方窄选择器，绝不覆写其包含条件，仅吸收外层 sel 的排除集；
// 仅当 out.PlaybookSelector 为 None 时承接 sel 并同步吸收其排除集。
func applyMergedPlaybookSelector(out resolver.SelectionRequest, sel playbook.TargetSelector) resolver.SelectionRequest {
	out = appendSelectorExcludes(out, sel)
	if out.PlaybookSelector.IsNone() {
		out.PlaybookSelector = algebraic.Some(sel)
	}
	return out
}

func validateUnifiedCLIOptions(selCLI, reqCLI option.OptionLayer, clipFA bool) error {
	for _, layer := range [2]option.OptionLayer{selCLI, reqCLI} {
		if err := layer.Validate(); err != nil {
			return domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CLIOptions"))
		}
		if clipFA {
			if err := RejectExplicitForwardAgent(layer); err != nil {
				return err
			}
		}
	}
	return nil
}

// SelectionRequestFromSelector 由 playbook.TargetSelector、附加排除项与 CLI 选项构造统一 SelectionRequest。
func SelectionRequestFromSelector(
	sel playbook.TargetSelector,
	cliOpts option.OptionLayer,
	exNodes []inventory.NodeID,
	exTags []inventory.Tag,
	allowDNS, allowAdHocRules bool,
) resolver.SelectionRequest {
	selReq := resolver.SelectionRequest{
		All:             sel.All(),
		Tags:            sel.Tags(),
		ExcludeTags:     append(slices.Clone(sel.ExcludeTags()), exTags...),
		CLIOptions:      cliOpts,
		AllowDNSResolve: allowDNS,
		AllowAdHocRules: allowAdHocRules,
	}
	for _, nid := range sel.Nodes() {
		selReq.Nodes = append(selReq.Nodes, nid.String())
	}
	for _, ex := range sel.ExcludeNodes() {
		selReq.ExcludeNodes = append(selReq.ExcludeNodes, ex.String())
	}
	for _, ex := range exNodes {
		selReq.ExcludeNodes = append(selReq.ExcludeNodes, ex.String())
	}
	return selReq
}

// FilterTargetsBySelector 按外层 TargetSelector（支持节点别名与标签）筛选显式目标节点切片。
func FilterTargetsBySelector[T any](
	items []T,
	sel playbook.TargetSelector,
	metaOf func(T) (inventory.NodeID, []inventory.Alias, []inventory.Tag),
) []T {
	out := make([]T, 0, len(items))
	for _, item := range items {
		nid, aliases, tags := metaOf(item)
		if sel.MatchesNodeWithAliases(nid, aliases, tags) {
			out = append(out, item)
		}
	}
	return out
}

// MergeDeduplicatedTargets 合并两组目标节点、按 NodeID 稳定去重并按 NodeID 升序确定性排序；结果为空返回 ErrNoTargets。
func MergeDeduplicatedTargets[T any](a, b []T, idOf func(T) inventory.NodeID) ([]T, error) {
	seen := make(map[inventory.NodeID]bool, len(a)+len(b))
	out := make([]T, 0, len(a)+len(b))
	for _, group := range [2][]T{a, b} {
		for _, item := range group {
			nid := idOf(item)
			if seen[nid] {
				continue
			}
			seen[nid] = true
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		return nil, ErrNoTargets
	}
	slices.SortFunc(out, func(x, y T) int { return idOf(x).Compare(idOf(y)) })
	return out, nil
}

// FilterAndSortTargets 校验候选目标节点无重复、应用外层选择器与节点/别名/标签排除列表并按 NodeID 升序确定性排序。
func FilterAndSortTargets[T any](
	candidates []T,
	sel playbook.TargetSelector,
	hasSel bool,
	exNodes []inventory.NodeID,
	exTags []inventory.Tag,
	metaOf func(T) (inventory.NodeID, []inventory.Alias, []inventory.Tag),
) ([]T, error) {
	seen := make(map[inventory.NodeID]bool, len(candidates))
	out := make([]T, 0, len(candidates))
	for _, item := range candidates {
		nid, aliases, tags := metaOf(item)
		if seen[nid] {
			return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyUCAutoDupTargetNode, domi18n.BoundStr("node", nid.String()))
		}
		seen[nid] = true
		if (hasSel && !sel.MatchesNodeWithAliases(nid, aliases, tags)) || isTargetExcludedWithAliases(nid, aliases, tags, exNodes, exTags) {
			continue
		}
		out = append(out, item)
	}
	if len(out) == 0 {
		return nil, ErrNoTargets
	}
	slices.SortFunc(out, func(x, y T) int {
		ix, _, _ := metaOf(x)
		iy, _, _ := metaOf(y)
		return ix.Compare(iy)
	})
	return out, nil
}

func isTargetExcludedWithAliases(
	nodeID inventory.NodeID,
	aliases []inventory.Alias,
	tags []inventory.Tag,
	exNodes []inventory.NodeID,
	exTags []inventory.Tag,
) bool {
	if IsNodeExcluded(nodeID, tags, exNodes, exTags) {
		return true
	}
	for _, a := range aliases {
		aStr := a.String()
		for _, id := range exNodes {
			if id.String() == aStr {
				return true
			}
		}
	}
	return false
}

// CanonicalizeValidAliases 过滤保留合法的节点/主机别名切片（无合法项时返回 nil）。
func CanonicalizeValidAliases(in []inventory.Alias) []inventory.Alias {
	if len(in) == 0 {
		return nil
	}
	out := make([]inventory.Alias, 0, len(in))
	for _, a := range in {
		if a.IsValid() {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
