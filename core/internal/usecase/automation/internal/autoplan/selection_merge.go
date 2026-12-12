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

type SelectionMergeSpec struct {
	Selection            resolver.SelectionRequest
	Selector             algebraic.Option[playbook.TargetSelector]
	CLIOptions           option.OptionLayer
	ExcludeNodes         []inventory.NodeID
	ExcludeTags          []inventory.Tag
	ClipForwardAgent     bool
	ClipForwardX11       bool
	DisallowForwardAgent bool
	AllowDNSResolve      bool
	AllowAdHocRules      bool
}

func HasDirectSelectionInclusion(req resolver.SelectionRequest) bool {
	return req.All || len(req.Nodes) > 0 || len(req.Tags) > 0 || len(req.Targets) > 0
}

func HasCallerSelectionInclusion(req resolver.SelectionRequest) bool {
	return HasDirectSelectionInclusion(req) || req.PlaybookSelector.IsSome()
}

func MergeUnifiedSelectionRequest(in SelectionMergeSpec) (resolver.SelectionRequest, error) {
	if err := validateUnifiedCLIOptions(in.Selection.CLIOptions, in.CLIOptions, in.ClipForwardAgent, in.ClipForwardX11); err != nil {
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

func applyMergedPlaybookSelector(out resolver.SelectionRequest, sel playbook.TargetSelector) resolver.SelectionRequest {
	out = appendSelectorExcludes(out, sel)
	if out.PlaybookSelector.IsNone() {
		out.PlaybookSelector = algebraic.Some(sel)
	}
	return out
}

func validateUnifiedCLIOptions(selCLI, reqCLI option.OptionLayer, clipFA, clipX11 bool) error {
	for _, layer := range [2]option.OptionLayer{selCLI, reqCLI} {
		if err := layer.Validate(); err != nil {
			return domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CLIOptions"))
		}
		if clipFA {
			if err := RejectExplicitForwardAgent(layer); err != nil {
				return err
			}
		}
		if clipX11 {
			if err := RejectExplicitForwardX11(layer); err != nil {
				return err
			}
		}
	}
	return nil
}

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
