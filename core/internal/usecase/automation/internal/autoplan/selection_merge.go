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

// MergeUnifiedSelectionRequest 将顶层 ExcludeNodes、ExcludeTags、Selector、非空 CLIOptions 与 DNS/AdHocRules 开关
// 无损合并进全新的 resolver.SelectionRequest 副本（克隆全部切片，绝不篡改调用方输入），执行 ForwardAgent 与合法性校验，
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
	sel, hasSel := in.Selector.Get()
	if hasSel && !sel.IsValid() {
		return resolver.SelectionRequest{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetSelector"))
	}
	out := cloneSelectionSlices(in.Selection)
	for _, ex := range exNodes {
		out.ExcludeNodes = append(out.ExcludeNodes, ex.String())
	}
	out.ExcludeTags = append(out.ExcludeTags, exTags...)
	out.CLIOptions = in.Selection.CLIOptions.Compose(in.CLIOptions)
	out.AllowDNSResolve = !in.DisallowForwardAgent && (in.Selection.AllowDNSResolve || in.AllowDNSResolve)
	out.AllowAdHocRules = !in.DisallowForwardAgent && (in.Selection.AllowAdHocRules || in.AllowAdHocRules)
	if hasSel {
		out = applyMergedPlaybookSelector(out, sel)
	}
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

func applyMergedPlaybookSelector(out resolver.SelectionRequest, sel playbook.TargetSelector) resolver.SelectionRequest {
	if prevPB, hasPrev := out.PlaybookSelector.Get(); hasPrev && prevPB.IsValid() {
		for _, ex := range prevPB.ExcludeNodes() {
			out.ExcludeNodes = append(out.ExcludeNodes, ex.String())
		}
		out.ExcludeTags = append(out.ExcludeTags, prevPB.ExcludeTags()...)
	}
	out.PlaybookSelector = algebraic.Some(sel)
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
