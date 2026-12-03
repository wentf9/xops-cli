package resolver

import (
	"context"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
)

// ExplicitTargetSummary 描述供 FilterExplicitSummaries 执行零 DNS 全维度排除求值的预解析目标摘要。
type ExplicitTargetSummary struct {
	NodeID      inventory.NodeID
	Aliases     []inventory.Alias
	HostID      algebraic.Option[inventory.HostID]
	HostAliases []inventory.Alias
	Tags        []inventory.Tag
	Plan        plan.SealedConnectionPlan
	Payload     any
}

// CanonicalizeExcludeExprs 将排除节点表达式裁剪首尾空白、剔除空项并按字典序去重，
// 实现排除并半格的结合律、交换律与幂等律（同时消除重复未命中排除告警）。
func CanonicalizeExcludeExprs(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, expr := range raw {
		if trimmed := strings.TrimSpace(expr); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// FilterExplicitSummaries 对预解析显式目标集合执行与 ResolveSelection 同源的零 DNS 全维度排除过滤
// （覆盖 NodeID / Node.Aliases / HostID / Host.Aliases / 端点 IP/域名 / user@host:port / 通配符与标签排除），
// 并自动以 items 自身的托管符号集注入受管符号回调，避免无图上下文下纯数字节点/主机 ID 误报 ErrInvalidTarget。
func FilterExplicitSummaries(
	ctx context.Context,
	items []ExplicitTargetSummary,
	excludeNodes []string,
	excludeTags []inventory.Tag,
) ([]ExplicitTargetSummary, error) {
	if ctx == nil {
		return nil, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	managedSyms := buildExplicitManagedSymbolSet(items)
	var zeroGraph inventory.Graph
	exSet, err := compileExclusionSet(zeroGraph, excludeNodes, excludeTags, func(sym string) bool {
		return managedSyms[sym]
	})
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]ExplicitTargetSummary, 0, len(items))
	for _, it := range items {
		sum := ResolvedTargetSummary{
			RawInput:    it.NodeID.String(),
			NodeLabel:   it.NodeID.String(),
			OriginKind:  explicitSummaryOriginKind(it.Plan),
			Aliases:     it.Aliases,
			Tags:        it.Tags,
			HostID:      it.HostID,
			HostAliases: it.HostAliases,
			Plan:        it.Plan,
			Payload:     it.Payload,
		}
		excluded, exErr := exSet.ExcludesResolvedSummary(it.NodeID, sum)
		if exErr != nil {
			return nil, exErr
		}
		if !excluded {
			out = append(out, it)
		}
	}
	return out, nil
}

func buildExplicitManagedSymbolSet(items []ExplicitTargetSummary) map[string]bool {
	if len(items) == 0 {
		return nil
	}
	syms := make(map[string]bool, len(items)*3)
	for _, it := range items {
		addExplicitManagedSymbols(syms, it)
	}
	return syms
}

func addExplicitManagedSymbols(syms map[string]bool, it ExplicitTargetSummary) {
	if it.NodeID.IsValid() {
		syms[it.NodeID.String()] = true
	}
	if hid, ok := it.HostID.Get(); ok && hid.IsValid() {
		syms[hid.String()] = true
	}
	addValidAliases(syms, it.Aliases)
	addValidAliases(syms, it.HostAliases)
}

func addValidAliases(syms map[string]bool, aliases []inventory.Alias) {
	for _, a := range aliases {
		if a.IsValid() {
			syms[a.String()] = true
		}
	}
}

func explicitSummaryOriginKind(connPlan plan.SealedConnectionPlan) option.OriginKind {
	if hop, ok := connPlan.Target(); ok && hop.Origin().IsValid() {
		return hop.Origin()
	}
	return option.OriginManaged
}
