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

type ExplicitTargetSummary struct {
	NodeID      inventory.NodeID
	Aliases     []inventory.Alias
	HostID      algebraic.Option[inventory.HostID]
	HostAliases []inventory.Alias
	Tags        []inventory.Tag
	Plan        plan.SealedConnectionPlan
	Payload     any
}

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
