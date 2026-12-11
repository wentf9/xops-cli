package resolver_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
)

func TestResolveSelection_InvalidPlaybookSelectorFailClosedAndDedupWarnings(t *testing.T) {
	g := buildTestGraph(t)
	ctx := context.Background()
	stubResolve := func(_ context.Context, spec string, _ option.OptionLayer, _, _ bool) (resolver.ResolvedTargetSummary, error) {
		return resolver.ResolvedTargetSummary{
			NodeLabel: spec, OriginKind: option.OriginManaged,
			Plan: makeStubPlan(t, spec, "ops", "10.0.0.2:22", option.OriginManaged),
		}, nil
	}

	var zeroSel playbook.TargetSelector
	if _, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		Targets:          []string{"web-1"},
		PlaybookSelector: algebraic.Some(zeroSel),
	}, stubResolve); !errors.Is(err, resolver.ErrInvalidRequest) {
		t.Fatalf("Some(invalid TargetSelector) 必须返回 ErrInvalidRequest，实际=%v", err)
	}

	missingID, _ := inventory.ParseNodeID("ghost-node")
	pbSel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{
		All:          true,
		ExcludeNodes: []inventory.NodeID{missingID},
	})
	res, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		Targets:          []string{"web-1"},
		ExcludeNodes:     []string{"ghost-node", " ghost-node ", "  "},
		PlaybookSelector: algebraic.Some(pbSel),
	}, stubResolve)
	if err != nil {
		t.Fatalf("ResolveSelection 意外失败: %v", err)
	}
	if len(res.Warnings()) != 1 || res.Warnings()[0].Code != "unmatched_exclude_node" || res.Warnings()[0].Subject != "ghost-node" {
		t.Fatalf("重复排除表达式应去重为 1 条告警，实际=%+v", res.Warnings())
	}

	got := resolver.CanonicalizeExcludeExprs([]string{" b ", "", "a", "b", "  ", "a "})
	if !slices.Equal(got, []string{"a", "b"}) || !slices.Equal(resolver.CanonicalizeExcludeExprs(got), got) {
		t.Fatalf("CanonicalizeExcludeExprs 失配: %v", got)
	}
}

func TestFilterExplicitSummaries_NumericIDsHostAliasesAndValidation(t *testing.T) {
	ctx := context.Background()
	nidNum, _ := inventory.ParseNodeID("1001")
	alNum, _ := inventory.ParseAlias("42")
	hidNum, _ := inventory.ParseHostID("2002")
	hAlVIP, _ := inventory.ParseAlias("vip-prod")
	tagProd, _ := inventory.ParseTag("prod")

	nidKeep, _ := inventory.ParseNodeID("web-keep")
	hidKeep, _ := inventory.ParseHostID("h-keep")

	items := []resolver.ExplicitTargetSummary{
		{
			NodeID:      nidNum,
			Aliases:     []inventory.Alias{alNum},
			HostID:      algebraic.Some(hidNum),
			HostAliases: []inventory.Alias{hAlVIP},
			Tags:        []inventory.Tag{tagProd},
			Plan:        makeStubPlan(t, "1001", "ops", "10.0.1.1:22", option.OriginManaged),
			Payload:     "num-node",
		},
		{
			NodeID:  nidKeep,
			HostID:  algebraic.Some(hidKeep),
			Plan:    makeStubPlan(t, "web-keep", "ops", "10.0.1.2:22", option.OriginManaged),
			Payload: "keep-node",
		},
	}

	for _, exExpr := range []string{"1001", "42", "2002", "vip-prod", "vip-*", "10.0.1.1"} {
		out, err := resolver.FilterExplicitSummaries(ctx, items, []string{exExpr}, nil)
		if err != nil {
			t.Fatalf("FilterExplicitSummaries(exclude=%q) 意外失败: %v", exExpr, err)
		}
		if len(out) != 1 || out[0].NodeID != nidKeep || out[0].Payload != "keep-node" {
			t.Fatalf("FilterExplicitSummaries(exclude=%q) 期望仅保留 web-keep，实际=%+v", exExpr, out)
		}
	}

	outByTag, err := resolver.FilterExplicitSummaries(ctx, items, nil, []inventory.Tag{tagProd})
	if err != nil || len(outByTag) != 1 || outByTag[0].NodeID != nidKeep {
		t.Fatalf("FilterExplicitSummaries(excludeTag=prod) 失配: out=%+v err=%v", outByTag, err)
	}

	var nilCtx context.Context
	if _, err := resolver.FilterExplicitSummaries(nilCtx, items, nil, nil); !errors.Is(err, resolver.ErrInvalidRequest) {
		t.Fatalf("nil ctx 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := resolver.FilterExplicitSummaries(ctx, items, []string{"bad-[unclosed"}, nil); !errors.Is(err, resolver.ErrInvalidTarget) {
		t.Fatalf("非法通配符期望 ErrInvalidTarget，实际=%v", err)
	}
}
