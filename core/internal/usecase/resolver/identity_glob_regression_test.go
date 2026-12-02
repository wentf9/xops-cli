package resolver_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
)

func makeStubPlanWithOrig(t *testing.T, nodeLabel, origRaw, userRaw, epRaw string, origin option.OriginKind) plan.SealedConnectionPlan {
	t.Helper()
	ep, err := netaddr.ParseEndpoint(epRaw)
	if err != nil {
		t.Fatalf("ParseEndpoint(%q): %v", epRaw, err)
	}
	orig, err := option.ParseOriginalHost(origRaw)
	if err != nil {
		t.Fatalf("ParseOriginalHost(%q): %v", origRaw, err)
	}
	hn, err := option.HostNameSpecFromHost(ep.Host())
	if err != nil {
		t.Fatalf("HostNameSpecFromHost: %v", err)
	}
	u, err := option.ParseUsername(userRaw)
	if err != nil {
		t.Fatalf("ParseUsername(%q): %v", userRaw, err)
	}
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	t4 := option.UnsetOptionLayer().WithHostName(hn).WithPort(ep.Port()).WithUser(u)
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicyWithOriginalHost(origin, orig, ep.Port(), t4, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicyWithOriginalHost: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, nodeLabel, u, auth, pol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	cp, err := plan.NewSealedConnectionPlan(algebraic.NewNonEmpty(hop))
	if err != nil {
		t.Fatalf("NewSealedConnectionPlan: %v", err)
	}
	return cp
}

// TestResolveSelection_PolicySubjectsAndNonPersistedSlotCollisions 覆盖身份三元模型与非持久化槽位防碰撞：
//  1. 持久化节点（OriginManaged / OriginOpenSSHDerived）PolicySubjects 恒为 [CanonicalNodeID]；
//  2. 非持久化节点 PolicySubjects 聚合并去重 [SlotNodeID, lower/raw NodeLabel, OriginalHost, CanonicalEndpointHost]；
//  3. OpenSSH 虚拟主机不同端口（jump:22 vs jump:2222）不得同时合成为 "jump"；
//  4. 大小写敏感 POSIX 用户名（Alice@10.9.0.1 vs alice@10.9.0.1 vs ALICE@10.9.0.1）附加确定性哈希永不碰撞；
//  5. 不同标签解析至同一非 22 端点但不同用户时按规范端点分组触发 forceUser，永不静默碰撞丢目标。
func TestResolveSelection_PolicySubjectsAndNonPersistedSlotCollisions(t *testing.T) {
	ctx := context.Background()
	g := buildTestGraph(t)
	stub := makeIdentityCollisionStub(t)

	assertPersistedPolicySubjects(t, ctx, g, stub)
	assertOpenSSHVirtualPortDisambiguation(t, ctx, g, stub)
	assertCaseSensitivePOSIXUserDisambiguation(t, ctx, g, stub)
	assertSameNon22EndpointDistinctLabelsDisambiguation(t, ctx, g, stub)
}

func makeIdentityCollisionStub(t *testing.T) resolver.TargetResolveFunc {
	t.Helper()
	return func(_ context.Context, spec string, _ option.OptionLayer, _, _ bool) (resolver.ResolvedTargetSummary, error) {
		switch spec {
		case "web-1":
			return resolver.ResolvedTargetSummary{NodeLabel: "web-1", OriginKind: option.OriginManaged, Plan: makeStubPlan(t, "web-1", "ops", "10.0.0.2:22", option.OriginManaged)}, nil
		case "derived-1":
			return resolver.ResolvedTargetSummary{NodeLabel: "derived-1", OriginKind: option.OriginOpenSSHDerived, Plan: makeStubPlan(t, "derived-1", "ops", "10.0.0.3:22", option.OriginOpenSSHDerived)}, nil
		case "jump:22":
			return resolver.ResolvedTargetSummary{NodeLabel: "jump", OriginKind: option.OriginOpenSSHVirtual, Plan: makeStubPlanWithOrig(t, "jump", "jump", "ops", "10.10.1.5:22", option.OriginOpenSSHVirtual)}, nil
		case "jump:2222":
			return resolver.ResolvedTargetSummary{NodeLabel: "jump", OriginKind: option.OriginOpenSSHVirtual, Plan: makeStubPlanWithOrig(t, "jump", "jump", "ops", "10.10.1.5:2222", option.OriginOpenSSHVirtual)}, nil
		case "Alice@10.9.0.1":
			return resolver.ResolvedTargetSummary{NodeLabel: "10.9.0.1", OriginKind: option.OriginAdHoc, Plan: makeStubPlan(t, "10.9.0.1", "Alice", "10.9.0.1:22", option.OriginAdHoc)}, nil
		case "alice@10.9.0.1":
			return resolver.ResolvedTargetSummary{NodeLabel: "10.9.0.1", OriginKind: option.OriginAdHoc, Plan: makeStubPlan(t, "10.9.0.1", "alice", "10.9.0.1:22", option.OriginAdHoc)}, nil
		case "ALICE@10.9.0.1":
			return resolver.ResolvedTargetSummary{NodeLabel: "10.9.0.1", OriginKind: option.OriginAdHoc, Plan: makeStubPlan(t, "10.9.0.1", "ALICE", "10.9.0.1:22", option.OriginAdHoc)}, nil
		case "alice@10.9.0.2:2222":
			return resolver.ResolvedTargetSummary{NodeLabel: "10.9.0.2", OriginKind: option.OriginAdHoc, Plan: makeStubPlanWithOrig(t, "10.9.0.2", "10.9.0.2", "alice", "10.9.0.2:2222", option.OriginAdHoc)}, nil
		case "bob@alias-host.internal:2222":
			return resolver.ResolvedTargetSummary{NodeLabel: "alias-host.internal", OriginKind: option.OriginAdHoc, Plan: makeStubPlanWithOrig(t, "alias-host.internal", "ALIAS-HOST.INTERNAL", "bob", "10.9.0.2:2222", option.OriginAdHoc)}, nil
		default:
			return resolver.ResolvedTargetSummary{}, resolver.ErrInvalidTarget
		}
	}
}

func assertPersistedPolicySubjects(t *testing.T, ctx context.Context, g inventory.Graph, stub resolver.TargetResolveFunc) {
	t.Helper()
	res, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{Targets: []string{"web-1", "derived-1"}}, stub)
	if err != nil || len(res.Items()) != 2 {
		t.Fatalf("持久化节点选择失败: items=%+v err=%v", res.Items(), err)
	}
	for _, it := range res.Items() {
		if !slices.Equal(it.PolicySubjects, []string{it.NodeID.String()}) {
			t.Fatalf("持久化节点 %s PolicySubjects 应仅为规范 ID，实际=%v", it.NodeID, it.PolicySubjects)
		}
	}
}

func assertOpenSSHVirtualPortDisambiguation(t *testing.T, ctx context.Context, g inventory.Graph, stub resolver.TargetResolveFunc) {
	t.Helper()
	res, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{Targets: []string{"jump:22", "jump:2222"}}, stub)
	if err != nil || len(res.Items()) != 2 {
		t.Fatalf("jump:22 与 jump:2222 不得碰撞合并: items=%+v err=%v", res.Items(), err)
	}
	if res.Items()[0].NodeID.Equal(res.Items()[1].NodeID) {
		t.Fatalf("jump:22 与 jump:2222 槽位 ID 发生碰撞: %s", res.Items()[0].NodeID)
	}
	for _, it := range res.Items() {
		if !slices.Contains(it.PolicySubjects, "jump") || !slices.Contains(it.PolicySubjects, "10.10.1.5") || !slices.Contains(it.PolicySubjects, it.NodeID.String()) {
			t.Fatalf("jump 槽位 %s PolicySubjects 缺少主体: %v", it.NodeID, it.PolicySubjects)
		}
	}
	nidSingle2222, err := resolver.SynthesizeTargetNodeID("jump", option.OriginOpenSSHVirtual, makeStubPlanWithOrig(t, "jump", "jump", "ops", "10.10.1.5:2222", option.OriginOpenSSHVirtual))
	if err != nil || !strings.Contains(nidSingle2222.String(), "2222") {
		t.Fatalf("非 22 端口 OpenSSH 虚拟主机必须带端口后缀: got=%q err=%v", nidSingle2222, err)
	}
}

func assertCaseSensitivePOSIXUserDisambiguation(t *testing.T, ctx context.Context, g inventory.Graph, stub resolver.TargetResolveFunc) {
	t.Helper()
	res, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		Targets: []string{"Alice@10.9.0.1", "alice@10.9.0.1", "ALICE@10.9.0.1"},
	}, stub)
	if err != nil || len(res.Items()) != 3 {
		t.Fatalf("大小写敏感 POSIX 用户名应产出 3 个独立槽位，实际=%d err=%v", len(res.Items()), err)
	}
	for _, it := range res.Items() {
		if !slices.Contains(it.PolicySubjects, "10.9.0.1") {
			t.Fatalf("多用户槽位 %s PolicySubjects 缺少 10.9.0.1: %v", it.NodeID, it.PolicySubjects)
		}
	}
}

func assertSameNon22EndpointDistinctLabelsDisambiguation(t *testing.T, ctx context.Context, g inventory.Graph, stub resolver.TargetResolveFunc) {
	t.Helper()
	res, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		Targets: []string{"alice@10.9.0.2:2222", "bob@alias-host.internal:2222"},
	}, stub)
	if err != nil || len(res.Items()) != 2 {
		t.Fatalf("同非 22 端点不同标签多用户不得碰撞: items=%+v err=%v", res.Items(), err)
	}
	foundAlias := false
	for _, it := range res.Items() {
		if !slices.Contains(it.PolicySubjects, "10.9.0.2") {
			t.Fatalf("槽位 %s 缺少端点主体 10.9.0.2: %v", it.NodeID, it.PolicySubjects)
		}
		if slices.Contains(it.PolicySubjects, "alias-host.internal") {
			foundAlias = true
		}
	}
	if !foundAlias {
		t.Fatalf("PolicySubjects 应保留非持久化标签 alias-host.internal: %+v", res.Items())
	}
}

// TestResolveSelection_SingleSourceUTF8GlobCompleteExclusionAndWarnings 覆盖单一 UTF-8 Glob 引擎与完整排除：
//  1. 支持 UTF-8 码点 '?'/'*' 与 '[...]' 字符类/取反，畸形字符类失败关闭返回 ErrInvalidTarget；
//  2. 方括号 IPv6 排除（如 [2001:db8::1]:2222）不被误判为字符类通配符；
//  3. collectSummaryNames 涵盖末跳 EndpointHost 与 OriginalHost，使 "10.10.1.*" 与 "*.prod.internal" 精确命中 OpenSSH 虚拟与规范化目标；
//  4. 命中 OpenSSH/AdHoc 目标的排除表达式不产生误报 unmatched_exclude_node，仅真正未命中项告警；
//  5. mergePlaybookBaseSelector 绝不篡改调用方传入的切片底层数组。
func TestResolveSelection_SingleSourceUTF8GlobCompleteExclusionAndWarnings(t *testing.T) {
	ctx := context.Background()
	g := buildTestGraph(t)

	stub := func(_ context.Context, spec string, _ option.OptionLayer, _, _ bool) (resolver.ResolvedTargetSummary, error) {
		switch spec {
		case "节点-1":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "节点-1", OriginKind: option.OriginOpenSSHVirtual,
				Plan: makeStubPlanWithOrig(t, "节点-1", "节点-1", "ops", "10.20.0.1:22", option.OriginOpenSSHVirtual),
			}, nil
		case "节点-12":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "节点-12", OriginKind: option.OriginOpenSSHVirtual,
				Plan: makeStubPlanWithOrig(t, "节点-12", "节点-12", "ops", "10.20.0.2:22", option.OriginOpenSSHVirtual),
			}, nil
		case "virt-ip":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "virt-ip", OriginKind: option.OriginOpenSSHVirtual,
				Plan: makeStubPlanWithOrig(t, "virt-ip", "virt-ip", "ops", "10.10.1.9:22", option.OriginOpenSSHVirtual),
			}, nil
		case "app-canon":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "app-canon", OriginKind: option.OriginOpenSSHVirtual,
				Plan: makeStubPlanWithOrig(t, "app-canon", "app-canon", "ops", "app.prod.internal:22", option.OriginOpenSSHVirtual),
			}, nil
		case "keep-1":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "keep-1", OriginKind: option.OriginOpenSSHVirtual,
				Plan: makeStubPlanWithOrig(t, "keep-1", "keep-1", "ops", "10.30.0.5:22", option.OriginOpenSSHVirtual),
			}, nil
		case "web-1":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "web-1", OriginKind: option.OriginManaged,
				Plan: makeStubPlan(t, "web-1", "ops", "10.0.0.2:22", option.OriginManaged),
			}, nil
		case "v6-box":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "2001:db8::1", OriginKind: option.OriginAdHoc,
				Plan: makeStubPlanWithOrig(t, "2001:db8::1", "2001:db8::1", "root", "[2001:db8::1]:2222", option.OriginAdHoc),
			}, nil
		default:
			return resolver.ResolvedTargetSummary{}, resolver.ErrInvalidTarget
		}
	}

	// 1. UTF-8 码点 '?'、字符类 '[12]'、端点通配 "10.10.1.*"、"*.prod.internal" 与方括号 IPv6 排除联动。
	res, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		Targets: []string{"节点-1", "节点-12", "virt-ip", "app-canon", "keep-1", "web-1", "v6-box"},
		ExcludeNodes: []string{
			"节点-?",
			"web-[12]",
			"10.10.1.*",
			"*.prod.internal",
			"[2001:db8::1]:2222",
		},
	}, stub)
	if err != nil {
		t.Fatalf("ResolveSelection 失败: %v", err)
	}
	gotIDs := make([]string, len(res.Items()))
	for i, it := range res.Items() {
		gotIDs[i] = it.NodeID.String()
	}
	wantIDs := []string{"keep-1", "节点-12"}
	slices.Sort(wantIDs)
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("排除后剩余节点不符: got=%v want=%v", gotIDs, wantIDs)
	}
	// [2001:db8::1]:2222 命中了 AdHoc 目标 v6-box，绝不得误报 unmatched_exclude_node！
	if len(res.Warnings()) != 0 {
		t.Fatalf("命中 AdHoc 目标的排除项不应误报警告: %+v", res.Warnings())
	}

	// 2. 命中 OpenSSH 虚拟目标不产生警告，仅真正未命中的拼写错误产出 1 条告警。
	resWarn, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		Targets:      []string{"virt-ip", "keep-1"},
		ExcludeNodes: []string{"virt-ip", "typo-missing"},
	}, stub)
	if err != nil || len(resWarn.Items()) != 1 || resWarn.Items()[0].NodeID.String() != "keep-1" {
		t.Fatalf("OpenSSH 精确排除异常: items=%+v err=%v", resWarn.Items(), err)
	}
	if len(resWarn.Warnings()) != 1 || resWarn.Warnings()[0].Code != "unmatched_exclude_node" || resWarn.Warnings()[0].Subject != "typo-missing" {
		t.Fatalf("期望仅对 typo-missing 产出 1 条未命中告警，实际=%+v", resWarn.Warnings())
	}

	// 3. 畸形字符类 glob 必须失败关闭返回 ErrInvalidTarget。
	for _, badGlob := range []string{"web-[12", "web-[z-a]"} {
		if _, gErr := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
			Targets: []string{"keep-1"}, ExcludeNodes: []string{badGlob},
		}, stub); !errors.Is(gErr, resolver.ErrInvalidTarget) {
			t.Fatalf("畸形 glob %q 期望 ErrInvalidTarget，实际=%v", badGlob, gErr)
		}
	}

	// 4. mergePlaybookBaseSelector 不得篡改调用方带多余容量的切片底层数组。
	exNodesBacking := make([]string, 1, 4)
	exNodesBacking[0] = "virt-ip"
	origExCapView := exNodesBacking[:4]
	origExCapView[1] = "sentinel-untouched"
	tagDB, _ := inventory.ParseTag("db")
	pbExID, _ := inventory.ParseNodeID("web-1")
	pbSel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{
		All: true, ExcludeNodes: []inventory.NodeID{pbExID}, ExcludeTags: []inventory.Tag{tagDB},
	})
	if _, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		Targets: []string{"keep-1", "virt-ip"}, ExcludeNodes: exNodesBacking, PlaybookSelector: algebraic.Some(pbSel),
	}, stub); err != nil {
		t.Fatalf("ResolveSelection(PlaybookSelector) 失败: %v", err)
	}
	if origExCapView[1] != "sentinel-untouched" {
		t.Fatalf("mergePlaybookBaseSelector 篡改了调用方切片底层数组: %q", origExCapView[1])
	}
}
