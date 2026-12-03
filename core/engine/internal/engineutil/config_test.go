package engineutil_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
)

// TestToAutoTargetNodes_PopulatesPolicySubjectsForNon22AdHocAndManaged 验证 ADR-021 P2 评审 Minor #1：
//  1. 持久化托管目标 PolicySubjects 恒仅包含规范 NodeID；
//  2. 预解析的非 22 端口 AdHoc 目标（合成 NodeID 为 adhoc-<host>-<port>）在转换为 automation.TargetNode 时，
//     完整填充合成 NodeID、小写/原始主机名、末跳 OriginalHost 与规范 EndpointHost，确保与 resolver/selection.go 对齐。
func TestToAutoTargetNodes_PopulatesPolicySubjectsForNon22AdHocAndManaged(t *testing.T) {
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	unset := option.UnsetOptionLayer()

	// 1. Managed 节点：仅保留规范 NodeID。
	managedEP, _ := netaddr.ParseEndpoint("10.10.0.5:2222")
	managedPol, err := option.ResolveEffectivePolicy(option.OriginManaged, managedEP, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(managed): %v", err)
	}
	managedHop, err := plan.NewHopSpecFromAuth(0, "app-prod", user, auth, managedPol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth(managed): %v", err)
	}
	managedPlan, _ := plan.SealConnectionPlan(managedHop)
	managedHostID, _ := inventory.ParseHostID("h-app-prod")
	managedHostAlias, _ := inventory.ParseAlias("hap")
	managedRT := resolver.NewResolvedTarget(resolver.ResolvedTargetSpec{
		NodeID:      "app-prod",
		Origin:      inventory.NewOriginManaged(),
		HostID:      algebraic.Some(managedHostID),
		HostAliases: []inventory.Alias{managedHostAlias},
		Policy:      managedPol,
		Plan:        managedPlan,
	})

	// 2. 非 22 端口 AdHoc 目标（含非标准端口 2222 与大写域名）：合成 NodeID 为 adhoc-<host>-2222，
	// PolicySubjects 必须同时包含合成 ID、小写主机名与原始主机名，防绕过 guardrail.node_overrides。
	adhocOrig, _ := option.ParseOriginalHost("Web-Edge.Internal")
	adhocPol, err := option.ResolveEffectivePolicyWithOriginalHost(option.OriginAdHoc, adhocOrig, 2222, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicyWithOriginalHost(adhoc): %v", err)
	}
	adhocHop, err := plan.NewHopSpecFromAuth(0, "Web-Edge.Internal:2222", user, auth, adhocPol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth(adhoc): %v", err)
	}
	adhocPlan, _ := plan.SealConnectionPlan(adhocHop)
	originAdHoc, _ := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	adhocRT := resolver.NewResolvedTarget(resolver.ResolvedTargetSpec{
		NodeID: "Web-Edge.Internal:2222",
		Origin: originAdHoc,
		Policy: adhocPol,
		Plan:   adhocPlan,
	})

	nodes, err := engineutil.ToAutoTargetNodes([]resolver.ResolvedTarget{managedRT, adhocRT})
	if err != nil {
		t.Fatalf("ToAutoTargetNodes: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("期望 2 个 TargetNode，实际=%d", len(nodes))
	}
	if got := nodes[0].PolicySubjects(); !slices.Equal(got, []string{"app-prod"}) {
		t.Fatalf("Managed TargetNode PolicySubjects 失配: got=%v", got)
	}
	if gotHID, ok := nodes[0].HostID().Get(); !ok || !gotHID.Equal(managedHostID) {
		t.Fatalf("Managed TargetNode 必须透传 HostID: got=(%v, %v)", gotHID, ok)
	}
	if gotHA := nodes[0].HostAliases(); len(gotHA) != 1 || !gotHA[0].Equal(managedHostAlias) {
		t.Fatalf("Managed TargetNode 必须透传 HostAliases: got=%v", gotHA)
	}
	adhocSubjects := nodes[1].PolicySubjects()
	for _, want := range []string{nodes[1].NodeID().String(), "web-edge.internal", "Web-Edge.Internal"} {
		if !slices.Contains(adhocSubjects, want) {
			t.Fatalf("非 22 端口 AdHoc TargetNode PolicySubjects 缺少 %q: id=%s subjects=%v", want, nodes[1].NodeID(), adhocSubjects)
		}
	}

	// 3. ToBatchSCPTargets 统一经 plan.DeriveTargetPolicyBinding 校验槽位与计划不变量。
	assertBatchSCPPolicyBindingValidation(t, managedRT, adhocRT)
}

func assertBatchSCPPolicyBindingValidation(t *testing.T, managedRT, adhocRT resolver.ResolvedTarget) {
	t.Helper()
	wrongSlot, _ := inventory.ParseNodeID("other-node")
	if _, err := engineutil.ToBatchSCPTargets([]engineutil.BatchSCPTarget{
		{Target: managedRT, SlotNodeID: wrongSlot},
	}, uctrans.PrivilegeOptions{}); !errors.Is(err, engineutil.ErrInvalidRequest) {
		t.Fatalf("Managed BatchSCPTarget 错配 SlotNodeID 期望 ErrInvalidRequest，实际=%v", err)
	}
	if batchTargets, err := engineutil.ToBatchSCPTargets([]engineutil.BatchSCPTarget{
		{Target: managedRT},
		{Target: adhocRT},
	}, uctrans.PrivilegeOptions{}); err != nil || len(batchTargets) != 2 {
		t.Fatalf("合法 BatchSCPTarget 转换失败: len=%d err=%v", len(batchTargets), err)
	}
}
