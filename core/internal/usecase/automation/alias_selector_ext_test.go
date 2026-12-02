package automation_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

// TestBatchExec_AliasSelectorPreservesMetadataAndRespectsExcludes 验证 automation 选择器：
//  1. --nodes <node-alias> 命中托管节点并保留规范 NodeID、Tags 与 Execution，不落入 appendVirtualSelectorNodes；
//  2. --all / --nodes <alias> 叠加 --exclude-nodes <alias> 或 --exclude-tags 时严格排除，绝不绕过。
func TestBatchExec_AliasSelectorPreservesMetadataAndRespectsExcludes(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rig := newAutoRig(t, autoRigOpts{withInventory: true})
	defer rig.close()

	nid, _ := inventory.ParseNodeID("inv-web-1")
	orig, rev, err := rig.invSvc.GetNode(ctx, nid, ucinv.QueryRequest{})
	mustOK(t, err, "GetNode(inv-web-1)")
	al, _ := inventory.ParseAlias("web-alias")
	updated, err := inventory.NewNode(inventory.NodeSpec{
		ID: orig.ID(), HostRef: orig.HostRef(), IdentityRef: orig.IdentityRef(), Profiles: orig.Profiles(),
		Aliases: []inventory.Alias{al}, Tags: orig.Tags(), SyncSource: orig.SyncSource(), Origin: orig.Origin(),
	})
	mustOK(t, err, "NewNode(with alias)")
	_, err = rig.invSvc.UpdateNode(ctx, ucinv.NodeMutationRequest{Node: updated, ExpectedRevision: algebraic.Some(rev)})
	mustOK(t, err, "UpdateNode(add alias)")

	cmdPlan := makeCmdPlan(t, "echo ok")

	// 1. 通过别名 web-alias 选择托管节点，必须命中规范 inv-web-1。
	alID, _ := inventory.ParseNodeID("web-alias")
	selAlias, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Nodes: []inventory.NodeID{alID}})
	mustOK(t, err, "NewTargetSelector(alias)")
	rep, err := rig.svc.BatchExec(ctx, ucauto.BatchExecRequest{
		Selector: algebraic.Some(selAlias),
		Command:  cmdPlan,
	})
	mustOK(t, err, "BatchExec(alias)")
	if rep.SucceededCount() != 1 || len(rep.Results()) != 1 || rep.Results()[0].NodeID().String() != "inv-web-1" {
		t.Fatalf("别名选择应命中规范托管节点 inv-web-1: %+v", rep.Results())
	}

	// 2. 通过别名选择同时叠加 --exclude-tags web：必须被排除，绝不通过 appendVirtualSelectorNodes 绕过排除！
	tagWeb, _ := inventory.ParseTag("web")
	if _, err := rig.svc.BatchExec(ctx, ucauto.BatchExecRequest{
		Selector:    algebraic.Some(selAlias),
		ExcludeTags: []inventory.Tag{tagWeb},
		Command:     cmdPlan,
	}); err == nil {
		t.Fatal("按别名选择并叠加 --exclude-tags 必须严格排除返回无目标错误")
	}

	// 3. --all 叠加 --exclude-nodes web-alias：同样必须排除 inv-web-1。
	selAll, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	if _, err := rig.svc.BatchExec(ctx, ucauto.BatchExecRequest{
		Selector:     algebraic.Some(selAll),
		ExcludeNodes: []inventory.NodeID{alID},
		Command:      cmdPlan,
	}); err == nil {
		t.Fatal("--all + ExcludeNodes(alias) 必须排除 inv-web-1 并返回无目标错误")
	}

	// 4. 预解析显式 TargetNode（携带 Aliases）必须同样遵守 ExcludeNodes(alias) 与 Playbook 别名选择器。
	resolvedWeb, err := rig.invSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "web-alias"})
	if err != nil {
		t.Fatalf("ResolveTarget(web-alias): %v", err)
	}
	explicitTN, err := ucauto.NewTargetNode(ucauto.TargetNodeSpec{
		NodeID:  nid,
		Aliases: resolvedWeb.Aliases(),
		Plan:    resolvedWeb.Plan(),
		Tags:    resolvedWeb.Tags(),
	})
	if err != nil {
		t.Fatalf("NewTargetNode(explicit): %v", err)
	}
	if _, err := rig.svc.BatchExec(ctx, ucauto.BatchExecRequest{
		Targets:      []ucauto.TargetNode{explicitTN},
		ExcludeNodes: []inventory.NodeID{alID},
		Command:      cmdPlan,
	}); err == nil {
		t.Fatal("显式 TargetNode 携带 Aliases 时 ExcludeNodes(alias) 必须生效并排除")
	}
	repExplicitSel, err := rig.svc.BatchExec(ctx, ucauto.BatchExecRequest{
		Targets:  []ucauto.TargetNode{explicitTN},
		Selector: algebraic.Some(selAlias),
		Command:  cmdPlan,
	})
	if err != nil || repExplicitSel.SucceededCount() != 1 {
		t.Fatalf("显式 TargetNode + 别名选择器应成功命中 1 节点: rep=%+v err=%v", repExplicitSel, err)
	}

	// 5. P1：通过 Host 别名选择托管节点（appendVirtualSelectorNodes 回退）不得被 filterAndSortTargets 误杀，且遵守 sel.ExcludeTags 与去重。
	hostOrig, hostRev, err := rig.invSvc.GetHost(ctx, orig.HostRef(), ucinv.QueryRequest{})
	mustOK(t, err, "GetHost")
	hostAlias, _ := inventory.ParseAlias("web-host-vip")
	hostUpdated, err := inventory.NewHost(inventory.HostSpec{
		ID: hostOrig.ID(), Endpoint: hostOrig.Endpoint(), Aliases: []inventory.Alias{hostAlias},
	})
	mustOK(t, err, "NewHost(with alias)")
	_, err = rig.invSvc.UpdateHost(ctx, ucinv.HostMutationRequest{Host: hostUpdated, ExpectedRevision: algebraic.Some(hostRev)})
	mustOK(t, err, "UpdateHost(add alias)")

	hostAliasNodeID, _ := inventory.ParseNodeID("web-host-vip")
	selHostAlias, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Nodes: []inventory.NodeID{hostAliasNodeID}})
	mustOK(t, err, "NewTargetSelector(hostAlias)")
	repHostAlias, err := rig.svc.BatchExec(ctx, ucauto.BatchExecRequest{
		Selector: algebraic.Some(selHostAlias),
		Command:  cmdPlan,
	})
	mustOK(t, err, "BatchExec(hostAlias)")
	if repHostAlias.SucceededCount() != 1 || repHostAlias.Results()[0].NodeID().String() != "inv-web-1" {
		t.Fatalf("Host 别名选择器应命中规范 inv-web-1 且不被二次过滤误杀: %+v", repHostAlias.Results())
	}
	selHostAliasExcl, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{
		Nodes:       []inventory.NodeID{hostAliasNodeID},
		ExcludeTags: []inventory.Tag{tagWeb},
	})
	mustOK(t, err, "NewTargetSelector(hostAlias+excludeTags)")
	if _, err := rig.svc.BatchExec(ctx, ucauto.BatchExecRequest{
		Selector: algebraic.Some(selHostAliasExcl),
		Command:  cmdPlan,
	}); err == nil {
		t.Fatal("Host 别名选择器叠加 sel.ExcludeTags 必须严格排除")
	}
}

// TestRunPlaybook_RiskSafeCannotDowngradeModerateFloor 验证 Playbook 执行风险遵循半格单调上界（RiskModerate.Join），
// 调用方显式传入 RiskSafe 绝不能降级绕过 ApprovalThreshold=RiskModerate 的审批防线。
func TestRunPlaybook_RiskSafeCannotDowngradeModerateFloor(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newAutoRig(t, autoRigOpts{
		profile:        gate.PolicyProfileStrictAgent,
		approvalThresh: security.RiskModerate,
		fallback:       gate.NoElicitFallbackChallenge,
	})
	defer rig.close()

	shAct, err := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo safe"})
	mustOK(t, err, "NewStepShell")
	pb := mustPlaybookFromSteps(t, "risk-floor-pb", playbook.OnErrorFailFast, nil, mustStep(t, "s1", shAct))
	node := makeTargetNode(t, "web-1", "10.1.0.1:22", "web")

	if _, err := rig.svc.RunPlaybook(context.Background(), ucauto.PlaybookRequest{
		Playbook: pb,
		Targets:  []ucauto.TargetNode{node},
		Risk:     algebraic.Some(security.RiskSafe),
	}); !errors.Is(err, gate.ErrApprovalRequired) {
		t.Fatalf("Playbook 传入 RiskSafe 必须受 RiskModerate 下界约束并触发审批，实际=%v", err)
	}
}
