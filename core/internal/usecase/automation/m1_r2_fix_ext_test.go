package automation_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation"
)

// TestAutomation_TargetDefaultProfileApprovalTamperRejected 验证 BatchExec 与 RunPlaybook 在显式 Targets 下
// 均将节点级 TargetNode.DefaultProfile 纳入审批摘要绑定：Round-1 -> Round-2 间篡改 DefaultProfile 必被拒绝且零拨号。
func TestAutomation_TargetDefaultProfileApprovalTamperRejected(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskModerate,
		fallback: gate.NoElicitFallbackChallenge,
	})
	defer rig.close()

	shProf, err := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeInherit)
	mustOK(t, err, "POSIXLaunchProfile")
	fishProf, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectFish), Interpreter: execution.InterpreterFish, Login: execution.LoginModeInherit,
	})
	mustOK(t, err, "NewLaunchProfile fish")

	base := makeTargetNode(t, "prof-tamp", "10.18.0.1:22")
	nodeSH, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID: base.NodeID(), Plan: base.Plan(), DefaultProfile: algebraic.Some(shProf),
	})
	mustOK(t, err, "NewTargetNode sh")
	nodeFish, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID: base.NodeID(), Plan: base.Plan(), DefaultProfile: algebraic.Some(fishProf),
	})
	mustOK(t, err, "NewTargetNode fish")

	assertBatchDefaultProfileTamperRejected(t, ctx, rig, base, nodeSH, nodeFish)
	assertPlaybookDefaultProfileTamperRejected(t, ctx, rig, base, nodeSH, nodeFish)
}

func assertBatchDefaultProfileTamperRejected(
	t *testing.T,
	ctx context.Context,
	rig *autoRig,
	nodeNone, nodeSH, nodeFish automation.TargetNode,
) {
	t.Helper()
	cmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "echo ok",
	})
	mustOK(t, err, "NewCommandPlan")
	before := rig.dialer.openCount.Load()

	issueBatchR1 := func() gate.ApprovalSubmission {
		_, cErr := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
			Targets: []automation.TargetNode{nodeSH}, Command: cmd,
		})
		return mustApproveAutoChallenge(t, cErr)
	}
	for _, tc := range []struct {
		name   string
		target automation.TargetNode
	}{
		{"batch_sh_to_fish", nodeFish},
		{"batch_sh_to_none", nodeNone},
	} {
		_, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
			Targets: []automation.TargetNode{tc.target}, Command: cmd, Approval: algebraic.Some(issueBatchR1()),
		})
		if !errors.Is(err, gate.ErrApprovalMismatch) {
			t.Fatalf("%s 期望 gate.ErrApprovalMismatch，实际=%v", tc.name, err)
		}
	}
	if rig.dialer.openCount.Load() != before {
		t.Fatalf("BatchExec DefaultProfile 篡改期间必须零拨号，实际=%d", rig.dialer.openCount.Load()-before)
	}
	rep, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nodeSH}, Command: cmd, Approval: algebraic.Some(issueBatchR1()),
	})
	mustOK(t, err, "BatchExec matching DefaultProfile")
	if rep.SucceededCount() != 1 {
		t.Fatalf("匹配审批后 BatchExec 期望成功 1 节点，实际=%d", rep.SucceededCount())
	}
}

func assertPlaybookDefaultProfileTamperRejected(
	t *testing.T,
	ctx context.Context,
	rig *autoRig,
	nodeNone, nodeSH, nodeFish automation.TargetNode,
) {
	t.Helper()
	sh, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo pb"})
	pb := makePlaybookWithSettings(t, "pb-prof-tamp", algebraic.None[playbook.PlaybookSettings](), mustStep(t, "s1", sh))
	before := rig.dialer.openCount.Load()

	issuePBR1 := func() gate.ApprovalSubmission {
		_, cErr := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
			Playbook: pb, Targets: []automation.TargetNode{nodeSH},
		})
		return mustApproveAutoChallenge(t, cErr)
	}
	for _, tc := range []struct {
		name   string
		target automation.TargetNode
	}{
		{"playbook_sh_to_fish", nodeFish},
		{"playbook_sh_to_none", nodeNone},
	} {
		_, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
			Playbook: pb, Targets: []automation.TargetNode{tc.target}, Approval: algebraic.Some(issuePBR1()),
		})
		if !errors.Is(err, gate.ErrApprovalMismatch) {
			t.Fatalf("%s 期望 gate.ErrApprovalMismatch，实际=%v", tc.name, err)
		}
	}
	if rig.dialer.openCount.Load() != before {
		t.Fatalf("Playbook DefaultProfile 篡改期间必须零拨号，实际=%d", rig.dialer.openCount.Load()-before)
	}
	res, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{nodeSH}, Approval: algebraic.Some(issuePBR1()),
	})
	mustOK(t, err, "RunPlaybook matching DefaultProfile")
	if res.Report().Status() != playbook.NodeStatusChanged {
		t.Fatalf("匹配审批后 Playbook 期望 Changed，实际=%v", res.Report().Status())
	}
}

// TestPlaybook_PrivilegeDialectRawPreRejectedBeforeAutoProbe 验证 DialectRaw 提权在 Playbook 路径被前置拒绝：
// 在 method=auto 下不得向远端发送任何 XOPS_PRIV= 自动提权探针，且 0 次调用 Escalator。
func TestPlaybook_PrivilegeDialectRawPreRejectedBeforeAutoProbe(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	esc := &recordingEscalator{inner: sim.NewSimPrivilegeEscalator()}
	rig := newAutoRig(t, autoRigOpts{escalator: esc})
	defer rig.close()

	var autoProbes atomic.Int32
	rig.dialer.onCmd = func(_ context.Context, _ string, cmd execution.CommandPlan, _ []byte, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		if strings.Contains(cmd.Command(), "XOPS_PRIV=") {
			autoProbes.Add(1)
			_, _ = io.WriteString(stdout, "XOPS_PRIV=sudo\n")
		}
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}

	rawProf, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectRaw), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
	})
	mustOK(t, err, "NewLaunchProfile raw")
	autoPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicyAuto, NonInteractive: true,
	})
	mustOK(t, err, "NewPrivilegePolicy auto")
	base := makeTargetNode(t, "raw-priv", "10.19.0.1:22")
	rawNode, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID: base.NodeID(), Plan: base.Plan(),
		DefaultProfile: algebraic.Some(rawProf), Privilege: algebraic.Some(autoPol),
	})
	mustOK(t, err, "NewTargetNode raw")

	sh, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id"})
	pb := makePlaybookWithSettings(t, "pb-raw-priv", algebraic.None[playbook.PlaybookSettings](), mustStep(t, "s1", sh))
	res, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{rawNode},
	})
	if !errors.Is(err, automation.ErrPlaybookFailed) {
		t.Fatalf("DialectRaw 提权期望 automation.ErrPlaybookFailed，实际=%v", err)
	}
	if autoProbes.Load() != 0 {
		t.Fatalf("DialectRaw 必须前置拒绝，不得发出远端 auto 提权探针，实际 probes=%d", autoProbes.Load())
	}
	if len(esc.snapshot()) != 0 {
		t.Fatalf("DialectRaw 不得调用 Escalator，实际 calls=%d", len(esc.snapshot()))
	}
	if res.Report().Status() != playbook.NodeStatusFailed {
		t.Fatalf("期望报表状态 Failed，实际=%v", res.Report().Status())
	}
}
