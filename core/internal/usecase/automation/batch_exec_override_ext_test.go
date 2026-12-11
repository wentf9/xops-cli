package automation_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestAutomation_BatchExecExecutionOverridePrecedenceAndApprovalBinding(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	serverProf := execution.DefaultServerLaunchProfile()
	bashProf, err := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeInherit)
	mustOK(t, err, "POSIXLaunchProfile bash")
	zshProf, err := execution.POSIXLaunchProfile(execution.InterpreterZsh, execution.LoginModeInherit)
	mustOK(t, err, "POSIXLaunchProfile zsh")
	fishProf, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectFish), Interpreter: execution.InterpreterFish, Login: execution.LoginModeInherit,
	})
	mustOK(t, err, "NewLaunchProfile fish")
	baseCmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: serverProf, Command: "echo hi",
	})
	mustOK(t, err, "NewCommandPlan")

	c1, err := autoplan.EffectiveBatchCommand(baseCmd, algebraic.Some(serverProf), algebraic.Some(bashProf), algebraic.Some(zshProf))
	mustOK(t, err, "override server")
	if !c1.Profile().Equal(serverProf) {
		t.Fatalf("显式 server ExecutionOverride 必须压过 Node/Global，实际=%v", c1.Profile())
	}
	c2, err := autoplan.EffectiveBatchCommand(baseCmd, algebraic.Some(fishProf), algebraic.Some(bashProf), algebraic.Some(zshProf))
	mustOK(t, err, "override fish")
	if !c2.Profile().Equal(fishProf) {
		t.Fatalf("显式 fish ExecutionOverride 必须压过 Node/Global，实际=%v", c2.Profile())
	}
	c3, err := autoplan.EffectiveBatchCommand(baseCmd, algebraic.None[execution.LaunchProfile](), algebraic.Some(bashProf), algebraic.Some(zshProf))
	mustOK(t, err, "inherit node")
	if !c3.Profile().Equal(bashProf) {
		t.Fatalf("无 ExecutionOverride 时应继承 Node，实际=%v", c3.Profile())
	}
	c4, err := autoplan.EffectiveBatchCommand(baseCmd, algebraic.None[execution.LaunchProfile](), algebraic.None[execution.LaunchProfile](), algebraic.Some(zshProf))
	mustOK(t, err, "inherit global")
	if !c4.Profile().Equal(zshProf) {
		t.Fatalf("无 ExecutionOverride/Node 时应继承 Global，实际=%v", c4.Profile())
	}

	rig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskModerate,
	})
	defer rig.close()
	baseTarget := makeTargetNode(t, "ov-node", "10.19.0.1:22")
	nodeBash, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID: baseTarget.NodeID(), Plan: baseTarget.Plan(), DefaultProfile: algebraic.Some(bashProf),
	})
	mustOK(t, err, "NewTargetNode")

	var invalidProf execution.LaunchProfile
	if _, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nodeBash}, Command: baseCmd,
		ExecutionOverride: algebraic.Some(invalidProf),
	}); !errors.Is(err, automation.ErrInvalidRequest) {
		t.Fatalf("无效 ExecutionOverride 期望 ErrInvalidRequest，实际=%v", err)
	}

	denyAppr := newAutoApprover(ports.ApprovalDecisionDenied)
	if _, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nodeBash}, Command: baseCmd,
		ExecutionOverride: algebraic.Some(serverProf), Approver: denyAppr,
	}); !errors.Is(err, gate.ErrApprovalRejected) {
		t.Fatalf("serverProf 期望 ErrApprovalRejected，实际=%v", err)
	}
	bindServer := denyAppr.LastRequest().Envelope().Binding()
	if _, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nodeBash}, Command: baseCmd,
		ExecutionOverride: algebraic.Some(fishProf), Approver: denyAppr,
	}); !errors.Is(err, gate.ErrApprovalRejected) {
		t.Fatalf("fishProf 期望 ErrApprovalRejected，实际=%v", err)
	}
	if bindServer.Equal(denyAppr.LastRequest().Envelope().Binding()) {
		t.Fatalf("ExecutionOverride 变更必须导致 OperationBinding 变化")
	}
	tamperAppr := newAutoApprover(ports.ApprovalDecisionApproved)
	tamperAppr.SetTamperDigest(true)
	if _, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nodeBash}, Command: baseCmd,
		ExecutionOverride: algebraic.Some(serverProf), Approver: tamperAppr,
	}); !errors.Is(err, gate.ErrApprovalMismatch) {
		t.Fatalf("篡改审批摘要期望 gate.ErrApprovalMismatch，实际=%v", err)
	}
	rep, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nodeBash}, Command: baseCmd,
		ExecutionOverride: algebraic.Some(serverProf), Approver: newAutoApprover(ports.ApprovalDecisionApproved),
	})
	mustOK(t, err, "BatchExec matching ExecutionOverride")
	if rep.SucceededCount() != 1 {
		t.Fatalf("匹配审批后 BatchExec 期望成功 1 节点，实际=%d", rep.SucceededCount())
	}
}
