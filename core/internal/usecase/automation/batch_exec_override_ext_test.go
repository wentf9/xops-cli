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
)

// TestAutomation_BatchExecExecutionOverridePrecedenceAndApprovalBinding 验证 BatchExecRequest.ExecutionOverride：
//  1. 严格按 ExecutionOverride > Node > Global > server 求解（含显式 server 覆写压过非 server 的 Node/Global）；
//  2. 无效零值 ExecutionOverride 在门控前 fail-closed 返回 ErrInvalidRequest；
//  3. ExecutionOverride 纳入 buildBatchBinding，Round-1 -> Round-2 间篡改必被 gate.ErrApprovalMismatch 拒绝。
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

	// 1. 纯算法 EffectiveBatchCommand 4 级优先级矩阵。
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

	// 2. 用例服务校验：无效 ExecutionOverride 拒绝，Round-1/Round-2 篡改被拦截。
	rig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskModerate,
		fallback: gate.NoElicitFallbackChallenge,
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

	_, chErr := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nodeBash}, Command: baseCmd,
		ExecutionOverride: algebraic.Some(serverProf),
	})
	appr := mustApproveAutoChallenge(t, chErr)
	// Round-2 篡改为 fishProf 必须拒绝。
	if _, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nodeBash}, Command: baseCmd,
		ExecutionOverride: algebraic.Some(fishProf), Approval: algebraic.Some(appr),
	}); !errors.Is(err, gate.ErrApprovalMismatch) {
		t.Fatalf("Round-2 篡改 ExecutionOverride 期望 gate.ErrApprovalMismatch，实际=%v", err)
	}
	// 与 Round-1 一致的审批应正常通过并按 serverProf 执行。
	_, chErr2 := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nodeBash}, Command: baseCmd,
		ExecutionOverride: algebraic.Some(serverProf),
	})
	appr2 := mustApproveAutoChallenge(t, chErr2)
	rep, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nodeBash}, Command: baseCmd,
		ExecutionOverride: algebraic.Some(serverProf), Approval: algebraic.Some(appr2),
	})
	mustOK(t, err, "BatchExec matching ExecutionOverride")
	if rep.SucceededCount() != 1 {
		t.Fatalf("匹配审批后 BatchExec 期望成功 1 节点，实际=%d", rep.SucceededCount())
	}
}
