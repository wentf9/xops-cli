package session_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustTestScriptPlan(t *testing.T, body string, argv ...string) execution.CommandPlan {
	t.Helper()
	prof, err := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeDisabled)
	if err != nil {
		t.Fatalf("POSIXLaunchProfile: %v", err)
	}
	cmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindScript,
		Profile: prof,
		Command: body,
		Argv:    argv,
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(script): %v", err)
	}
	return cmd
}

// TestSession_PlanKindScriptRejectsStdinBeforeGateAcrossAllEntries 验证 ADR-022 R-B8：
// 全部 5 条 session.Service 入口在 PlanKindScript 携带非空 Stdin 时均于门控前 fail-closed 返回 ErrInvalidRequest
// （OutcomeNotStarted(validate)、0 拨号、0 审计、0 审批挑战），且 RunExplicitSSHSession 启用 StdinNull(-n) 后合法放行。
func TestSession_PlanKindScriptRejectsStdinBeforeGateAcrossAllEntries(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pl := mustTestPlan(t, "")
	scriptCmd := mustTestScriptPlan(t, "echo \"$1\"\n", "hi!")
	sudoPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySudo, NonInteractive: true,
	})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy: %v", err)
	}
	sudoReq, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: ports.PrivilegeMethodSudo, Command: scriptCmd, NonInteractive: true,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeRequest: %v", err)
	}
	spill := ucsess.RemoteSpillSpec{Enabled: true, MaxInlineBytes: 1024, MaxSpillBytes: 8192}

	svc, cluster, dialer, _, _, cleanup := newBlockedRig(t, gate.PolicyProfileStrictAgent, nil, algebraic.None[execution.LaunchProfile](), nil, nil)
	defer cleanup()

	// 1. Exec
	out, execErr := svc.Exec(ctx, ucsess.ExecRequest{
		Plan: pl, Command: scriptCmd, Stdin: strings.NewReader("injected"), Risk: algebraic.Some(security.RiskSafe),
	})
	assertPreGateScriptStdinRejected(t, "Exec", out, execErr)

	// 2. ExecWithSpill
	spillRes, spillErr := svc.ExecWithSpill(ctx, ucsess.ExecRequest{
		Plan: pl, Command: scriptCmd, Stdin: strings.NewReader("injected"), Risk: algebraic.Some(security.RiskSafe),
	}, spill)
	assertPreGateScriptStdinRejected(t, "ExecWithSpill", spillRes.Outcome, spillErr)

	// 3. ExecPrivileged（显式 PrivilegeRequest 与 Policy+Command 双模态）
	out, execErr = svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: sudoReq, Stdin: strings.NewReader("injected"),
	})
	assertPreGateScriptStdinRejected(t, "ExecPrivileged(explicit)", out, execErr)

	out, execErr = svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, Policy: algebraic.Some(sudoPol), Command: algebraic.Some(scriptCmd), Stdin: strings.NewReader("injected"),
	})
	assertPreGateScriptStdinRejected(t, "ExecPrivileged(policy)", out, execErr)

	// 4. ExecPrivilegedWithSpill
	privSpillRes, privSpillErr := svc.ExecPrivilegedWithSpill(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: sudoReq, Stdin: strings.NewReader("injected"),
	}, spill)
	assertPreGateScriptStdinRejected(t, "ExecPrivilegedWithSpill", privSpillRes.Outcome, privSpillErr)

	// 5. RunExplicitSSHSession（StdinNull=false 必须拒绝）
	polNoNull := mustPolicyFromLayer(t, option.UnsetOptionLayer())
	out, execErr = svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		Plan: pl, Policy: polNoNull, ExplicitCLI: true,
		ExplicitCommand: algebraic.Some(scriptCmd), Stdin: strings.NewReader("injected"),
		Risk: algebraic.Some(security.RiskSafe),
	})
	assertPreGateScriptStdinRejected(t, "RunExplicitSSHSession(StdinNull=false)", out, execErr)

	if dialer.DialCount() != 0 || len(cluster.Entries()) != 0 {
		t.Fatalf("门控前参数拦截严禁产生拨号或审计: dials=%d audits=%d", dialer.DialCount(), len(cluster.Entries()))
	}

	// 6. RunExplicitSSHSession 启用 StdinNull=true（对应 ssh -n）时先置空 stdin，随后合法放行执行。
	dirSvc, _, _, _, _, dirCleanup := newBlockedRig(t, gate.PolicyProfileDirectOperator, nil, algebraic.None[execution.LaunchProfile](), nil, nil)
	defer dirCleanup()
	polNull := mustPolicyFromLayer(t, option.UnsetOptionLayer().WithStdinNull(true))
	okOut, okErr := dirSvc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		Plan: pl, Policy: polNull, ExplicitCLI: true,
		ExplicitCommand: algebraic.Some(scriptCmd), Stdin: strings.NewReader("discarded-by-stdin-null"),
		Risk: algebraic.Some(security.RiskSafe),
	})
	if okErr != nil {
		t.Fatalf("RunExplicitSSHSession(StdinNull=true) 应合法放行，实际 err=%v", okErr)
	}
	assertSucceededOutcome(t, okOut)
}

func assertPreGateScriptStdinRejected(t *testing.T, label string, out execution.ExecutionOutcome, err error) {
	t.Helper()
	if !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("%s 期望 ErrInvalidRequest，实际=%v", label, err)
	}
	if _, isCh := errors.AsType[*gate.ApprovalChallengeError](err); isCh {
		t.Fatalf("%s 不得进入门控审批挑战: %v", label, err)
	}
	if ns, ok := out.(*execution.OutcomeNotStarted); !ok || ns.Phase() != execution.StartPhaseValidate {
		t.Fatalf("%s 期望 OutcomeNotStarted(validate)，实际=%#v", label, out)
	}
}

// TestSession_ExecScriptAutoOuterDialectReprojectionAndCmdFailClosed 验证 R-M6 单机端到端接线：
// Exec 执行 PlanKindScript + Argv 时按 Node > Global 自动重投影 csh/fish 外层方言，对不兼容 cmd 节点在门控前失败关闭。
func TestSession_ExecScriptAutoOuterDialectReprojectionAndCmdFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pl := mustTestPlan(t, "")
	cshProf := mustProfile(t, execution.DialectCsh, execution.InterpreterCsh)
	fishProf := mustProfile(t, execution.DialectFish, execution.InterpreterFish)
	cmdProf := mustProfile(t, execution.DialectCmd, execution.InterpreterCmd)

	capDial := &capturingDialer{}
	svc, cluster, _, _, _, cleanup := newBlockedRig(t, gate.PolicyProfileDirectOperator, nil, algebraic.Some(fishProf), capDial, nil)
	defer cleanup()

	scriptCmd := mustTestScriptPlan(t, "echo \"$1\" \"$2\"\n", "hi!", `a\b`)

	// Node=csh 覆盖 Global=fish -> 重投影至 DialectCsh 并保留 bash 解释器与 Argv。
	if _, err := svc.Exec(ctx, ucsess.ExecRequest{
		Plan: pl, Command: scriptCmd, NodeExecution: algebraic.Some(cshProf),
	}); err != nil {
		t.Fatalf("Exec(node=csh): %v", err)
	}
	if got, _ := capDial.lastCmd.RenderCommand(); capDial.lastCmd.Profile().Dialect() != execution.DialectCsh || got != `bash -s -- 'hi\!' 'a\b'` {
		t.Fatalf("Exec(node=csh) 重投影失配: prof=%+v rendered=%q", capDial.lastCmd.Profile(), got)
	}

	// Node=None -> 继承 Global=fish。
	if _, err := svc.Exec(ctx, ucsess.ExecRequest{
		Plan: pl, Command: scriptCmd,
	}); err != nil {
		t.Fatalf("Exec(global=fish): %v", err)
	}
	if got, _ := capDial.lastCmd.RenderCommand(); capDial.lastCmd.Profile().Dialect() != execution.DialectFish || got != `bash -s -- 'hi!' 'a\\b'` {
		t.Fatalf("Exec(global=fish) 重投影失配: prof=%+v rendered=%q", capDial.lastCmd.Profile(), got)
	}

	// Node=cmd -> 不兼容组合，门控前 fail-closed 返回 ErrUnsupportedExecutionCombination（零新增审计）。
	auditsBefore := len(cluster.Entries())
	out, err := svc.Exec(ctx, ucsess.ExecRequest{
		Plan: pl, Command: scriptCmd, NodeExecution: algebraic.Some(cmdProf),
	})
	if !errors.Is(err, execution.ErrUnsupportedExecutionCombination) {
		t.Fatalf("Exec(node=cmd) 期望 ErrUnsupportedExecutionCombination，实际=%v", err)
	}
	if ns, ok := out.(*execution.OutcomeNotStarted); !ok || ns.Phase() != execution.StartPhaseValidate {
		t.Fatalf("Exec(node=cmd) 期望 OutcomeNotStarted(validate)，实际=%#v", out)
	}
	if len(cluster.Entries()) != auditsBefore {
		t.Fatalf("Exec(node=cmd) 门控前失败不应新增审计记录: before=%d after=%d", auditsBefore, len(cluster.Entries()))
	}
}
