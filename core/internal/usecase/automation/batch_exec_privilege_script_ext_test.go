package automation_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation"
	"github.com/wentf9/xops-cli/core/ports"
)

var (
	_ ports.PrivilegeEscalationPort = (*trackingBatchEscalator)(nil)
	_ ports.InteractionPort         = (*countingBatchPrompt)(nil)
)

type trackingBatchEscalator struct {
	inner      *sim.SimPrivilegeEscalator
	mu         sync.Mutex
	calls      int
	active     atomic.Int64
	peakActive atomic.Int64
	failOnCall int
	seenKinds  []execution.PlanKind
}

func (e *trackingBatchEscalator) RunPrivileged(
	ctx context.Context,
	opener ports.SessionOpener,
	req ports.PrivilegeRequest,
	pass *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	cur := e.active.Add(1)
	defer e.active.Add(-1)
	for {
		peak := e.peakActive.Load()
		if cur <= peak || e.peakActive.CompareAndSwap(peak, cur) {
			break
		}
	}
	e.mu.Lock()
	e.calls++
	callNo := e.calls
	failAt := e.failOnCall
	e.seenKinds = append(e.seenKinds, req.Command().Kind())
	e.mu.Unlock()
	if failAt > 0 && callNo == failAt {
		return execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
	}
	return e.inner.RunPrivileged(ctx, opener, req, pass, streams)
}

type countingBatchPrompt struct {
	secretBytes []byte
	calls       atomic.Int64
}

func (*countingBatchPrompt) CanInteract() bool { return true }
func (*countingBatchPrompt) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictAllow, nil
}
func (*countingBatchPrompt) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", nil
}

//xops:syncclosure
func (c *countingBatchPrompt) PromptSecret(_ context.Context, _ ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	c.calls.Add(1)
	if fn == nil {
		return ports.ErrNilCallback
	}
	return secret.WithBytes(bytes.Clone(c.secretBytes), func(box *secret.SecretBox) error {
		return fn(box)
	})
}

func mustBatchPrivPolicy(t *testing.T, method inventory.PrivilegePolicyKind, nonInteractive bool) inventory.PrivilegePolicy {
	t.Helper()
	pol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: method, NonInteractive: nonInteractive,
	})
	mustOK(t, err, "NewPrivilegePolicy")
	return pol
}

func makeScriptPlan(t *testing.T, dialect execution.LaunchDialect, interp execution.Interpreter, body string, workDir string) execution.CommandPlan {
	t.Helper()
	prof, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(dialect), Interpreter: interp, Login: execution.LoginModeInherit,
	})
	mustOK(t, err, "NewLaunchProfile")
	spec := execution.CommandPlanSpec{
		Kind: execution.PlanKindScript, Profile: prof, Command: body,
	}
	if workDir != "" {
		wd, wErr := pathalg.ParseRemotePath(workDir)
		mustOK(t, wErr, "ParseRemotePath")
		spec.WorkDir = algebraic.Some(wd)
	}
	pl, err := execution.NewCommandPlan(spec)
	mustOK(t, err, "NewCommandPlan(script)")
	return pl
}

func TestAutomation_BatchExec_PrivilegeConcurrentAndRiskApproval(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pass := []byte("auto-sudo-secret")
	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword(pass)
	esc := &trackingBatchEscalator{inner: simEsc}
	vault := sim.NewSimVault(sim.NewSeededRand(3344))
	ref, err := secret.ParseRef("vault/batch-sudo")
	mustOK(t, err, "ParseRef")
	mustOK(t, secret.WithBytes(bytes.Clone(pass), func(box *secret.SecretBox) error {
		return vault.PutAndVerify(ctx, ref, box)
	}), "PutAndVerify")

	rig := newAutoRig(t, autoRigOpts{
		profile:        gate.PolicyProfileStrictAgent,
		approvalThresh: security.RiskDangerous,
		escalator:      esc,
		vault:          vault,
	})
	defer rig.close()
	rig.dialer.onCmd = func(_ context.Context, nodeID string, _ execution.CommandPlan, _ []byte, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		_, _ = stdout.Write([]byte("ok:" + nodeID))
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}

	targets := []automation.TargetNode{
		makeTargetNode(t, "web-1", "10.0.1.1"),
		makeTargetNode(t, "web-2", "10.0.1.2"),
		makeTargetNode(t, "web-3", "10.0.1.3"),
	}
	sudoPol := mustBatchPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	cmd := makeCmdPlan(t, "id -u")

	if _, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: targets, Command: cmd, Privilege: algebraic.Some(sudoPol),
		PrivilegePasswordRef: algebraic.Some(ref), PrivilegePromptMode: ports.PrivilegePromptForce,
	}); !errors.Is(err, automation.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for ref+force conflict, got %v", err)
	}
	sudoNoPass := mustBatchPrivPolicy(t, inventory.PrivilegePolicySudo, true)
	if _, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: targets, Command: cmd, Privilege: algebraic.Some(sudoNoPass), PrivilegePromptMode: ports.PrivilegePromptForce,
	}); !errors.Is(err, automation.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for non_interactive+force conflict, got %v", err)
	}

	req := automation.BatchExecRequest{
		Targets: targets, Command: cmd, Concurrency: 3,
		Privilege: algebraic.Some(sudoPol), PrivilegePasswordRef: algebraic.Some(ref),
	}
	_, err = rig.svc.BatchExec(ctx, req)
	requireAutoApprovalUnavailable(t, "BatchExec privileged no approver", err)

	appr := newAutoApprover(ports.ApprovalDecisionApproved)
	req.Approver = appr
	rep, err := rig.svc.BatchExec(ctx, req)
	mustOK(t, err, "BatchExec privileged approved")
	if appr.LastRequest().Envelope().Risk() != security.RiskDangerous {
		t.Fatalf("expected RiskDangerous on privileged BatchExec, got %s", appr.LastRequest().Envelope().Risk())
	}
	if rep.SucceededCount() != 3 || rep.FailedCount() != 0 {
		t.Fatalf("expected 3 succeeded, got succ=%d fail=%d", rep.SucceededCount(), rep.FailedCount())
	}
	if esc.calls != 3 {
		t.Fatalf("expected 3 RunPrivileged calls, got %d", esc.calls)
	}
}

func TestAutomation_BatchExec_PrivilegeSequentialPromptAndFailFast(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pass := []byte("prompt-sudo-pass")
	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword(pass)
	esc := &trackingBatchEscalator{inner: simEsc}
	prompt := &countingBatchPrompt{secretBytes: pass}

	rig := newAutoRig(t, autoRigOpts{
		profile:     gate.PolicyProfileDirectOperator,
		escalator:   esc,
		interaction: prompt,
	})
	defer rig.close()
	rig.dialer.onCmd = func(_ context.Context, _ string, _ execution.CommandPlan, _ []byte, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		_, _ = stdout.Write([]byte("root"))
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}

	targets := []automation.TargetNode{
		makeTargetNode(t, "app-1", "10.0.2.1"),
		makeTargetNode(t, "app-2", "10.0.2.2"),
		makeTargetNode(t, "app-3", "10.0.2.3"),
	}
	sudoPol := mustBatchPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	rep, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: targets, Command: makeCmdPlan(t, "whoami"), Concurrency: 3,
		Privilege: algebraic.Some(sudoPol), PrivilegePromptMode: ports.PrivilegePromptForce,
	})
	mustOK(t, err, "BatchExec sequential prompt")
	if rep.SucceededCount() != 3 || prompt.calls.Load() != 1 || esc.peakActive.Load() != 1 {
		t.Fatalf("expected 3 ok, 1 prompt, peakActive=1; got succ=%d prompts=%d peak=%d", rep.SucceededCount(), prompt.calls.Load(), esc.peakActive.Load())
	}

	esc.mu.Lock()
	esc.calls = 0
	esc.failOnCall = 2
	esc.mu.Unlock()
	repFF, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: targets, Command: makeCmdPlan(t, "whoami"), Concurrency: 3, FailFast: true,
		Privilege: algebraic.Some(sudoPol), PrivilegePromptMode: ports.PrivilegePromptForce,
	})
	if err == nil || repFF.SucceededCount() != 1 || repFF.FailedCount() != 2 || esc.calls != 2 {
		t.Fatalf("expected FailFast stop after call 2 (err!=nil succ=1 fail=2 calls=2), got err=%v succ=%d fail=%d calls=%d", err, repFF.SucceededCount(), repFF.FailedCount(), esc.calls)
	}
}

func TestAutomation_BatchExec_PlanKindScript_AndPrivilegeReprojection(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	simEsc := sim.NewSimPrivilegeEscalator()
	esc := &trackingBatchEscalator{inner: simEsc}
	probeRes, err := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectPOSIX, Interpreter: execution.InterpreterSH, ProbeStage: 1,
	})
	mustOK(t, err, "NewShellProbeResult")
	rig := newAutoRig(t, autoRigOpts{
		profile:         gate.PolicyProfileDirectOperator,
		blockedPatterns: []string{"*mkfs.ext4*"},
		escalator:       esc,
		shellProbe:      sim.NewSimShellProbe(probeRes),
	})
	defer rig.close()
	rig.dialer.onCmd = func(_ context.Context, _ string, cmd execution.CommandPlan, _ []byte, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		if cmd.Kind() == execution.PlanKindCommand {
			_, _ = stdout.Write([]byte("XOPS_PRIV=sudo\n"))
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		}
		_, _ = stdout.Write([]byte("script-ran"))
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}

	targets := []automation.TargetNode{
		makeTargetNode(t, "db-1", "10.0.3.1"),
		makeTargetNode(t, "db-2", "10.0.3.2"),
	}
	scriptOK := makeScriptPlan(t, execution.DialectPOSIX, execution.InterpreterSH, "echo ok\n", "/tmp")

	rep, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: targets, Command: scriptOK, Concurrency: 2,
	})
	mustOK(t, err, "BatchExec script non-priv")
	if rep.SucceededCount() != 2 {
		t.Fatalf("expected 2 script successes, got %d", rep.SucceededCount())
	}

	autoPol := mustBatchPrivPolicy(t, inventory.PrivilegePolicyAuto, true)
	rootUser, err := option.ParseUsername("root")
	mustOK(t, err, "ParseUsername")
	repPriv, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: targets, Command: scriptOK, Concurrency: 2,
		Privilege: algebraic.Some(autoPol), PrivilegeTargetUser: algebraic.Some(rootUser),
	})
	mustOK(t, err, "BatchExec script privileged auto")
	if repPriv.SucceededCount() != 2 || len(esc.seenKinds) != 2 || esc.seenKinds[0] != execution.PlanKindScript {
		t.Fatalf("unexpected privileged script results: succ=%d kinds=%v", repPriv.SucceededCount(), esc.seenKinds)
	}

	blockedScript := makeScriptPlan(t, execution.DialectPOSIX, execution.InterpreterSH, "mkfs.ext4 /dev/sda\n", "")
	if _, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: targets, Command: blockedScript,
	}); err == nil {
		t.Fatalf("expected blocked_patterns rejection for script body")
	}

	psScript := makeScriptPlan(t, execution.DialectPowerShell, execution.InterpreterPwsh, "Write-Host hi\n", "")
	sudoPol := mustBatchPrivPolicy(t, inventory.PrivilegePolicySudo, true)
	repPS, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: targets[:1], Command: psScript, Privilege: algebraic.Some(sudoPol),
	})
	if err == nil && repPS.FailedCount() == 0 {
		t.Fatalf("expected PowerShell privilege rejection, got err=%v rep=%+v", err, repPS)
	}
}
