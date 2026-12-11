package automation_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestAutomation_BatchExecCommandIntentHeterogeneous(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	posixProbeRes, _ := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectPOSIX, Interpreter: execution.InterpreterSH, OSFamily: "freebsd", ProbeStage: 1,
	})
	rig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskModerate,
		shellProbe: sim.NewSimShellProbe(posixProbeRes),
	})
	defer rig.close()

	var mu sync.Mutex
	renderedByNode := make(map[string]string)
	rig.dialer.onCmd = func(_ context.Context, nodeID string, cmd execution.CommandPlan, _ []byte, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		rendered, err := cmd.RenderCommand()
		if err != nil {
			return nil, err
		}
		mu.Lock()
		renderedByNode[nodeID] = rendered
		mu.Unlock()
		_, _ = io.WriteString(stdout, nodeID+":"+rendered)
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}

	posixProf, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(execution.DialectPOSIX),
		Interpreter: execution.InterpreterServer,
		Login:       execution.LoginModeInherit,
	})
	cmdProf, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{Dialect: algebraic.Some(execution.DialectCmd), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit})
	psProf, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(execution.DialectPowerShell),
		Interpreter: execution.InterpreterServer,
		Login:       execution.LoginModeInherit,
	})
	rawProf, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{Dialect: algebraic.Some(execution.DialectRaw), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit})

	nUbuntu := makeNodeWithProfile(t, "ubuntu", "10.41.0.1:22", algebraic.Some(posixProf))
	nWin := makeNodeWithProfile(t, "win", "10.41.0.2:22", algebraic.Some(cmdProf))
	nPS := makeNodeWithProfile(t, "ps-win", "10.41.0.3:22", algebraic.Some(psProf))
	nBSD := makeNodeWithProfile(t, "bsd-probe", "10.41.0.4:22", algebraic.None[execution.LaunchProfile]())

	wd, _ := pathalg.ParseRemotePath("/tmp")
	for _, n := range []automation.TargetNode{nUbuntu, nWin, nPS, nBSD} {
		_ = rig.dialer.rfsFor(n.NodeID().String(), rig.clock).MkdirAll(ctx, wd, 0o755)
	}
	intent, err := execution.NewCommandIntent(execution.CommandIntentSpec{
		Kind: execution.PlanKindCommand, Command: "echo ok",
		WorkDir: algebraic.Some(wd), Env: map[string]string{"DEPLOY_ENV": "staging"},
	})
	mustOK(t, err, "NewCommandIntent")

	plainCmd, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "echo ok",
	})
	if _, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nUbuntu}, Command: plainCmd, CommandIntent: algebraic.Some(intent),
	}); !errors.Is(err, automation.ErrInvalidRequest) {
		t.Fatalf("Command 与 CommandIntent 互斥期望 ErrInvalidRequest，实际=%v", err)
	}

	targets := []automation.TargetNode{nUbuntu, nWin, nPS, nBSD}
	_, chErr := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: targets, CommandIntent: algebraic.Some(intent),
	})
	requireAutoApprovalUnavailable(t, "heterogeneous BatchExec(no approver)", chErr)
	rep, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: targets, CommandIntent: algebraic.Some(intent), Approver: newAutoApprover(ports.ApprovalDecisionApproved),
	})
	mustOK(t, err, "heterogeneous BatchExec")
	if rep.SucceededCount() != 4 || rep.FailedCount() != 0 {
		t.Fatalf("异构 4 节点批量执行期望全部成功，实际 ok=%d fail=%d", rep.SucceededCount(), rep.FailedCount())
	}

	assertRenderedSubstrings(t, renderedByNode["ubuntu"], "ubuntu", "cd -- '/tmp'", "export DEPLOY_ENV='staging'")
	assertRenderedSubstrings(t, renderedByNode["win"], "win", "(cd /d /tmp || exit 1)", `(set "DEPLOY_ENV=staging" || exit 1)`)
	assertRenderedSubstrings(t, renderedByNode["ps-win"], "ps-win", "Set-Location -LiteralPath '/tmp'", "$env:DEPLOY_ENV = 'staging'")
	assertRenderedSubstrings(t, renderedByNode["bsd-probe"], "bsd-probe", "cd -- '/tmp'", "export DEPLOY_ENV='staging'")

	nRaw := makeNodeWithProfile(t, "raw-net", "10.41.0.5:22", algebraic.Some(rawProf))
	_ = rig.dialer.rfsFor(nRaw.NodeID().String(), rig.clock).MkdirAll(ctx, wd, 0o755)
	mixTargets := []automation.TargetNode{nUbuntu, nRaw}
	mixRep, mixErr := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: mixTargets, CommandIntent: algebraic.Some(intent), Approver: newAutoApprover(ports.ApprovalDecisionApproved),
	})
	if !errors.Is(mixErr, automation.ErrBatchFailed) || mixRep.SucceededCount() != 1 || mixRep.FailedCount() != 1 {
		t.Fatalf("混入 Raw 节点期望 1 成功 1 失败，实际 err=%v ok=%d fail=%d", mixErr, mixRep.SucceededCount(), mixRep.FailedCount())
	}
}

func makeNodeWithProfile(t *testing.T, id, ep string, prof algebraic.Option[execution.LaunchProfile]) automation.TargetNode {
	t.Helper()
	base := makeTargetNode(t, id, ep)
	n, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID: base.NodeID(), Plan: base.Plan(), DefaultProfile: prof,
	})
	mustOK(t, err, "NewTargetNode "+id)
	return n
}

func assertRenderedSubstrings(t *testing.T, rendered, label string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(rendered, sub) {
			t.Fatalf("节点 %s 渲染结果 %q 缺少预期片段 %q", label, rendered, sub)
		}
	}
}

type winSFTPRFS struct {
	ports.RemoteFSPort
	cwd pathalg.RemotePath
}

func (w *winSFTPRFS) RealPath(ctx context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	if p.String() == "." {
		return w.cwd, nil
	}
	if winAbs, ok := p.AsSFTPWindowsAbs(); ok {
		return w.RemoteFSPort.RealPath(ctx, winAbs)
	}
	return w.RemoteFSPort.RealPath(ctx, p)
}
func (*winSFTPRFS) Close() error { return nil }

type winAutoDialer struct {
	inner *sim.SimDialer
	rfs   *sim.SimRemoteFS
	cwd   pathalg.RemotePath
}

func (d *winAutoDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	base, err := d.inner.DialHop(ctx, hop, dig, parent)
	if err != nil {
		return nil, err
	}
	return &winAutoConn{TransportConn: base, d: d}, nil
}

type winAutoConn struct {
	ports.TransportConn
	d *winAutoDialer
}

func (c *winAutoConn) OpenRemoteFS(context.Context) (ports.RemoteFSPort, error) {
	return &winSFTPRFS{RemoteFSPort: c.d.rfs, cwd: c.d.cwd}, nil
}

type zeroShellProbeStub struct{}

func (zeroShellProbeStub) ProbeShell(context.Context, ports.SessionOpener) (ports.ShellProbeResult, error) {
	var zero ports.ShellProbeResult
	return zero, nil
}

func TestAutomation_WindowsWorkDirCanonicalizationAndStrictProbe(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(202612047)
	auditSink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	mustOK(t, err, "NewSinkFromEntropy")
	defer func() { _ = auditSink.Close() }()

	rfs := sim.NewSimRemoteFS(clk)
	winCWD, _ := pathalg.ParseAbsRemotePath("/C:/Users/ops")
	winSys32, _ := pathalg.ParseAbsRemotePath("/C:/Windows/System32")
	mustOK(t, rfs.MkdirAll(ctx, winCWD, 0o755), "MkdirAll winCWD")
	mustOK(t, rfs.MkdirAll(ctx, winSys32, 0o755), "MkdirAll winSys32")

	dialer := &winAutoDialer{inner: sim.NewSimDialer(clk, rng.Fork()), rfs: rfs, cwd: winCWD}
	p, err := pool.NewPool(ctx, pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng.Fork()})
	mustOK(t, err, "NewPool")
	defer func() { _ = p.Close() }()

	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		ProtectedRules:    mustProtectedRules(t, gate.StrictDefaultProtectedPatterns()),
	})
	mustOK(t, err, "NewGuardrailPolicy")
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	mustOK(t, err, "NewGate")

	svc, err := automation.NewService(automation.ServiceConfig{
		Gate: g, Pool: p, Clock: clk, Entropy: rng.Fork(), ShellProbe: zeroShellProbeStub{},
	})
	mustOK(t, err, "NewService")

	cmdProf, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectCmd), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
	})
	nWin := makeNodeWithProfile(t, "win-box", "10.42.0.1:22", algebraic.Some(cmdProf))

	assertWinBatchExecPaths(t, ctx, svc, nWin)
	assertWinPlaybookPaths(t, ctx, svc, nWin)

	nProbe := makeNodeWithProfile(t, "probe-bad", "10.42.0.2:22", algebraic.None[execution.LaunchProfile]())
	wdSafe, _ := pathalg.ParseRemotePath("C:/Users/ops")
	intent, err := execution.NewCommandIntent(execution.CommandIntentSpec{
		Kind: execution.PlanKindCommand, Command: "cd", WorkDir: algebraic.Some(wdSafe),
	})
	mustOK(t, err, "NewCommandIntent")
	badRep, badErr := svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nProbe}, CommandIntent: algebraic.Some(intent),
	})
	if !errors.Is(badErr, automation.ErrBatchFailed) || badRep.FailedCount() != 1 {
		t.Fatalf("非法 ProbeStage=0 探针结果必须失败关闭: err=%v fail=%d", badErr, badRep.FailedCount())
	}
}

func assertWinBatchExecPaths(t *testing.T, ctx context.Context, svc *automation.Service, nWin automation.TargetNode) {
	t.Helper()
	wdSafe, _ := pathalg.ParseRemotePath("C:/Users/ops")
	safeIntent, err := execution.NewCommandIntent(execution.CommandIntentSpec{
		Kind: execution.PlanKindCommand, Command: "dir", WorkDir: algebraic.Some(wdSafe),
	})
	mustOK(t, err, "safeIntent")
	repSafe, err := svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nWin}, CommandIntent: algebraic.Some(safeIntent),
	})
	if err != nil || repSafe.SucceededCount() != 1 {
		t.Fatalf("Windows 非受保护 WorkDir 应零误报直接通过: err=%v ok=%d", err, repSafe.SucceededCount())
	}

	wdProt, _ := pathalg.ParseRemotePath("C:/Windows/System32")
	protIntent, err := execution.NewCommandIntent(execution.CommandIntentSpec{
		Kind: execution.PlanKindCommand, Command: "dir", WorkDir: algebraic.Some(wdProt),
	})
	mustOK(t, err, "protIntent")
	_, chErr := svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nWin}, CommandIntent: algebraic.Some(protIntent),
	})
	requireAutoApprovalUnavailable(t, "win protected BatchExec(no approver)", chErr)
	repProt, err := svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nWin}, CommandIntent: algebraic.Some(protIntent), Approver: newAutoApprover(ports.ApprovalDecisionApproved),
	})
	if err != nil || repProt.SucceededCount() != 1 {
		t.Fatalf("Windows 受保护 WorkDir 审批后应零重复路径误报执行成功: err=%v ok=%d", err, repProt.SucceededCount())
	}
}

func assertWinPlaybookPaths(t *testing.T, ctx context.Context, svc *automation.Service, nWin automation.TargetNode) {
	t.Helper()
	pbSafe := mustWinShellPlaybook(t, "pb-win-safe", nWin.NodeID(), "C:/Users/ops")
	resSafe, err := svc.RunPlaybook(ctx, automation.PlaybookRequest{Playbook: pbSafe, Targets: []automation.TargetNode{nWin}})
	if err != nil || !resSafe.IsValid() {
		t.Fatalf("Windows Playbook 非受保护 WorkDir 应直接通过: err=%v", err)
	}

	pbProt := mustWinShellPlaybook(t, "pb-win-prot", nWin.NodeID(), "C:/Windows/System32")
	_, chErr := svc.RunPlaybook(ctx, automation.PlaybookRequest{Playbook: pbProt, Targets: []automation.TargetNode{nWin}})
	requireAutoApprovalUnavailable(t, "win protected Playbook(no approver)", chErr)
	resProt, err := svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pbProt, Targets: []automation.TargetNode{nWin}, Approver: newAutoApprover(ports.ApprovalDecisionApproved),
	})
	if err != nil || !resProt.IsValid() {
		t.Fatalf("Windows Playbook 受保护 WorkDir 审批后应零误报通过: err=%v", err)
	}
}

func mustWinShellPlaybook(t *testing.T, id string, nodeID inventory.NodeID, rawWD string) playbook.Playbook {
	t.Helper()
	pbID, err := playbook.ParsePlaybookID(id)
	mustOK(t, err, "ParsePlaybookID")
	sel, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Nodes: []inventory.NodeID{nodeID}})
	mustOK(t, err, "NewTargetSelector")
	wd, err := pathalg.ParseRemotePath(rawWD)
	mustOK(t, err, "ParseRemotePath")
	act, err := playbook.NewStepShell(playbook.StepShellSpec{Command: "dir", WorkDir: algebraic.Some(wd)})
	mustOK(t, err, "NewStepShell")
	sid, err := playbook.ParseStepID("s1")
	mustOK(t, err, "ParseStepID")
	step, err := playbook.NewStep(playbook.StepSpec{ID: sid, Action: act})
	mustOK(t, err, "NewStep")
	steps, err := algebraic.NonEmptyFromSlice([]playbook.Step{step})
	mustOK(t, err, "NonEmptyFromSlice")
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: id, OnError: playbook.OnErrorFailFast, Target: sel, Steps: steps,
	})
	mustOK(t, err, "NewPlaybook")
	return pb
}
