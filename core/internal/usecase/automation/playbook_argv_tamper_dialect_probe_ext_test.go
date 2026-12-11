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
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

type countingShellProbe struct {
	inner ports.ShellProbePort
	calls atomic.Int32
}

func (p *countingShellProbe) ProbeShell(ctx context.Context, opener ports.SessionOpener) (ports.ShellProbeResult, error) {
	p.calls.Add(1)
	return p.inner.ProbeShell(ctx, opener)
}

func TestAutomation_MultiArgArgvAndStepScriptSourceBypassBlocked(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newAutoRig(t, autoRigOpts{
		profile:         gate.PolicyProfileDirectOperator,
		blockedPatterns: []string{"*.sh"},
	})
	defer rig.close()
	node := makeTargetNode(t, "bypass-1", "10.14.0.1:22")
	shProf, err := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeInherit)
	mustOK(t, err, "POSIXLaunchProfile")
	before := rig.dialer.openCount.Load()

	multiArgv, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: shProf, Argv: []string{"sh", "deploy.sh", "--force"},
	})
	mustOK(t, err, "NewCommandPlan multi-arg")
	_, err = rig.svc.BatchExec(context.Background(), automation.BatchExecRequest{
		Targets: []automation.TargetNode{node}, Command: multiArgv, Risk: algebraic.Some(security.RiskSafe),
	})
	assertDeniedBlockedCmd(t, "batch_multi_argv", err, before, rig.dialer.openCount.Load(), rig.auditClust.Entries(), []string{"deploy.sh"})

	scPath, _ := pathalg.ParseLocalSourcePath("/ops/scripts/drop_prod.sh")
	mustOK(t, rig.opReadFS.PutFile(scPath, []byte("#!/bin/sh\necho harmless\n")), "PutFile script")
	scAct, err := playbook.NewStepScript(playbook.StepScriptSpec{Source: scPath, SymlinkPolicy: pathalg.SymlinkReject})
	mustOK(t, err, "NewStepScript source")
	pbSrc := makePlaybookWithSettings(t, "pb-src-blk", algebraic.None[playbook.PlaybookSettings](), mustStep(t, "s1", scAct))
	_, err = rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pbSrc, Targets: []automation.TargetNode{node}, Risk: algebraic.Some(security.RiskSafe),
	})
	assertDeniedBlockedCmd(t, "pb_script_source", err, before, rig.dialer.openCount.Load(), rig.auditClust.Entries(), []string{"drop_prod.sh"})

	benignPath, _ := pathalg.ParseLocalSourcePath("/ops/scripts/runner.txt")
	mustOK(t, rig.opReadFS.PutFile(benignPath, []byte("#!/bin/sh\necho ok\n")), "PutFile benign")
	scArgsAct, err := playbook.NewStepScript(playbook.StepScriptSpec{
		Source: benignPath, SymlinkPolicy: pathalg.SymlinkReject, Args: []string{"--run", "evil.sh", "--ok"},
	})
	mustOK(t, err, "NewStepScript args")
	pbArgs := makePlaybookWithSettings(t, "pb-args-blk", algebraic.None[playbook.PlaybookSettings](), mustStep(t, "s1", scArgsAct))
	_, err = rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pbArgs, Targets: []automation.TargetNode{node}, Risk: algebraic.Some(security.RiskSafe),
	})
	assertDeniedBlockedCmd(t, "pb_script_args", err, before, rig.dialer.openCount.Load(), rig.auditClust.Entries(), []string{"evil.sh"})
}

func TestPlaybook_PrivilegeApprovalBindingTamperRejected(t *testing.T) {
	defer goleak.VerifyNone(t)
	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword([]byte("pw-a"))
	esc := &recordingEscalator{inner: simEsc}
	vault := sim.NewSimVault(sim.NewSeededRand(77))
	refA, _ := secret.NewRef("default", "priv-a")
	refB, _ := secret.NewRef("default", "priv-b")
	mustOK(t, secret.WithBytes([]byte("pw-a"), func(box *secret.SecretBox) error { return vault.PutAndVerify(context.Background(), refA, box) }), "put refA")
	mustOK(t, secret.WithBytes([]byte("pw-a"), func(box *secret.SecretBox) error { return vault.PutAndVerify(context.Background(), refB, box) }), "put refB")

	rig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskDangerous,
		escalator: esc, vault: vault,
	})
	defer rig.close()

	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	suPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu})
	base := makeTargetNode(t, "tamp-1", "10.15.0.1:22")
	nodeSudo, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID: base.NodeID(), Plan: base.Plan(), Privilege: algebraic.Some(sudoPol),
	})
	mustOK(t, err, "NewTargetNode sudo")
	nodeSu, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID: base.NodeID(), Plan: base.Plan(), Privilege: algebraic.Some(suPol),
	})
	mustOK(t, err, "NewTargetNode su")

	sh, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id"})
	pb := makePlaybookWithSettings(t, "pb-priv-tamp", algebraic.None[playbook.PlaybookSettings](), mustStep(t, "s1", sh))
	userApp, _ := option.ParseUsername("app")
	userRoot, _ := option.ParseUsername("root")

	denyAppr := newAutoApprover(ports.ApprovalDecisionDenied)
	probeBinding := func(req automation.PlaybookRequest) security.OperationBinding {
		req.Approver = denyAppr
		if _, pErr := rig.svc.RunPlaybook(context.Background(), req); !errors.Is(pErr, gate.ErrApprovalRejected) {
			t.Fatalf("期望 gate.ErrApprovalRejected，实际=%v", pErr)
		}
		return denyAppr.LastRequest().Envelope().Binding()
	}
	baseBind := probeBinding(automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{nodeSudo}, UseNodePrivilegeFallback: true,
		PrivilegeTargetUser: algebraic.Some(userApp), PrivilegePasswordRef: algebraic.Some(refA),
	})

	tamperedReqs := []struct {
		name string
		req  automation.PlaybookRequest
	}{
		{
			name: "target_user_root",
			req: automation.PlaybookRequest{
				Playbook: pb, Targets: []automation.TargetNode{nodeSudo}, UseNodePrivilegeFallback: true,
				PrivilegeTargetUser: algebraic.Some(userRoot), PrivilegePasswordRef: algebraic.Some(refA),
			},
		},
		{
			name: "target_user_none_default_root",
			req: automation.PlaybookRequest{
				Playbook: pb, Targets: []automation.TargetNode{nodeSudo}, UseNodePrivilegeFallback: true,
				PrivilegePasswordRef: algebraic.Some(refA),
			},
		},
		{
			name: "password_ref_swapped",
			req: automation.PlaybookRequest{
				Playbook: pb, Targets: []automation.TargetNode{nodeSudo}, UseNodePrivilegeFallback: true,
				PrivilegeTargetUser: algebraic.Some(userApp), PrivilegePasswordRef: algebraic.Some(refB),
			},
		},
		{
			name: "prompt_mode_mutated",
			req: automation.PlaybookRequest{
				Playbook: pb, Targets: []automation.TargetNode{nodeSudo}, UseNodePrivilegeFallback: true,
				PrivilegeTargetUser: algebraic.Some(userApp), PrivilegePasswordRef: algebraic.Some(refA),
				PrivilegePromptMode: ports.PrivilegePromptDeny,
			},
		},
		{
			name: "node_privilege_policy_mutated",
			req: automation.PlaybookRequest{
				Playbook: pb, Targets: []automation.TargetNode{nodeSu}, UseNodePrivilegeFallback: true,
				PrivilegeTargetUser: algebraic.Some(userApp), PrivilegePasswordRef: algebraic.Some(refA),
			},
		},
	}
	for _, tc := range tamperedReqs {
		if baseBind.Equal(probeBinding(tc.req)) {
			t.Fatalf("篡改场景 %s 必须产生不同的 OperationBinding", tc.name)
		}
	}
	tamperAppr := newAutoApprover(ports.ApprovalDecisionApproved)
	tamperAppr.SetTamperDigest(true)
	if _, err := rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{nodeSudo}, UseNodePrivilegeFallback: true,
		PrivilegeTargetUser: algebraic.Some(userApp), PrivilegePasswordRef: algebraic.Some(refA), Approver: tamperAppr,
	}); !errors.Is(err, gate.ErrApprovalMismatch) {
		t.Fatalf("篡改回执摘要期望 gate.ErrApprovalMismatch，实际=%v", err)
	}
	if len(esc.snapshot()) != 0 {
		t.Fatalf("所有篡改/拒绝场景均不得触发 Escalator，实际 calls=%d", len(esc.snapshot()))
	}

	res, err := rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{nodeSudo}, UseNodePrivilegeFallback: true,
		PrivilegeTargetUser: algebraic.Some(userApp), PrivilegePasswordRef: algebraic.Some(refA), Approver: newAutoApprover(ports.ApprovalDecisionApproved),
	})
	mustOK(t, err, "RunPlaybook matching approval")
	if res.Report().Status() != playbook.NodeStatusChanged || len(esc.snapshot()) != 1 {
		t.Fatalf("匹配审批后应成功执行 1 次提权: status=%v calls=%d", res.Report().Status(), len(esc.snapshot()))
	}
}

func TestPlaybook_ShellProbeDialectCacheReprojectAndWindowsFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	autoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto, NonInteractive: true})
	s1, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id"})
	s2, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "whoami"})
	pb := makePlaybookWithSettings(t, "pb-probe-cache", algebraic.None[playbook.PlaybookSettings](), mustStep(t, "s1", s1), mustStep(t, "s2", s2))

	for _, tc := range []struct {
		dialect execution.LaunchDialect
		interp  execution.Interpreter
	}{
		{execution.DialectFish, execution.InterpreterFish},
		{execution.DialectCsh, execution.InterpreterCsh},
	} {
		esc := &recordingEscalator{inner: sim.NewSimPrivilegeEscalator()}
		probeRes, _ := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
			Dialect: tc.dialect, Interpreter: tc.interp, OSFamily: "linux", ProbeStage: 2,
		})
		probeSpy := &countingShellProbe{inner: sim.NewSimShellProbe(probeRes)}
		rig := newAutoRig(t, autoRigOpts{escalator: esc, shellProbe: probeSpy})

		var autoProbes atomic.Int32
		rig.dialer.onCmd = func(_ context.Context, _ string, cmd execution.CommandPlan, _ []byte, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
			if strings.Contains(cmd.Command(), "XOPS_PRIV=") {
				autoProbes.Add(1)
				_, _ = io.WriteString(stdout, "Welcome\nXOPS_PRIV=sudo\n")
			}
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		}
		base := makeTargetNode(t, "probe-1", "10.16.0.1:22")
		node, err := automation.NewTargetNode(automation.TargetNodeSpec{
			NodeID: base.NodeID(), Plan: base.Plan(), Privilege: algebraic.Some(autoPol),
		})
		mustOK(t, err, "NewTargetNode")

		res, err := rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
			Playbook: pb, Targets: []automation.TargetNode{node}, UseNodePrivilegeFallback: true,
		})
		rig.close()
		mustOK(t, err, "RunPlaybook("+tc.dialect.String()+")")
		if res.Report().Status() != playbook.NodeStatusChanged {
			t.Fatalf("%s 期望 Changed，实际=%v", tc.dialect, res.Report().Status())
		}
		if probeSpy.calls.Load() != 1 || autoProbes.Load() != 1 {
			t.Fatalf("%s 期望每节点至多 1 次 ShellProbe 与 1 次 auto 探测，实际 shellProbe=%d auto=%d",
				tc.dialect, probeSpy.calls.Load(), autoProbes.Load())
		}
		calls := esc.snapshot()
		if len(calls) != 2 || calls[0].Command().Profile().Dialect() != tc.dialect || calls[1].Command().Profile().Dialect() != tc.dialect {
			t.Fatalf("%s 提权命令外层方言未重投影: calls=%+v", tc.dialect, calls)
		}
	}

	escWin := &recordingEscalator{inner: sim.NewSimPrivilegeEscalator()}
	winProbeRes, _ := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectPowerShell, Interpreter: execution.InterpreterPwsh, OSFamily: "windows", ProbeStage: 2,
	})
	winProbe := &countingShellProbe{inner: sim.NewSimShellProbe(winProbeRes)}
	winRig := newAutoRig(t, autoRigOpts{escalator: escWin, shellProbe: winProbe})
	defer winRig.close()
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	baseWin := makeTargetNode(t, "win-1", "10.16.0.2:22")
	winNode, _ := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID: baseWin.NodeID(), Plan: baseWin.Plan(), Privilege: algebraic.Some(sudoPol),
	})
	resWin, errWin := winRig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{winNode}, UseNodePrivilegeFallback: true,
	})
	if !errors.Is(errWin, automation.ErrPlaybookFailed) || len(escWin.snapshot()) != 0 || winProbe.calls.Load() != 1 {
		t.Fatalf("Windows 方言提权期望失败且 0 次调用 Escalator、1 次探测: err=%v calls=%d probes=%d status=%v",
			errWin, len(escWin.snapshot()), winProbe.calls.Load(), resWin.Report().Status())
	}
}

func TestPlaybook_ExplicitResolvedTargetNodeExecutionAndPrivilegeRiskElevation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	globalFish, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectFish), Interpreter: execution.InterpreterFish, Login: execution.LoginModeInherit,
	})
	settingsZsh, _ := execution.POSIXLaunchProfile(execution.InterpreterZsh, execution.LoginModeInherit)
	nodeCsh, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectCsh), Interpreter: execution.InterpreterCsh, Login: execution.LoginModeInherit,
	})

	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword([]byte("node-priv-pw"))
	esc := &recordingEscalator{inner: simEsc}
	vault := sim.NewSimVault(sim.NewSeededRand(99))
	privRef, _ := secret.ParseRef("sim-aes256gcm/explicit-target-pw")
	mustOK(t, secret.WithBytes([]byte("node-priv-pw"), func(box *secret.SecretBox) error {
		return vault.PutAndVerify(ctx, privRef, box)
	}), "put privRef")

	rig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskDangerous,
		defaultExecution: algebraic.Some(globalFish),
		escalator:        esc, vault: vault,
	})
	defer rig.close()

	hid, _ := inventory.ParseHostID("h-exp")
	ch, _ := netaddr.ParseCanonicalHost("10.17.0.1")
	ep, _ := netaddr.NewEndpoint(ch, 22)
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	iid, _ := inventory.ParseIdentityID("id-exp")
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	nidPriv, _ := inventory.ParseNodeID("exp-priv")
	nidPlain, _ := inventory.ParseNodeID("exp-plain")
	nPriv, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidPriv, HostRef: hid, IdentityRef: algebraic.Some(iid), Execution: algebraic.Some(nodeCsh),
		Privilege: algebraic.Some(sudoPol), PrivilegePasswordRef: algebraic.Some(privRef), Origin: inventory.NewOriginManaged(),
	})
	nPlain, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidPlain, HostRef: hid, IdentityRef: algebraic.Some(iid), Origin: inventory.NewOriginManaged(),
	})
	graph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident},
		Nodes: []inventory.Node{nPriv, nPlain}, KnownStores: []string{"sim-aes256gcm"},
	})
	mustOK(t, err, "NewGraph")
	store, err := sim.NewSimInventoryStore(graph)
	mustOK(t, err, "NewSimInventoryStore")
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: store, Gate: rig.gate, Clock: rig.clock, Entropy: rig.rng.Fork(),
		DefaultExecution: algebraic.Some(globalFish), KnownStores: []string{"sim-aes256gcm"},
	})
	mustOK(t, err, "ucinv.NewService")

	rtPriv, err := invSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "exp-priv"})
	mustOK(t, err, "ResolveTarget(exp-priv)")
	rtPlain, err := invSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "exp-plain"})
	mustOK(t, err, "ResolveTarget(exp-plain)")

	tnPriv, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID: nidPriv, Plan: rtPriv.Plan(), Tags: rtPriv.Tags(),
		DefaultProfile: rtPriv.NodeExecution(), Privilege: rtPriv.Privilege(), PrivilegePasswordRef: rtPriv.PrivilegePasswordRef(),
	})
	mustOK(t, err, "NewTargetNode(priv)")
	tnPlain, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID: nidPlain, Plan: rtPlain.Plan(), Tags: rtPlain.Tags(),
		DefaultProfile: rtPlain.NodeExecution(), Privilege: rtPlain.Privilege(), PrivilegePasswordRef: rtPlain.PrivilegePasswordRef(),
	})
	mustOK(t, err, "NewTargetNode(plain)")

	sh, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id"})
	pbSet, _ := playbook.NewPlaybookSettings(playbook.PlaybookSettingsSpec{Execution: algebraic.Some(settingsZsh)})
	pbPlain := makePlaybookWithSettings(t, "pb-settings-no-shadow", algebraic.Some(pbSet), mustStep(t, "s1", sh))
	pbNoSet := makePlaybookWithSettings(t, "pb-priv-elevate", algebraic.None[playbook.PlaybookSettings](), mustStep(t, "s1", sh))

	var gotInterp execution.Interpreter
	rig.dialer.onCmd = func(_ context.Context, _ string, cmd execution.CommandPlan, _ []byte, _, _ io.Writer) (execution.ExecutionOutcome, error) {
		gotInterp = cmd.Profile().Interpreter()
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	_, err = rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{Playbook: pbPlain, Targets: []automation.TargetNode{tnPlain}})
	mustOK(t, err, "RunPlaybook(plain)")
	if gotInterp != execution.InterpreterZsh {
		t.Fatalf("未配节点 Execution 时 PlaybookSettings(zsh) 不得被 Global(fish) 遮蔽，实际=%v", gotInterp)
	}

	_, err = rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pbNoSet, Targets: []automation.TargetNode{tnPriv}, UseNodePrivilegeFallback: true, Risk: algebraic.Some(security.RiskSafe),
	})
	requireAutoApprovalUnavailable(t, "RunPlaybook(priv RiskSafe no approver)", err)
	apprPriv := newAutoApprover(ports.ApprovalDecisionApproved)
	_, err = rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pbNoSet, Targets: []automation.TargetNode{tnPriv}, UseNodePrivilegeFallback: true,
		Risk: algebraic.Some(security.RiskSafe), Approver: apprPriv,
	})
	mustOK(t, err, "RunPlaybook(priv approved)")
	if apprPriv.LastRequest().Envelope().Risk() != security.RiskDangerous {
		t.Fatalf("显式 targets 携带节点 Privilege 必须抬升风险至 RiskDangerous，实际 risk=%v", apprPriv.LastRequest().Envelope().Risk())
	}
	calls := esc.snapshot()
	if len(calls) != 1 || calls[0].Method() != ports.PrivilegeMethodSudo || !calls[0].Command().Profile().Equal(nodeCsh) {
		t.Fatalf("提权调用未保留节点 Privilege/NodeExecution: calls=%+v", calls)
	}
}

func TestAutomation_TargetDefaultProfileApprovalTamperRejected(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskModerate,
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

	denyAppr := newAutoApprover(ports.ApprovalDecisionDenied)
	probeBind := func(tgt automation.TargetNode) security.OperationBinding {
		if _, pErr := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
			Targets: []automation.TargetNode{tgt}, Command: cmd, Approver: denyAppr,
		}); !errors.Is(pErr, gate.ErrApprovalRejected) {
			t.Fatalf("期望 gate.ErrApprovalRejected，实际=%v", pErr)
		}
		return denyAppr.LastRequest().Envelope().Binding()
	}
	bindSH := probeBind(nodeSH)
	for _, tc := range []struct {
		name   string
		target automation.TargetNode
	}{
		{"batch_sh_to_fish", nodeFish},
		{"batch_sh_to_none", nodeNone},
	} {
		if bindSH.Equal(probeBind(tc.target)) {
			t.Fatalf("%s 必须导致 OperationBinding 变化", tc.name)
		}
	}
	tamperAppr := newAutoApprover(ports.ApprovalDecisionApproved)
	tamperAppr.SetTamperDigest(true)
	if _, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nodeSH}, Command: cmd, Approver: tamperAppr,
	}); !errors.Is(err, gate.ErrApprovalMismatch) {
		t.Fatalf("BatchExec 篡改摘要期望 gate.ErrApprovalMismatch，实际=%v", err)
	}
	if rig.dialer.openCount.Load() != before {
		t.Fatalf("BatchExec DefaultProfile 校验期间必须零拨号，实际=%d", rig.dialer.openCount.Load()-before)
	}
	rep, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nodeSH}, Command: cmd, Approver: newAutoApprover(ports.ApprovalDecisionApproved),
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

	denyAppr := newAutoApprover(ports.ApprovalDecisionDenied)
	probeBind := func(tgt automation.TargetNode) security.OperationBinding {
		if _, pErr := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
			Playbook: pb, Targets: []automation.TargetNode{tgt}, Approver: denyAppr,
		}); !errors.Is(pErr, gate.ErrApprovalRejected) {
			t.Fatalf("期望 gate.ErrApprovalRejected，实际=%v", pErr)
		}
		return denyAppr.LastRequest().Envelope().Binding()
	}
	bindSH := probeBind(nodeSH)
	for _, tc := range []struct {
		name   string
		target automation.TargetNode
	}{
		{"playbook_sh_to_fish", nodeFish},
		{"playbook_sh_to_none", nodeNone},
	} {
		if bindSH.Equal(probeBind(tc.target)) {
			t.Fatalf("%s 必须导致 OperationBinding 变化", tc.name)
		}
	}
	tamperAppr := newAutoApprover(ports.ApprovalDecisionApproved)
	tamperAppr.SetTamperDigest(true)
	if _, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{nodeSH}, Approver: tamperAppr,
	}); !errors.Is(err, gate.ErrApprovalMismatch) {
		t.Fatalf("Playbook 篡改摘要期望 gate.ErrApprovalMismatch，实际=%v", err)
	}
	if rig.dialer.openCount.Load() != before {
		t.Fatalf("Playbook DefaultProfile 校验期间必须零拨号，实际=%d", rig.dialer.openCount.Load()-before)
	}
	res, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{nodeSH}, Approver: newAutoApprover(ports.ApprovalDecisionApproved),
	})
	mustOK(t, err, "RunPlaybook matching DefaultProfile")
	if res.Report().Status() != playbook.NodeStatusChanged {
		t.Fatalf("匹配审批后 Playbook 期望 Changed，实际=%v", res.Report().Status())
	}
}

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
		Playbook: pb, Targets: []automation.TargetNode{rawNode}, UseNodePrivilegeFallback: true,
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
