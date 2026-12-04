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

func mustApproveAutoChallenge(t *testing.T, err error) gate.ApprovalSubmission {
	t.Helper()
	chErr, ok := errors.AsType[*gate.ApprovalChallengeError](err)
	if !ok {
		t.Fatalf("期望 *gate.ApprovalChallengeError，实际=%v", err)
	}
	env := chErr.Envelope()
	dig, dErr := env.Digest()
	mustOK(t, dErr, "Envelope.Digest")
	resp, rErr := ports.NewApprovalDecisionResponse(security.VerdictAllow, dig, "approved in test")
	mustOK(t, rErr, "NewApprovalDecisionResponse")
	sub, sErr := gate.NewApprovalSubmission(gate.ApprovalSubmissionSpec{Envelope: algebraic.Some(env), Response: resp})
	mustOK(t, sErr, "NewApprovalSubmission")
	return sub
}

// TestAutomation_MultiArgArgvAndStepScriptSourceBypassBlocked 验证切换单源 cmdtexts 后：
//   - BatchExec 多参 Argv（["sh", "deploy.sh", "--force"]）无法绕过 "*.sh" 黑名单；
//   - Playbook StepScript 正文无害但 Source 路径/基名（/ops/drop_prod.sh）或 Args（["--run", "evil.sh", "--ok"]）命中黑名单均被零拨号阻断。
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

	// 1. BatchExec 多参 Argv 绕过回归。
	multiArgv, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: shProf, Argv: []string{"sh", "deploy.sh", "--force"},
	})
	mustOK(t, err, "NewCommandPlan multi-arg")
	_, err = rig.svc.BatchExec(context.Background(), automation.BatchExecRequest{
		Targets: []automation.TargetNode{node}, Command: multiArgv, Risk: algebraic.Some(security.RiskSafe),
	})
	assertDeniedBlockedCmd(t, "batch_multi_argv", err, before, rig.dialer.openCount.Load(), rig.auditClust.Entries(), []string{"deploy.sh"})

	// 2. StepScript Source 路径/基名命中 *.sh（脚本正文完全良性）。
	scPath, _ := pathalg.ParseLocalSourcePath("/ops/scripts/drop_prod.sh")
	mustOK(t, rig.opReadFS.PutFile(scPath, []byte("#!/bin/sh\necho harmless\n")), "PutFile script")
	scAct, err := playbook.NewStepScript(playbook.StepScriptSpec{Source: scPath, SymlinkPolicy: pathalg.SymlinkReject})
	mustOK(t, err, "NewStepScript source")
	pbSrc := makePlaybookWithSettings(t, "pb-src-blk", algebraic.None[playbook.PlaybookSettings](), mustStep(t, "s1", scAct))
	_, err = rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pbSrc, Targets: []automation.TargetNode{node}, Risk: algebraic.Some(security.RiskSafe),
	})
	assertDeniedBlockedCmd(t, "pb_script_source", err, before, rig.dialer.openCount.Load(), rig.auditClust.Entries(), []string{"drop_prod.sh"})

	// 3. StepScript Args 多参中单个参数命中 *.sh。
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

// TestPlaybook_PrivilegeApprovalBindingTamperRejected 验证 buildPlaybookBinding 全维度提权审批防篡改：
// Round-1 批准 target_user=app + refA 后，Round-2 篡改为 target_user=root / None / refB / PrivilegePromptMode / 节点提权策略变更均确定性拒绝。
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
		fallback: gate.NoElicitFallbackChallenge, escalator: esc, vault: vault,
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

	// 构造全新 Round-1 审批信封辅助（每次篡改使用独立挑战，确保命中的是绑定摘要失配而非单次 nonce 消耗）。
	issueR1 := func() gate.ApprovalSubmission {
		_, cErr := rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
			Playbook: pb, Targets: []automation.TargetNode{nodeSudo},
			PrivilegeTargetUser: algebraic.Some(userApp), PrivilegePasswordRef: algebraic.Some(refA),
		})
		return mustApproveAutoChallenge(t, cErr)
	}

	// Round-2 篡改矩阵：每一项均必须因绑定摘要失配被拒绝且 0 提权调用。
	tamperedReqs := []struct {
		name string
		req  func(gate.ApprovalSubmission) automation.PlaybookRequest
	}{
		{
			name: "target_user_root",
			req: func(sub gate.ApprovalSubmission) automation.PlaybookRequest {
				return automation.PlaybookRequest{
					Playbook: pb, Targets: []automation.TargetNode{nodeSudo},
					PrivilegeTargetUser: algebraic.Some(userRoot), PrivilegePasswordRef: algebraic.Some(refA), Approval: algebraic.Some(sub),
				}
			},
		},
		{
			name: "target_user_none_default_root",
			req: func(sub gate.ApprovalSubmission) automation.PlaybookRequest {
				return automation.PlaybookRequest{
					Playbook: pb, Targets: []automation.TargetNode{nodeSudo},
					PrivilegePasswordRef: algebraic.Some(refA), Approval: algebraic.Some(sub),
				}
			},
		},
		{
			name: "password_ref_swapped",
			req: func(sub gate.ApprovalSubmission) automation.PlaybookRequest {
				return automation.PlaybookRequest{
					Playbook: pb, Targets: []automation.TargetNode{nodeSudo},
					PrivilegeTargetUser: algebraic.Some(userApp), PrivilegePasswordRef: algebraic.Some(refB), Approval: algebraic.Some(sub),
				}
			},
		},
		{
			name: "prompt_mode_mutated",
			req: func(sub gate.ApprovalSubmission) automation.PlaybookRequest {
				return automation.PlaybookRequest{
					Playbook: pb, Targets: []automation.TargetNode{nodeSudo},
					PrivilegeTargetUser: algebraic.Some(userApp), PrivilegePasswordRef: algebraic.Some(refA),
					PrivilegePromptMode: ports.PrivilegePromptDeny, Approval: algebraic.Some(sub),
				}
			},
		},
		{
			name: "node_privilege_policy_mutated",
			req: func(sub gate.ApprovalSubmission) automation.PlaybookRequest {
				return automation.PlaybookRequest{
					Playbook: pb, Targets: []automation.TargetNode{nodeSu},
					PrivilegeTargetUser: algebraic.Some(userApp), PrivilegePasswordRef: algebraic.Some(refA), Approval: algebraic.Some(sub),
				}
			},
		},
	}
	for _, tc := range tamperedReqs {
		if _, err := rig.svc.RunPlaybook(context.Background(), tc.req(issueR1())); !errors.Is(err, gate.ErrApprovalMismatch) {
			t.Fatalf("篡改场景 %s 复用 Round-1 审批信封期望 gate.ErrApprovalMismatch，实际=%v", tc.name, err)
		}
	}
	if len(esc.snapshot()) != 0 {
		t.Fatalf("所有篡改场景均不得触发 Escalator，实际 calls=%d", len(esc.snapshot()))
	}

	// 与 Round-1 严格一致的 Round-2 正常放行。
	res, err := rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{nodeSudo},
		PrivilegeTargetUser: algebraic.Some(userApp), PrivilegePasswordRef: algebraic.Some(refA), Approval: algebraic.Some(issueR1()),
	})
	mustOK(t, err, "RunPlaybook matching approval")
	if res.Report().Status() != playbook.NodeStatusChanged || len(esc.snapshot()) != 1 {
		t.Fatalf("匹配审批后应成功执行 1 次提权: status=%v calls=%d", res.Report().Status(), len(esc.snapshot()))
	}
}

// TestPlaybook_ShellProbeDialectCacheReprojectAndWindowsFailClosed 验证：
//   - Playbook 提权路径注入 ShellProbe 后按 NodeID 至多探测 1 次外层方言并缓存，经 WithOuterDialect 重投影给 Escalator（支持 fish/csh + auto 并存缓存）；
//   - Windows 方言（PowerShell/Cmd）在提权路径立即 fail-closed 返回 ports.ErrUnsupported 且 0 次调用 Escalator。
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
			Playbook: pb, Targets: []automation.TargetNode{node},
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

	// Windows PowerShell 方言立即 fail-closed（0 次调用 Escalator，且仅探测 1 次）。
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
		Playbook: pb, Targets: []automation.TargetNode{winNode},
	})
	if !errors.Is(errWin, automation.ErrPlaybookFailed) || len(escWin.snapshot()) != 0 || winProbe.calls.Load() != 1 {
		t.Fatalf("Windows 方言提权期望失败且 0 次调用 Escalator、1 次探测: err=%v calls=%d probes=%d status=%v",
			errWin, len(escWin.snapshot()), winProbe.calls.Load(), resWin.Report().Status())
	}
}

// TestPlaybook_ExplicitResolvedTargetNodeExecutionAndPrivilegeRiskElevation 验证与 MCP tool_exec.resolveTargetNodes
// 相同的 ResolvedTarget -> TargetNode 投影：
//   - 显式 targets 保留节点 Privilege/PrivilegePasswordRef/NodeExecution，在 StrictAgent 下将良性 Playbook 抬升至 RiskDangerous；
//   - 未配节点 Execution 的节点经 resolved.NodeExecution()==None 投影，不遮蔽 PlaybookSettings.Execution。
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
		fallback: gate.NoElicitFallbackChallenge, defaultExecution: algebraic.Some(globalFish),
		escalator: esc, vault: vault,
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

	// 1. plain 节点无 NodeExecution：PlaybookSettings(zsh) 生效而非被 Global(fish) 遮蔽，且 RiskModerate 自动放行。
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

	// 2. priv 节点：即使传入 RiskSafe 也必抬升至 RiskDangerous 触发审批挑战；审批通过后使用 nodeCsh + sudo + privRef 执行。
	_, err = rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pbNoSet, Targets: []automation.TargetNode{tnPriv}, Risk: algebraic.Some(security.RiskSafe),
	})
	chErr, okCh := errors.AsType[*gate.ApprovalChallengeError](err)
	if !okCh || chErr.Envelope().Risk() != security.RiskDangerous {
		t.Fatalf("显式 targets 携带节点 Privilege 必须抬升风险至 RiskDangerous，实际 err=%v", err)
	}
	sub := mustApproveAutoChallenge(t, err)
	_, err = rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pbNoSet, Targets: []automation.TargetNode{tnPriv},
		Risk: algebraic.Some(security.RiskSafe), Approval: algebraic.Some(sub),
	})
	mustOK(t, err, "RunPlaybook(priv approved)")
	calls := esc.snapshot()
	if len(calls) != 1 || calls[0].Method() != ports.PrivilegeMethodSudo || !calls[0].Command().Profile().Equal(nodeCsh) {
		t.Fatalf("提权调用未保留节点 Privilege/NodeExecution: calls=%+v", calls)
	}
}
