package automation_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustOptInTargetNode(
	t *testing.T,
	nodeName, host string,
	prof algebraic.Option[execution.LaunchProfile],
	priv algebraic.Option[inventory.PrivilegePolicy],
	privRef algebraic.Option[secret.Ref],
) automation.TargetNode {
	t.Helper()
	nid, err := inventory.ParseNodeID(nodeName)
	mustOK(t, err, "ParseNodeID")
	ch, err := netaddr.ParseCanonicalHost(host)
	mustOK(t, err, "ParseCanonicalHost")
	ep, err := netaddr.NewEndpoint(ch, 22)
	mustOK(t, err, "NewEndpoint")
	user, err := option.ParseUsername("ops")
	mustOK(t, err, "ParseUsername")
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	mustOK(t, err, "NewAuthAgent")
	unset := option.UnsetOptionLayer()
	eff, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	mustOK(t, err, "ResolveEffectivePolicy")
	hop, err := plan.NewHopSpecFromAuth(0, nid.String(), user, auth, eff)
	mustOK(t, err, "NewHopSpecFromAuth")
	cp, err := plan.SealConnectionPlan(hop)
	mustOK(t, err, "SealConnectionPlan")
	tn, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID: nid, Plan: cp, DefaultProfile: prof, Privilege: priv, PrivilegePasswordRef: privRef,
	})
	mustOK(t, err, "NewTargetNode")
	return tn
}

func mustOptInPlaybook(
	t *testing.T,
	id string,
	settingsPriv algebraic.Option[inventory.PrivilegePolicy],
	steps ...playbook.Step,
) playbook.Playbook {
	t.Helper()
	pbID, err := playbook.ParsePlaybookID(id)
	mustOK(t, err, "ParsePlaybookID")
	sel, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	mustOK(t, err, "NewTargetSelector")
	var settings algebraic.Option[playbook.PlaybookSettings]
	if settingsPriv.IsSome() {
		st, sErr := playbook.NewPlaybookSettings(playbook.PlaybookSettingsSpec{Privilege: settingsPriv})
		mustOK(t, sErr, "NewPlaybookSettings")
		settings = algebraic.Some(st)
	}
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: id, OnError: playbook.OnErrorFailFast,
		Target: sel, Settings: settings, Steps: algebraic.NewNonEmpty(steps[0], steps[1:]...),
	})
	mustOK(t, err, "NewPlaybook")
	return pb
}

func mustShellStep(t *testing.T, id, cmd string, priv algebraic.Option[inventory.PrivilegePolicy]) playbook.Step {
	t.Helper()
	sid, err := playbook.ParseStepID(id)
	mustOK(t, err, "ParseStepID")
	act, err := playbook.NewStepShell(playbook.StepShellSpec{Command: cmd, Privilege: priv})
	mustOK(t, err, "NewStepShell")
	st, err := playbook.NewStep(playbook.StepSpec{ID: sid, Name: id, Action: act})
	mustOK(t, err, "NewStep")
	return st
}

func TestRunPlaybook_DisableNodePrivilegeFallback_SuppressesNodeSudoAndWindowsAuto(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rig := newAutoRig(t, autoRigOpts{
		profile:          gate.PolicyProfileStrictAgent,
		approvalThresh:   security.RiskModerate,
		omitOperatorRead: true,
	})
	defer rig.close()

	sudoPol := mustBatchPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	autoPol := mustBatchPrivPolicy(t, inventory.PrivilegePolicyAuto, false)
	winProf, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectPowerShell), Interpreter: execution.InterpreterPowerShell, Login: execution.LoginModeInherit,
	})
	mustOK(t, err, "NewLaunchProfile(win)")
	privRef, err := secret.ParseRef("sim-aes256gcm/ubuntu-sudo")
	mustOK(t, err, "ParseRef")

	ubuntu := mustOptInTargetNode(t, "ubuntu", "198.51.100.11", algebraic.None[execution.LaunchProfile](), algebraic.Some(sudoPol), algebraic.Some(privRef))
	win := mustOptInTargetNode(t, "win11", "198.51.100.12", algebraic.Some(winProf), algebraic.Some(autoPol), algebraic.None[secret.Ref]())
	pb := mustOptInPlaybook(t, "pb-unpriv-mcp", algebraic.None[inventory.PrivilegePolicy](),
		mustShellStep(t, "s1", "whoami", algebraic.None[inventory.PrivilegePolicy]()),
	)

	req := automation.PlaybookRequest{
		Playbook:                     pb,
		Targets:                      []automation.TargetNode{ubuntu, win},
		DisableNodePrivilegeFallback: true,
		PrivilegePromptMode:          ports.PrivilegePromptDeny,
	}
	_, chRaw := rig.svc.RunPlaybook(ctx, req)
	requireAutoApprovalUnavailable(t, "DisableNodePrivilegeFallback(no approver)", chRaw)
	appr := newAutoApprover(ports.ApprovalDecisionApproved)
	req.Approver = appr
	res, err := rig.svc.RunPlaybook(ctx, req)
	mustOK(t, err, "RunPlaybook(DisableNodePrivilegeFallback=true)")
	env := appr.LastRequest().Envelope()
	if env.Risk() != security.RiskModerate {
		t.Fatalf("免隐式提权 Playbook 期望 RiskModerate，实际=%s", env.Risk())
	}
	params := env.Binding().Parameters()
	if params["has_privilege"] != "false" {
		t.Fatalf("期望 has_privilege=false，实际=%q", params["has_privilege"])
	}
	if params["scoped_source_mode"] != "none" {
		t.Fatalf("无 OperatorReadFS 且无 ScopedSourceRoot 时期望 scoped_source_mode=none，实际=%q", params["scoped_source_mode"])
	}
	if res.Report().Status() != playbook.NodeStatusChanged || len(res.Report().Nodes()) != 2 {
		t.Fatalf("Ubuntu 与 Windows 均应非提权成功执行，实际 status=%s nodes=%d", res.Report().Status(), len(res.Report().Nodes()))
	}
}

func TestRunPlaybook_DisableNodePrivilegeFallback_HonorsExplicitStepAndSettingsPrivilege(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword([]byte("ubuntu-sudo-pw"))
	esc := &trackingBatchEscalator{inner: simEsc}
	vault := sim.NewSimVault(sim.NewSeededRand(20261205))
	privRef, err := secret.ParseRef("sim-aes256gcm/ubuntu-sudo")
	mustOK(t, err, "ParseRef")
	mustOK(t, secret.WithBytes([]byte("ubuntu-sudo-pw"), func(box *secret.SecretBox) error {
		return vault.PutAndVerify(ctx, privRef, box)
	}), "PutAndVerify")

	rig := newAutoRig(t, autoRigOpts{
		profile:          gate.PolicyProfileStrictAgent,
		approvalThresh:   security.RiskModerate,
		omitOperatorRead: true,
		escalator:        esc,
		vault:            vault,
	})
	defer rig.close()

	sudoPol := mustBatchPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	nonePol := mustBatchPrivPolicy(t, inventory.PrivilegePolicyNone, false)
	ubuntu := mustOptInTargetNode(t, "ubuntu", "198.51.100.21", algebraic.None[execution.LaunchProfile](), algebraic.Some(sudoPol), algebraic.Some(privRef))

	pbStep := mustOptInPlaybook(t, "pb-explicit-step", algebraic.None[inventory.PrivilegePolicy](),
		mustShellStep(t, "s-priv", "id", algebraic.Some(sudoPol)),
	)
	appr1 := newAutoApprover(ports.ApprovalDecisionApproved)
	reqStep := automation.PlaybookRequest{
		Playbook: pbStep, Targets: []automation.TargetNode{ubuntu},
		DisableNodePrivilegeFallback: true, PrivilegePromptMode: ports.PrivilegePromptDeny, Approver: appr1,
	}
	res1, err := rig.svc.RunPlaybook(ctx, reqStep)
	mustOK(t, err, "RunPlaybook(explicit step.privilege)")
	env1 := appr1.LastRequest().Envelope()
	if env1.Risk() != security.RiskDangerous || env1.Binding().Parameters()["has_privilege"] != "true" {
		t.Fatalf("显式 step.privilege 期望 RiskDangerous & has_privilege=true，实际 risk=%s params=%+v", env1.Risk(), env1.Binding().Parameters())
	}
	if res1.Report().Status() != playbook.NodeStatusChanged || esc.calls != 1 {
		t.Fatalf("显式 step.privilege 期望 1 次提权成功，实际 status=%s calls=%d", res1.Report().Status(), esc.calls)
	}

	pbSettings := mustOptInPlaybook(t, "pb-explicit-settings", algebraic.Some(sudoPol),
		mustShellStep(t, "s-inherit-settings", "id", algebraic.None[inventory.PrivilegePolicy]()),
		mustShellStep(t, "s-step-none", "whoami", algebraic.Some(nonePol)),
	)
	appr2 := newAutoApprover(ports.ApprovalDecisionApproved)
	reqSettings := automation.PlaybookRequest{
		Playbook: pbSettings, Targets: []automation.TargetNode{ubuntu},
		DisableNodePrivilegeFallback: true, PrivilegePromptMode: ports.PrivilegePromptDeny, Approver: appr2,
	}
	res2, err := rig.svc.RunPlaybook(ctx, reqSettings)
	mustOK(t, err, "RunPlaybook(explicit settings.privilege)")
	env2 := appr2.LastRequest().Envelope()
	if env2.Risk() != security.RiskDangerous || env2.Binding().Parameters()["has_privilege"] != "true" {
		t.Fatalf("显式 settings.privilege 期望 RiskDangerous & has_privilege=true，实际 risk=%s", env2.Risk())
	}
	if res2.Report().Status() != playbook.NodeStatusChanged || esc.calls != 2 {
		t.Fatalf("settings.privilege 应仅对 s-inherit-settings 提权 1 次（总计 2 次），实际 status=%s calls=%d", res2.Report().Status(), esc.calls)
	}
}

func TestRunPlaybook_DefaultFallbackFalse_PreservesCLIPrecedenceAndSourceModes(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	simEsc := sim.NewSimPrivilegeEscalator()
	esc := &trackingBatchEscalator{inner: simEsc}
	rig := newAutoRig(t, autoRigOpts{
		profile:        gate.PolicyProfileStrictAgent,
		approvalThresh: security.RiskModerate,
		escalator:      esc,
	})
	defer rig.close()

	sudoNI := mustBatchPrivPolicy(t, inventory.PrivilegePolicySudo, true)
	ubuntu := mustOptInTargetNode(t, "ubuntu-cli", "198.51.100.31", algebraic.None[execution.LaunchProfile](), algebraic.Some(sudoNI), algebraic.None[secret.Ref]())
	pb := mustOptInPlaybook(t, "pb-cli-default", algebraic.None[inventory.PrivilegePolicy](),
		mustShellStep(t, "s1", "id", algebraic.None[inventory.PrivilegePolicy]()),
	)

	apprPlain := newAutoApprover(ports.ApprovalDecisionApproved)
	resPlain, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{Playbook: pb, Targets: []automation.TargetNode{ubuntu}, Approver: apprPlain})
	mustOK(t, err, "RunPlaybook(default no implicit node privilege)")
	plainEnv := apprPlain.LastRequest().Envelope()
	if plainEnv.Risk() != security.RiskModerate || plainEnv.Binding().Parameters()["has_privilege"] != "false" || esc.calls != 0 || resPlain.Report().Status() != playbook.NodeStatusChanged {
		t.Fatalf("默认未传 --priv 不得隐式继承节点 sudo: risk=%s params=%+v calls=%d status=%s", plainEnv.Risk(), plainEnv.Binding().Parameters(), esc.calls, resPlain.Report().Status())
	}

	apprOp := newAutoApprover(ports.ApprovalDecisionApproved)
	reqOp := automation.PlaybookRequest{Playbook: pb, Targets: []automation.TargetNode{ubuntu}, UseNodePrivilegeFallback: true, Approver: apprOp}
	resOp, err := rig.svc.RunPlaybook(ctx, reqOp)
	mustOK(t, err, "RunPlaybook(CLI --priv)")
	opEnv := apprOp.LastRequest().Envelope()
	opParams := opEnv.Binding().Parameters()
	if opEnv.Risk() != security.RiskDangerous || opParams["has_privilege"] != "true" || opParams["scoped_source_mode"] != "operator" {
		t.Fatalf("CLI --priv 绑定失配: risk=%s params=%+v", opEnv.Risk(), opParams)
	}
	if resOp.Report().Status() != playbook.NodeStatusChanged || esc.calls != 1 {
		t.Fatalf("CLI --priv 应继承节点 sudo 并完成 1 次提权，实际 status=%s calls=%d", resOp.Report().Status(), esc.calls)
	}

	rootDir, err := pathalg.ParseLocalDir("/work/pb-src")
	mustOK(t, err, "ParseLocalDir")
	denyScoped := newAutoApprover(ports.ApprovalDecisionDenied)
	_, errScoped := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{ubuntu}, UseNodePrivilegeFallback: true, ScopedSourceRoot: algebraic.Some(rootDir), Approver: denyScoped,
	})
	if !errors.Is(errScoped, gate.ErrApprovalRejected) {
		t.Fatalf("ScopedSourceRoot 期望 gate.ErrApprovalRejected，实际=%v", errScoped)
	}
	scParams := denyScoped.LastRequest().Envelope().Binding().Parameters()
	if scParams["scoped_source_mode"] != "scoped" || scParams["scoped_source_root"] != rootDir.String() {
		t.Fatalf("ScopedSourceRoot 绑定失配: params=%+v", scParams)
	}
}

type recordingPlaybookEscalator struct {
	inner *sim.SimPrivilegeEscalator
	mu    sync.Mutex
	reqs  []ports.PrivilegeRequest
}

func (e *recordingPlaybookEscalator) RunPrivileged(
	ctx context.Context,
	opener ports.SessionOpener,
	req ports.PrivilegeRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	e.mu.Lock()
	e.reqs = append(e.reqs, req)
	e.mu.Unlock()
	return e.inner.RunPrivileged(ctx, opener, req, password, streams)
}

func TestRunPlaybook_PrivNonInteractiveOverlaysStepAndSettingsAndDualFallbackFlag(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	recEsc := &recordingPlaybookEscalator{inner: sim.NewSimPrivilegeEscalator()}
	rig := newAutoRig(t, autoRigOpts{
		profile:        gate.PolicyProfileStrictAgent,
		approvalThresh: security.RiskModerate,
		escalator:      recEsc,
	})
	defer rig.close()

	sudoInt := mustBatchPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	doasInt := mustBatchPrivPolicy(t, inventory.PrivilegePolicyDoas, false)
	suInt := mustBatchPrivPolicy(t, inventory.PrivilegePolicySu, false)
	nonePol := mustBatchPrivPolicy(t, inventory.PrivilegePolicyNone, false)
	autoNI := mustBatchPrivPolicy(t, inventory.PrivilegePolicyAuto, true)
	privRef, err := secret.ParseRef("sim-aes256gcm/node-priv")
	mustOK(t, err, "ParseRef")

	node := mustOptInTargetNode(t, "ubuntu-ni", "198.51.100.41", algebraic.None[execution.LaunchProfile](), algebraic.Some(sudoInt), algebraic.Some(privRef))

	pbOverlay := mustOptInPlaybook(t, "pb-priv-ni-overlay", algebraic.Some(sudoInt),
		mustShellStep(t, "s-settings", "id", algebraic.None[inventory.PrivilegePolicy]()),
		mustShellStep(t, "s-doas", "id", algebraic.Some(doasInt)),
		mustShellStep(t, "s-su", "id", algebraic.Some(suInt)),
		mustShellStep(t, "s-none", "whoami", algebraic.Some(nonePol)),
	)
	appr1 := newAutoApprover(ports.ApprovalDecisionApproved)
	res1, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook:                 pbOverlay,
		Targets:                  []automation.TargetNode{node},
		Privilege:                algebraic.Some(autoNI),
		UseNodePrivilegeFallback: true,
		Approver:                 appr1,
	})
	mustOK(t, err, "RunPlaybook(--priv --privilege-non-interactive overlay)")
	if res1.Report().Status() != playbook.NodeStatusChanged {
		t.Fatalf("期望 Playbook 全部成功，实际=%s", res1.Report().Status())
	}
	wantMethods := []ports.PrivilegeMethod{ports.PrivilegeMethodSudo, ports.PrivilegeMethodDoas, ports.PrivilegeMethodSu}
	if len(recEsc.reqs) != len(wantMethods) {
		t.Fatalf("期望 3 次提权调用（跳过 step.privilege=none），实际=%d", len(recEsc.reqs))
	}
	for i, wantM := range wantMethods {
		got := recEsc.reqs[i]
		if got.Method() != wantM || !got.NonInteractive() {
			t.Fatalf("第 %d 步提权期望 method=%v NonInteractive=true，实际 method=%v ni=%v",
				i+1, wantM, got.Method(), got.NonInteractive())
		}
	}

	pbPlain := mustOptInPlaybook(t, "pb-dual-fallback", algebraic.None[inventory.PrivilegePolicy](),
		mustShellStep(t, "s1", "whoami", algebraic.None[inventory.PrivilegePolicy]()),
	)
	appr2 := newAutoApprover(ports.ApprovalDecisionApproved)
	res2, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook:                     pbPlain,
		Targets:                      []automation.TargetNode{node},
		Privilege:                    algebraic.Some(autoNI),
		UseNodePrivilegeFallback:     true,
		DisableNodePrivilegeFallback: true,
		Approver:                     appr2,
	})
	mustOK(t, err, "RunPlaybook(UseNodePrivilegeFallback && DisableNodePrivilegeFallback)")
	env2 := appr2.LastRequest().Envelope()
	if env2.Risk() != security.RiskModerate || env2.Binding().Parameters()["has_privilege"] != "false" {
		t.Fatalf("双标志禁用回退时必须保持非提权: risk=%s params=%+v", env2.Risk(), env2.Binding().Parameters())
	}
	if res2.Report().Status() != playbook.NodeStatusChanged || len(recEsc.reqs) != len(wantMethods) {
		t.Fatalf("双标志禁用回退不得新增提权调用: status=%s calls=%d", res2.Report().Status(), len(recEsc.reqs))
	}

	pbStepExplicit := mustOptInPlaybook(t, "pb-step-explicit-ni-digest", algebraic.None[inventory.PrivilegePolicy](),
		mustShellStep(t, "s-explicit-sudo", "id", algebraic.Some(sudoInt)),
	)
	nodeNoRef := mustOptInTargetNode(t, "ubuntu-digest", "198.51.100.42", algebraic.None[execution.LaunchProfile](), algebraic.Some(sudoInt), algebraic.None[secret.Ref]())
	apprInt := newAutoApprover(ports.ApprovalDecisionApproved)
	_, err = rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pbStepExplicit, Targets: []automation.TargetNode{nodeNoRef},
		UseNodePrivilegeFallback: true, Approver: apprInt,
	})
	mustOK(t, err, "RunPlaybook(--priv interactive step)")
	apprNI := newAutoApprover(ports.ApprovalDecisionApproved)
	_, err = rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pbStepExplicit, Targets: []automation.TargetNode{nodeNoRef},
		Privilege: algebraic.Some(autoNI), UseNodePrivilegeFallback: true, Approver: apprNI,
	})
	mustOK(t, err, "RunPlaybook(--priv --privilege-non-interactive explicit step)")
	bindInt, bindNI := apprInt.LastRequest().Envelope().Binding(), apprNI.LastRequest().Envelope().Binding()
	digInt, err := bindInt.Digest()
	mustOK(t, err, "bindInt.Digest")
	digNI, err := bindNI.Digest()
	mustOK(t, err, "bindNI.Digest")
	if bindInt.Parameters()["node_privilege_digest"] == bindNI.Parameters()["node_privilege_digest"] || digInt.Equal(digNI) {
		t.Fatalf("--priv 与 --priv --privilege-non-interactive 对显式 step.privilege 必须产出不同绑定摘要: int=%s ni=%s",
			bindInt.Parameters()["node_privilege_digest"], bindNI.Parameters()["node_privilege_digest"])
	}

	orphanUser, _ := option.ParseUsername("ops")
	for _, orphanReq := range []automation.PlaybookRequest{
		{Playbook: pbPlain, Targets: []automation.TargetNode{nodeNoRef}, PrivilegeTargetUser: algebraic.Some(orphanUser)},
		{Playbook: pbPlain, Targets: []automation.TargetNode{nodeNoRef}, PrivilegePasswordRef: algebraic.Some(privRef)},
		{Playbook: pbPlain, Targets: []automation.TargetNode{nodeNoRef}, PrivilegePromptMode: ports.PrivilegePromptForce},
	} {
		if _, oErr := rig.svc.RunPlaybook(ctx, orphanReq); !errors.Is(oErr, automation.ErrInvalidRequest) {
			t.Fatalf("!hasPriv 孤立提权修饰符期望 ErrInvalidRequest，实际=%v", oErr)
		}
	}
}

type playbookReadyWipeEscalator struct {
	submitted        bool
	mu               sync.Mutex
	sawOnReady       bool
	validBeforeReady bool
	wipedAfterReady  bool
}

func (e *playbookReadyWipeEscalator) RunPrivileged(
	_ context.Context,
	_ ports.SessionOpener,
	_ ports.PrivilegeRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	validBefore := password != nil && password.IsValid() && !password.IsWiped()
	sawReady := streams.OnPrivilegeReady != nil
	if sawReady {
		streams.OnPrivilegeReady(e.submitted)
	}
	wipedAfter := password != nil && !password.IsValid() && password.IsWiped()
	e.mu.Lock()
	e.sawOnReady = sawReady
	e.validBeforeReady = validBefore
	e.wipedAfterReady = wipedAfter
	e.mu.Unlock()
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

func TestRunPlaybook_OnPrivilegeReadyWipesPromptedSecretBeforeStepExits(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	sudoPol := mustBatchPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	pb := mustOptInPlaybook(t, "pb-early-wipe", algebraic.None[inventory.PrivilegePolicy](),
		mustShellStep(t, "s-long", "sleep 60", algebraic.Some(sudoPol)),
	)
	node := mustOptInTargetNode(t, "pb-wipe-node", "198.51.100.51", algebraic.None[execution.LaunchProfile](), algebraic.None[inventory.PrivilegePolicy](), algebraic.None[secret.Ref]())

	for _, submitted := range []bool{true, false} {
		esc := &playbookReadyWipeEscalator{submitted: submitted}
		ui := sim.NewSimInteractionPort(true)
		ui.SetReplies("", []byte("pb-prompted-secret"))
		rig := newAutoRig(t, autoRigOpts{
			profile:        gate.PolicyProfileStrictAgent,
			approvalThresh: security.RiskModerate,
			escalator:      esc,
			interaction:    ui,
		})
		res, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
			Playbook:            pb,
			Targets:             []automation.TargetNode{node},
			PrivilegePromptMode: ports.PrivilegePromptForce,
			Approver:            newAutoApprover(ports.ApprovalDecisionApproved),
		})
		rig.close()
		mustOK(t, err, "RunPlaybook(early wipe)")
		if res.Report().Status() != playbook.NodeStatusChanged {
			t.Fatalf("submitted=%v 期望 Changed，实际=%v", submitted, res.Report().Status())
		}
		if !esc.sawOnReady || !esc.validBeforeReady || !esc.wipedAfterReady {
			t.Fatalf("submitted=%v Playbook 提权步骤未在 READY 帧即刻零化明文盒: sawOnReady=%v validBefore=%v wipedAfter=%v",
				submitted, esc.sawOnReady, esc.validBeforeReady, esc.wipedAfterReady)
		}
	}
}

func TestRunPlaybook_UseNodePrivilegeFallbackRejectsNonAutoOrPromptPattern(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newAutoRig(t, autoRigOpts{
		profile:        gate.PolicyProfileStrictAgent,
		approvalThresh: security.RiskModerate,
		escalator:      sim.NewSimPrivilegeEscalator(),
	})
	defer rig.close()

	pb := mustOptInPlaybook(t, "pb-fallback-invalid-priv", algebraic.None[inventory.PrivilegePolicy](),
		mustShellStep(t, "s1", "id", algebraic.None[inventory.PrivilegePolicy]()),
	)
	node := mustOptInTargetNode(t, "n1", "198.51.100.61", algebraic.None[execution.LaunchProfile](), algebraic.None[inventory.PrivilegePolicy](), algebraic.None[secret.Ref]())

	suPat, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySu, PromptPattern: algebraic.Some("(?i)password:"),
	})
	mustOK(t, err, "NewPrivilegePolicy(su+pat)")
	doasPat, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicyDoas, PromptPattern: algebraic.Some("(?i)pass:"),
	})
	mustOK(t, err, "NewPrivilegePolicy(doas+pat)")

	for _, tc := range []struct {
		name string
		pol  inventory.PrivilegePolicy
	}{
		{"sudo", mustBatchPrivPolicy(t, inventory.PrivilegePolicySudo, false)},
		{"su", mustBatchPrivPolicy(t, inventory.PrivilegePolicySu, false)},
		{"su_with_pattern", suPat},
		{"doas", mustBatchPrivPolicy(t, inventory.PrivilegePolicyDoas, false)},
		{"doas_with_pattern", doasPat},
		{"none", mustBatchPrivPolicy(t, inventory.PrivilegePolicyNone, false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, runErr := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
				Playbook:                 pb,
				Targets:                  []automation.TargetNode{node},
				Privilege:                algebraic.Some(tc.pol),
				UseNodePrivilegeFallback: true,
				Approver:                 newAutoApprover(ports.ApprovalDecisionApproved),
			})
			if !errors.Is(runErr, automation.ErrInvalidRequest) {
				t.Fatalf("UseNodePrivilegeFallback=true + %s 期望 ErrInvalidRequest，实际=%v", tc.name, runErr)
			}
		})
	}
}
