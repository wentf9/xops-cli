package engine_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestEngine_ForwardAllowGatewayPortsRealForwarderE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	rig := newLoopbackRigBase(t, false)
	clientPub, keyPath := writeTestKeyInRoot(t, rig.rootFS, rig.sshDir, "id_m1r2_gw")
	srv := newRealSSHNetStub(t, "unused", clientPub)
	baseCLI := mustM1R2AcceptNewCLI(t, keyPath)
	rc := engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "deploy@127.0.0.1:22100", CLIOptions: baseCLI}}

	nonLoopSpec, err := engine.NewForwardSpec(engine.ForwardLocal, "0.0.0.0:0", "10.99.0.1:8080")
	if err != nil {
		t.Fatalf("NewForwardSpec(0.0.0.0:0): %v", err)
	}

	allowEng := mustNewM1R2RealEngine(t, rig, m1r2EngineOpts{
		profile:           engine.PolicyProfileDirectOperator,
		allowGatewayPorts: true,
		srv:               srv,
	})
	defer closeEngineChecked(t, allowEng)

	info, err := allowEng.Session().StartForward(ctx, engine.StartForwardRequest{RemoteCall: rc, Spec: nonLoopSpec})
	if err != nil {
		t.Fatalf("ForwardAllowGatewayPorts=true + BindOptions=None 启动 0.0.0.0:0 失败: %v", err)
	}
	assertLoopbackPortRoundTrip(t, ctx, info.BoundAddr(), "ping-allow-gw\n", "fwd[10.99.0.1:8080]:ping-allow-gw\n")
	if err := allowEng.Session().StopForward(ctx, info.Handle()); err != nil {
		t.Fatalf("StopForward(allow-gw): %v", err)
	}
	<-info.Done()

	explicitNo, err := engine.NewForwardBindOptions(engine.ForwardBindOptionsSpec{GatewayPorts: option.GatewayPortsNo})
	if err != nil {
		t.Fatalf("NewForwardBindOptions(no): %v", err)
	}
	if _, err := allowEng.Session().StartForward(ctx, engine.StartForwardRequest{
		RemoteCall: rc, Spec: nonLoopSpec, BindOptions: algebraic.Some(explicitNo),
	}); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("显式 GatewayPortsNo 覆写期望 ports.ErrPermissionDenied，实际=%v", err)
	}

	denyEng := mustNewM1R2RealEngine(t, rig, m1r2EngineOpts{
		profile:           engine.PolicyProfileDirectOperator,
		allowGatewayPorts: false,
		srv:               srv,
	})
	defer closeEngineChecked(t, denyEng)

	if _, err := denyEng.Session().StartForward(ctx, engine.StartForwardRequest{
		RemoteCall: rc, Spec: nonLoopSpec,
	}); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("ForwardAllowGatewayPorts=false + BindOptions=None 期望 ports.ErrPermissionDenied，实际=%v", err)
	}
}

func TestEngine_OpenGUISessionNonLoopbackRealForwarderE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	rig := newLoopbackRigBase(t, false)
	clientPub, keyPath := writeTestKeyInRoot(t, rig.rootFS, rig.sshDir, "id_m1r2_gui")
	srv := newRealSSHNetStub(t, "unused", clientPub)
	baseCLI := mustM1R2AcceptNewCLI(t, keyPath)
	rc := engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "deploy@127.0.0.1:22100", CLIOptions: baseCLI}}

	strictEng := mustNewM1R2RealEngine(t, rig, m1r2EngineOpts{
		profile:           engine.PolicyProfileStrictAgent,
		approvalThreshold: security.RiskDangerous,
		allowGatewayPorts: false,
		srv:               srv,
	})
	defer closeEngineChecked(t, strictEng)

	guiSpec := engine.GUISessionSpec{
		Kind:                 engine.GUISessionVNC,
		DisplayNum:           1,
		LocalBindHost:        "0.0.0.0",
		LocalBindPort:        0,
		AllowNonLoopbackBind: true,
	}

	_, r1Err := strictEng.Observability().OpenGUISession(ctx, engine.OpenGUISessionRequest{RemoteCall: rc, Spec: guiSpec})
	if !errors.Is(r1Err, engine.ErrApprovalRequired) || !errors.Is(r1Err, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("无审批通道期望 ErrApprovalRequired + ErrApprovalChannelUnavailable，实际=%v", r1Err)
	}
	if srv.dialCount.Load() != 0 {
		t.Fatalf("无审批拒绝期间严禁拨号，实际 dials=%d", srv.dialCount.Load())
	}

	approver := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	approver.SetDecision(ports.ApprovalDecisionApproved)
	rcApproved := rc
	rcApproved.Approver = approver
	guiInfo, err := strictEng.Observability().OpenGUISession(ctx, engine.OpenGUISessionRequest{RemoteCall: rcApproved, Spec: guiSpec})
	if err != nil {
		t.Fatalf("OpenGUISession 显式审批非回环建立失败: %v", err)
	}
	if !guiInfo.IsValid() || guiInfo.RemoteTarget() != "127.0.0.1:5901" {
		_ = strictEng.Observability().CloseGUISession(ctx, guiInfo.Handle())
		t.Fatalf("GUI 会话元信息失配: valid=%v remote=%q", guiInfo.IsValid(), guiInfo.RemoteTarget())
	}
	st, err := strictEng.Observability().InspectGUISession(ctx, guiInfo.Handle())
	if err != nil || !st.Active() || st.Kind() != engine.GUISessionVNC {
		_ = strictEng.Observability().CloseGUISession(ctx, guiInfo.Handle())
		t.Fatalf("InspectGUISession 失配: st=%+v err=%v", st, err)
	}
	assertLoopbackPortRoundTrip(t, ctx, guiInfo.BoundAddr(), "vnc-ping\n", "fwd[127.0.0.1:5901]:vnc-ping\n")
	if err := strictEng.Observability().CloseGUISession(ctx, guiInfo.Handle()); err != nil {
		t.Fatalf("CloseGUISession: %v", err)
	}
}

func TestEngine_ExecPrivilegedApprovalTamperRejectedE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	rig := newLoopbackRigBase(t, false)
	clientPub, keyPath := writeTestKeyInRoot(t, rig.rootFS, rig.sshDir, "id_m1r2_priv")
	vault := sim.NewSimVault(rig.rng.Fork())
	refA := mustSeedM1R2VaultSecret(t, ctx, vault, "vault/sudo-a", "top-secret-sudo")
	refB := mustSeedM1R2VaultSecret(t, ctx, vault, "vault/sudo-b", "other-secret")
	srv := newRealSSHNetStub(t, "top-secret-sudo", clientPub)

	toggleInt := &toggleInteractionPort{inner: sim.NewSimInteractionPort(true)}
	strictEng := mustNewM1R2RealEngine(t, rig, m1r2EngineOpts{
		profile:           engine.PolicyProfileStrictAgent,
		approvalThreshold: security.RiskDangerous,
		vault:             vault,
		interaction:       toggleInt,
		srv:               srv,
	})
	defer closeEngineChecked(t, strictEng)

	baseCLI := mustM1R2AcceptNewCLI(t, keyPath)
	rc := engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "deploy@127.0.0.1:22100", CLIOptions: baseCLI}}
	cmdPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan: %v", err)
	}
	sudoReq, err := engine.NewPrivilegeRequest(engine.PrivilegeRequestSpec{Method: engine.PrivilegeMethodSudo, Command: cmdPlan})
	if err != nil {
		t.Fatalf("NewPrivilegeRequest(sudo): %v", err)
	}

	assertExecPrivBindingDiffers(t, ctx, strictEng,
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq},
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq, PasswordRef: algebraic.Some(refB)},
		"PasswordRef(none->refB)")
	assertExecPrivBindingDiffers(t, ctx, strictEng,
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq, PasswordRef: algebraic.Some(refA)},
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq, PasswordRef: algebraic.Some(refB)},
		"PasswordRef(refA->refB)")

	toggleInt.interactive.Store(true)
	assertExecPrivBindingDiffers(t, ctx, strictEng,
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq},
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq, PromptMode: engine.PrivilegePromptForce},
		"PromptMode(auto->force)")
	toggleInt.interactive.Store(false)
	assertExecPrivBindingDiffers(t, ctx, strictEng,
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq},
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq, PromptMode: engine.PrivilegePromptDeny},
		"PromptMode(auto->deny)")

	suDefault, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu})
	suPatA, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu, PromptPattern: algebraic.Some(`(?i)passA:`)})
	suPatB, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu, PromptPattern: algebraic.Some(`(?i)passB:`)})
	assertExecPrivBindingDiffers(t, ctx, strictEng,
		engine.PrivilegeExecRequest{RemoteCall: rc, Policy: algebraic.Some(suDefault), Command: algebraic.Some(cmdPlan)},
		engine.PrivilegeExecRequest{RemoteCall: rc, Policy: algebraic.Some(suPatA), Command: algebraic.Some(cmdPlan)},
		"PromptPattern(default->patA)")
	assertExecPrivBindingDiffers(t, ctx, strictEng,
		engine.PrivilegeExecRequest{RemoteCall: rc, Policy: algebraic.Some(suPatA), Command: algebraic.Some(cmdPlan)},
		engine.PrivilegeExecRequest{RemoteCall: rc, Policy: algebraic.Some(suPatB), Command: algebraic.Some(cmdPlan)},
		"PromptPattern(patA->patB)")

	sudoTimeout, _ := engine.NewPrivilegeRequest(engine.PrivilegeRequestSpec{
		Method: engine.PrivilegeMethodSudo, Command: cmdPlan, Timeout: algebraic.Some(algebraic.FromStdDuration(30 * time.Second)),
	})
	assertExecPrivBindingDiffers(t, ctx, strictEng,
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq, PasswordRef: algebraic.Some(refA)},
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoTimeout, PasswordRef: algebraic.Some(refA)},
		"PrivilegeTimeout(default->30s)")

	tamperAP := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	tamperAP.SetPolicy(ports.ApprovalDecisionApproved, "tampered", nil, true)
	rcTamper := rc
	rcTamper.Approver = tamperAP
	outTamper, errTamper := strictEng.Session().ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: rcTamper, Privilege: sudoReq, PasswordRef: algebraic.Some(refA),
	})
	if !errors.Is(errTamper, gate.ErrApprovalMismatch) || outTamper.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("回执摘要篡改期望 gate.ErrApprovalMismatch + NotStarted，实际 out=%#v err=%v", outTamper, errTamper)
	}
	if srv.privCount.Load() != 0 {
		t.Fatalf("全部拒绝与篡改请求严禁进入远端提权执行，实际 privCount=%d", srv.privCount.Load())
	}

	okAP := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	okAP.SetDecision(ports.ApprovalDecisionApproved)
	rcOK := rc
	rcOK.Approver = okAP
	var stdout bytes.Buffer
	out, err := strictEng.Session().ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: rcOK, Privilege: sudoReq, PasswordRef: algebraic.Some(refA), Stdout: &stdout,
	})
	if err != nil {
		t.Fatalf("合法显式审批 ExecPrivileged 失败: %v", err)
	}
	comp, ok := out.(*execution.OutcomeCompleted)
	if !ok || !comp.Succeeded() || stdout.String() != "uid=0(root)\n" || srv.privCount.Load() != 1 {
		t.Fatalf("合法显式审批 ExecPrivileged 输出失配: out=%#v stdout=%q privCount=%d", out, stdout.String(), srv.privCount.Load())
	}
}

func assertExecPrivBindingDiffers(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	reqA, reqB engine.PrivilegeExecRequest,
	label string,
) {
	t.Helper()
	probe := func(req engine.PrivilegeExecRequest) security.Digest {
		ap := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
		ap.SetDecision(ports.ApprovalDecisionDenied)
		req.Approver = ap
		out, rErr := eng.Session().ExecPrivileged(ctx, req)
		if !errors.Is(rErr, engine.ErrApprovalRejected) || out.Kind() != execution.OutcomeKindNotStarted {
			t.Fatalf("ExecPrivileged(%s) 绑定探测期望 ErrApprovalRejected + NotStarted，实际 out=%#v err=%v", label, out, rErr)
		}
		dig, dErr := ap.LastRequest().Envelope().Binding().Digest()
		if dErr != nil {
			t.Fatalf("Binding.Digest(%s): %v", label, dErr)
		}
		return dig
	}
	digA := probe(reqA)
	digB := probe(reqB)
	if digA.Equal(digB) {
		t.Fatalf("ExecPrivileged 参数变化 %s 必须产生不同 OperationBinding 摘要: %s", label, digA)
	}
}

type m1r2EngineOpts struct {
	profile           engine.PolicyProfile
	approvalThreshold security.RiskLevel
	allowGatewayPorts bool
	vault             *sim.SimVault
	interaction       ports.InteractionPort
	srv               *realSSHNetStub
}

func mustNewM1R2RealEngine(t *testing.T, rig *loopbackEngineRig, opt m1r2EngineOpts) *engine.Engine {
	t.Helper()
	gCfg := engine.DefaultGuardrailConfig()
	if opt.approvalThreshold.IsValid() {
		gCfg.ApprovalThreshold = opt.approvalThreshold
	}
	v := opt.vault
	if v == nil {
		v = sim.NewSimVault(rig.rng.Fork())
	}
	var emptyGraph inventory.Graph
	invStore, err := sim.NewSimInventoryStore(emptyGraph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    opt.profile,
			Guardrail:  gCfg,
			AuditSink:  rig.auditSink,
			Reconciler: rig.cluster,
		},
		Runtime: engine.RuntimeConfig{
			Clock:          rig.clk,
			Entropy:        rig.rng.Fork(),
			ScopedFS:       rig.rootFS,
			OperatorReadFS: rig.readFS,
			Env:            rig.env,
			Interaction:    opt.interaction,
		},
		Vault: engine.VaultConfig{
			Vault:       v,
			Control:     v,
			KnownStores: []string{"vault"},
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			ForwardAllowGatewayPorts: opt.allowGatewayPorts,
			DialContext:              opt.srv.dialFunc(),
		},
	})
	if err != nil {
		t.Fatalf("engine.New(m1r2): %v", err)
	}
	return eng
}

func mustM1R2AcceptNewCLI(t *testing.T, keyPath string) option.OptionLayer {
	t.Helper()
	return option.UnsetOptionLayer().
		WithIdentityFiles(mustIdentityPathList(t, keyPath)).
		WithIdentitiesOnly(true).
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingAcceptNew)
}

func mustSeedM1R2VaultSecret(t *testing.T, ctx context.Context, vault *sim.SimVault, rawRef, plain string) secret.Ref {
	t.Helper()
	ref, err := secret.ParseRef(rawRef)
	if err != nil {
		t.Fatalf("ParseRef(%q): %v", rawRef, err)
	}
	if err := secret.WithBytes([]byte(plain), func(box *secret.SecretBox) error {
		return vault.PutAndVerify(ctx, ref, box)
	}); err != nil {
		t.Fatalf("PutAndVerify(%q): %v", rawRef, err)
	}
	return ref
}

func assertLoopbackPortRoundTrip(t *testing.T, ctx context.Context, boundAddr, send, want string) {
	t.Helper()
	_, port, err := net.SplitHostPort(boundAddr)
	if err != nil || port == "" || port == "0" {
		t.Fatalf("BoundAddr 端口非法: %q err=%v", boundAddr, err)
	}
	roundTripLoopbackForward(t, ctx, net.JoinHostPort("127.0.0.1", port), send, want)
}

type toggleInteractionPort struct {
	inner       *sim.SimInteractionPort
	interactive atomic.Bool
}

func (p *toggleInteractionPort) CanInteract() bool { return p.interactive.Load() }
func (p *toggleInteractionPort) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	return p.inner.Confirm(ctx, req)
}
func (p *toggleInteractionPort) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	return p.inner.PromptText(ctx, req)
}

//xops:syncclosure
//xops:borrowed
func (p *toggleInteractionPort) PromptSecret(ctx context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	return p.inner.PromptSecret(ctx, req, func(box *secret.SecretBox) error { return fn(box) })
}
