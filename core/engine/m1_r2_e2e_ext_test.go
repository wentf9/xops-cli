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

// TestEngine_M1R2_ForwardAllowGatewayPortsRealForwarderE2E 端到端验证真实 forward.NewForwarder 下
// Engine.Config.ForwardAllowGatewayPorts 开关与 ForwardBindOptions 三字段对称覆写语义：
//  1. ForwardAllowGatewayPorts=true 且 BindOptions=None（DefaultForwardBindOptions）放行 0.0.0.0 非回环转发；
//  2. 同一 Engine 显式传入 GatewayPortsNo 覆写时拦截 0.0.0.0 并返回 ports.ErrPermissionDenied；
//  3. 对照 ForwardAllowGatewayPorts=false 且 BindOptions=None 时 fail-closed 返回 ports.ErrPermissionDenied。
func TestEngine_M1R2_ForwardAllowGatewayPortsRealForwarderE2E(t *testing.T) {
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

	// 1. ForwardAllowGatewayPorts=true + BindOptions=None：真实 Forwarder 回退至 GatewayPortsYes 放行并完成回环转发。
	allowEng := mustNewM1R2RealEngine(t, rig, m1r2EngineOpts{
		profile:           engine.PolicyProfileDirectOperator,
		allowGatewayPorts: true,
		srv:               srv,
	})
	defer closeEngineChecked(t, allowEng)

	info, err := allowEng.StartForward(ctx, engine.StartForwardRequest{RemoteCall: rc, Spec: nonLoopSpec})
	if err != nil {
		t.Fatalf("ForwardAllowGatewayPorts=true + BindOptions=None 启动 0.0.0.0:0 失败: %v", err)
	}
	assertLoopbackPortRoundTrip(t, ctx, info.BoundAddr(), "ping-allow-gw\n", "fwd[10.99.0.1:8080]:ping-allow-gw\n")
	if err := allowEng.StopForward(ctx, info.Handle()); err != nil {
		t.Fatalf("StopForward(allow-gw): %v", err)
	}
	<-info.Done()

	// 2. 同一 ForwardAllowGatewayPorts=true Engine 下，显式 GatewayPortsNo 覆写必须 fail-closed 拦截。
	explicitNo, err := engine.NewForwardBindOptions(engine.ForwardBindOptionsSpec{GatewayPorts: option.GatewayPortsNo})
	if err != nil {
		t.Fatalf("NewForwardBindOptions(no): %v", err)
	}
	if _, err := allowEng.StartForward(ctx, engine.StartForwardRequest{
		RemoteCall: rc, Spec: nonLoopSpec, BindOptions: algebraic.Some(explicitNo),
	}); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("显式 GatewayPortsNo 覆写期望 ports.ErrPermissionDenied，实际=%v", err)
	}

	// 3. 对照 ForwardAllowGatewayPorts=false + BindOptions=None：默认 fail-closed 返回 ports.ErrPermissionDenied。
	denyEng := mustNewM1R2RealEngine(t, rig, m1r2EngineOpts{
		profile:           engine.PolicyProfileDirectOperator,
		allowGatewayPorts: false,
		srv:               srv,
	})
	defer closeEngineChecked(t, denyEng)

	if _, err := denyEng.StartForward(ctx, engine.StartForwardRequest{
		RemoteCall: rc, Spec: nonLoopSpec,
	}); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("ForwardAllowGatewayPorts=false + BindOptions=None 期望 ports.ErrPermissionDenied，实际=%v", err)
	}
}

// TestEngine_M1R2_OpenGUISessionNonLoopbackRealForwarderE2E 端到端验证在 ForwardAllowGatewayPorts=false
// 与真实 forward.NewForwarder 装配下，OpenGUISession(AllowNonLoopbackBind=true, LocalBindHost="0.0.0.0")
// 经 StrictAgent 两步审批（Round-1 挑战 -> Round-2 批准回执）后成功建立非回环 GUI 隧道并完成真实流量转发。
func TestEngine_M1R2_OpenGUISessionNonLoopbackRealForwarderE2E(t *testing.T) {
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
		fallback:          engine.NoElicitFallbackChallenge,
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

	// Round-1：非回环 GUI 隧道自动升至 RiskDangerous 触发两步审批挑战且零拨号。
	_, r1Err := strictEng.OpenGUISession(ctx, engine.OpenGUISessionRequest{RemoteCall: rc, Spec: guiSpec})
	sub := mustApproveEngineChallenge(t, r1Err)
	if srv.dialCount.Load() != 0 {
		t.Fatalf("Round-1 审批挑战期间严禁拨号，实际 dials=%d", srv.dialCount.Load())
	}

	// Round-2：提交匹配批准回执 -> 真实 forward.NewForwarder 收到 GatewayPortsClientSpecified 成功建立隧道。
	rcApproved := rc
	rcApproved.Approval = algebraic.Some(sub)
	guiInfo, err := strictEng.OpenGUISession(ctx, engine.OpenGUISessionRequest{RemoteCall: rcApproved, Spec: guiSpec})
	if err != nil {
		t.Fatalf("OpenGUISession Round-2 非回环建立失败: %v", err)
	}
	if !guiInfo.IsValid() || guiInfo.RemoteTarget() != "127.0.0.1:5901" {
		_ = strictEng.CloseGUISession(ctx, guiInfo.Handle())
		t.Fatalf("GUI 会话元信息失配: valid=%v remote=%q", guiInfo.IsValid(), guiInfo.RemoteTarget())
	}
	st, err := strictEng.InspectGUISession(ctx, guiInfo.Handle())
	if err != nil || !st.Active() || st.Kind() != engine.GUISessionVNC {
		_ = strictEng.CloseGUISession(ctx, guiInfo.Handle())
		t.Fatalf("InspectGUISession 失配: st=%+v err=%v", st, err)
	}
	assertLoopbackPortRoundTrip(t, ctx, guiInfo.BoundAddr(), "vnc-ping\n", "fwd[127.0.0.1:5901]:vnc-ping\n")
	if err := strictEng.CloseGUISession(ctx, guiInfo.Handle()); err != nil {
		t.Fatalf("CloseGUISession: %v", err)
	}
}

// TestEngine_M1R2_ExecPrivilegedApprovalTamperRejectedE2E 端到端验证 Engine.ExecPrivileged 在
// StrictAgent 两步审批下，Round-2 篡改 PasswordRef / PromptMode / PromptPattern / Timeout
// 均被确定性拒绝且零提权执行，仅未篡改的合法回执经真实 sshnet/priv 执行成功。
func TestEngine_M1R2_ExecPrivilegedApprovalTamperRejectedE2E(t *testing.T) {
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
		fallback:          engine.NoElicitFallbackChallenge,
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

	// 1. 篡改 PasswordRef：None -> refB 与 refA -> refB 均必须确定性拒绝。
	assertExecPrivTamperRejected(t, ctx, strictEng,
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq},
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq, PasswordRef: algebraic.Some(refB)},
		"PasswordRef(none->refB)")
	assertExecPrivTamperRejected(t, ctx, strictEng,
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq, PasswordRef: algebraic.Some(refA)},
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq, PasswordRef: algebraic.Some(refB)},
		"PasswordRef(refA->refB)")

	// 2. 篡改 PromptMode：Round-1 签发 privilege_prompt_mode=auto 挑战，Round-2 分别翻转至 Force 与 Deny，
	// 确认绕过前置交互校验后仍被 Gate 摘要绑定确定性拒绝（gate.ErrApprovalMismatch）。
	_, r1PromptErr := strictEng.ExecPrivileged(ctx, engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq})
	subPrompt := mustApproveEngineChallenge(t, r1PromptErr)
	toggleInt.interactive.Store(true)
	rcPromptR2 := rc
	rcPromptR2.Approval = algebraic.Some(subPrompt)
	outPrompt, r2PromptErr := strictEng.ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: rcPromptR2, Privilege: sudoReq, PromptMode: engine.PrivilegePromptForce,
	})
	toggleInt.interactive.Store(false)
	if !errors.Is(r2PromptErr, gate.ErrApprovalMismatch) || outPrompt.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("ExecPrivileged Round-2 篡改 PromptMode(auto->force) 期望 gate.ErrApprovalMismatch + NotStarted，实际 out=%#v err=%v", outPrompt, r2PromptErr)
	}
	assertExecPrivTamperRejected(t, ctx, strictEng,
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq},
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq, PromptMode: engine.PrivilegePromptDeny},
		"PromptMode(auto->deny)")

	// 3. 篡改 PromptPattern：默认 -> 自定义正则 与 正则 A -> 正则 B 均必须确定性拒绝。
	suDefault, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu})
	suPatA, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu, PromptPattern: algebraic.Some(`(?i)passA:`)})
	suPatB, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu, PromptPattern: algebraic.Some(`(?i)passB:`)})
	assertExecPrivTamperRejected(t, ctx, strictEng,
		engine.PrivilegeExecRequest{RemoteCall: rc, Policy: algebraic.Some(suDefault), Command: algebraic.Some(cmdPlan)},
		engine.PrivilegeExecRequest{RemoteCall: rc, Policy: algebraic.Some(suPatA), Command: algebraic.Some(cmdPlan)},
		"PromptPattern(default->patA)")
	assertExecPrivTamperRejected(t, ctx, strictEng,
		engine.PrivilegeExecRequest{RemoteCall: rc, Policy: algebraic.Some(suPatA), Command: algebraic.Some(cmdPlan)},
		engine.PrivilegeExecRequest{RemoteCall: rc, Policy: algebraic.Some(suPatB), Command: algebraic.Some(cmdPlan)},
		"PromptPattern(patA->patB)")

	// 4. 篡改 Timeout：默认 -> 30s 必须确定性拒绝。
	sudoTimeout, _ := engine.NewPrivilegeRequest(engine.PrivilegeRequestSpec{
		Method: engine.PrivilegeMethodSudo, Command: cmdPlan, Timeout: algebraic.Some(algebraic.FromStdDuration(30 * time.Second)),
	})
	assertExecPrivTamperRejected(t, ctx, strictEng,
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoReq, PasswordRef: algebraic.Some(refA)},
		engine.PrivilegeExecRequest{RemoteCall: rc, Privilege: sudoTimeout, PasswordRef: algebraic.Some(refA)},
		"PrivilegeTimeout(default->30s)")

	if srv.privCount.Load() != 0 {
		t.Fatalf("全部篡改请求严禁进入远端提权执行，实际 privCount=%d", srv.privCount.Load())
	}

	// 5. 对照组：未篡改的合法 Round-2 提交经真实 sshnet/priv 成功执行。
	_, chalErr := strictEng.ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: rc, Privilege: sudoReq, PasswordRef: algebraic.Some(refA),
	})
	subOK := mustApproveEngineChallenge(t, chalErr)
	rcOK := rc
	rcOK.Approval = algebraic.Some(subOK)
	var stdout bytes.Buffer
	out, err := strictEng.ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: rcOK, Privilege: sudoReq, PasswordRef: algebraic.Some(refA), Stdout: &stdout,
	})
	if err != nil {
		t.Fatalf("合法 Round-2 ExecPrivileged 失败: %v", err)
	}
	comp, ok := out.(*execution.OutcomeCompleted)
	if !ok || !comp.Succeeded() || stdout.String() != "uid=0(root)\n" || srv.privCount.Load() != 1 {
		t.Fatalf("合法 Round-2 ExecPrivileged 输出失配: out=%#v stdout=%q privCount=%d", out, stdout.String(), srv.privCount.Load())
	}
}

func assertExecPrivTamperRejected(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	r1Req, r2Req engine.PrivilegeExecRequest,
	label string,
) {
	t.Helper()
	_, r1Err := eng.ExecPrivileged(ctx, r1Req)
	sub := mustApproveEngineChallenge(t, r1Err)
	r2Req.Approval = algebraic.Some(sub)
	out, r2Err := eng.ExecPrivileged(ctx, r2Req)
	if !errors.Is(r2Err, gate.ErrApprovalMismatch) || out.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("ExecPrivileged Round-2 篡改 %s 期望 gate.ErrApprovalMismatch + NotStarted，实际 out=%#v err=%v", label, out, r2Err)
	}
}

type m1r2EngineOpts struct {
	profile           engine.PolicyProfile
	approvalThreshold security.RiskLevel
	fallback          engine.NoElicitFallback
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
	if opt.fallback.IsValid() {
		gCfg.NoElicitFallback = opt.fallback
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
		Profile:                  opt.profile,
		Guardrail:                gCfg,
		Clock:                    rig.clk,
		Entropy:                  rig.rng.Fork(),
		AuditSink:                rig.auditSink,
		Reconciler:               rig.cluster,
		ScopedFS:                 rig.rootFS,
		OperatorReadFS:           rig.readFS,
		Env:                      rig.env,
		Interaction:              opt.interaction,
		Vault:                    v,
		VaultControl:             v,
		InventoryStore:           invStore,
		KnownStores:              []string{"vault"},
		ForwardAllowGatewayPorts: opt.allowGatewayPorts,
		DialContext:              opt.srv.dialFunc(),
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

func mustApproveEngineChallenge(t *testing.T, err error) engine.ApprovalSubmission {
	t.Helper()
	ch, ok := engine.ExtractApprovalChallenge(err)
	if !errors.Is(err, engine.ErrApprovalRequired) || !ok || !ch.IsValid() {
		t.Fatalf("期望 ErrApprovalRequired + 有效 ApprovalChallenge，实际 ok=%v err=%v", ok, err)
	}
	sub, sErr := engine.NewApprovalSubmission(security.VerdictAllow, ch.EnvelopeDigest(), algebraic.Some(ch.Envelope()), "approved in e2e")
	if sErr != nil {
		t.Fatalf("NewApprovalSubmission: %v", sErr)
	}
	return sub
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

// toggleInteractionPort 支持测试动态切换 CanInteract() 状态，验证两步挑战签发后 Round-2 篡改 PromptMode 仍被 Gate 拦截。
type toggleInteractionPort struct {
	inner       *sim.SimInteractionPort
	interactive atomic.Bool
}

func (p *toggleInteractionPort) CanInteract() bool { return p.interactive.Load() }
func (p *toggleInteractionPort) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	return p.inner.Confirm(ctx, req)
}
func (p *toggleInteractionPort) PromptApproval(ctx context.Context, env security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	return p.inner.PromptApproval(ctx, env)
}
func (p *toggleInteractionPort) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	return p.inner.PromptText(ctx, req)
}

//xops:syncclosure
//xops:borrowed
func (p *toggleInteractionPort) PromptSecret(ctx context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	return p.inner.PromptSecret(ctx, req, func(box *secret.SecretBox) error { return fn(box) })
}
