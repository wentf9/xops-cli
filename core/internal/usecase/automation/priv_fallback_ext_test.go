package automation_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation"
	"github.com/wentf9/xops-cli/core/ports"
)

func makeTargetNodeWithAuth(t *testing.T, nodeName, host string, auth inventory.AuthMethod, priv algebraic.Option[inventory.PrivilegePolicy]) automation.TargetNode {
	t.Helper()
	nid, err := inventory.ParseNodeID(nodeName)
	mustOK(t, err, "ParseNodeID")
	ch, err := netaddr.ParseCanonicalHost(host)
	mustOK(t, err, "ParseCanonicalHost")
	ep, err := netaddr.NewEndpoint(ch, 22)
	mustOK(t, err, "NewEndpoint")
	user, err := option.ParseUsername("ops")
	mustOK(t, err, "ParseUsername")
	unset := option.UnsetOptionLayer()
	eff, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	mustOK(t, err, "ResolveEffectivePolicy")
	hop, err := plan.NewHopSpecFromAuth(0, nid.String(), user, auth, eff)
	mustOK(t, err, "NewHopSpecFromAuth")
	cp, err := plan.SealConnectionPlan(hop)
	mustOK(t, err, "SealConnectionPlan")
	tn, err := automation.NewTargetNode(automation.TargetNodeSpec{NodeID: nid, Plan: cp, Privilege: priv})
	mustOK(t, err, "NewTargetNode")
	return tn
}

type serialCheckingPrompt struct {
	secretBytes []byte
	secretQueue [][]byte
	cancelAt    int // >0 时在第 cancelAt 次调用返回 ports.ErrInteractionCanceled
	calls       atomic.Int64
	inPrompt    atomic.Int32
	boxLive     atomic.Int32
	overlap     atomic.Bool
	mu          sync.Mutex
	prompts     []string
}

func (*serialCheckingPrompt) CanInteract() bool { return true }
func (*serialCheckingPrompt) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictAllow, nil
}
func (*serialCheckingPrompt) PromptApproval(_ context.Context, env security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	dig, err := env.Digest()
	if err != nil {
		return zero, err
	}
	return ports.NewApprovalDecisionResponse(security.VerdictAllow, dig, "ok")
}
func (*serialCheckingPrompt) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", nil
}

//xops:syncclosure
//xops:borrowed
func (p *serialCheckingPrompt) PromptSecret(_ context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	// PromptGuard 仅串行化 TTY 询问阶段，进入 fn(box) 后立即释放以允许多节点并发执行远端命令；
	// 故 inPrompt 严检 TTY 读口令窗口零重叠，boxLive 独立追踪内存中是否存在活跃 SecretBox。
	if p.inPrompt.Add(1) > 1 {
		p.overlap.Store(true)
	}
	reading := true
	defer func() {
		if reading {
			p.inPrompt.Add(-1)
		}
	}()
	callNum := int(p.calls.Add(1))
	idx := callNum - 1
	p.mu.Lock()
	p.prompts = append(p.prompts, req.Prompt())
	secretVal := p.secretBytes
	if idx < len(p.secretQueue) {
		secretVal = p.secretQueue[idx]
	}
	p.mu.Unlock()
	if p.cancelAt > 0 && callNum == p.cancelAt {
		return ports.ErrInteractionCanceled
	}
	reading = false
	p.inPrompt.Add(-1)
	p.boxLive.Add(1)
	defer p.boxLive.Add(-1)
	return secret.WithBytes(bytes.Clone(secretVal), func(box *secret.SecretBox) error {
		return fn(box)
	})
}

// TestAutomation_BatchExec_LoginFallbackAndDeferredPrompt 验证批量执行：
//  1. 混合 sudo+登录密码节点、doas+登录密码节点与无密码需密节点，前两节点并发复用各自登录密码（0 弹窗），
//     第三节点延迟至主协程单次提示顺序完成，且 --fail-fast 不误取消并发节点，逐节点事件流严格单次闭合。
func TestAutomation_BatchExec_LoginFallbackAndDeferredPrompt(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pass := []byte("shared-priv-pw")
	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword(pass)
	vault := sim.NewSimVault(sim.NewSeededRand(9901))
	loginRefA, _ := secret.ParseRef("vault/login-a")
	loginRefB, _ := secret.ParseRef("vault/login-b")
	for _, ref := range []secret.Ref{loginRefA, loginRefB} {
		mustOK(t, secret.WithBytes(bytes.Clone(pass), func(box *secret.SecretBox) error {
			return vault.PutAndVerify(ctx, ref, box)
		}), "PutAndVerify")
	}
	ui := &serialCheckingPrompt{secretBytes: bytes.Clone(pass)}
	rig := newAutoRig(t, autoRigOpts{
		profile:     gate.PolicyProfileDirectOperator,
		escalator:   simEsc,
		vault:       vault,
		interaction: ui,
	})
	defer rig.close()

	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	doasPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyDoas})
	pwA, _ := inventory.NewAuthPassword(loginRefA)
	pwB, _ := inventory.NewAuthPassword(loginRefB)
	agentC, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	tA := makeTargetNodeWithAuth(t, "node-a", "10.21.0.1", pwA, algebraic.Some(sudoPol))
	tB := makeTargetNodeWithAuth(t, "node-b", "10.21.0.2", pwB, algebraic.Some(doasPol))
	tC := makeTargetNodeWithAuth(t, "node-c", "10.21.0.3", agentC, algebraic.Some(sudoPol))

	stA := makeOpStream(t, "priv-fb-a")
	stB := makeOpStream(t, "priv-fb-b")
	stC := makeOpStream(t, "priv-fb-c")
	rep, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets:     []automation.TargetNode{tA, tB, tC},
		Command:     makeCmdPlan(t, "id"),
		Concurrency: 3,
		FailFast:    true,
		NodeStreams: map[inventory.NodeID]*events.OperationStream{
			tA.NodeID(): stA, tB.NodeID(): stB, tC.NodeID(): stC,
		},
	})
	mustOK(t, err, "BatchExec(mixed fallback)")
	if rep.SucceededCount() != 3 || rep.FailedCount() != 0 || ui.calls.Load() != 1 || ui.overlap.Load() {
		t.Fatalf("批量执行混合节点异常: succ=%d fail=%d prompts=%d overlap=%v",
			rep.SucceededCount(), rep.FailedCount(), ui.calls.Load(), ui.overlap.Load())
	}
	for label, st := range map[string]*events.OperationStream{"node-a": stA, "node-b": stB, "node-c": stC} {
		var started, completed int
		for _, ev := range drainStream(ctx, st) {
			if _, ok := ev.(*events.OperationStartedEvent); ok {
				started++
			}
			if _, ok := ev.(*events.OperationCompletedEvent); ok {
				completed++
			}
		}
		if started != 1 || completed != 1 {
			t.Fatalf("%s 流事件数异常: started=%d completed=%d", label, started, completed)
		}
	}
}

// TestAutomation_Playbook_SudoDoasLoginFallbackAndSuPromptGuard 验证 Playbook：
//  1. sudo 与 doas 节点自动复用登录密码（0 弹窗）；
//  2. su 节点绝不复用登录密码，多节点并发时经 PromptGuard 严格串行询问（0 TTY 并发争抢）。
func TestAutomation_Playbook_SudoDoasLoginFallbackAndSuPromptGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pass := []byte("pb-priv-secret")
	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword(pass)
	vault := sim.NewSimVault(sim.NewSeededRand(9902))
	loginRef, _ := secret.ParseRef("vault/pb-login")
	mustOK(t, secret.WithBytes(bytes.Clone(pass), func(box *secret.SecretBox) error {
		return vault.PutAndVerify(ctx, loginRef, box)
	}), "PutAndVerify")
	ui := &serialCheckingPrompt{secretBytes: bytes.Clone(pass)}
	rig := newAutoRig(t, autoRigOpts{
		profile:     gate.PolicyProfileDirectOperator,
		escalator:   simEsc,
		vault:       vault,
		interaction: ui,
	})
	defer rig.close()

	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	doasPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyDoas})
	suPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu})
	pwAuth, _ := inventory.NewAuthPassword(loginRef)

	sh, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id"})
	pb := makePlaybookWithSettings(t, "pb-priv-fb", algebraic.None[playbook.PlaybookSettings](), mustStep(t, "s1", sh))

	// 1. sudo 与 doas 自动复用登录密码（0 弹窗）。
	resAuto, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pb,
		Targets: []automation.TargetNode{
			makeTargetNodeWithAuth(t, "pb-sudo", "10.22.0.1", pwAuth, algebraic.Some(sudoPol)),
			makeTargetNodeWithAuth(t, "pb-doas", "10.22.0.2", pwAuth, algebraic.Some(doasPol)),
		},
		Concurrency: 2,
	})
	mustOK(t, err, "RunPlaybook(sudo+doas login fallback)")
	if resAuto.Report().StepCounts().Failed != 0 || resAuto.Report().HasUnknownOutcome() || ui.calls.Load() != 0 {
		t.Fatalf("Playbook sudo/doas 应 0 弹窗复用登录密码: status=%v failed=%d prompts=%d",
			resAuto.Report().Status(), resAuto.Report().StepCounts().Failed, ui.calls.Load())
	}

	// 2. 两台 su 节点并发执行：严禁复用登录密码，经 PromptGuard 串行询问（overlap == false）。
	resSu, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pb,
		Targets: []automation.TargetNode{
			makeTargetNodeWithAuth(t, "pb-su-1", "10.22.0.3", pwAuth, algebraic.Some(suPol)),
			makeTargetNodeWithAuth(t, "pb-su-2", "10.22.0.4", pwAuth, algebraic.Some(suPol)),
		},
		Concurrency: 2,
	})
	mustOK(t, err, "RunPlaybook(su serial prompt)")
	if resSu.Report().StepCounts().Failed != 0 || resSu.Report().HasUnknownOutcome() || ui.calls.Load() != 2 || ui.overlap.Load() {
		t.Fatalf("Playbook su 应严格隔离登录密码并串行询问: status=%v failed=%d prompts=%d overlap=%v",
			resSu.Report().Status(), resSu.Report().StepCounts().Failed, ui.calls.Load(), ui.overlap.Load())
	}
}

type splitMethodEscalator struct {
	userEsc *sim.SimPrivilegeEscalator
	suEsc   *sim.SimPrivilegeEscalator
}

func (e *splitMethodEscalator) RunPrivileged(
	ctx context.Context,
	opener ports.SessionOpener,
	req ports.PrivilegeRequest,
	pass *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	if req.Method() == ports.PrivilegeMethodSu {
		return e.suEsc.RunPrivileged(ctx, opener, req, pass, streams)
	}
	return e.userEsc.RunPrivileged(ctx, opener, req, pass, streams)
}

type panicOnRetryEscalator struct {
	inner *sim.SimPrivilegeEscalator
}

func (e *panicOnRetryEscalator) RunPrivileged(
	ctx context.Context,
	opener ports.SessionOpener,
	req ports.PrivilegeRequest,
	pass *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	if pass != nil {
		panic("simulated deferred retry panic")
	}
	return e.inner.RunPrivileged(ctx, opener, req, pass, streams)
}

func assertStreamSingleStartedAndCompleted(t *testing.T, ctx context.Context, label string, st *events.OperationStream, wantCode string, wantOK bool) {
	t.Helper()
	if !st.IsClosed() {
		t.Fatalf("%s 流未闭合", label)
	}
	var started, completed int
	var gotCode string
	var gotOK bool
	for _, ev := range drainStream(ctx, st) {
		if _, ok := ev.(*events.OperationStartedEvent); ok {
			started++
		}
		if v, ok := ev.(*events.OperationCompletedEvent); ok {
			completed++
			gotCode, gotOK = v.Code(), v.Succeeded()
		}
	}
	if started != 1 || completed != 1 || gotOK != wantOK || gotCode != wantCode {
		t.Fatalf("%s 流事件不符: started=%d completed=%d ok=%v(want %v) code=%q(want %q)",
			label, started, completed, gotOK, wantOK, gotCode, wantCode)
	}
}

// TestAutomation_Playbook_ForcePromptOverridesNodePrivilegePasswordRef 验证四槽优先序：
// 当节点配置了 privilege_password_ref 且调用方显式指定 PrivilegePromptForce 时，
// RunPlaybook 必须弹出交互提示而非静默回落节点 ref（即使未注入 Vault 亦不误拦截）。
func TestAutomation_Playbook_ForcePromptOverridesNodePrivilegePasswordRef(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword([]byte("interactive-force-pw"))
	vault := sim.NewSimVault(sim.NewSeededRand(9903))
	nodeRef, _ := secret.ParseRef("vault/node-stale-pw")
	mustOK(t, secret.WithBytes([]byte("stale-vault-pw"), func(box *secret.SecretBox) error {
		return vault.PutAndVerify(ctx, nodeRef, box)
	}), "PutAndVerify")

	ui := &serialCheckingPrompt{secretBytes: []byte("interactive-force-pw")}
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	base := makeTargetNodeWithAuth(t, "pb-force-node", "10.23.0.1", agentAuth, algebraic.Some(sudoPol))
	target, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID: base.NodeID(), Plan: base.Plan(),
		Privilege: base.Privilege(), PrivilegePasswordRef: algebraic.Some(nodeRef),
	})
	mustOK(t, err, "NewTargetNode(with nodeRef)")
	sh, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id"})
	pb := makePlaybookWithSettings(t, "pb-force-override", algebraic.None[playbook.PlaybookSettings](), mustStep(t, "s1", sh))

	// 1. 存在 Vault 且节点带有旧密码 ref：PrivilegePromptForce 必须优先交互提示并成功。
	rig := newAutoRig(t, autoRigOpts{profile: gate.PolicyProfileDirectOperator, escalator: simEsc, vault: vault, interaction: ui})
	defer rig.close()
	res, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{target}, PrivilegePromptMode: ports.PrivilegePromptForce,
	})
	mustOK(t, err, "RunPlaybook(force overrides nodeRef)")
	if res.Report().StepCounts().Failed != 0 || ui.calls.Load() != 1 {
		t.Fatalf("Force 应忽略节点 ref 并交互提示 1 次: status=%v failed=%d prompts=%d",
			res.Report().Status(), res.Report().StepCounts().Failed, ui.calls.Load())
	}

	// 2. 即使 Vault 缺席，Force 无 reqRef 时预检不应误报缺 SecretVault，仍应直接弹窗成功。
	rigNoVault := newAutoRig(t, autoRigOpts{profile: gate.PolicyProfileDirectOperator, escalator: simEsc, interaction: ui})
	defer rigNoVault.close()
	resNoVault, err := rigNoVault.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{target}, PrivilegePromptMode: ports.PrivilegePromptForce,
	})
	mustOK(t, err, "RunPlaybook(force without vault)")
	if resNoVault.Report().StepCounts().Failed != 0 || ui.calls.Load() != 2 {
		t.Fatalf("无 Vault 下 Force 应成功弹窗: status=%v prompts=%d", resNoVault.Report().Status(), ui.calls.Load())
	}
}

// TestAutomation_BatchExec_MixedSudoSuDeferredPromptsDistinctPasswords 验证异构批量延迟重试：
// 混合 sudo/doas 与 su 免密失败节点必须按 PromptGroup 分组提示 2 次（用户口令域先于目标口令域），
// 各自使用独立口令顺序执行成功，绝不将 sudo 用户口令误传给 su。
func TestAutomation_BatchExec_MixedSudoSuDeferredPromptsDistinctPasswords(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	userEsc := sim.NewSimPrivilegeEscalator()
	userEsc.SetRequiredPassword([]byte("sudo-user-pw"))
	suEsc := sim.NewSimPrivilegeEscalator()
	suEsc.SetRequiredPassword([]byte("su-target-pw"))
	esc := &splitMethodEscalator{userEsc: userEsc, suEsc: suEsc}

	ui := &serialCheckingPrompt{
		secretQueue: [][]byte{[]byte("sudo-user-pw"), []byte("su-target-pw")},
	}
	rig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: esc, interaction: ui,
	})
	defer rig.close()

	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	doasPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyDoas})
	suPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu})
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	t1 := makeTargetNodeWithAuth(t, "mix-1", "10.24.0.1", agentAuth, algebraic.Some(suPol))
	t2 := makeTargetNodeWithAuth(t, "mix-2", "10.24.0.2", agentAuth, algebraic.Some(sudoPol))
	t3 := makeTargetNodeWithAuth(t, "mix-3", "10.24.0.3", agentAuth, algebraic.Some(suPol))
	t4 := makeTargetNodeWithAuth(t, "mix-4", "10.24.0.4", agentAuth, algebraic.Some(doasPol))

	streams := map[inventory.NodeID]*events.OperationStream{
		t1.NodeID(): makeOpStream(t, "mix-1"), t2.NodeID(): makeOpStream(t, "mix-2"),
		t3.NodeID(): makeOpStream(t, "mix-3"), t4.NodeID(): makeOpStream(t, "mix-4"),
	}
	rep, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{t1, t2, t3, t4}, Command: makeCmdPlan(t, "id"),
		Concurrency: 4, NodeStreams: streams,
	})
	mustOK(t, err, "BatchExec(mixed sudo/doas/su deferred)")
	if rep.SucceededCount() != 4 || rep.FailedCount() != 0 || ui.calls.Load() != 2 || ui.overlap.Load() {
		t.Fatalf("异构批量延迟分组重试异常: succ=%d fail=%d prompts=%d overlap=%v",
			rep.SucceededCount(), rep.FailedCount(), ui.calls.Load(), ui.overlap.Load())
	}
	if len(ui.prompts) != 2 || !strings.Contains(ui.prompts[0], "sudo") || !strings.Contains(ui.prompts[1], "su") {
		t.Fatalf("分组提示顺序应先 user(sudo) 后 target(su)，实际 prompts=%q", ui.prompts)
	}
	for id, st := range streams {
		assertStreamSingleStartedAndCompleted(t, ctx, id.String(), st, "", true)
	}
}

// TestAutomation_BatchExec_DeferredRetryPanicAndPromptDeny 验证：
//  1. 延迟重试阶段发生 panic 时，batchNodeStreamGuard 兜底对全部未完成节点流发射 operation_panicked 并闭合流；
//  2. PrivilegePromptDeny 严格阻断延迟交互提示（0 弹窗）且流确定性闭合，同时校验 Playbook 非法提权与
//     PromptMode 文本/组合拒载（越界整数枚举已由 portval //xops:opaque 在包外编译期封死并于 portval 包内覆盖）。
func TestAutomation_BatchExec_DeferredRetryPanicAndPromptDeny(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pass := []byte("panic-test-pw")
	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword(pass)
	ui := &serialCheckingPrompt{secretBytes: bytes.Clone(pass)}
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	// 1. 延迟重试阶段 panic 兜底终态事件与流闭合。
	panicRig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: &panicOnRetryEscalator{inner: simEsc}, interaction: ui,
	})
	defer panicRig.close()
	p1 := makeTargetNodeWithAuth(t, "panic-1", "10.25.0.1", agentAuth, algebraic.Some(sudoPol))
	p2 := makeTargetNodeWithAuth(t, "panic-2", "10.25.0.2", agentAuth, algebraic.Some(sudoPol))
	batchSt := makeOpStream(t, "panic-batch")
	st1, st2 := makeOpStream(t, "panic-1"), makeOpStream(t, "panic-2")
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_, _ = panicRig.svc.BatchExec(ctx, automation.BatchExecRequest{
			Targets: []automation.TargetNode{p1, p2}, Command: makeCmdPlan(t, "id"), Concurrency: 2,
			OperationStream: batchSt, NodeStreams: map[inventory.NodeID]*events.OperationStream{p1.NodeID(): st1, p2.NodeID(): st2},
		})
	}()
	if recovered == nil {
		t.Fatalf("延迟重试 panic 必须向上传播")
	}
	assertStreamSingleStartedAndCompleted(t, ctx, "panic-batch", batchSt, "operation_panicked", false)
	assertStreamSingleStartedAndCompleted(t, ctx, "panic-1", st1, "operation_panicked", false)
	assertStreamSingleStartedAndCompleted(t, ctx, "panic-2", st2, "operation_panicked", false)

	// 2. PrivilegePromptDeny 阻断延迟弹窗（0 弹窗，返回认证失败且流正常闭合）。
	denyUI := &serialCheckingPrompt{secretBytes: bytes.Clone(pass)}
	denyRig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: simEsc, interaction: denyUI,
	})
	defer denyRig.close()
	dNode := makeTargetNodeWithAuth(t, "deny-1", "10.25.0.3", agentAuth, algebraic.Some(sudoPol))
	dSt := makeOpStream(t, "deny-1")
	repDeny, errDeny := denyRig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{dNode}, Command: makeCmdPlan(t, "id"),
		PrivilegePromptMode: ports.PrivilegePromptDeny, NodeStreams: map[inventory.NodeID]*events.OperationStream{dNode.NodeID(): dSt},
	})
	if errDeny == nil || repDeny.FailedCount() != 1 || denyUI.calls.Load() != 0 {
		t.Fatalf("PrivilegePromptDeny 必须阻断延迟弹窗: err=%v fail=%d prompts=%d", errDeny, repDeny.FailedCount(), denyUI.calls.Load())
	}
	assertStreamSingleStartedAndCompleted(t, ctx, "deny-1", dSt, "node_failed", false)

	// 3. Playbook 校验非法文本枚举、零值 Privilege、Force+PasswordRef / Force+NonInteractive 冲突，
	//    并允许 PrivilegePromptDeny 与 NonInteractive 组合（越界整数枚举由 //xops:opaque 编译期封死）。
	if _, err := ports.ParsePrivilegePromptMode("invalid"); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("ParsePrivilegePromptMode(invalid) 期望 ErrInvalidArgument，实际=%v", err)
	}
	sh, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id"})
	pb := makePlaybookWithSettings(t, "pb-pm-check", algebraic.None[playbook.PlaybookSettings](), mustStep(t, "s1", sh))
	var zeroPriv inventory.PrivilegePolicy
	reqRef, _ := secret.ParseRef("vault/pb-conflict-ref")
	sudoNoPass, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	for _, badReq := range []automation.PlaybookRequest{
		{Playbook: pb, Targets: []automation.TargetNode{dNode}, Privilege: algebraic.Some(zeroPriv)},
		{Playbook: pb, Targets: []automation.TargetNode{dNode}, Privilege: algebraic.Some(sudoPol), PrivilegePasswordRef: algebraic.Some(reqRef), PrivilegePromptMode: ports.PrivilegePromptForce},
		{Playbook: pb, Targets: []automation.TargetNode{dNode}, Privilege: algebraic.Some(sudoNoPass), PrivilegePromptMode: ports.PrivilegePromptForce},
	} {
		if _, err := denyRig.svc.RunPlaybook(ctx, badReq); !errors.Is(err, automation.ErrInvalidRequest) {
			t.Fatalf("Playbook 非法提权组合期望 ErrInvalidRequest，实际=%v", err)
		}
	}
	noPassEsc := sim.NewSimPrivilegeEscalator()
	noPassRig := newAutoRig(t, autoRigOpts{profile: gate.PolicyProfileDirectOperator, escalator: noPassEsc})
	defer noPassRig.close()
	resDenyOK, err := noPassRig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{dNode},
		Privilege: algebraic.Some(sudoNoPass), PrivilegePromptMode: ports.PrivilegePromptDeny,
	})
	mustOK(t, err, "RunPlaybook(Deny + NonInteractive)")
	if resDenyOK.Report().StepCounts().Failed != 0 {
		t.Fatalf("PrivilegePromptDeny + NonInteractive 应合法执行成功，实际 status=%v", resDenyOK.Report().Status())
	}
}
