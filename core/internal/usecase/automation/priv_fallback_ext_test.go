package automation_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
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
	secretBytes        []byte
	secretQueue        [][]byte
	cancelAtCall1Based int
	calls              atomic.Int64
	inPrompt           atomic.Int32
	boxLive            atomic.Int32
	overlap            atomic.Bool
	mu                 sync.Mutex
	prompts            []string
	subjects           []string
}

func (*serialCheckingPrompt) CanInteract() bool { return true }
func (*serialCheckingPrompt) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictAllow, nil
}
func (*serialCheckingPrompt) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", nil
}

//xops:syncclosure
//xops:borrowed
func (p *serialCheckingPrompt) PromptSecret(_ context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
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
	p.subjects = append(p.subjects, req.Subject())
	secretVal := p.secretBytes
	if idx < len(p.secretQueue) {
		secretVal = p.secretQueue[idx]
	}
	p.mu.Unlock()
	if p.cancelAtCall1Based > 0 && callNum == p.cancelAtCall1Based {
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

func assertPromptSubjectsAndPrompts(t *testing.T, ui *serialCheckingPrompt, wantSubjects, wantPrompts []string) {
	t.Helper()
	if !slices.Equal(ui.subjects, wantSubjects) || !slices.Equal(ui.prompts, wantPrompts) {
		t.Fatalf("提权弹窗目标或提示词不符:\n subjects=%q (want %q)\n prompts=%q (want %q)",
			ui.subjects, wantSubjects, ui.prompts, wantPrompts)
	}
}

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
		Targets:                  []automation.TargetNode{tA, tB, tC},
		Command:                  makeCmdPlan(t, "id"),
		UseNodePrivilegeFallback: true,
		Concurrency:              3,
		FailFast:                 true,
		NodeStreams: map[inventory.NodeID]*events.OperationStream{
			tA.NodeID(): stA, tB.NodeID(): stB, tC.NodeID(): stC,
		},
	})
	mustOK(t, err, "BatchExec(mixed fallback)")
	if rep.SucceededCount() != 3 || rep.FailedCount() != 0 || ui.calls.Load() != 1 || ui.overlap.Load() {
		t.Fatalf("批量执行混合节点异常: succ=%d fail=%d prompts=%d overlap=%v",
			rep.SucceededCount(), rep.FailedCount(), ui.calls.Load(), ui.overlap.Load())
	}
	assertPromptSubjectsAndPrompts(t, ui, []string{"ops@10.21.0.3:22"}, []string{"Enter sudo password for ops@10.21.0.3:22"})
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

	resAuto, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pb,
		Targets: []automation.TargetNode{
			makeTargetNodeWithAuth(t, "pb-sudo", "10.22.0.1", pwAuth, algebraic.Some(sudoPol)),
			makeTargetNodeWithAuth(t, "pb-doas", "10.22.0.2", pwAuth, algebraic.Some(doasPol)),
		},
		UseNodePrivilegeFallback: true,
		Concurrency:              2,
	})
	mustOK(t, err, "RunPlaybook(sudo+doas login fallback)")
	if resAuto.Report().StepCounts().Failed != 0 || resAuto.Report().HasUnknownOutcome() || ui.calls.Load() != 0 {
		t.Fatalf("Playbook sudo/doas 应 0 弹窗复用登录密码: status=%v failed=%d prompts=%d",
			resAuto.Report().Status(), resAuto.Report().StepCounts().Failed, ui.calls.Load())
	}

	resSu, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pb,
		Targets: []automation.TargetNode{
			makeTargetNodeWithAuth(t, "pb-su-1", "10.22.0.3", pwAuth, algebraic.Some(suPol)),
			makeTargetNodeWithAuth(t, "pb-su-2", "10.22.0.4", pwAuth, algebraic.Some(suPol)),
		},
		UseNodePrivilegeFallback: true,
		Concurrency:              2,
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

	rig := newAutoRig(t, autoRigOpts{profile: gate.PolicyProfileDirectOperator, escalator: simEsc, vault: vault, interaction: ui})
	defer rig.close()
	res, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{target}, UseNodePrivilegeFallback: true, PrivilegePromptMode: ports.PrivilegePromptForce,
	})
	mustOK(t, err, "RunPlaybook(force overrides nodeRef)")
	if res.Report().StepCounts().Failed != 0 || ui.calls.Load() != 1 {
		t.Fatalf("Force 应忽略节点 ref 并交互提示 1 次: status=%v failed=%d prompts=%d",
			res.Report().Status(), res.Report().StepCounts().Failed, ui.calls.Load())
	}

	rigNoVault := newAutoRig(t, autoRigOpts{profile: gate.PolicyProfileDirectOperator, escalator: simEsc, interaction: ui})
	defer rigNoVault.close()
	resNoVault, err := rigNoVault.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{target}, UseNodePrivilegeFallback: true, PrivilegePromptMode: ports.PrivilegePromptForce,
	})
	mustOK(t, err, "RunPlaybook(force without vault)")
	if resNoVault.Report().StepCounts().Failed != 0 || ui.calls.Load() != 2 {
		t.Fatalf("无 Vault 下 Force 应成功弹窗: status=%v prompts=%d", resNoVault.Report().Status(), ui.calls.Load())
	}
}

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
		UseNodePrivilegeFallback: true, Concurrency: 4, NodeStreams: streams,
	})
	mustOK(t, err, "BatchExec(mixed sudo/doas/su deferred)")
	if rep.SucceededCount() != 4 || rep.FailedCount() != 0 || ui.calls.Load() != 2 || ui.overlap.Load() {
		t.Fatalf("异构批量延迟分组重试异常: succ=%d fail=%d prompts=%d overlap=%v",
			rep.SucceededCount(), rep.FailedCount(), ui.calls.Load(), ui.overlap.Load())
	}
	assertPromptSubjectsAndPrompts(t, ui,
		[]string{"ops@10.24.0.2:22, ops@10.24.0.4:22", "ops@10.24.0.1:22, ops@10.24.0.3:22"},
		[]string{"Enter sudo/doas password for ops@10.24.0.2:22, ops@10.24.0.4:22", "Enter su password for ops@10.24.0.1:22, ops@10.24.0.3:22"},
	)
	for id, st := range streams {
		assertStreamSingleStartedAndCompleted(t, ctx, id.String(), st, "", true)
	}
}

func TestAutomation_BatchExec_DeferredRetryPanicAndPromptDeny(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pass := []byte("panic-test-pw")
	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword(pass)
	ui := &serialCheckingPrompt{secretBytes: bytes.Clone(pass)}
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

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
			Targets: []automation.TargetNode{p1, p2}, Command: makeCmdPlan(t, "id"), UseNodePrivilegeFallback: true, Concurrency: 2,
			OperationStream: batchSt, NodeStreams: map[inventory.NodeID]*events.OperationStream{p1.NodeID(): st1, p2.NodeID(): st2},
		})
	}()
	if recovered == nil {
		t.Fatalf("延迟重试 panic 必须向上传播")
	}
	assertStreamSingleStartedAndCompleted(t, ctx, "panic-batch", batchSt, "operation_panicked", false)
	assertStreamSingleStartedAndCompleted(t, ctx, "panic-1", st1, "operation_panicked", false)
	assertStreamSingleStartedAndCompleted(t, ctx, "panic-2", st2, "operation_panicked", false)

	denyUI := &serialCheckingPrompt{secretBytes: bytes.Clone(pass)}
	denyRig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: simEsc, interaction: denyUI,
	})
	defer denyRig.close()
	dNode := makeTargetNodeWithAuth(t, "deny-1", "10.25.0.3", agentAuth, algebraic.Some(sudoPol))
	dSt := makeOpStream(t, "deny-1")
	repDeny, errDeny := denyRig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{dNode}, Command: makeCmdPlan(t, "id"), UseNodePrivilegeFallback: true,
		PrivilegePromptMode: ports.PrivilegePromptDeny, NodeStreams: map[inventory.NodeID]*events.OperationStream{dNode.NodeID(): dSt},
	})
	if errDeny == nil || repDeny.FailedCount() != 1 || denyUI.calls.Load() != 0 {
		t.Fatalf("PrivilegePromptDeny 必须阻断延迟弹窗: err=%v fail=%d prompts=%d", errDeny, repDeny.FailedCount(), denyUI.calls.Load())
	}
	assertStreamSingleStartedAndCompleted(t, ctx, "deny-1", dSt, "node_failed", false)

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

func TestAutomation_BatchExec_PrivUnconfiguredNodePromptsActualNodeName(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pass := []byte("shared-sudo-pw")

	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword(pass)

	vault := sim.NewSimVault(sim.NewSeededRand(9908))
	cfgRef, _ := secret.ParseRef("vault/cfg-sudo")
	mustOK(t, secret.WithBytes(bytes.Clone(pass), func(box *secret.SecretBox) error {
		return vault.PutAndVerify(ctx, cfgRef, box)
	}), "PutAndVerify")

	ui := &serialCheckingPrompt{secretBytes: bytes.Clone(pass)}
	rig := newAutoRig(t, autoRigOpts{
		profile:     gate.PolicyProfileDirectOperator,
		escalator:   simEsc,
		vault:       vault,
		interaction: ui,
	})
	defer rig.close()

	var probeCalls atomic.Int64
	rig.dialer.onCmd = func(_ context.Context, _ string, cmd execution.CommandPlan, _ []byte, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		if strings.Contains(cmd.Command(), "XOPS_PRIV=") {
			probeCalls.Add(1)
			_, _ = stdout.Write([]byte("XOPS_PRIV=sudo\n"))
		}
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}

	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	baseCfg := makeTargetNodeWithAuth(t, "node-configured", "10.26.0.1", agentAuth, algebraic.Some(sudoPol))
	tCfg, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID:               baseCfg.NodeID(),
		Plan:                 baseCfg.Plan(),
		Privilege:            baseCfg.Privilege(),
		PrivilegePasswordRef: algebraic.Some(cfgRef),
	})
	mustOK(t, err, "NewTargetNode(configured)")
	tUnconf := makeTargetNodeWithAuth(t, "node-7a3c9e1b", "10.26.0.2", agentAuth, algebraic.None[inventory.PrivilegePolicy]())

	rep, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets:                  []automation.TargetNode{tCfg, tUnconf},
		Command:                  makeCmdPlan(t, "id"),
		UseNodePrivilegeFallback: true,
		Concurrency:              2,
	})
	mustOK(t, err, "BatchExec(--priv with one unconfigured node)")
	if rep.SucceededCount() != 2 || rep.FailedCount() != 0 || ui.calls.Load() != 1 || probeCalls.Load() != 1 {
		t.Fatalf("执行结果或探测次数异常: succ=%d fail=%d prompts=%d probes=%d",
			rep.SucceededCount(), rep.FailedCount(), ui.calls.Load(), probeCalls.Load())
	}
	assertPromptSubjectsAndPrompts(t, ui,
		[]string{"ops@10.26.0.2:22"},
		[]string{"Enter sudo password for ops@10.26.0.2:22"},
	)
}
