package automation_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation"
	"github.com/wentf9/xops-cli/core/ports"
)

// spyForceEscalator 在代理模拟提权的同时观测每次调用的认证域隔离、NonInteractive 零口令及 SecretBox 存活期。
type spyForceEscalator struct {
	userEsc *sim.SimPrivilegeEscalator
	suEsc   *sim.SimPrivilegeEscalator
	niEsc   *sim.SimPrivilegeEscalator
	ui      *serialCheckingPrompt

	mu              sync.Mutex
	suSawUserPass   bool
	userSawSuPass   bool
	niSawPass       bool
	niBoxLive       int32
	privBoxLive     int32
	privCalls       int
	niCalls         int
	panicOnUserCall bool
}

func (e *spyForceEscalator) RunPrivileged(
	ctx context.Context,
	opener ports.SessionOpener,
	req ports.PrivilegeRequest,
	pass *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	if req.NonInteractive() {
		e.mu.Lock()
		e.niCalls++
		if pass != nil {
			e.niSawPass = true
		}
		if e.ui != nil && e.ui.boxLive.Load() > e.niBoxLive {
			e.niBoxLive = e.ui.boxLive.Load()
		}
		e.mu.Unlock()
		return e.niEsc.RunPrivileged(ctx, opener, req, pass, streams)
	}
	if e.panicOnUserCall && req.Method() != ports.PrivilegeMethodSu {
		panic("simulated force group panic")
	}
	e.mu.Lock()
	e.privCalls++
	if e.ui != nil {
		e.privBoxLive = e.ui.boxLive.Load()
	}
	e.mu.Unlock()
	if req.Method() == ports.PrivilegeMethodSu {
		out, err := e.suEsc.RunPrivileged(ctx, opener, req, pass, streams)
		if err != nil {
			e.mu.Lock()
			e.suSawUserPass = true
			e.mu.Unlock()
		}
		return out, err
	}
	out, err := e.userEsc.RunPrivileged(ctx, opener, req, pass, streams)
	if err != nil {
		e.mu.Lock()
		e.userSawSuPass = true
		e.mu.Unlock()
	}
	return out, err
}

func makeTaggedTargetNode(t *testing.T, nodeName, host string, auth inventory.AuthMethod, priv algebraic.Option[inventory.PrivilegePolicy], tags ...inventory.Tag) automation.TargetNode {
	t.Helper()
	base := makeTargetNodeWithAuth(t, nodeName, host, auth, priv)
	tn, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID: base.NodeID(), Plan: base.Plan(), Privilege: base.Privilege(), Tags: tags,
	})
	mustOK(t, err, "NewTargetNode(tags)")
	return tn
}

// TestAutomation_BatchExec_ForcePrompt_MixedSudoSuAndAutoGrouping 验证 PrivilegePromptForce 下异构节点分流：
// 混合 sudo / doas / su 及 method=auto（分别探测为 sudo 与 su）节点必须按认证域分组提示 2 次
// （PromptGroupUser 先于 PromptGroupTarget），绝不将 sudo 用户口令误传给 su，且 auto 节点仅探测 1 次无冗余探测。
func TestAutomation_BatchExec_ForcePrompt_MixedSudoSuAndAutoGrouping(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	userEsc := sim.NewSimPrivilegeEscalator()
	userEsc.SetRequiredPassword([]byte("force-sudo-pw"))
	suEsc := sim.NewSimPrivilegeEscalator()
	suEsc.SetRequiredPassword([]byte("force-su-pw"))
	ui := &serialCheckingPrompt{
		secretQueue: [][]byte{[]byte("force-sudo-pw"), []byte("force-su-pw")},
	}
	esc := &spyForceEscalator{userEsc: userEsc, suEsc: suEsc, niEsc: sim.NewSimPrivilegeEscalator(), ui: ui}
	rig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: esc, interaction: ui,
	})
	defer rig.close()

	var probeCalls atomic.Int64
	rig.dialer.onCmd = func(_ context.Context, nodeID string, cmd execution.CommandPlan, _ []byte, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		if strings.Contains(cmd.Command(), "XOPS_PRIV=") {
			probeCalls.Add(1)
			if nodeID == "f-3" {
				_, _ = stdout.Write([]byte("XOPS_PRIV=su\n"))
			} else {
				_, _ = stdout.Write([]byte("XOPS_PRIV=sudo\n"))
			}
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		}
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}

	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	doasPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyDoas})
	suPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu})
	autoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto})
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	targets := []automation.TargetNode{
		makeTargetNodeWithAuth(t, "f-1", "10.30.0.1", agentAuth, algebraic.Some(suPol)),
		makeTargetNodeWithAuth(t, "f-2", "10.30.0.2", agentAuth, algebraic.Some(sudoPol)),
		makeTargetNodeWithAuth(t, "f-3", "10.30.0.3", agentAuth, algebraic.Some(autoPol)),
		makeTargetNodeWithAuth(t, "f-4", "10.30.0.4", agentAuth, algebraic.Some(doasPol)),
		makeTargetNodeWithAuth(t, "f-5", "10.30.0.5", agentAuth, algebraic.Some(autoPol)),
	}
	streams := make(map[inventory.NodeID]*events.OperationStream, len(targets))
	for _, tn := range targets {
		streams[tn.NodeID()] = makeOpStream(t, tn.NodeID().String())
	}

	rep, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets:             targets,
		Command:             makeCmdPlan(t, "id"),
		Concurrency:         4,
		PrivilegePromptMode: ports.PrivilegePromptForce,
		NodeStreams:         streams,
	})
	mustOK(t, err, "BatchExec(force mixed sudo/doas/su/auto)")
	if rep.SucceededCount() != 5 || rep.FailedCount() != 0 || ui.calls.Load() != 2 || ui.overlap.Load() {
		t.Fatalf("Force 异构分组执行异常: succ=%d fail=%d prompts=%d overlap=%v",
			rep.SucceededCount(), rep.FailedCount(), ui.calls.Load(), ui.overlap.Load())
	}
	if esc.suSawUserPass || esc.userSawSuPass || probeCalls.Load() != 2 {
		t.Fatalf("Force 口令域隔离或探测次数异常: suSawUser=%v userSawSu=%v probes=%d",
			esc.suSawUserPass, esc.userSawSuPass, probeCalls.Load())
	}
	if len(ui.prompts) != 2 || !strings.Contains(ui.prompts[0], "sudo") || !strings.Contains(ui.prompts[1], "su") {
		t.Fatalf("Force 分组提示顺序应先 user(sudo) 后 target(su)，实际 prompts=%q", ui.prompts)
	}
	for id, st := range streams {
		assertStreamSingleStartedAndCompleted(t, ctx, id.String(), st, "", true)
	}
}

// TestAutomation_BatchExec_ForcePrompt_NonInteractiveAndPlainOutsideSecretBox 验证：
//  1. 混合非提权节点、节点级 NonInteractive 节点与交互式 sudo 节点时，前两类严格在 PromptSecret 闭包外运行
//     （boxLive == 0 且 NonInteractive 节点绝不收到 SecretBox），仅对交互式 sudo 弹窗 1 次；
//  2. 全节点均为 NonInteractive 或非提权时，即使 Interaction == nil 且开启 PrivilegePromptForce 仍 0 弹窗成功。
func TestAutomation_BatchExec_ForcePrompt_NonInteractiveAndPlainOutsideSecretBox(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	userEsc := sim.NewSimPrivilegeEscalator()
	userEsc.SetRequiredPassword([]byte("mixed-sudo-pw"))
	niEsc := sim.NewSimPrivilegeEscalator()
	ui := &serialCheckingPrompt{secretBytes: []byte("mixed-sudo-pw")}
	esc := &spyForceEscalator{userEsc: userEsc, suEsc: sim.NewSimPrivilegeEscalator(), niEsc: niEsc, ui: ui}
	rig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: esc, interaction: ui,
	})
	defer rig.close()

	var plainBoxLive atomic.Int32
	var plainRan atomic.Int64
	rig.dialer.onCmd = func(_ context.Context, nodeID string, _ execution.CommandPlan, _ []byte, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		if nodeID == "m-plain" {
			plainRan.Add(1)
			if live := ui.boxLive.Load(); live > 0 {
				plainBoxLive.Store(live)
			}
		}
		_, _ = stdout.Write([]byte("plain-ok"))
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}

	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	sudoNI, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	suNI, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu, NonInteractive: true})
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	tPlain := makeTargetNodeWithAuth(t, "m-plain", "10.31.0.1", agentAuth, algebraic.None[inventory.PrivilegePolicy]())
	tNI := makeTargetNodeWithAuth(t, "m-ni", "10.31.0.2", agentAuth, algebraic.Some(sudoNI))
	tSudo := makeTargetNodeWithAuth(t, "m-sudo", "10.31.0.3", agentAuth, algebraic.Some(sudoPol))
	streams := map[inventory.NodeID]*events.OperationStream{
		tPlain.NodeID(): makeOpStream(t, "m-plain"),
		tNI.NodeID():    makeOpStream(t, "m-ni"),
		tSudo.NodeID():  makeOpStream(t, "m-sudo"),
	}

	rep, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets:             []automation.TargetNode{tPlain, tNI, tSudo},
		Command:             makeCmdPlan(t, "id"),
		Concurrency:         3,
		PrivilegePromptMode: ports.PrivilegePromptForce,
		NodeStreams:         streams,
	})
	mustOK(t, err, "BatchExec(force mixed plain+ni+sudo)")
	if rep.SucceededCount() != 3 || rep.FailedCount() != 0 || ui.calls.Load() != 1 || plainRan.Load() != 1 {
		t.Fatalf("混合 Force 执行结果异常: succ=%d fail=%d prompts=%d plainRan=%d",
			rep.SucceededCount(), rep.FailedCount(), ui.calls.Load(), plainRan.Load())
	}
	if plainBoxLive.Load() != 0 || esc.niSawPass || esc.niBoxLive != 0 || esc.niCalls != 1 || esc.privBoxLive != 1 {
		t.Fatalf("非提权/NonInteractive 必须在 PromptSecret 外零 SecretBox 执行: plainLive=%d niSawPass=%v niLive=%d niCalls=%d privLive=%d",
			plainBoxLive.Load(), esc.niSawPass, esc.niBoxLive, esc.niCalls, esc.privBoxLive)
	}
	for id, st := range streams {
		assertStreamSingleStartedAndCompleted(t, ctx, id.String(), st, "", true)
	}

	// 全 NonInteractive + 非提权批次，即使 Interaction == nil 仍须成功且 0 弹窗。
	noUIRig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: sim.NewSimPrivilegeEscalator(),
	})
	defer noUIRig.close()
	niTargets := []automation.TargetNode{
		makeTargetNodeWithAuth(t, "ni-1", "10.31.0.10", agentAuth, algebraic.Some(sudoNI)),
		makeTargetNodeWithAuth(t, "ni-2", "10.31.0.11", agentAuth, algebraic.Some(suNI)),
		makeTargetNodeWithAuth(t, "ni-plain", "10.31.0.12", agentAuth, algebraic.None[inventory.PrivilegePolicy]()),
	}
	repNI, errNI := noUIRig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets:             niTargets,
		Command:             makeCmdPlan(t, "id"),
		Concurrency:         3,
		PrivilegePromptMode: ports.PrivilegePromptForce,
	})
	mustOK(t, errNI, "BatchExec(force all-NonInteractive without interaction)")
	if repNI.SucceededCount() != 3 || repNI.FailedCount() != 0 {
		t.Fatalf("全 NonInteractive Force 批次应无交互端口直接成功: succ=%d fail=%d", repNI.SucceededCount(), repNI.FailedCount())
	}
}

// TestAutomation_BatchExec_ForcePrompt_CancelFailFastAndPanicIsolation 验证 PrivilegePromptForce 下：
//  1. Group 1 取消提示（ErrInteractionCanceled）在 FailFast=false 时仍中止 Group 2，不二次弹窗；
//  2. Phase 1 非强制节点失败配合 FailFast=true 立即取消，后续强制分组 0 弹窗；
//  3. Group 1 执行期 panic 时，同批次已探测入队的 auto 节点流亦经 BatchNodeStreamGuard 兜底发射 operation_panicked 并闭合。
func TestAutomation_BatchExec_ForcePrompt_CancelFailFastAndPanicIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	suPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu})
	autoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto})
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	// 1. Group 1 取消提示不触发 Group 2 二次弹窗。
	cancelUI := &serialCheckingPrompt{cancelAt: 1, secretBytes: []byte("unused")}
	cancelRig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: sim.NewSimPrivilegeEscalator(), interaction: cancelUI,
	})
	defer cancelRig.close()
	repCancel, errCancel := cancelRig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{
			makeTargetNodeWithAuth(t, "c-sudo", "10.32.0.1", agentAuth, algebraic.Some(sudoPol)),
			makeTargetNodeWithAuth(t, "c-su", "10.32.0.2", agentAuth, algebraic.Some(suPol)),
		},
		Command: makeCmdPlan(t, "id"), FailFast: false, PrivilegePromptMode: ports.PrivilegePromptForce,
	})
	if !errors.Is(errCancel, ports.ErrInteractionCanceled) || cancelUI.calls.Load() != 1 || repCancel.FailedCount() != 2 || repCancel.SucceededCount() != 0 {
		t.Fatalf("Force Group 1 取消应阻断 Group 2: err=%v prompts=%d succ=%d fail=%d",
			errCancel, cancelUI.calls.Load(), repCancel.SucceededCount(), repCancel.FailedCount())
	}

	// 2. FailFast=true 下 Phase 1 非强制节点失败后跳过强制分组弹窗（0 弹窗）。
	ffUI := &serialCheckingPrompt{secretBytes: []byte("unused")}
	ffRig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: sim.NewSimPrivilegeEscalator(), interaction: ffUI,
	})
	defer ffRig.close()
	ffRig.dialer.onCmd = func(_ context.Context, _ string, _ execution.CommandPlan, _ []byte, _, _ io.Writer) (execution.ExecutionOutcome, error) {
		return execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
	}
	repFF, errFF := ffRig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{
			makeTargetNodeWithAuth(t, "ff-plain", "10.32.0.3", agentAuth, algebraic.None[inventory.PrivilegePolicy]()),
			makeTargetNodeWithAuth(t, "ff-sudo", "10.32.0.4", agentAuth, algebraic.Some(sudoPol)),
		},
		Command: makeCmdPlan(t, "false"), FailFast: true, PrivilegePromptMode: ports.PrivilegePromptForce,
	})
	if errFF == nil || ffUI.calls.Load() != 0 || repFF.FailedCount() != 2 || repFF.SucceededCount() != 0 {
		t.Fatalf("Phase 1 FailFast 后应 0 弹窗中止强制分组: err=%v prompts=%d succ=%d fail=%d",
			errFF, ffUI.calls.Load(), repFF.SucceededCount(), repFF.FailedCount())
	}

	// 3. Group 1 panic 时，已探测挂起在 Group 2 的 auto 节点流也必须收到 operation_panicked 并闭合。
	panicUI := &serialCheckingPrompt{secretBytes: bytes.Clone([]byte("panic-pw"))}
	panicEsc := &spyForceEscalator{
		userEsc: sim.NewSimPrivilegeEscalator(), suEsc: sim.NewSimPrivilegeEscalator(),
		niEsc: sim.NewSimPrivilegeEscalator(), panicOnUserCall: true,
	}
	panicRig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: panicEsc, interaction: panicUI,
	})
	defer panicRig.close()
	panicRig.dialer.onCmd = func(_ context.Context, _ string, cmd execution.CommandPlan, _ []byte, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		if strings.Contains(cmd.Command(), "XOPS_PRIV=") {
			_, _ = stdout.Write([]byte("XOPS_PRIV=su\n"))
		}
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	nSudo := makeTargetNodeWithAuth(t, "pf-sudo", "10.32.0.5", agentAuth, algebraic.Some(sudoPol))
	nAutoSu := makeTargetNodeWithAuth(t, "pf-auto-su", "10.32.0.6", agentAuth, algebraic.Some(autoPol))
	batchSt := makeOpStream(t, "pf-batch")
	stSudo := makeOpStream(t, "pf-sudo")
	stAutoSu := makeOpStream(t, "pf-auto-su")
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_, _ = panicRig.svc.BatchExec(ctx, automation.BatchExecRequest{
			Targets: []automation.TargetNode{nSudo, nAutoSu}, Command: makeCmdPlan(t, "id"),
			PrivilegePromptMode: ports.PrivilegePromptForce, OperationStream: batchSt,
			NodeStreams: map[inventory.NodeID]*events.OperationStream{
				nSudo.NodeID(): stSudo, nAutoSu.NodeID(): stAutoSu,
			},
		})
	}()
	if recovered == nil {
		t.Fatalf("Force 分组 panic 必须向上传播")
	}
	assertStreamSingleStartedAndCompleted(t, ctx, "pf-batch", batchSt, "operation_panicked", false)
	assertStreamSingleStartedAndCompleted(t, ctx, "pf-sudo", stSudo, "operation_panicked", false)
	assertStreamSingleStartedAndCompleted(t, ctx, "pf-auto-su", stAutoSu, "operation_panicked", false)
}

// TestAutomation_Playbook_ForcePrompt_NonInteractiveNoInteractionRequired 验证 Playbook 端口预检对称性：
//  1. 全部匹配步骤/节点均为 NonInteractive（节点级或步骤级）时，PrivilegePromptForce + Interaction==nil 必须放行并成功；
//  2. 未命中交互提权步骤标签时亦不误报 ErrInteractionUnavailable；
//  3. 至少一个匹配步骤/节点为交互式提权且无请求级口令引用时，Interaction==nil 必须失败关闭返回 ErrInteractionUnavailable。
func TestAutomation_Playbook_ForcePrompt_NonInteractiveNoInteractionRequired(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newAutoRig(t, autoRigOpts{
		profile:   gate.PolicyProfileDirectOperator,
		escalator: sim.NewSimPrivilegeEscalator(),
	})
	defer rig.close()

	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	sudoNI, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	webTag, _ := inventory.ParseTag("web")
	dbTag, _ := inventory.ParseTag("db")

	// 1. 节点级全 NonInteractive + Force + Interaction==nil -> 成功。
	shPlain, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id"})
	pbNodeNI := makePlaybookWithSettings(t, "pb-node-ni", algebraic.None[playbook.PlaybookSettings](), mustStep(t, "s1", shPlain))
	resNodeNI, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook:            pbNodeNI,
		Targets:             []automation.TargetNode{makeTaggedTargetNode(t, "pb-ni-1", "10.33.0.1", agentAuth, algebraic.Some(sudoNI), webTag)},
		PrivilegePromptMode: ports.PrivilegePromptForce,
	})
	mustOK(t, err, "RunPlaybook(all-NonInteractive + Force + nil Interaction)")
	if resNodeNI.Report().StepCounts().Failed != 0 {
		t.Fatalf("全 NonInteractive Playbook 期望成功，实际 status=%v", resNodeNI.Report().Status())
	}

	// 2. 含仅匹配 db 标签的交互步骤，目标仅为 web(NonInteractive) -> 放行成功；目标含 db -> 失败关闭返回 ErrInteractionUnavailable。
	shDB, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id", Privilege: algebraic.Some(sudoPol)})
	sidDB, _ := playbook.ParseStepID("s-db")
	stDB, _ := playbook.NewStep(playbook.StepSpec{ID: sidDB, Name: "db", WhenTags: []inventory.Tag{dbTag}, Action: shDB})
	shWebNI, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id", Privilege: algebraic.Some(sudoNI)})
	sidWeb, _ := playbook.ParseStepID("s-web")
	stWeb, _ := playbook.NewStep(playbook.StepSpec{ID: sidWeb, Name: "web", WhenTags: []inventory.Tag{webTag}, Action: shWebNI})
	pbTag := makePlaybookWithSettings(t, "pb-tag-force", algebraic.None[playbook.PlaybookSettings](), stDB, stWeb)

	nWeb := makeTaggedTargetNode(t, "pb-web-1", "10.33.0.2", agentAuth, algebraic.None[inventory.PrivilegePolicy](), webTag)
	nDB := makeTaggedTargetNode(t, "pb-db-1", "10.33.0.3", agentAuth, algebraic.None[inventory.PrivilegePolicy](), dbTag)
	resWeb, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pbTag, Targets: []automation.TargetNode{nWeb}, PrivilegePromptMode: ports.PrivilegePromptForce,
	})
	mustOK(t, err, "RunPlaybook(only NonInteractive tagged step matched)")
	if resWeb.Report().StepCounts().Failed != 0 {
		t.Fatalf("仅命中 NonInteractive 步骤时应成功，实际 status=%v", resWeb.Report().Status())
	}
	if _, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pbTag, Targets: []automation.TargetNode{nWeb, nDB}, PrivilegePromptMode: ports.PrivilegePromptForce,
	}); !errors.Is(err, ports.ErrInteractionUnavailable) {
		t.Fatalf("命中交互提权步骤且缺 InteractionPort 期望 ErrInteractionUnavailable，实际=%v", err)
	}
}

type postCallbackErrVault struct {
	*sim.SimVault
	failOnCall int64
	postErr    error
	calls      atomic.Int64
}

//xops:syncclosure
//xops:borrowed
func (v *postCallbackErrVault) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	if err := v.SimVault.WithSecret(ctx, ref, func(box *secret.SecretBox) error { return fn(box) }); err != nil {
		return err
	}
	if v.calls.Add(1) == v.failOnCall {
		return v.postErr
	}
	return nil
}

func assertEnsurePostCallbackFailed(t *testing.T, ctx context.Context, label string, res automation.PlaybookRunResult, runErr, wantPostErr error, st *events.OperationStream) {
	t.Helper()
	rep := res.Report()
	if !errors.Is(runErr, automation.ErrPlaybookFailed) || rep.Status() != playbook.NodeStatusFailed ||
		rep.StepCounts().Failed != 1 || rep.StepCounts().Succeeded != 0 || rep.StepCounts().Changed != 0 {
		t.Fatalf("%s 不得收敛成功: err=%v status=%v counts=%+v", label, runErr, rep.Status(), rep.StepCounts())
	}
	if steps := rep.Nodes()[0].Steps(); len(steps) != 1 || steps[0].Status() != playbook.StepStatusFailed || !strings.Contains(steps[0].Message(), wantPostErr.Error()) {
		t.Fatalf("%s 步骤记录须为 Failed 且保留原错: steps=%+v", label, steps)
	}
	for _, ev := range drainStream(ctx, st) {
		if tr, ok := ev.(*events.FSMTransitionEvent); ok &&
			(tr.ToState() == fsm.EnsurePhaseConvergedUnchanged.String() || tr.ToState() == fsm.EnsurePhaseConvergedChanged.String()) {
			t.Fatalf("%s 严禁跃迁至收敛终态: to=%s", label, tr.ToState())
		}
	}
}

// TestAutomation_Playbook_StepEnsure_PostCallbackVaultErrFailsClosed 验证 ADR-016：
// StepEnsure 在 Check/Action/PostCheck 阶段远端提权退出 0 但 Vault.WithSecret 回调收尾报错时，
// 绝不可喂入 EnsureFSM 误报 ConvergedUnchanged/ConvergedChanged，必须失败关闭并保留原错。
func TestAutomation_Playbook_StepEnsure_PostCallbackVaultErrFailsClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, pass := context.Background(), []byte("ensure-post-err-pw")
	privRef, _ := secret.ParseRef("vault/ensure-priv")
	baseVault := sim.NewSimVault(sim.NewSeededRand(9910))
	mustOK(t, secret.WithBytes(bytes.Clone(pass), func(box *secret.SecretBox) error { return baseVault.PutAndVerify(ctx, privRef, box) }), "PutAndVerify")
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	node := makeTargetNodeWithAuth(t, "ens-post-1", "10.34.0.1", agentAuth, algebraic.Some(sudoPol))
	chk, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "ensure-check"})
	act, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "ensure-apply"})
	ens, _ := playbook.NewStepEnsure(playbook.StepEnsureSpec{Check: chk, Action: act, MaxRetries: 2})
	pb := makePlaybookWithSettings(t, "pb-ensure-posterr", algebraic.None[playbook.PlaybookSettings](), mustStep(t, "e1", ens))

	for _, tc := range []struct {
		name                           string
		failOnCall                     int64
		firstCheckExit, wantChk, wantA int32
	}{
		{"check_exit0_vault_post_err", 1, 0, 1, 0},
		{"action_exit0_vault_post_err", 2, 1, 1, 1},
		{"postcheck_exit0_vault_post_err", 3, 1, 2, 1},
	} {
		simEsc := sim.NewSimPrivilegeEscalator()
		simEsc.SetRequiredPassword(pass)
		vault := &postCallbackErrVault{SimVault: baseVault, failOnCall: tc.failOnCall, postErr: ports.ErrCorruptData}
		rig := newAutoRig(t, autoRigOpts{profile: gate.PolicyProfileDirectOperator, escalator: simEsc, vault: vault})
		var checkCalls, applyCalls atomic.Int32
		rig.dialer.onCmd = func(_ context.Context, _ string, cmd execution.CommandPlan, _ []byte, _, _ io.Writer) (execution.ExecutionOutcome, error) {
			if cmd.Command() == "ensure-check" {
				if checkCalls.Add(1) == 1 {
					return execution.NewOutcomeCompleted(execution.NewExitCode(tc.firstCheckExit), false)
				}
				return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
			}
			applyCalls.Add(1)
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		}
		st := makeOpStream(t, tc.name)
		res, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
			Playbook: pb, Targets: []automation.TargetNode{node}, PrivilegePasswordRef: algebraic.Some(privRef), OperationStream: st,
		})
		rig.close()
		assertEnsurePostCallbackFailed(t, ctx, tc.name, res, err, ports.ErrCorruptData, st)
		if checkCalls.Load() != tc.wantChk || applyCalls.Load() != tc.wantA {
			t.Fatalf("%s 调用次数不符: check=%d(want %d) apply=%d(want %d)", tc.name, checkCalls.Load(), tc.wantChk, applyCalls.Load(), tc.wantA)
		}
	}
}
