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
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation"
	"github.com/wentf9/xops-cli/core/ports"
)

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
	failNI          bool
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
		failNI := e.failNI
		e.mu.Unlock()
		if failNI {
			return execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
		}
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
		Targets:                  targets,
		Command:                  makeCmdPlan(t, "id"),
		UseNodePrivilegeFallback: true,
		Concurrency:              4,
		PrivilegePromptMode:      ports.PrivilegePromptForce,
		NodeStreams:              streams,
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
	assertPromptSubjectsAndPrompts(t, ui,
		[]string{"ops@10.30.0.2:22, ops@10.30.0.4:22, ops@10.30.0.5:22", "ops@10.30.0.1:22, ops@10.30.0.3:22"},
		[]string{"Enter sudo/doas password for ops@10.30.0.2:22, ops@10.30.0.4:22, ops@10.30.0.5:22", "Enter su password for ops@10.30.0.1:22, ops@10.30.0.3:22"},
	)
	for id, st := range streams {
		assertStreamSingleStartedAndCompleted(t, ctx, id.String(), st, "", true)
	}
}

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

	tNI := makeTargetNodeWithAuth(t, "m-ni", "10.31.0.2", agentAuth, algebraic.Some(sudoNI))
	tSudo := makeTargetNodeWithAuth(t, "m-sudo", "10.31.0.3", agentAuth, algebraic.Some(sudoPol))
	streams := map[inventory.NodeID]*events.OperationStream{
		tNI.NodeID():   makeOpStream(t, "m-ni"),
		tSudo.NodeID(): makeOpStream(t, "m-sudo"),
	}

	tPlain := makeTargetNodeWithAuth(t, "m-plain", "10.31.0.1", agentAuth, algebraic.None[inventory.PrivilegePolicy]())
	assertBatchOrphanModifiersFailClosed(t, ctx, rig.svc, tPlain, &plainRan, ui)
	repPlain, errPlain := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{tPlain},
		Command: makeCmdPlan(t, "id"),
	})
	mustOK(t, errPlain, "BatchExec(default plain outside SecretBox)")
	if repPlain.SucceededCount() != 1 || plainRan.Load() != 1 || plainBoxLive.Load() != 0 || ui.calls.Load() != 0 {
		t.Fatalf("非提权默认批次必须在 PromptSecret 外零 SecretBox 执行: succ=%d plainRan=%d plainLive=%d prompts=%d",
			repPlain.SucceededCount(), plainRan.Load(), plainBoxLive.Load(), ui.calls.Load())
	}

	rep, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets:                  []automation.TargetNode{tNI, tSudo},
		Command:                  makeCmdPlan(t, "id"),
		UseNodePrivilegeFallback: true,
		Concurrency:              2,
		PrivilegePromptMode:      ports.PrivilegePromptForce,
		NodeStreams:              streams,
	})
	mustOK(t, err, "BatchExec(force mixed ni+sudo)")
	if rep.SucceededCount() != 2 || rep.FailedCount() != 0 || ui.calls.Load() != 1 {
		t.Fatalf("混合 Force 执行结果异常: succ=%d fail=%d prompts=%d",
			rep.SucceededCount(), rep.FailedCount(), ui.calls.Load())
	}
	if esc.niSawPass || esc.niBoxLive != 0 || esc.niCalls != 1 || esc.privBoxLive != 1 {
		t.Fatalf("NonInteractive 必须在 PromptSecret 外零 SecretBox 执行: niSawPass=%v niLive=%d niCalls=%d privLive=%d",
			esc.niSawPass, esc.niBoxLive, esc.niCalls, esc.privBoxLive)
	}
	for id, st := range streams {
		assertStreamSingleStartedAndCompleted(t, ctx, id.String(), st, "", true)
	}

	noUIRig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: sim.NewSimPrivilegeEscalator(),
	})
	defer noUIRig.close()
	niTargets := []automation.TargetNode{
		makeTargetNodeWithAuth(t, "ni-1", "10.31.0.10", agentAuth, algebraic.Some(sudoNI)),
		makeTargetNodeWithAuth(t, "ni-2", "10.31.0.11", agentAuth, algebraic.Some(suNI)),
	}
	repNI, errNI := noUIRig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets:                  niTargets,
		Command:                  makeCmdPlan(t, "id"),
		UseNodePrivilegeFallback: true,
		Concurrency:              2,
		PrivilegePromptMode:      ports.PrivilegePromptForce,
	})
	mustOK(t, errNI, "BatchExec(force all-NonInteractive without interaction)")
	if repNI.SucceededCount() != 2 || repNI.FailedCount() != 0 {
		t.Fatalf("全 NonInteractive Force 批次应无交互端口直接成功: succ=%d fail=%d", repNI.SucceededCount(), repNI.FailedCount())
	}
}

func assertBatchOrphanModifiersFailClosed(
	t *testing.T,
	ctx context.Context,
	svc *automation.Service,
	tPlain automation.TargetNode,
	plainRan *atomic.Int64,
	ui *serialCheckingPrompt,
) {
	t.Helper()
	orphanUser, _ := option.ParseUsername("root")
	orphanRef, _ := secret.ParseRef("sim-aes256gcm/orphan-pw")
	for _, orphanReq := range []automation.BatchExecRequest{
		{Targets: []automation.TargetNode{tPlain}, Command: makeCmdPlan(t, "id"), PrivilegePromptMode: ports.PrivilegePromptForce},
		{Targets: []automation.TargetNode{tPlain}, Command: makeCmdPlan(t, "id"), PrivilegeTargetUser: algebraic.Some(orphanUser)},
		{Targets: []automation.TargetNode{tPlain}, Command: makeCmdPlan(t, "id"), PrivilegePasswordRef: algebraic.Some(orphanRef)},
	} {
		if _, errOrphan := svc.BatchExec(ctx, orphanReq); !errors.Is(errOrphan, automation.ErrInvalidRequest) {
			t.Fatalf("无活跃提权时孤立提权修饰符必须返回 ErrInvalidRequest，实际=%v", errOrphan)
		}
	}
	if plainRan.Load() != 0 || ui.calls.Load() != 0 {
		t.Fatalf("孤立提权修饰符被拒绝前不得执行命令或弹窗: plainRan=%d prompts=%d", plainRan.Load(), ui.calls.Load())
	}
}

func TestAutomation_BatchExec_ForcePrompt_CancelFailFastAndPanicIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	suPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu})
	autoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto})
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	cancelUI := &serialCheckingPrompt{cancelAtCall1Based: 1, secretBytes: []byte("unused")}
	cancelRig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: sim.NewSimPrivilegeEscalator(), interaction: cancelUI,
	})
	defer cancelRig.close()
	repCancel, errCancel := cancelRig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{
			makeTargetNodeWithAuth(t, "c-sudo", "10.32.0.1", agentAuth, algebraic.Some(sudoPol)),
			makeTargetNodeWithAuth(t, "c-su", "10.32.0.2", agentAuth, algebraic.Some(suPol)),
		},
		Command: makeCmdPlan(t, "id"), UseNodePrivilegeFallback: true, FailFast: false, PrivilegePromptMode: ports.PrivilegePromptForce,
	})
	if !errors.Is(errCancel, ports.ErrInteractionCanceled) || cancelUI.calls.Load() != 1 || repCancel.FailedCount() != 2 || repCancel.SucceededCount() != 0 {
		t.Fatalf("Force Group 1 取消应阻断 Group 2: err=%v prompts=%d succ=%d fail=%d",
			errCancel, cancelUI.calls.Load(), repCancel.SucceededCount(), repCancel.FailedCount())
	}

	sudoNI, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	ffUI := &serialCheckingPrompt{secretBytes: []byte("unused")}
	ffEsc := &spyForceEscalator{
		userEsc: sim.NewSimPrivilegeEscalator(), suEsc: sim.NewSimPrivilegeEscalator(),
		niEsc: sim.NewSimPrivilegeEscalator(), failNI: true,
	}
	ffRig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: ffEsc, interaction: ffUI,
	})
	defer ffRig.close()
	repFF, errFF := ffRig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{
			makeTargetNodeWithAuth(t, "ff-ni", "10.32.0.3", agentAuth, algebraic.Some(sudoNI)),
			makeTargetNodeWithAuth(t, "ff-sudo", "10.32.0.4", agentAuth, algebraic.Some(sudoPol)),
		},
		Command: makeCmdPlan(t, "false"), UseNodePrivilegeFallback: true, FailFast: true, PrivilegePromptMode: ports.PrivilegePromptForce,
	})
	if errFF == nil || ffUI.calls.Load() != 0 || repFF.FailedCount() != 2 || repFF.SucceededCount() != 0 {
		t.Fatalf("Phase 1 FailFast 后应 0 弹窗中止强制分组: err=%v prompts=%d succ=%d fail=%d",
			errFF, ffUI.calls.Load(), repFF.SucceededCount(), repFF.FailedCount())
	}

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
			Targets: []automation.TargetNode{nSudo, nAutoSu}, Command: makeCmdPlan(t, "id"), UseNodePrivilegeFallback: true,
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

	shPlain, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id"})
	pbNodeNI := makePlaybookWithSettings(t, "pb-node-ni", algebraic.None[playbook.PlaybookSettings](), mustStep(t, "s1", shPlain))
	resNodeNI, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook:                 pbNodeNI,
		Targets:                  []automation.TargetNode{makeTaggedTargetNode(t, "pb-ni-1", "10.33.0.1", agentAuth, algebraic.Some(sudoNI), webTag)},
		UseNodePrivilegeFallback: true,
		PrivilegePromptMode:      ports.PrivilegePromptForce,
	})
	mustOK(t, err, "RunPlaybook(all-NonInteractive + Force + nil Interaction)")
	if resNodeNI.Report().StepCounts().Failed != 0 {
		t.Fatalf("全 NonInteractive Playbook 期望成功，实际 status=%v", resNodeNI.Report().Status())
	}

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
			Playbook: pb, Targets: []automation.TargetNode{node}, UseNodePrivilegeFallback: true, PrivilegePasswordRef: algebraic.Some(privRef), OperationStream: st,
		})
		rig.close()
		assertEnsurePostCallbackFailed(t, ctx, tc.name, res, err, ports.ErrCorruptData, st)
		if checkCalls.Load() != tc.wantChk || applyCalls.Load() != tc.wantA {
			t.Fatalf("%s 调用次数不符: check=%d(want %d) apply=%d(want %d)", tc.name, checkCalls.Load(), tc.wantChk, applyCalls.Load(), tc.wantA)
		}
	}
}
