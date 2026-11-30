package session_test

import (
	"context"
	"errors"
	"slices"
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
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestADR019_S4_OnStartedOrderingAndNoRawTerminalWhenStdinNil 验证 OnStarted 时序以及当 Stdin==nil 时
// 即使终端处于交互模式且 RequestTTY=force 也绝不进入 WithRawTerminal。
func TestADR019_S4_OnStartedOrderingAndNoRawTerminalWhenStdinNil(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var orderMu sync.Mutex
	var order []string
	rec := func(s string) {
		orderMu.Lock()
		order = append(order, s)
		orderMu.Unlock()
	}

	d := &s3RuntimeDialer{onStartEvent: func(kind string, _ ports.ExecStreams) { rec("command_started:" + kind) }}
	term := newRecordingTermPort(t, true)
	rig := newFullSessionRig(t, fullRigOptions{interactive: true, customDialer: d, customTerminal: term})
	defer rig.close()

	cmdPlan := mustSimpleCmdPlan(t, "echo hi")
	onStartedCalled := false
	pol := mustPolicyFromLayer(t, option.UnsetOptionLayer())
	out, err := rig.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI: true, Plan: mustTestPlan(t, ""), Policy: pol,
		ExplicitCommand: algebraic.Some(cmdPlan), RequestTTY: ucsess.RequestTTYForce, Stdin: nil,
		OnStarted: func() error { rec("on_started"); onStartedCalled = true; return nil },
	})
	if err != nil {
		t.Fatalf("RunExplicitSSHSession 失败: %v", err)
	}
	requireCompletedExitCode(t, out, 0)
	if !onStartedCalled {
		t.Fatalf("OnStarted 必须被回调")
	}
	if !slices.Equal(order, []string{"command_started:start_cmd", "on_started"}) {
		t.Fatalf("OnStarted 时序失配，期望 [command_started:start_cmd on_started]，实际=%v", order)
	}
	term.mu.Lock()
	evs := append([]string(nil), term.events...)
	term.mu.Unlock()
	if slices.Contains(evs, "enter_raw") {
		t.Fatalf("Stdin==nil 时严禁进入 WithRawTerminal，实际捕获事件=%v", evs)
	}
}

// TestADR019_S4_ExecutePostAuthLocalCommandOrdering 验证 ExecutePostAuthLocalCommand 全链路时序、
// 门控 NotStarted 语义、单次 OperationStream 发射、onConnected 失败中断、muxConn 附着路径与宿主环境容错。
func TestADR019_S4_ExecutePostAuthLocalCommandOrdering(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pol := mustLocalCmdPolicy(t, "/bin/echo hello")
	cmdPlan := mustSimpleCmdPlan(t, "remote-cmd")

	t.Run("FullFourStageOrderingAndSingleOperationStream", func(t *testing.T) {
		assertS4FourStageOrderingAndSingleStream(t, ctx, pol, cmdPlan)
	})
	t.Run("DialFailureNeverRunsLocalCommand", func(t *testing.T) {
		assertS4DialFailureNeverRunsLocalCommand(t, ctx, pol, cmdPlan)
	})
	t.Run("BlockedPatternsUnderDirectOperatorReturnsOutcomeNotStarted", func(t *testing.T) {
		assertS4BlockedPatternsReturnsNotStarted(t, ctx, pol, cmdPlan)
	})
	t.Run("InvalidLocalCommandFailsInStartPhaseValidateBeforeOuterGate", func(t *testing.T) {
		assertS4InvalidLocalCmdFailsInValidate(t, ctx, cmdPlan)
	})
	t.Run("OnConnectedFailureAbortsBeforeOpenSessionAndOnStarted", func(t *testing.T) {
		assertS4OnConnectedFailureAbortsSession(t, ctx, pol, cmdPlan)
	})
	t.Run("MuxConnAttachedPathRunsLocalCommandPostAttachPreOpenSession", func(t *testing.T) {
		assertS4MuxConnPostAttachOrdering(t, ctx, pol, cmdPlan)
	})
	t.Run("HostEnvWithControlCharsDoesNotBreakLocalCommand", func(t *testing.T) {
		assertS4DirtyHostEnvSafe(t, ctx, pol, cmdPlan)
	})
}

func mustSimpleCmdPlan(t *testing.T, cmd string) execution.CommandPlan {
	t.Helper()
	cp, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: cmd,
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(%q): %v", cmd, err)
	}
	return cp
}

func mustLocalCmdPolicy(t *testing.T, raw string) option.EffectivePolicy {
	t.Helper()
	lcCmd, err := option.NewLocalSanitizedCmd(raw)
	if err != nil {
		t.Fatalf("NewLocalSanitizedCmd(%q): %v", raw, err)
	}
	return mustPolicyFromLayer(t, option.UnsetOptionLayer().WithPermitLocalCommand(true).WithLocalCommand(lcCmd))
}

func countOperationStreamLifecycle(t *testing.T, ctx context.Context, opStream *events.OperationStream) (int, int) {
	t.Helper()
	var started, completed int
	for {
		ev, ok, err := opStream.Next(ctx)
		if err != nil {
			t.Fatalf("opStream.Next: %v", err)
		}
		if !ok {
			return started, completed
		}
		if _, isStart := ev.(*events.OperationStartedEvent); isStart {
			started++
		} else if _, isDone := ev.(*events.OperationCompletedEvent); isDone {
			completed++
		}
	}
}

func assertS4FourStageOrderingAndSingleStream(t *testing.T, ctx context.Context, pol option.EffectivePolicy, cmdPlan execution.CommandPlan) {
	t.Helper()
	var orderMu sync.Mutex
	var order []string
	rec := func(stage string) {
		orderMu.Lock()
		order = append(order, stage)
		orderMu.Unlock()
	}
	d := &s3RuntimeDialer{
		onDial:       func() { rec("dial_hop") },
		onStartEvent: func(kind string, _ ports.ExecStreams) { rec("remote_start:" + kind) },
	}
	proc := &recordingProcessPort{
		lookPath: func(string) (string, error) { return "/bin/echo", nil },
		onRun:    func(ports.ProcessSpec) error { rec("local_command"); return nil },
	}
	rig := newFullSessionRig(t, fullRigOptions{customDialer: d, customProcess: proc})
	defer rig.close()

	opStream := mustTestOperationStream(t, rig.rng)
	out, err := rig.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI: true, Plan: mustTestPlan(t, ""), Policy: pol,
		ExplicitCommand: algebraic.Some(cmdPlan), ExecutePostAuthLocalCommand: true,
		OperationStream: opStream, OnStarted: func() error { rec("on_started"); return nil },
	})
	if err != nil {
		t.Fatalf("RunExplicitSSHSession 失败: %v", err)
	}
	requireCompletedExitCode(t, out, 0)
	wantOrder := []string{"dial_hop", "local_command", "remote_start:start_cmd", "on_started"}
	if !slices.Equal(order, wantOrder) {
		t.Fatalf("4 阶段时序失配: got=%v want=%v", order, wantOrder)
	}
	started, completed := countOperationStreamLifecycle(t, ctx, opStream)
	if started != 1 || completed != 1 {
		t.Fatalf("OperationStream 严禁因内层 LocalCommand 重复发事件: started=%d completed=%d", started, completed)
	}
}

func assertS4DialFailureNeverRunsLocalCommand(t *testing.T, ctx context.Context, pol option.EffectivePolicy, cmdPlan execution.CommandPlan) {
	t.Helper()
	procFail := &recordingProcessPort{lookPath: func(string) (string, error) { return "/bin/echo", nil }}
	rigFail := newFullSessionRig(t, fullRigOptions{
		customDialer: &s3RuntimeDialer{dialErr: ports.ErrAuthFailed}, customProcess: procFail,
	})
	defer rigFail.close()
	out, failErr := rigFail.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI: true, Plan: mustTestPlan(t, ""), Policy: pol,
		ExplicitCommand: algebraic.Some(cmdPlan), ExecutePostAuthLocalCommand: true,
	})
	if !errors.Is(failErr, ports.ErrAuthFailed) {
		t.Fatalf("期望 ErrAuthFailed，实际=%v", failErr)
	}
	if _, ok := out.(*execution.OutcomeNotStarted); !ok {
		t.Fatalf("鉴权失败期望 OutcomeNotStarted，实际=%T", out)
	}
	procFail.mu.Lock()
	ran := len(procFail.ran)
	procFail.mu.Unlock()
	if ran != 0 {
		t.Fatalf("SSH 鉴权失败时严禁执行 LocalCommand，实际=%d", ran)
	}
}

func assertS4BlockedPatternsReturnsNotStarted(t *testing.T, ctx context.Context, pol option.EffectivePolicy, cmdPlan execution.CommandPlan) {
	t.Helper()
	var dialCount, onStartedCount atomic.Int32
	proc := &recordingProcessPort{lookPath: func(string) (string, error) { return "/bin/echo", nil }}
	d := &s3RuntimeDialer{onDial: func() { dialCount.Add(1) }}
	rig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileDirectOperator, blockedPatterns: []string{"*/echo *"},
		customDialer: d, customProcess: proc,
	})
	defer rig.close()

	out, runErr := rig.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI: true, Plan: mustTestPlan(t, ""), Policy: pol,
		ExplicitCommand: algebraic.Some(cmdPlan), ExecutePostAuthLocalCommand: true,
		OnStarted: func() error { onStartedCount.Add(1); return nil },
	})
	if !errors.Is(runErr, gate.ErrAuthorizationDenied) {
		t.Fatalf("blocked_patterns 期望 ErrAuthorizationDenied，实际=%v", runErr)
	}
	ns, ok := out.(*execution.OutcomeNotStarted)
	if !ok || ns.Phase() != execution.StartPhaseAuthorize {
		t.Fatalf("blocked_patterns 拒绝必须返回 OutcomeNotStarted(StartPhaseAuthorize) 而非 OutcomeUnknown，实际=%T (%v)", out, out)
	}
	if dialCount.Load() != 0 || onStartedCount.Load() != 0 || len(proc.ran) != 0 {
		t.Fatalf("拦截后严禁拨号/执行/OnStarted: dial=%d onStarted=%d ran=%d", dialCount.Load(), onStartedCount.Load(), len(proc.ran))
	}
}

func assertS4InvalidLocalCmdFailsInValidate(t *testing.T, ctx context.Context, cmdPlan execution.CommandPlan) {
	t.Helper()
	var dialCount atomic.Int32
	inter := &autoApproveInteraction{}
	badPol := mustLocalCmdPolicy(t, "missing_relative_bin %h")
	rig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileStrictOperator, gateInteraction: inter,
		customDialer:  &s3RuntimeDialer{onDial: func() { dialCount.Add(1) }},
		customProcess: &recordingProcessPort{lookPath: func(string) (string, error) { return "", ports.ErrNotFound }},
	})
	defer rig.close()

	out, runErr := rig.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI: true, Plan: mustTestPlan(t, ""), Policy: badPol,
		ExplicitCommand: algebraic.Some(cmdPlan), ExecutePostAuthLocalCommand: true,
	})
	if !errors.Is(runErr, ucsess.ErrInvalidRequest) {
		t.Fatalf("非法 LocalCommand 期望 ErrInvalidRequest，实际=%v", runErr)
	}
	ns, ok := out.(*execution.OutcomeNotStarted)
	if !ok || ns.Phase() != execution.StartPhaseValidate {
		t.Fatalf("非法 LocalCommand 期望 OutcomeNotStarted(StartPhaseValidate)，实际=%T (%v)", out, out)
	}
	if inter.prompts.Load() != 0 || dialCount.Load() != 0 {
		t.Fatalf("预校验失败不得触发外层审批或拨号: prompts=%d dial=%d", inter.prompts.Load(), dialCount.Load())
	}
}

func assertS4OnConnectedFailureAbortsSession(t *testing.T, ctx context.Context, pol option.EffectivePolicy, cmdPlan execution.CommandPlan) {
	t.Helper()
	var startedRemote, onStartedCount atomic.Int32
	lcBoom := errors.New("local command spawn failed")
	d := &s3RuntimeDialer{onStartEvent: func(string, ports.ExecStreams) { startedRemote.Add(1) }}
	proc := &recordingProcessPort{onRun: func(ports.ProcessSpec) error { return lcBoom }}
	rig := newFullSessionRig(t, fullRigOptions{customDialer: d, customProcess: proc})
	defer rig.close()

	out, runErr := rig.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI: true, Plan: mustTestPlan(t, ""), Policy: pol,
		ExplicitCommand: algebraic.Some(cmdPlan), ExecutePostAuthLocalCommand: true,
		OnStarted: func() error { onStartedCount.Add(1); return nil },
	})
	if !errors.Is(runErr, lcBoom) {
		t.Fatalf("期望传播 onConnected 错误 %v，实际=%v", lcBoom, runErr)
	}
	if _, ok := out.(*execution.OutcomeNotStarted); !ok {
		t.Fatalf("onConnected 失败期望 OutcomeNotStarted，实际=%T", out)
	}
	if d.lastSess != nil || startedRemote.Load() != 0 || onStartedCount.Load() != 0 {
		t.Fatalf("onConnected 失败必须中止于 OpenSession 与 OnStarted 之前: lastSess=%v started=%d onStarted=%d", d.lastSess != nil, startedRemote.Load(), onStartedCount.Load())
	}
}

func assertS4MuxConnPostAttachOrdering(t *testing.T, ctx context.Context, pol option.EffectivePolicy, cmdPlan execution.CommandPlan) {
	t.Helper()
	var orderMu sync.Mutex
	var order []string
	rec := func(stage string) {
		orderMu.Lock()
		order = append(order, stage)
		orderMu.Unlock()
	}
	d := &s3RuntimeDialer{
		onDial:       func() { rec("unexpected_direct_dial") },
		onStartEvent: func(kind string, _ ports.ExecStreams) { rec("remote_start:" + kind) },
	}
	pl := mustTestMuxPlan(t, "/tmp/s4-mux-lc.sock")
	leafDig, _ := pl.HopDigestAt(pl.Len() - 1)
	ep, _ := netaddr.ParseEndpoint("198.51.100.42:22")
	muxStub := &s3MuxSocketStub{
		dialConn:  &s3RuntimeConn{owner: d, dig: leafDig, ep: ep},
		onDialMux: func() { rec("mux_dial") },
	}
	proc := &recordingProcessPort{onRun: func(ports.ProcessSpec) error { rec("local_command"); return nil }}
	rig := newFullSessionRig(t, fullRigOptions{customDialer: d, customMux: muxStub, customProcess: proc})
	defer rig.close()

	out, runErr := rig.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI: true, Plan: pl, Policy: pol, ExplicitCommand: algebraic.Some(cmdPlan),
		ExecutePostAuthLocalCommand: true, OnStarted: func() error { rec("on_started"); return nil },
	})
	if runErr != nil {
		t.Fatalf("muxConn 路径执行失败: %v", runErr)
	}
	requireCompletedExitCode(t, out, 0)
	wantOrder := []string{"mux_dial", "local_command", "remote_start:start_cmd", "on_started"}
	if !slices.Equal(order, wantOrder) {
		t.Fatalf("muxConn 路径时序失配: got=%v want=%v", order, wantOrder)
	}
}

func assertS4DirtyHostEnvSafe(t *testing.T, ctx context.Context, pol option.EffectivePolicy, cmdPlan execution.CommandPlan) {
	t.Helper()
	id, err := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "workstation", LocalUser: "alice", LocalUID: "1001", HomeDir: "/home/alice",
	})
	if err != nil {
		t.Fatalf("NewLocalIdentityInfo: %v", err)
	}
	dirtyEnv := sim.NewSimEnvPort(map[string]string{
		"LANG": "en_US.UTF-8", "LESS_TERMCAP_md": "\x1b[01;31m", "IFS": " \t\n",
	}, id)
	rig := newFullSessionRig(t, fullRigOptions{
		customEnv: dirtyEnv, customProcess: &recordingProcessPort{}, customDialer: &s3RuntimeDialer{},
	})
	defer rig.close()

	if _, lcErr := rig.svc.ExecuteLocalCommand(ctx, ucsess.LocalCommandRequest{
		ExplicitCLI: true, Plan: mustTestPlan(t, ""), Policy: pol,
	}); lcErr != nil {
		t.Fatalf("含 LESS_TERMCAP_md/IFS 环境变量时 ExecuteLocalCommand 不得失败: %v", lcErr)
	}
	out, runErr := rig.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI: true, Plan: mustTestPlan(t, ""), Policy: pol,
		ExplicitCommand: algebraic.Some(cmdPlan), ExecutePostAuthLocalCommand: true,
	})
	if runErr != nil {
		t.Fatalf("含 LESS_TERMCAP_md/IFS 环境变量时 PostAuth LocalCommand 不得失败: %v", runErr)
	}
	requireCompletedExitCode(t, out, 0)
}

func mustTestMuxPlan(t *testing.T, sockPath string) plan.SealedConnectionPlan {
	t.Helper()
	ep, err := netaddr.ParseEndpoint("198.51.100.42:22")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	user, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	cp, err := option.ParseControlPath(sockPath)
	if err != nil {
		t.Fatalf("ParseControlPath: %v", err)
	}
	t1 := option.UnsetOptionLayer().WithControlPolicy(option.UnsetControlPolicy().WithPath(cp).WithMaster(option.ControlMasterAuto))
	unset := option.UnsetOptionLayer()
	eff, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep, t1, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "mux-node", user, auth, eff)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	sealed, err := plan.SealConnectionPlan(hop)
	if err != nil {
		t.Fatalf("SealConnectionPlan: %v", err)
	}
	return sealed
}

// TestADR019_S4_ActivateSSHPolicyForwardsPreLeaseErrorsNeverSwallowed 验证即使 ExitOnForwardFailure=false，
// 租约前 SSH 拨号失败（ErrDialFailed）与认证/主机密钥/凭据库硬错误均必须立即失败返回，绝不吞入 Failed()。
func TestADR019_S4_ActivateSSHPolicyForwardsPreLeaseErrorsNeverSwallowed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	lfs, err := option.ParseLocalForwardList([]string{"127.0.0.1:18201 10.0.0.5:80"})
	if err != nil {
		t.Fatalf("ParseLocalForwardList: %v", err)
	}
	pol := mustPolicyFromLayer(t, option.UnsetOptionLayer().WithLocalForwards(lfs).WithExitOnForwardFailure(false))

	for _, tc := range []struct {
		name    string
		dialErr error
	}{
		{"pre_lease_dial_failed", ports.ErrDialFailed},
		{"auth_failed", ports.ErrAuthFailed},
		{"host_key_unknown", ports.ErrHostKeyUnknown},
		{"vault_locked", ports.ErrVaultLocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newFullSessionRig(t, fullRigOptions{customDialer: &s3RuntimeDialer{dialErr: tc.dialErr}})
			defer rig.close()
			res, actErr := rig.svc.ActivateSSHPolicyForwards(ctx, ucsess.ActivateSSHForwardsRequest{
				ExplicitCLI: true, Plan: mustTestPlan(t, ""), Policy: pol,
			})
			if !errors.Is(actErr, tc.dialErr) || res.IsValid() {
				t.Fatalf("ExitOnForwardFailure=false 遇 %v 严禁吞错: resValid=%v err=%v", tc.dialErr, res.IsValid(), actErr)
			}
		})
	}
}
