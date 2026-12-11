package session_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustPlanWithHostAuth(t *testing.T, host string, auth inventory.AuthMethod, batchMode bool) plan.SealedConnectionPlan {
	t.Helper()
	ch, err := netaddr.ParseCanonicalHost(host)
	if err != nil {
		t.Fatalf("ParseCanonicalHost: %v", err)
	}
	ep, err := netaddr.NewEndpoint(ch, 22)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	u, err := option.ParseUsername("deploy")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	cli := option.UnsetOptionLayer()
	if batchMode {
		cli = cli.WithBatchMode(true)
	}
	pol, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, cli, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "web-priv", u, auth, pol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	cp, err := plan.SealConnectionPlan(hop)
	if err != nil {
		t.Fatalf("SealConnectionPlan: %v", err)
	}
	return cp
}

func mustPlanWithAuth(t *testing.T, auth inventory.AuthMethod, batchMode bool) plan.SealedConnectionPlan {
	t.Helper()
	return mustPlanWithHostAuth(t, "198.51.100.77", auth, batchMode)
}

func TestSession_ExecPrivileged_LoginFallbackAndOnDemandPrompt(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	baseUI := sim.NewSimInteractionPort(true)
	recUI := &recordingSessionUI{inner: baseUI}
	rig := newFullSessionRig(t, fullRigOptions{
		profile:           gate.PolicyProfileDirectOperator,
		interactive:       true,
		customInteraction: recUI,
	})
	defer rig.close()

	loginRef := mustPutVaultSecret(t, rig.vault, "vault/login-pw", []byte("login-s3cr3t"))
	pwAuth, _ := inventory.NewAuthPassword(loginRef)
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	compAuth, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](agentAuth, pwAuth))
	planPW := mustPlanWithAuth(t, pwAuth, false)
	planComp := mustPlanWithAuth(t, compAuth, false)
	planAgent := mustPlanWithAuth(t, agentAuth, false)
	planBatch := mustPlanWithAuth(t, agentAuth, true)

	rig.dialer.SetDefaultProfile(sim.HopFaultProfile{SessionOutput: "uid=0(root)\n"})
	rig.escalator.SetRequiredPassword([]byte("login-s3cr3t"))

	t.Run("sudo_and_doas_reuse_login_password_without_prompt", func(t *testing.T) {
		assertSudoAndDoasReuseLoginPassword(t, ctx, rig, recUI, planPW, planComp)
	})
	t.Run("su_never_reuses_login_password_and_prompts_on_demand", func(t *testing.T) {
		baseUI.SetReplies("", []byte("root-su-pw"))
		rig.escalator.SetRequiredPassword([]byte("root-su-pw"))
		outSu, err := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
			Plan:      planPW,
			NodeID:    "web-priv",
			Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSu, "id", "root", false),
		})
		if err != nil {
			t.Fatalf("su 按需交互失败: %v", err)
		}
		assertSucceededOutcome(t, outSu)
		if len(recUI.secrets) != 1 || recUI.secrets[0].Subject() != "deploy@198.51.100.77:22" || recUI.secrets[0].Prompt() != "Enter su password for deploy@198.51.100.77:22" {
			t.Fatalf("su 应触发 1 次 su 提示且显示 user@host:port，实际=%d prompt=%q", len(recUI.secrets), recUI.secrets[0].Prompt())
		}
	})
	t.Run("rejected_login_password_falls_back_to_single_prompt", func(t *testing.T) {
		baseUI.SetReplies("", []byte("different-sudo-pw"))
		rig.escalator.SetRequiredPassword([]byte("different-sudo-pw"))
		outFallback, err := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
			Plan:      planPW,
			NodeID:    "web-priv",
			Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false),
		})
		if err != nil {
			t.Fatalf("隐式登录密码被拒降级交互失败: %v", err)
		}
		assertSucceededOutcome(t, outFallback)
		if len(recUI.secrets) != 2 {
			t.Fatalf("隐式登录密码被拒应额外提示 1 次，累计实际=%d", len(recUI.secrets))
		}
	})
	t.Run("agent_host_on_demand_prompt_and_batch_mode", func(t *testing.T) {
		assertAgentHostOnDemandAndBatchMode(t, ctx, rig, baseUI, recUI, planAgent, planBatch)
	})
}

func assertSudoAndDoasReuseLoginPassword(t *testing.T, ctx context.Context, rig *fullSessionRig, recUI *recordingSessionUI, planPW, planComp plan.SealedConnectionPlan) {
	t.Helper()
	for _, tc := range []struct {
		name   string
		pl     plan.SealedConnectionPlan
		method ports.PrivilegeMethod
	}{
		{"sudo_direct", planPW, ports.PrivilegeMethodSudo},
		{"doas_composite", planComp, ports.PrivilegeMethodDoas},
	} {
		var outBuf bytes.Buffer
		out, err := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
			Plan:      tc.pl,
			Privilege: mustPrivilegeReq(t, tc.method, "id", "root", false),
			Stdout:    &outBuf,
		})
		if err != nil {
			t.Fatalf("%s 自动复用登录密码失败: %v", tc.name, err)
		}
		assertSucceededOutcome(t, out)
		if len(recUI.secrets) != 0 {
			t.Fatalf("%s 不应触发交互弹窗，实际=%d", tc.name, len(recUI.secrets))
		}
	}
}

func assertAgentHostOnDemandAndBatchMode(
	t *testing.T,
	ctx context.Context,
	rig *fullSessionRig,
	baseUI *sim.SimInteractionPort,
	recUI *recordingSessionUI,
	planAgent, planBatch plan.SealedConnectionPlan,
) {
	t.Helper()
	rig.escalator.SetRequiredPassword(nil)
	outNoPass, err := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan:      planAgent,
		Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false),
	})
	if err != nil || len(recUI.secrets) != 2 {
		t.Fatalf("免密 sudo 应 0 弹窗通过: err=%v prompts=%d", err, len(recUI.secrets))
	}
	assertSucceededOutcome(t, outNoPass)

	rig.escalator.SetRequiredPassword([]byte("agent-sudo-pw"))
	baseUI.SetReplies("", []byte("agent-sudo-pw"))
	var hookCalls atomic.Int32
	outPrompt, err := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan:      planAgent,
		NodeID:    "web-priv",
		Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false),
		OnStarted: func() error {
			hookCalls.Add(1)
			return nil
		},
	})
	if err != nil || len(recUI.secrets) != 3 || hookCalls.Load() != 1 {
		t.Fatalf("Agent 按需交互失败或 OnStarted 重复触发: err=%v prompts=%d hooks=%d", err, len(recUI.secrets), hookCalls.Load())
	}
	assertSucceededOutcome(t, outPrompt)

	if _, err := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan:      planBatch,
		Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false),
	}); !errors.Is(err, ports.ErrAuthFailed) || len(recUI.secrets) != 3 {
		t.Fatalf("BatchMode=yes 应禁止弹窗并返 ErrAuthFailed: err=%v prompts=%d", err, len(recUI.secrets))
	}
}

func TestSession_ExecPrivileged_AutoProbeLoginFallbackAndSuIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	baseUI := sim.NewSimInteractionPort(true)
	recUI := &recordingSessionUI{inner: baseUI}
	rig := newFullSessionRig(t, fullRigOptions{
		profile:           gate.PolicyProfileDirectOperator,
		interactive:       true,
		customInteraction: recUI,
	})
	defer rig.close()

	loginRef := mustPutVaultSecret(t, rig.vault, "vault/auto-login", []byte("auto-login-pw"))
	pwAuth, _ := inventory.NewAuthPassword(loginRef)
	planPW := mustPlanWithAuth(t, pwAuth, false)
	autoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto})
	cmdPlan, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id",
	})

	t.Run("auto_probe_doas_reuses_login_password", func(t *testing.T) {
		rig.dialer.SetDefaultProfile(sim.HopFaultProfile{SessionOutput: "XOPS_PRIV=doas\n"})
		rig.escalator.SetRequiredPassword([]byte("auto-login-pw"))
		outDoas, err := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
			Plan: planPW, Policy: algebraic.Some(autoPol), Command: algebraic.Some(cmdPlan),
		})
		if err != nil || len(recUI.secrets) != 0 {
			t.Fatalf("auto->doas 应复用登录密码且 0 弹窗: err=%v prompts=%d", err, len(recUI.secrets))
		}
		assertSucceededOutcome(t, outDoas)
	})

	t.Run("auto_probe_su_isolates_login_password_and_prompts", func(t *testing.T) {
		planSuHost := mustPlanWithHostAuth(t, "198.51.100.78", pwAuth, false)
		rig.dialer.SetDefaultProfile(sim.HopFaultProfile{SessionOutput: "XOPS_PRIV=su\n"})
		baseUI.SetReplies("", []byte("auto-login-pw"))
		outSu, err := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
			Plan: planSuHost, NodeID: "web-priv", Policy: algebraic.Some(autoPol), Command: algebraic.Some(cmdPlan),
		})
		if err != nil || len(recUI.secrets) != 1 || recUI.secrets[0].Subject() != "deploy@198.51.100.78:22" || recUI.secrets[0].Prompt() != "Enter su password for deploy@198.51.100.78:22" {
			t.Fatalf("auto->su 必须隔离登录密码并触发 1 次 su 提示(user@host:port): err=%v prompts=%d", err, len(recUI.secrets))
		}
		assertSucceededOutcome(t, outSu)
	})
}

func TestSession_InteractivePrivileged_LoginFallbackAndOnDemandPrompt(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	baseUI := sim.NewSimInteractionPort(true)
	recUI := &recordingSessionUI{inner: baseUI}
	rig := newFullSessionRig(t, fullRigOptions{
		profile:           gate.PolicyProfileDirectOperator,
		interactive:       true,
		customInteraction: recUI,
	})
	defer rig.close()

	loginRef := mustPutVaultSecret(t, rig.vault, "vault/ssh-login", []byte("ssh-login-pw"))
	pwAuth, _ := inventory.NewAuthPassword(loginRef)
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	planPW := mustPlanWithAuth(t, pwAuth, false)
	planAgent := mustPlanWithAuth(t, agentAuth, false)

	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	rig.escalator.SetRequiredPassword([]byte("ssh-login-pw"))

	t.Run("password_node_reuses_login_password_without_prompt", func(t *testing.T) {
		out1, err := rig.svc.Interactive(ctx, ucsess.InteractiveRequest{
			Plan:            planPW,
			NodeID:          "web-priv",
			RequestTTY:      ucsess.RequestTTYYes,
			PrivilegePolicy: algebraic.Some(sudoPol),
			Stdin:           bytes.NewReader(nil),
			Stdout:          &bytes.Buffer{},
			Stderr:          &bytes.Buffer{},
		})
		if err != nil || len(recUI.secrets) != 0 {
			t.Fatalf("交互式 ssh --sudo 自动复用登录密码失败: err=%v prompts=%d", err, len(recUI.secrets))
		}
		assertSucceededOutcome(t, out1)
	})

	t.Run("agent_node_prompts_on_demand", func(t *testing.T) {
		baseUI.SetReplies("", []byte("ssh-login-pw"))
		out2, err := rig.svc.Interactive(ctx, ucsess.InteractiveRequest{
			Plan:            planAgent,
			NodeID:          "web-priv",
			RequestTTY:      ucsess.RequestTTYYes,
			PrivilegePolicy: algebraic.Some(sudoPol),
			Stdin:           bytes.NewReader(nil),
			Stdout:          &bytes.Buffer{},
			Stderr:          &bytes.Buffer{},
		})
		if err != nil || len(recUI.secrets) != 1 {
			t.Fatalf("交互式 ssh --sudo 无密码应按需弹窗 1 次: err=%v prompts=%d", err, len(recUI.secrets))
		}
		assertSucceededOutcome(t, out2)
	})
}

type authGatedStreamEscalator struct {
	spy        *interactiveSpyEscalator
	attempts   atomic.Int32
	requireBox bool
}

func (e *authGatedStreamEscalator) RunPrivileged(
	ctx context.Context,
	opener ports.SessionOpener,
	req ports.PrivilegeRequest,
	//xops:borrowed
	pass *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	return e.spy.RunPrivileged(ctx, opener, req, pass, streams)
}

//xops:syncclosure
func (e *authGatedStreamEscalator) WithPrivilegedStream(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	pass *secret.SecretBox,
	streams ports.ExecStreams,
	fn func(ctx context.Context, stream ports.PrivilegedStreamHandle) error,
) (execution.ExecutionOutcome, error) {
	e.attempts.Add(1)
	if e.requireBox && pass == nil {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired)
	}
	return e.spy.WithPrivilegedStream(ctx, opener, req, pass, streams, fn)
}

func (e *authGatedStreamEscalator) OpenPrivilegedStream(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	pass *secret.SecretBox,
	streams ports.ExecStreams,
) (ports.OwnedPrivilegedStream, error) {
	e.attempts.Add(1)
	if e.requireBox && pass == nil {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired)
	}
	return e.spy.OpenPrivilegedStream(ctx, opener, req, pass, streams)
}

type permDeniedEscalator struct {
	runCalls    atomic.Int32
	streamCalls atomic.Int32
}

func (e *permDeniedEscalator) RunPrivileged(
	context.Context, ports.SessionOpener, ports.PrivilegeRequest, *secret.SecretBox, ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	e.runCalls.Add(1)
	return nil, domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied)
}

//xops:syncclosure
func (e *permDeniedEscalator) WithPrivilegedStream(
	context.Context, ports.SessionOpener, ports.PrivilegeStreamRequest, *secret.SecretBox, ports.ExecStreams,
	func(ctx context.Context, stream ports.PrivilegedStreamHandle) error,
) (execution.ExecutionOutcome, error) {
	e.streamCalls.Add(1)
	return nil, domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied)
}

func (e *permDeniedEscalator) OpenPrivilegedStream(
	context.Context, ports.SessionOpener, ports.PrivilegeStreamRequest, *secret.SecretBox, ports.ExecStreams,
) (ports.OwnedPrivilegedStream, error) {
	e.streamCalls.Add(1)
	return nil, domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied)
}

type cancelingSecretUI struct {
	inner   ports.InteractionPort
	prompts atomic.Int32
}

func (u *cancelingSecretUI) CanInteract() bool { return u.inner.CanInteract() }
func (u *cancelingSecretUI) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	return u.inner.Confirm(ctx, req)
}
func (u *cancelingSecretUI) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	return u.inner.PromptText(ctx, req)
}

//xops:syncclosure
//xops:borrowed
func (u *cancelingSecretUI) PromptSecret(context.Context, ports.SecretPromptRequest, func(box *secret.SecretBox) error) error {
	u.prompts.Add(1)
	return ports.ErrInteractionCanceled
}

type retrySpillEscalator struct {
	calls           atomic.Int32
	payload         []byte
	rfsOpens        *atomic.Int64
	opensBeforeCall []int64
}

func (e *retrySpillEscalator) RunPrivileged(
	_ context.Context,
	_ ports.SessionOpener,
	_ ports.PrivilegeRequest,
	//xops:borrowed
	pass *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	e.calls.Add(1)
	if e.rfsOpens != nil {
		e.opensBeforeCall = append(e.opensBeforeCall, e.rfsOpens.Load())
	}
	if streams.Stdout != nil && len(e.payload) > 0 {
		_, _ = streams.Stdout.Write(e.payload)
	}
	if pass == nil {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired)
	}
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

var (
	_ ports.PrivilegedStreamPort    = (*authGatedStreamEscalator)(nil)
	_ ports.PrivilegedStreamPort    = (*permDeniedEscalator)(nil)
	_ ports.InteractionPort         = (*cancelingSecretUI)(nil)
	_ ports.PrivilegeEscalationPort = (*retrySpillEscalator)(nil)
)

func TestSession_ExecPrivileged_RawCommandTTYAndCancelableStdin(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	pl := mustPlanWithAuth(t, agentAuth, false)

	t.Run("raw_command_tty_retry_and_resize", func(t *testing.T) {
		term := sim.NewSimTerminalPort(true, 100, 30)
		sz2, _ := ports.NewTerminalSize(120, 40)
		term.QueueResize(sz2)
		term.SetInput([]byte("q\r"))
		term.SetBlockInputAfterData(false)
		baseUI := sim.NewSimInteractionPort(true)
		baseUI.SetReplies("", []byte("raw-cmd-pw"))
		recUI := &recordingSessionUI{inner: baseUI}
		spyInner := &interactiveSpyEscalator{inner: sim.NewSimPrivilegeEscalator(), outPayload: []byte("top-raw-out\n")}
		esc := &authGatedStreamEscalator{spy: spyInner, requireBox: true}
		rig, cleanup := newP2SessRig(t, p2SessRigOpts{
			profile: gate.PolicyProfileDirectOperator, escalator: esc, terminal: term, interaction: recUI,
		})
		defer cleanup()

		out, err := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
			Plan: pl, NodeID: "web-priv", RequestTTY: ucsess.RequestTTYYes, Stdin: bytes.NewReader(nil),
			Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "top", "root", false),
		})
		if err != nil {
			t.Fatalf("ExecPrivileged(-t --sudo) 失败: %v", err)
		}
		assertSucceededOutcome(t, out)
		assertRawCommandStreamCaptured(t, spyInner, term, esc.attempts.Load(), len(recUI.secrets))
	})

	t.Run("raw_command_escape_disconnect_exits_255", func(t *testing.T) {
		assertRawCommandEscapeDisconnect(t, ctx, pl)
	})

	t.Run("stream_mode_wraps_cancelable_stdin_only_when_non_nil", func(t *testing.T) {
		assertStreamModeWrapCancelableStdin(t, ctx, pl)
	})
}

func assertRawCommandEscapeDisconnect(t *testing.T, ctx context.Context, pl plan.SealedConnectionPlan) {
	t.Helper()
	term := sim.NewSimTerminalPort(true, 100, 30)
	term.SetInput([]byte("cmd\r~."))
	term.SetBlockInputAfterData(false)
	spyEsc := &interactiveSpyEscalator{
		inner:      sim.NewSimPrivilegeEscalator(),
		outPayload: []byte("top-esc-out\n"),
		blockOut:   true,
	}
	rig, cleanup := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: spyEsc, terminal: term,
	})
	defer cleanup()

	out, err := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, NodeID: "web-priv", RequestTTY: ucsess.RequestTTYYes, Stdin: bytes.NewReader(nil),
		Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "top", "root", false),
	})
	if err != nil {
		t.Fatalf("ExecPrivileged(-t --sudo ~.) 期望优雅断连无错，实际=%v", err)
	}
	requireCompletedExitCode(t, out, 255)
}

func assertRawCommandStreamCaptured(t *testing.T, spy *interactiveSpyEscalator, term *sim.SimTerminalPort, attempts int32, prompts int) {
	t.Helper()
	spy.mu.Lock()
	gotCalls, gotReq, gotPTY, gotResizes := spy.streamCalls, spy.lastReq, spy.lastPTY, len(spy.resizes)
	spy.mu.Unlock()
	if attempts != 2 || prompts != 1 || gotCalls != 1 {
		t.Fatalf("按需重试计数失配: attempts=%d prompts=%d streamCalls=%d", attempts, prompts, gotCalls)
	}
	if gotReq.Mode() != ports.PrivilegeStreamModeCommand {
		t.Fatalf("期望 PrivilegeStreamModeCommand，实际=%s", gotReq.Mode())
	}
	if cmd, ok := gotReq.Command().Get(); !ok || cmd.Command() != "top" {
		t.Fatalf("期望 CommandPlan='top'，实际 ok=%v cmd=%+v", ok, cmd)
	}
	if pty, ok := gotPTY.Get(); !ok || pty.Size().Cols() != 100 || pty.Size().Rows() != 30 {
		t.Fatalf("期望 100x30 PTY，实际 ok=%v pty=%+v", ok, pty)
	}
	if gotResizes < 1 || !strings.Contains(string(term.Output()), "top-raw-out") {
		t.Fatalf("RelayPreparedStream 尺寸同步或输出缺失: resizes=%d out=%q", gotResizes, string(term.Output()))
	}
}

func assertStreamModeWrapCancelableStdin(t *testing.T, ctx context.Context, pl plan.SealedConnectionPlan) {
	t.Helper()
	recTerm := newRecordingTermPort(t, false)
	rig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileDirectOperator, interactive: false, customTerminal: recTerm,
	})
	defer rig.close()
	rig.escalator.SetRequiredPassword(nil)

	cmd := mustCommandPlan(t, "cat")
	if _, err := rig.svc.Exec(ctx, ucsess.ExecRequest{
		Plan: pl, Command: cmd, Stdin: strings.NewReader("line1\n"), Stdout: &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("Exec(stream+stdin) 失败: %v", err)
	}
	if _, err := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "cat", "root", false),
		RequestTTY: ucsess.RequestTTYNo, Stdin: strings.NewReader("line2\n"), Stdout: &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("ExecPrivileged(stream+stdin) 失败: %v", err)
	}
	if _, err := rig.svc.Exec(ctx, ucsess.ExecRequest{Plan: pl, Command: cmd, Stdin: nil, Stdout: &bytes.Buffer{}}); err != nil {
		t.Fatalf("Exec(stream+nil stdin) 失败: %v", err)
	}
	recTerm.mu.Lock()
	wraps := recTerm.wrapCancelableCalls
	recTerm.mu.Unlock()
	if wraps != 2 {
		t.Fatalf("WrapCancelableStdin 应仅在 Stdin!=nil 的流模式调用 2 次，实际=%d", wraps)
	}
}

func TestSession_Privilege_PromptCancelAndLockedVaultOutcomeAlignment(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	planAgent := mustPlanWithAuth(t, agentAuth, false)

	t.Run("prompt_cancel_aligns_not_started_outcome", func(t *testing.T) {
		cancelUI := &cancelingSecretUI{inner: sim.NewSimInteractionPort(true)}
		rigCancel := newFullSessionRig(t, fullRigOptions{
			profile: gate.PolicyProfileDirectOperator, interactive: true, customInteraction: cancelUI,
		})
		defer rigCancel.close()
		rigCancel.escalator.SetRequiredPassword([]byte("need-pw"))

		outExecC, errExecC := rigCancel.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
			Plan: planAgent, NodeID: "web-priv", Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false),
		})
		assertNotStartedAligned(t, "ExecPrivileged(prompt cancel)", outExecC, errExecC, ports.ErrInteractionCanceled)

		outIntC, errIntC := rigCancel.svc.Interactive(ctx, ucsess.InteractiveRequest{
			Plan: planAgent, NodeID: "web-priv", RequestTTY: ucsess.RequestTTYYes, PrivilegePolicy: algebraic.Some(sudoPol),
		})
		assertNotStartedAligned(t, "Interactive(prompt cancel)", outIntC, errIntC, ports.ErrInteractionCanceled)
		if cancelUI.prompts.Load() != 2 {
			t.Fatalf("两条路径应各触发 1 次取消弹窗，实际=%d", cancelUI.prompts.Load())
		}
	})

	t.Run("locked_vault_with_prompt_deny_aligns_outcome", func(t *testing.T) {
		recUI := &recordingSessionUI{inner: sim.NewSimInteractionPort(true)}
		rigLock := newFullSessionRig(t, fullRigOptions{
			profile: gate.PolicyProfileDirectOperator, interactive: true, customInteraction: recUI,
		})
		defer rigLock.close()
		loginRef := mustPutVaultSecret(t, rigLock.vault, "vault/locked-login", []byte("login-pw"))
		pwAuth, _ := inventory.NewAuthPassword(loginRef)
		planPW := mustPlanWithAuth(t, pwAuth, false)
		rigLock.escalator.SetRequiredPassword([]byte("login-pw"))
		if err := rigLock.vault.Lock(ctx); err != nil {
			t.Fatalf("vault.Lock: %v", err)
		}

		outExecL, errExecL := rigLock.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
			Plan: planPW, NodeID: "web-priv", PromptMode: ports.PrivilegePromptDeny,
			Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false),
		})
		assertNotStartedAligned(t, "ExecPrivileged(locked vault override)", outExecL, errExecL, ports.ErrVaultLocked)

		outIntL, errIntL := rigLock.svc.Interactive(ctx, ucsess.InteractiveRequest{
			Plan: planPW, NodeID: "web-priv", RequestTTY: ucsess.RequestTTYYes,
			PrivilegePolicy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptDeny,
		})
		assertNotStartedAligned(t, "Interactive(locked vault override)", outIntL, errIntL, ports.ErrVaultLocked)
		if len(recUI.secrets) != 0 {
			t.Fatalf("PrivilegePromptDeny 严禁弹窗，实际=%d", len(recUI.secrets))
		}
	})
}

func assertNotStartedAligned(t *testing.T, label string, out execution.ExecutionOutcome, err, wantErr error) {
	t.Helper()
	if !errors.Is(err, wantErr) {
		t.Fatalf("%s 期望错误 %v，实际=%v", label, wantErr, err)
	}
	ns, ok := out.(*execution.OutcomeNotStarted)
	if !ok || !ns.IsValid() {
		t.Fatalf("%s 期望有效 *OutcomeNotStarted，实际=%#v", label, out)
	}
	if ns.Reason() != err.Error() {
		t.Fatalf("%s outcome.Reason() 与最终 err 脱节: reason=%q err=%q", label, ns.Reason(), err.Error())
	}
}

func TestSession_Privilege_PermissionDeniedNotStartedNeverReprompts(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	pl := mustPlanWithAuth(t, agentAuth, false)
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})

	baseUI := sim.NewSimInteractionPort(true)
	baseUI.SetReplies("", []byte("unused-pw"))
	recUI := &recordingSessionUI{inner: baseUI}
	esc := &permDeniedEscalator{}
	rig, cleanup := newP2SessRig(t, p2SessRigOpts{
		profile:     gate.PolicyProfileDirectOperator,
		escalator:   esc,
		terminal:    sim.NewSimTerminalPort(true, 100, 30),
		interaction: recUI,
	})
	defer cleanup()

	outStream, errStream := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, NodeID: "web-priv", RequestTTY: ucsess.RequestTTYNo,
		Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false),
	})
	assertNotStartedAligned(t, "ExecPrivileged(stream permission denied)", outStream, errStream, ports.ErrPermissionDenied)

	outRaw, errRaw := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, NodeID: "web-priv", RequestTTY: ucsess.RequestTTYYes, Stdin: bytes.NewReader(nil),
		Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false),
	})
	assertNotStartedAligned(t, "ExecPrivileged(raw permission denied)", outRaw, errRaw, ports.ErrPermissionDenied)

	outInt, errInt := rig.svc.Interactive(ctx, ucsess.InteractiveRequest{
		Plan: pl, NodeID: "web-priv", RequestTTY: ucsess.RequestTTYYes, PrivilegePolicy: algebraic.Some(sudoPol),
	})
	assertNotStartedAligned(t, "Interactive(permission denied)", outInt, errInt, ports.ErrPermissionDenied)

	if len(recUI.secrets) != 0 || esc.runCalls.Load() != 1 || esc.streamCalls.Load() != 2 {
		t.Fatalf("ErrPermissionDenied 绝不得重弹窗或重试: prompts=%d runCalls=%d streamCalls=%d",
			len(recUI.secrets), esc.runCalls.Load(), esc.streamCalls.Load())
	}
}

func TestSession_ExecPrivilegedWithSpill_RespectsWillRetryOnAuth(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rfs := sim.NewSimRemoteFS(clk)
	aliceHome := mustP2RemotePath(t, "/home/alice")
	if err := rfs.MkdirAll(ctx, aliceHome, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	payload := bytes.Repeat([]byte("S"), 64)
	dialer := &spillTestDialer{rfs: rfs, homeDir: aliceHome, stdout: payload}
	esc := &retrySpillEscalator{payload: payload, rfsOpens: &dialer.rfsOpens}
	baseUI := sim.NewSimInteractionPort(true)
	baseUI.SetReplies("", []byte("spill-retry-pw"))
	recUI := &recordingSessionUI{inner: baseUI}
	rig, cleanup := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileDirectOperator, dialer: dialer, escalator: esc, interaction: recUI,
	})
	defer cleanup()

	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	pl := mustPlanWithAuth(t, agentAuth, false)
	sudoReq := mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false)
	spillSpec := ucsess.RemoteSpillSpec{Enabled: true, MaxInlineBytes: 16}

	t.Run("on_demand_retry_suppresses_first_attempt_spill", func(t *testing.T) {
		resRetry, errRetry := rig.svc.ExecPrivilegedWithSpill(ctx, ucsess.PrivilegeExecRequest{
			Plan: pl, NodeID: "web-priv", Privilege: sudoReq,
		}, spillSpec)
		if errRetry != nil || !resRetry.Spill.Spilled {
			t.Fatalf("按需重试后期望成功落盘: err=%v spill=%+v", errRetry, resRetry.Spill)
		}
		if esc.calls.Load() != 2 || len(esc.opensBeforeCall) != 2 || esc.opensBeforeCall[0] != 1 || esc.opensBeforeCall[1] != 1 ||
			dialer.rfsOpens.Load() != 2 || len(recUI.secrets) != 1 {
			t.Fatalf("首轮应抑制中间落盘且仅二轮落盘 1 次: calls=%d opensBefore=%v totalRfsOpens=%d prompts=%d",
				esc.calls.Load(), esc.opensBeforeCall, dialer.rfsOpens.Load(), len(recUI.secrets))
		}
	})

	t.Run("prompt_deny_does_not_retry_and_spills_final_output", func(t *testing.T) {
		esc.calls.Store(0)
		esc.opensBeforeCall = nil
		dialer.rfsOpens.Store(0)
		resDeny, errDeny := rig.svc.ExecPrivilegedWithSpill(ctx, ucsess.PrivilegeExecRequest{
			Plan: pl, NodeID: "web-priv", Privilege: sudoReq, PromptMode: ports.PrivilegePromptDeny,
		}, spillSpec)
		if !errors.Is(errDeny, ports.ErrAuthFailed) || resDeny.Outcome.Kind() != execution.OutcomeKindNotStarted {
			t.Fatalf("PrivilegePromptDeny 期望 ErrAuthFailed + NotStarted: out=%#v err=%v", resDeny.Outcome, errDeny)
		}
		if esc.calls.Load() != 1 || !resDeny.Spill.Spilled || dialer.rfsOpens.Load() != 2 || len(recUI.secrets) != 1 {
			t.Fatalf("PrivilegePromptDeny 不应重试或新增弹窗且应执行终态落盘: calls=%d spilled=%v rfsOpens=%d prompts=%d",
				esc.calls.Load(), resDeny.Spill.Spilled, dialer.rfsOpens.Load(), len(recUI.secrets))
		}
	})
}
