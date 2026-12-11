package session_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestSession_ExecPrivileged_StdinNilNeverEntersRawTerminal(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	pl := mustPlanWithAuth(t, agentAuth, false)

	term := newRecordingTermPort(t, true)
	esc := &recordingRunPrivEscalator{stdoutData: []byte("n-flag-sudo-out\n")}
	rig, cleanup := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: esc, terminal: term,
	})
	defer cleanup()

	for _, tc := range []struct {
		name    string
		mode    ucsess.RequestTTYMode
		wantPTY bool
	}{
		{"RequestTTYYes", ucsess.RequestTTYYes, false},
		{"RequestTTYForce", ucsess.RequestTTYForce, true},
	} {
		var outBuf bytes.Buffer
		out, err := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
			Plan: pl, NodeID: "web-priv", RequestTTY: tc.mode, Stdin: nil, Stdout: &outBuf,
			Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false),
		})
		if err != nil {
			t.Fatalf("ExecPrivileged(%s, Stdin=nil) 失败: %v", tc.name, err)
		}
		requireCompletedExitCode(t, out, 0)
		if outBuf.String() != "n-flag-sudo-out\n" {
			t.Fatalf("ExecPrivileged(%s) 输出未写入 req.Stdout: got=%q", tc.name, outBuf.String())
		}
		esc.mu.Lock()
		gotPTY, gotStreams := esc.lastPTY, esc.streamCalls
		esc.mu.Unlock()
		if gotStreams != 0 || gotPTY.IsSome() != tc.wantPTY {
			t.Fatalf("ExecPrivileged(%s) Raw-TTY/PTY 判定失配: streamCalls=%d hasPTY=%v wantPTY=%v", tc.name, gotStreams, gotPTY.IsSome(), tc.wantPTY)
		}
	}

	rawIn := &spyRawStdinCloser{}
	var sshOut bytes.Buffer
	pol := mustPolicyFromLayer(t, option.UnsetOptionLayer().WithStdinNull(true).WithRequestTTY(option.RequestTTYYes))
	outSSH, err := rig.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI: true, Plan: pl, NodeID: "web-priv", Policy: pol,
		ExplicitCommand: algebraic.Some(mustSimpleCmdPlan(t, "id")),
		PrivilegePolicy: algebraic.Some(mustSudoPolicy(t, true)),
		Stdin:           rawIn, Stdout: &sshOut,
	})
	if err != nil {
		t.Fatalf("RunExplicitSSHSession(-n -t --sudo) 失败: %v", err)
	}
	requireCompletedExitCode(t, outSSH, 0)
	if sshOut.String() != "n-flag-sudo-out\n" || rawIn.readCalls.Load() != 0 {
		t.Fatalf("-n -t --sudo 期望输出直写 Stdout 且零读取 Stdin: out=%q reads=%d", sshOut.String(), rawIn.readCalls.Load())
	}
	term.mu.Lock()
	evs := append([]string(nil), term.events...)
	term.mu.Unlock()
	if slices.Contains(evs, "enter_raw") {
		t.Fatalf("Stdin==nil / -n 严禁进入 WithRawTerminal，捕获事件=%v", evs)
	}
}

func TestSession_ExecPrivileged_RawCommandEscapeCharAndHelpText(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	pl := mustPlanWithAuth(t, agentAuth, false)
	noneEsc, err := option.ParseEscapeChar("none")
	if err != nil {
		t.Fatalf("ParseEscapeChar(none): %v", err)
	}

	termNone := sim.NewSimTerminalPort(true, 100, 30)
	termNone.SetInput([]byte("cmd\r~."))
	termNone.SetBlockInputAfterData(false)
	escNone := &deterministicEscapeEscalator{stopOnStdinToken: "~.", outPayload: []byte("raw-none-ok\n")}
	rigNone, cleanupNone := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: escNone, terminal: termNone,
	})
	defer cleanupNone()
	outNone, err := rigNone.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, NodeID: "web-priv", RequestTTY: ucsess.RequestTTYYes, Stdin: bytes.NewReader(nil),
		EscapeChar: algebraic.Some(noneEsc),
		Privilege:  mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "vim", "root", false),
	})
	if err != nil {
		t.Fatalf("ExecPrivileged(EscapeChar=none) 失败: %v", err)
	}
	requireCompletedExitCode(t, outNone, 0)
	if escNone.hupSent.Load() || !strings.Contains(escNone.receivedStdin.String(), "~.") {
		t.Fatalf("EscapeChar=none 必须禁用 ~. 断连并透传 ~.: hup=%v stdin=%q", escNone.hupSent.Load(), escNone.receivedStdin.String())
	}

	termHelp := sim.NewSimTerminalPort(true, 100, 30)
	termHelp.SetInput([]byte("\r~?\r~."))
	termHelp.SetBlockInputAfterData(false)
	escHelp := &deterministicEscapeEscalator{outPayload: []byte("raw-help-out\n")}
	rigHelp, cleanupHelp := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: escHelp, terminal: termHelp,
	})
	defer cleanupHelp()
	outHelp, err := rigHelp.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, NodeID: "web-priv", RequestTTY: ucsess.RequestTTYYes, Stdin: bytes.NewReader(nil),
		EscapeHelpText: "CUSTOM_PRIV_ESCAPE_HELP\r\n",
		Privilege:      mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "vim", "root", false),
	})
	if err != nil {
		t.Fatalf("ExecPrivileged(EscapeHelpText) 失败: %v", err)
	}
	requireCompletedExitCode(t, outHelp, 255)
	if !strings.Contains(string(termHelp.Output()), "CUSTOM_PRIV_ESCAPE_HELP") {
		t.Fatalf("~? 未渲染自定义 EscapeHelpText，实际终端输出=%q", string(termHelp.Output()))
	}

	termSSH := sim.NewSimTerminalPort(true, 100, 30)
	termSSH.SetInput([]byte("echo\r~."))
	termSSH.SetBlockInputAfterData(false)
	escSSH := &deterministicEscapeEscalator{stopOnStdinToken: "~.", outPayload: []byte("ssh-none-ok\n")}
	rigSSH, cleanupSSH := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: escSSH, terminal: termSSH,
	})
	defer cleanupSSH()
	polNone := mustPolicyFromLayer(t, option.UnsetOptionLayer().WithEscapeChar(noneEsc).WithRequestTTY(option.RequestTTYYes))
	outSSH, err := rigSSH.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI: true, Plan: pl, NodeID: "web-priv", Policy: polNone,
		ExplicitCommand: algebraic.Some(mustSimpleCmdPlan(t, "vim")),
		PrivilegePolicy: algebraic.Some(mustSudoPolicy(t, true)),
		Stdin:           bytes.NewReader(nil),
	})
	if err != nil {
		t.Fatalf("RunExplicitSSHSession(-e none -t --sudo) 失败: %v", err)
	}
	requireCompletedExitCode(t, outSSH, 0)
	if escSSH.hupSent.Load() || !strings.Contains(escSSH.receivedStdin.String(), "~.") {
		t.Fatalf("RunExplicitSSHSession(-e none -t --sudo) 未透传 EscapeChar=none: hup=%v stdin=%q", escSSH.hupSent.Load(), escSSH.receivedStdin.String())
	}
}

func TestSession_InteractivePrivileged_HeadlessForceTTYCancelableStdin(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	pl := mustPlanWithAuth(t, agentAuth, false)
	blockedCh := make(chan struct{})
	term := &headlessCancelableTermPort{initialData: []byte("whoami\n"), blockedCh: blockedCh}
	esc := &deterministicEscapeEscalator{
		waitBeforeEOF: blockedCh,
		outPayload:    []byte("elevated-headless-out\n"),
	}
	rig, cleanup := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: esc, terminal: term,
	})
	defer cleanup()

	rawIn := &spyRawStdinCloser{}
	var outBuf, errBuf bytes.Buffer
	out, err := rig.svc.Interactive(ctx, ucsess.InteractiveRequest{
		Plan: pl, NodeID: "web-priv", RequestTTY: ucsess.RequestTTYForce,
		PrivilegePolicy: algebraic.Some(mustSudoPolicy(t, true)),
		Stdin:           rawIn, Stdout: &outBuf, Stderr: &errBuf,
	})
	if err != nil {
		t.Fatalf("headless -tt Interactive(--sudo) 失败: %v", err)
	}
	requireCompletedExitCode(t, out, 0)
	if outBuf.String() != "elevated-headless-out\n" || esc.receivedStdin.String() != "whoami\n" {
		t.Fatalf("headless -tt 流内容不匹配: stdin=%q stdout=%q", esc.receivedStdin.String(), outBuf.String())
	}
	if term.rawCalls.Load() != 0 || term.wrapCalls.Load() != 1 || !term.ctxCanceled.Load() {
		t.Fatalf("headless -tt 应走 WrapCancelableStdin 而非 Raw-TTY: raw=%d wrap=%d canceled=%v",
			term.rawCalls.Load(), term.wrapCalls.Load(), term.ctxCanceled.Load())
	}
	if term.wrapClosed.Load() || rawIn.closed.Load() {
		t.Fatalf("headless -tt 严禁关闭 stdin 或 ContextReader: wrapClosed=%v rawClosed=%v", term.wrapClosed.Load(), rawIn.closed.Load())
	}
	if pty, ok := esc.lastPTY.Get(); !ok || pty.Size().Cols() != 80 || pty.Size().Rows() != 24 {
		t.Fatalf("headless -tt 期望 80x24 PTY，实际 ok=%v pty=%+v", ok, pty)
	}
}

func TestSession_ExecPrivilegedWithSpill_NonRetryableAndFallbackNoRedundantProbe(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rfs := sim.NewSimRemoteFS(clk)
	aliceHome := mustP2RemotePath(t, "/home/alice")
	if err := rfs.MkdirAll(ctx, aliceHome, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	payload := bytes.Repeat([]byte("P"), 64)
	dialer := &spillTestDialer{rfs: rfs, homeDir: aliceHome, stdout: payload}
	esc := &permDeniedSpillEscalator{payload: payload}
	recUI := &recordingSessionUI{inner: sim.NewSimInteractionPort(true)}
	rig, cleanup := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileDirectOperator, dialer: dialer, escalator: esc, interaction: recUI,
	})
	defer cleanup()

	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	pl := mustPlanWithAuth(t, agentAuth, false)
	res, err := rig.svc.ExecPrivilegedWithSpill(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, NodeID: "web-priv",
		Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false),
	}, ucsess.RemoteSpillSpec{Enabled: true, MaxInlineBytes: 16})
	if !errors.Is(err, ports.ErrPermissionDenied) || res.Outcome.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("期望 ErrPermissionDenied + OutcomeNotStarted，实际 out=%#v err=%v", res.Outcome, err)
	}
	if esc.calls.Load() != 1 || len(recUI.secrets) != 0 || !res.Spill.Spilled || dialer.rfsOpens.Load() != 2 {
		t.Fatalf("非重试启动前失败应执行终态落盘且零重试零弹窗: calls=%d prompts=%d spilled=%v rfsOpens=%d",
			esc.calls.Load(), len(recUI.secrets), res.Spill.Spilled, dialer.rfsOpens.Load())
	}

	muxSock := &directTTYMuxSocket{directTTY: true}
	countDialer := &countingOpenSessionDialer{inner: sim.NewSimDialer(clk, sim.NewSeededRand(1))}
	spyEsc := &interactiveSpyEscalator{inner: sim.NewSimPrivilegeEscalator(), outPayload: []byte("fallback-ok\n")}
	term := sim.NewSimTerminalPort(true, 80, 24)
	term.SetInput([]byte("q\r"))
	term.SetBlockInputAfterData(false)
	rigFB, cleanupFB := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileDirectOperator, dialer: countDialer, muxSocket: muxSock,
		escalator: spyEsc, terminal: term,
	})
	defer cleanupFB()

	cpPath, err := option.ParseControlPath("/tmp/xops-mux-rawcmd-fallback.sock")
	if err != nil {
		t.Fatalf("ParseControlPath: %v", err)
	}
	posixProf, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectPOSIX), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
	})
	if err != nil {
		t.Fatalf("NewLaunchProfile: %v", err)
	}
	posixCmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: posixProf, Command: "top",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan: %v", err)
	}
	posixPriv, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: ports.PrivilegeMethodSudo, Command: posixCmd, NonInteractive: true,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeRequest: %v", err)
	}
	ctrlPlan := mustPlanWithControl(t, option.UnsetControlPolicy().WithMaster(option.ControlMasterAuto).WithPath(cpPath), false)
	outFB, err := rigFB.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: ctrlPlan, NodeID: "node-mux-raw", RequestTTY: ucsess.RequestTTYYes, Stdin: bytes.NewReader(nil),
		Privilege: posixPriv,
	})
	if err != nil {
		t.Fatalf("ExecPrivileged(auto fallback) 失败: %v", err)
	}
	requireCompletedExitCode(t, outFB, 0)
	if !muxSock.muxClosed.Load() || countDialer.openCount.Load() != 1 {
		t.Fatalf("回退直连池后应关闭 mux 且仅打开 1 次会话（无冗余 DirectTTY 探测）: muxClosed=%v openCount=%d",
			muxSock.muxClosed.Load(), countDialer.openCount.Load())
	}
}

func TestSession_Privilege_PostCallbackTeardownPreservesCompletedOutcome(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	pl := mustPlanWithAuth(t, agentAuth, false)

	baseUI := sim.NewSimInteractionPort(true)
	baseUI.SetReplies("", []byte("teardown-pw"))
	ui := &teardownErrPromptUI{inner: baseUI, teardownErr: ports.ErrClosed}

	term := sim.NewSimTerminalPort(true, 100, 30)
	term.SetInput([]byte("q\r"))
	term.SetBlockInputAfterData(false)
	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword([]byte("teardown-pw"))
	spyEsc := &interactiveSpyEscalator{inner: simEsc, outPayload: []byte("done\n")}
	rig, cleanup := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: spyEsc, terminal: term, interaction: ui,
	})
	defer cleanup()

	outStream, errStream := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, NodeID: "web-priv", RequestTTY: ucsess.RequestTTYNo, PromptMode: ports.PrivilegePromptForce,
		Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false),
	})
	if !errors.Is(errStream, ports.ErrClosed) {
		t.Fatalf("ExecPrivileged(stream) 期望透传后置错误 ErrClosed，实际=%v", errStream)
	}
	requireCompletedExitCode(t, outStream, 0)

	baseUI.SetReplies("", []byte("teardown-pw"))
	term.SetInput([]byte("q\r"))
	outRaw, errRaw := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, NodeID: "web-priv", RequestTTY: ucsess.RequestTTYYes, Stdin: bytes.NewReader(nil),
		PromptMode: ports.PrivilegePromptForce,
		Privilege:  mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "top", "root", false),
	})
	if !errors.Is(errRaw, ports.ErrClosed) {
		t.Fatalf("ExecPrivileged(raw) 期望透传后置错误 ErrClosed，实际=%v", errRaw)
	}
	requireCompletedExitCode(t, outRaw, 0)

	baseUI.SetReplies("", []byte("teardown-pw"))
	term.SetInput([]byte("exit\r"))
	outInt, errInt := rig.svc.Interactive(ctx, ucsess.InteractiveRequest{
		Plan: pl, NodeID: "web-priv", RequestTTY: ucsess.RequestTTYYes,
		PrivilegePolicy: algebraic.Some(mustSudoPolicy(t, false)),
		PromptMode:      ports.PrivilegePromptForce,
	})
	if !errors.Is(errInt, ports.ErrClosed) {
		t.Fatalf("Interactive(--sudo) 期望透传后置错误 ErrClosed，实际=%v", errInt)
	}
	requireCompletedExitCode(t, outInt, 0)
}
