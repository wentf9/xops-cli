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

// TestSession_ExecPrivileged_StdinNilNeverEntersRawTerminal 验证红队缺陷 1 回归：
// 在交互式 TerminalPort 上，无论 ExecPrivileged(Stdin:nil) 还是 ssh -n -t/-tt --sudo（StdinNull=true），
// 都绝不进入 WithRawTerminal 或 WithPrivilegedStream，并把命令输出干净写入 req.Stdout。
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

	// 同步验证 ssh -n -t --sudo（Policy.StdinNull=true 剥离非空 Stdin）绝不进入 Raw-TTY 且不读取原始 Stdin。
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

// TestSession_ExecPrivileged_RawCommandEscapeCharAndHelpText 验证红队缺陷 2 回归：
//  1. ExecPrivileged Raw-TTY 携带 EscapeChar=none 时禁用 ~. 断连并将字节原样送达远端（退出码 0）；
//  2. ExecPrivileged Raw-TTY 携带自定义 EscapeHelpText 时 ~? 渲染该本地化帮助文本；
//  3. RunExplicitSSHSession 显式命令提权路径完整透传 Policy.EscapeChar=none 至 ExecPrivileged。
func TestSession_ExecPrivileged_RawCommandEscapeCharAndHelpText(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	pl := mustPlanWithAuth(t, agentAuth, false)
	noneEsc, err := option.ParseEscapeChar("none")
	if err != nil {
		t.Fatalf("ParseEscapeChar(none): %v", err)
	}

	// 1. 直接 ExecPrivileged Raw-TTY + EscapeChar=none：~. 原样透传远端，不发 HUP，退出码 0。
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

	// 2. 直接 ExecPrivileged Raw-TTY + 自定义 EscapeHelpText：~? 输出自定义文本，随后 ~. 断连返回 255。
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

	// 3. RunExplicitSSHSession(-e none -t --sudo host cmd) 透传 EscapeChar=none。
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

// TestSession_InteractivePrivileged_HeadlessForceTTYCancelableStdin 验证红队缺陷 3 回归：
// 无头 -tt 提权 Shell（IsInteractive()==false, RequestTTYForce）经 WrapCancelableStdin 包装为 ContextReader，
// 远端退出时通过作用域取消唤醒阻塞 stdin、不关闭原始或包装 stdin，且零协程泄漏。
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

// TestSession_ExecPrivilegedWithSpill_NonRetryableAndFallbackNoRedundantProbe 验证红队缺陷 4 回归：
//  1. ExecPrivilegedWithSpill 在 OnDemand(WillRetryOnAuth=true) 下遇不可重试 ErrPermissionDenied 时仍正常执行后置落盘；
//  2. Raw-TTY 提权单命令在 ControlMaster=auto 命中 DirectTTY 并经 WithoutLeafControlPolicy 回退至直连池租约后，
//     仅打开 1 次会话（零冗余 DirectTTY 探测）。
func TestSession_ExecPrivilegedWithSpill_NonRetryableAndFallbackNoRedundantProbe(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// 1. OnDemand(WillRetryOnAuth=true) + Round-1 ErrPermissionDenied（不可重试）-> 仍触发终态落盘。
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

	// 2. Raw-TTY 提权单命令 ControlMaster=auto 命中 DirectTTY 回退池直连后，直连池仅调用 1 次 OpenSession（零冗余探测）。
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

// TestSession_Privilege_PostCallbackTeardownPreservesCompletedOutcome 验证 ADR-016 联动不变量：
// 当远端提权命令或交互提权已成功执行完毕（OutcomeCompleted）而外层 PromptSecret 后置清理返回错误时，
// ExecPrivileged（流式与 Raw-TTY）与 Interactive(--sudo) 均必须保留 OutcomeCompleted 且忠实透传后置错误，
// 严禁覆写为可重试的 OutcomeNotStarted。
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

	// 1. 流式 ExecPrivileged：保留 OutcomeCompleted(0) 且返回 ports.ErrClosed。
	outStream, errStream := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, NodeID: "web-priv", RequestTTY: ucsess.RequestTTYNo, PromptMode: ports.PrivilegePromptForce,
		Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false),
	})
	if !errors.Is(errStream, ports.ErrClosed) {
		t.Fatalf("ExecPrivileged(stream) 期望透传后置错误 ErrClosed，实际=%v", errStream)
	}
	requireCompletedExitCode(t, outStream, 0)

	// 2. Raw-TTY ExecPrivileged：保留 OutcomeCompleted(0) 且返回 ports.ErrClosed。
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

	// 3. 交互提权 Interactive(--sudo)：保留 OutcomeCompleted(0) 且返回 ports.ErrClosed。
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
