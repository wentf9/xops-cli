package session_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type spyInteractiveProcessPort struct {
	mu           sync.Mutex
	lookPathMap  map[string]string
	lookPathHits []string
	calls        int
	lastSpec     ports.ProcessSpec
	lastStdinNil bool
	lastStdinRaw []byte
	stdoutOut    []byte
	stderrOut    []byte
	exitStatus   execution.ExitStatus
	runErr       error
}

func (p *spyInteractiveProcessPort) Run(context.Context, ports.ProcessSpec, io.Reader) (ports.ProcessResult, error) {
	var zero ports.ProcessResult
	return zero, ports.ErrUnsupported
}

func (p *spyInteractiveProcessPort) DialStdio(context.Context, ports.ProcessSpec) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}

func (p *spyInteractiveProcessPort) LookPath(file string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lookPathHits = append(p.lookPathHits, file)
	if v, ok := p.lookPathMap[file]; ok {
		return v, nil
	}
	return "", ports.ErrNotFound
}

func (p *spyInteractiveProcessPort) RunInteractive(
	_ context.Context,
	spec ports.ProcessSpec,
	ioCfg ports.InteractiveProcessIO,
) (execution.ExitStatus, error) {
	norm := ioCfg.Normalized()
	var stdinBytes []byte
	if ioCfg.Stdin != nil {
		b, err := io.ReadAll(ioCfg.Stdin)
		if err != nil {
			return nil, err
		}
		stdinBytes = b
	}
	p.mu.Lock()
	p.calls++
	p.lastSpec = spec
	p.lastStdinNil = ioCfg.Stdin == nil
	p.lastStdinRaw = stdinBytes
	outData := bytes.Clone(p.stdoutOut)
	errData := bytes.Clone(p.stderrOut)
	st := p.exitStatus
	rErr := p.runErr
	p.mu.Unlock()
	if rErr != nil {
		return nil, rErr
	}
	if len(outData) > 0 && norm.Stdout != nil {
		_, _ = norm.Stdout.Write(outData)
	}
	if len(errData) > 0 && norm.Stderr != nil {
		_, _ = norm.Stderr.Write(errData)
	}
	if st == nil {
		return execution.NewExitCode(0), nil
	}
	return st, nil
}

type localShellTestRig struct {
	svc     *ucsess.Service
	cluster *sim.SimAuditCluster
	close   func()
}

func newLocalShellTestRig(
	t *testing.T,
	prof gate.PolicyProfileKind,
	blocked []string,
	proc ports.ProcessPort,
	envMap map[string]string,
) *localShellTestRig {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261205)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng)
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		BlockedPatterns:   blocked,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: prof, Policy: pol, AuditSink: sink, Reconciler: cluster, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	p, err := pool.NewPool(context.Background(), pool.PoolConfig{
		Dialer: sim.NewSimDialer(clk, rng.Fork()), Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	id, _ := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "ws", LocalUser: "alice", LocalUID: "1001", HomeDir: "/home/alice",
	})
	var envPort ports.EnvPort
	if envMap != nil {
		envPort = sim.NewSimEnvPort(envMap, id)
	}
	svc, err := ucsess.NewService(ucsess.ServiceConfig{
		Gate: g, Pool: p, Clock: clk, Env: envPort, Process: proc,
	})
	if err != nil {
		_ = p.Close()
		t.Fatalf("NewService: %v", err)
	}
	return &localShellTestRig{svc: svc, cluster: cluster, close: func() { _ = p.Close(); _ = sink.Close() }}
}

func TestSession_RunLocalShellCommand_SecurityModesAndBatchStdin(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	tmpDir, _ := pathalg.ParseLocalDir("/tmp")

	assertRunLocalShellCommandGuards(t, ctx, tmpDir)
	assertRunLocalShellCommandInteractiveAndBatch(t, ctx, tmpDir)
}

const (
	testWinPowerShellRaw   = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	testWinPowerShellCanon = "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
)

func assertRunLocalShellCommandGuards(t *testing.T, ctx context.Context, tmpDir pathalg.LocalDir) {
	t.Helper()
	proc := &spyInteractiveProcessPort{lookPathMap: map[string]string{
		"sh":             "/usr/bin/sh",
		"powershell.exe": testWinPowerShellRaw,
	}}
	rig := newLocalShellTestRig(t, gate.PolicyProfileStrictOperator, []string{"*rm -rf*"}, proc, nil)
	defer rig.close()

	if _, err := rig.svc.RunLocalShellCommand(ctx, ucsess.InteractiveLocalShellCommandRequest{
		ExplicitCLI: false, Command: "echo ok", WorkDir: algebraic.Some(tmpDir),
	}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("ExplicitCLI=false 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := rig.svc.RunLocalShellCommand(ctx, ucsess.InteractiveLocalShellCommandRequest{
		ExplicitCLI: true, ScopedLocalOnly: true, Command: "echo ok", WorkDir: algebraic.Some(tmpDir),
	}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("ScopedLocalOnly=true 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := rig.svc.RunLocalShellCommand(ctx, ucsess.InteractiveLocalShellCommandRequest{
		ExplicitCLI: true, Command: "   ",
	}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("空命令期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := rig.svc.RunLocalShellCommand(ctx, ucsess.InteractiveLocalShellCommandRequest{
		ExplicitCLI: true, Command: "echo hi\x00id",
	}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("含 NUL 命令期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := rig.svc.RunLocalShellCommand(ctx, ucsess.InteractiveLocalShellCommandRequest{
		ExplicitCLI: true, Command: "echo ok | rm -rf /tmp/x", WorkDir: algebraic.Some(tmpDir),
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("blocked_patterns 期望 gate.ErrAuthorizationDenied，实际=%v", err)
	}
	if proc.calls != 0 {
		t.Fatalf("被拦截命令不得触发进程调用，实际 calls=%d", proc.calls)
	}

	rigMCP := newLocalShellTestRig(t, gate.PolicyProfileDirectOperator, nil, nil, nil)
	defer rigMCP.close()
	if _, err := rigMCP.svc.RunLocalShellCommand(ctx, ucsess.InteractiveLocalShellCommandRequest{
		ExplicitCLI: true, Command: "echo ok",
	}); !errors.Is(err, ucsess.ErrPortUnavailable) {
		t.Fatalf("MCP(Process==nil) 期望 ErrPortUnavailable，实际=%v", err)
	}
}

func assertRunLocalShellCommandInteractiveAndBatch(t *testing.T, ctx context.Context, tmpDir pathalg.LocalDir) {
	t.Helper()
	proc := &spyInteractiveProcessPort{
		lookPathMap: map[string]string{
			"sh":             "/usr/bin/sh",
			"powershell.exe": testWinPowerShellRaw,
		},
		stdoutOut:  []byte("stream-out\n"),
		stderrOut:  []byte("stream-err\n"),
		exitStatus: execution.NewExitCode(7),
	}
	rig := newLocalShellTestRig(t, gate.PolicyProfileStrictOperator, nil, proc, nil)
	defer rig.close()

	rawCmd := `echo "$USER" | tr a-z A-Z && ls *.go`
	baseReq := ucsess.InteractiveLocalShellCommandRequest{
		ExplicitCLI: true,
		Command:     rawCmd,
		WorkDir:     algebraic.Some(tmpDir),
		Interactive: true,
		NodeID:      "web-01",
		Stdin:       strings.NewReader("interactive-input\n"),
		Timeout:     algebraic.Some(algebraic.FromStdDuration(10 * time.Second)),
	}
	_, err := rig.svc.RunLocalShellCommand(ctx, baseReq)
	if !errors.Is(err, gate.ErrApprovalRequired) || !errors.Is(err, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("strict_operator 无审批通道期望 ErrApprovalRequired+ErrApprovalChannelUnavailable，实际=%v", err)
	}

	var outBuf, errBuf bytes.Buffer
	approver := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	approver.SetDecision(ports.ApprovalDecisionApproved)
	baseReq.Approver = approver
	baseReq.Stdout, baseReq.Stderr = &outBuf, &errBuf
	st, err := rig.svc.RunLocalShellCommand(ctx, baseReq)
	if err != nil {
		t.Fatalf("RunLocalShellCommand approved failed: %v", err)
	}
	lastReq := approver.LastRequest()
	if !lastReq.IsValid() || lastReq.Envelope().Risk() != security.RiskDangerous || lastReq.Envelope().Binding().Action() != "local_shell_command" {
		t.Fatalf("审批信封失配: valid=%v risk=%v action=%q", lastReq.IsValid(), lastReq.Envelope().Risk(), lastReq.Envelope().Binding().Action())
	}
	assertExitCode(t, st, 7)
	if outBuf.String() != "stream-out\n" || errBuf.String() != "stream-err\n" {
		t.Fatalf("实时流输出失配: out=%q err=%q", outBuf.String(), errBuf.String())
	}
	if proc.lastStdinNil || string(proc.lastStdinRaw) != "interactive-input\n" {
		t.Fatalf("交互态 Stdin 未透传: nil=%v raw=%q", proc.lastStdinNil, string(proc.lastStdinRaw))
	}
	gotWD, hasWD := proc.lastSpec.WorkDir().Get()
	if !hasWD || gotWD.String() != "/tmp" || !slices.Contains(proc.lastSpec.Args(), rawCmd) {
		t.Fatalf("ProcessSpec 失配: cmd=%q args=%v wd=%v", proc.lastSpec.Command(), proc.lastSpec.Args(), proc.lastSpec.WorkDir())
	}

	rigDirect := newLocalShellTestRig(t, gate.PolicyProfileDirectOperator, nil, proc, nil)
	defer rigDirect.close()
	scriptTail := strings.NewReader("get /var/log/next.log\nquit\n")
	stream := mustTestOperationStream(t, sim.NewSeededRand(20261209))
	proc.exitStatus = execution.NewExitCode(0)
	stBatch, err := rigDirect.svc.RunLocalShellCommand(ctx, ucsess.InteractiveLocalShellCommandRequest{
		ExplicitCLI: true, Command: "ls -la | wc -l", WorkDir: algebraic.Some(tmpDir),
		Interactive: false, Stdin: scriptTail, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
		OperationStream: stream,
	})
	if err != nil {
		t.Fatalf("batch RunLocalShellCommand failed: %v", err)
	}
	assertExitCode(t, stBatch, 0)
	if !proc.lastStdinNil || scriptTail.Len() != len("get /var/log/next.log\nquit\n") {
		t.Fatalf("批处理态必须置 Stdin=nil 且零消费脚本行: nil=%v remaining=%d", proc.lastStdinNil, scriptTail.Len())
	}
	assertStreamHasCompletedEvent(t, stream, true)
}

func TestSession_RunInteractiveLocalShell_SecurityAndResolution(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	tmpDir, _ := pathalg.ParseLocalDir("/tmp")

	proc := &spyInteractiveProcessPort{
		lookPathMap: map[string]string{
			"zsh":            "/usr/bin/zsh",
			"powershell.exe": testWinPowerShellRaw,
		},
		stdoutOut: []byte("lshell-ready\n"),
	}
	assertInteractiveLocalShellGuards(t, ctx, proc, tmpDir)
	assertInteractiveLocalShellApprovalAndPriority(t, ctx, proc, tmpDir)
}

func assertInteractiveLocalShellGuards(t *testing.T, ctx context.Context, proc *spyInteractiveProcessPort, tmpDir pathalg.LocalDir) {
	t.Helper()
	rig := newLocalShellTestRig(t, gate.PolicyProfileDirectOperator, nil, proc, map[string]string{"SHELL": "/bin/bash"})
	defer rig.close()

	cases := []ucsess.InteractiveLocalShellRequest{
		{ExplicitCLI: false, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}},
		{ExplicitCLI: true, ScopedLocalOnly: true, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}},
		{ExplicitCLI: true, Stdin: nil, Stdout: &bytes.Buffer{}},
		{ExplicitCLI: true, Stdin: strings.NewReader(""), Stdout: nil},
	}
	for i, req := range cases {
		req.WorkDir = algebraic.Some(tmpDir)
		if _, err := rig.svc.RunInteractiveLocalShell(ctx, req); !errors.Is(err, ucsess.ErrInvalidRequest) {
			t.Fatalf("guard case %d: 期望 ErrInvalidRequest，实际=%v", i, err)
		}
	}

	rigMCP := newLocalShellTestRig(t, gate.PolicyProfileDirectOperator, nil, nil, nil)
	defer rigMCP.close()
	if _, err := rigMCP.svc.RunInteractiveLocalShell(ctx, ucsess.InteractiveLocalShellRequest{
		ExplicitCLI: true, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{},
	}); !errors.Is(err, ucsess.ErrPortUnavailable) {
		t.Fatalf("MCP(Process==nil) 期望 ErrPortUnavailable，实际=%v", err)
	}
}

func assertInteractiveLocalShellApprovalAndPriority(t *testing.T, ctx context.Context, proc *spyInteractiveProcessPort, tmpDir pathalg.LocalDir) {
	t.Helper()
	rigStrict := newLocalShellTestRig(t, gate.PolicyProfileStrictOperator, nil, proc, map[string]string{"SHELL": "/bin/bash"})
	defer rigStrict.close()
	req := ucsess.InteractiveLocalShellRequest{
		ExplicitCLI: true, ShellOverride: "zsh", WorkDir: algebraic.Some(tmpDir),
		Stdin: strings.NewReader("exit\n"), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}
	_, err := rigStrict.svc.RunInteractiveLocalShell(ctx, req)
	if !errors.Is(err, gate.ErrApprovalRequired) || !errors.Is(err, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("lshell 无审批通道期望 ErrApprovalRequired+ErrApprovalChannelUnavailable，实际=%v", err)
	}
	var out1 bytes.Buffer
	approver := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	approver.SetDecision(ports.ApprovalDecisionApproved)
	req.Approver, req.Stdout = approver, &out1
	st, err := rigStrict.svc.RunInteractiveLocalShell(ctx, req)
	if err != nil {
		t.Fatalf("RunInteractiveLocalShell approved failed: %v", err)
	}
	lastReq := approver.LastRequest()
	if !lastReq.IsValid() || lastReq.Envelope().Risk() != security.RiskDangerous || lastReq.Envelope().Binding().Action() != "local_interactive_shell" {
		t.Fatalf("lshell 审批信封失配: valid=%v risk=%v action=%q", lastReq.IsValid(), lastReq.Envelope().Risk(), lastReq.Envelope().Binding().Action())
	}
	assertExitCode(t, st, 0)
	if proc.lastSpec.Command() != "/usr/bin/zsh" || out1.String() != "lshell-ready\n" {
		t.Fatalf("ShellOverride 执行失配: cmd=%q out=%q", proc.lastSpec.Command(), out1.String())
	}

	wantEnvShell, wantDefaultShell := "/bin/bash", "/bin/sh"
	if runtime.GOOS == "windows" {
		wantEnvShell, wantDefaultShell = testWinPowerShellCanon, testWinPowerShellCanon
	}

	rigEnv := newLocalShellTestRig(t, gate.PolicyProfileDirectOperator, nil, proc, map[string]string{"SHELL": "/bin/bash"})
	defer rigEnv.close()
	if _, err := rigEnv.svc.RunInteractiveLocalShell(ctx, ucsess.InteractiveLocalShellRequest{
		ExplicitCLI: true, WorkDir: algebraic.Some(tmpDir), Stdin: strings.NewReader("exit\n"), Stdout: &bytes.Buffer{},
	}); err != nil || proc.lastSpec.Command() != wantEnvShell {
		t.Fatalf("Env SHELL 执行失配: cmd=%q want=%q err=%v", proc.lastSpec.Command(), wantEnvShell, err)
	}

	rigDefault := newLocalShellTestRig(t, gate.PolicyProfileDirectOperator, nil, proc, map[string]string{})
	defer rigDefault.close()
	if _, err := rigDefault.svc.RunInteractiveLocalShell(ctx, ucsess.InteractiveLocalShellRequest{
		ExplicitCLI: true, WorkDir: algebraic.Some(tmpDir), Stdin: strings.NewReader("exit\n"), Stdout: &bytes.Buffer{},
	}); err != nil || proc.lastSpec.Command() != wantDefaultShell {
		t.Fatalf("Default shell 执行失配: cmd=%q want=%q err=%v", proc.lastSpec.Command(), wantDefaultShell, err)
	}
}

type recordingPTYDialer struct {
	inner   *spyDialer
	mu      sync.Mutex
	lastCmd execution.CommandPlan
}

func (d *recordingPTYDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	conn, err := d.inner.DialHop(ctx, hop, dig, parent)
	if err != nil {
		return nil, err
	}
	return &recordingPTYConn{TransportConn: conn, owner: d}, nil
}

type recordingPTYConn struct {
	ports.TransportConn
	owner *recordingPTYDialer
}

func (c *recordingPTYConn) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	sess, err := c.TransportConn.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	return &recordingPTYSession{RemoteSession: sess, owner: c.owner}, nil
}

type recordingPTYSession struct {
	ports.RemoteSession
	owner *recordingPTYDialer
}

func (s *recordingPTYSession) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	s.owner.mu.Lock()
	s.owner.lastCmd = cmd
	s.owner.mu.Unlock()
	return s.RemoteSession.Start(ctx, cmd, streams)
}

func (d *recordingPTYDialer) capturedCommand() execution.CommandPlan {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lastCmd
}

func newWorkDirPTYRig(
	t *testing.T,
	probe ports.ShellProbePort,
	term *sim.SimTerminalPort,
	esc ports.PrivilegeEscalationPort,
) (*ucsess.Service, *recordingPTYDialer, func()) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261206)
	auditSink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileDirectOperator, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	dialer := &recordingPTYDialer{inner: &spyDialer{remoteGreeting: "vim-ready\n"}}
	p, err := pool.NewPool(context.Background(), pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng.Fork()})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	id, _ := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "ws", LocalUser: "alice", LocalUID: "1001", HomeDir: "/home/alice",
	})
	svc, err := ucsess.NewService(ucsess.ServiceConfig{
		Gate: g, Pool: p, Clock: clk,
		Env:        sim.NewSimEnvPort(map[string]string{"TERM": "xterm-256color"}, id),
		Terminal:   term,
		ShellProbe: probe,
		Escalator:  esc,
	})
	if err != nil {
		_ = p.Close()
		t.Fatalf("NewService: %v", err)
	}
	return svc, dialer, func() { _ = p.Close(); _ = auditSink.Close() }
}

func TestSession_ExecAndExecPrivileged_WorkDirAutoProbeAndPTY(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	connPlan := mustTestPlan(t, "")

	assertExecPOSIXWorkDirProbeAndPTY(t, ctx, connPlan)
	assertExecWindowsSFTPWorkDirProbe(t, ctx, connPlan)
	assertExecPrivilegedWorkDirProbeAndPTY(t, ctx, connPlan)
}

func assertExecPOSIXWorkDirProbeAndPTY(t *testing.T, ctx context.Context, connPlan plan.SealedConnectionPlan) {
	t.Helper()
	posixRes, _ := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectPOSIX, Interpreter: execution.InterpreterSH, OSFamily: "linux", ProbeStage: 1,
	})
	term := sim.NewSimTerminalPort(true, 100, 30)
	sz2, _ := ports.NewTerminalSize(132, 42)
	term.QueueResize(sz2)
	term.SetInput([]byte(":q\r"))
	term.SetBlockInputAfterData(false)

	svc, dialer, closeFn := newWorkDirPTYRig(t, sim.NewSimShellProbe(posixRes), term, nil)
	defer closeFn()

	wdLog, _ := pathalg.ParseAbsRemotePath("/var/log")
	vimCmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "vim app.log", PTY: true,
	})
	if err != nil {
		t.Fatalf("NewCommandPlan: %v", err)
	}
	out, err := svc.Exec(ctx, ucsess.ExecRequest{
		Plan:       connPlan,
		Command:    vimCmd,
		WorkDir:    algebraic.Some(wdLog),
		Stdin:      strings.NewReader(""),
		Stdout:     &bytes.Buffer{},
		Stderr:     &bytes.Buffer{},
		RequestTTY: ucsess.RequestTTYAuto,
	})
	if err != nil {
		t.Fatalf("Exec(WorkDir+Probe+PTY) 失败: %v", err)
	}
	assertSucceededOutcome(t, out)
	rendered, _ := dialer.capturedCommand().RenderCommand()
	if rendered != "cd -- '/var/log' || exit $?; vim app.log" {
		t.Fatalf("POSIX WorkDir 渲染失配: %q", rendered)
	}
	ptyReq, hasPTY := dialer.inner.seenPTY.Get()
	if !hasPTY || !dialer.inner.usedPipes || ptyReq.Size().Cols() != 100 || len(dialer.inner.seenResizes) != 1 {
		t.Fatalf("交互 PTY Relay 失配: hasPTY=%v pipes=%v resizes=%v", hasPTY, dialer.inner.usedPipes, dialer.inner.seenResizes)
	}
	if !strings.Contains(string(term.Output()), "vim-ready\n:q\r") {
		t.Fatalf("终端中继输出失配: %q", string(term.Output()))
	}

	lsCmd, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "ls",
	})
	var stdoutBuf bytes.Buffer
	if _, err := svc.Exec(ctx, ucsess.ExecRequest{
		Plan: connPlan, Command: lsCmd, WorkDir: algebraic.Some(wdLog),
		Stdin: nil, Stdout: &stdoutBuf, Stderr: &bytes.Buffer{}, RequestTTY: ucsess.RequestTTYNo,
	}); err != nil {
		t.Fatalf("Exec(batch WorkDir+Probe) 失败: %v", err)
	}
	if renderedBatch, _ := dialer.capturedCommand().RenderCommand(); renderedBatch != "cd -- '/var/log' || exit $?; ls" {
		t.Fatalf("批处理 POSIX 渲染失配: %q", renderedBatch)
	}
	if dialer.inner.seenPTY.IsSome() {
		t.Fatalf("RequestTTYNo 不应分配 PTY")
	}
}

func assertExecWindowsSFTPWorkDirProbe(t *testing.T, ctx context.Context, connPlan plan.SealedConnectionPlan) {
	t.Helper()
	wdWin, _ := pathalg.ParseRemotePath("/C:/Windows")
	wdRoot, _ := pathalg.ParseRemotePath("/C:/")
	dirCmd, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "dir",
	})

	const psPrologue = "[Console]::InputEncoding = [Console]::OutputEncoding = $OutputEncoding = [System.Text.UTF8Encoding]::new($false); $ProgressPreference = 'SilentlyContinue'; "
	cases := []struct {
		name    string
		dialect execution.LaunchDialect
		interp  execution.Interpreter
		wd      pathalg.RemotePath
		want    string
	}{
		{"cmd_dir", execution.DialectCmd, execution.InterpreterCmd, wdWin, "(cd /d C:/Windows || exit 1) && dir"},
		{"cmd_root", execution.DialectCmd, execution.InterpreterCmd, wdRoot, "(cd /d C:/ || exit 1) && dir"},
		{"ps_dir", execution.DialectPowerShell, execution.InterpreterPowerShell, wdWin, psPrologue + "Set-Location -LiteralPath 'C:/Windows' -ErrorAction Stop; dir"},
		{"ps_root", execution.DialectPowerShell, execution.InterpreterPowerShell, wdRoot, psPrologue + "Set-Location -LiteralPath 'C:/' -ErrorAction Stop; dir"},
	}
	for _, tc := range cases {
		probeRes, _ := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
			Dialect: tc.dialect, Interpreter: tc.interp, OSFamily: "windows", ProbeStage: 2,
		})
		svc, dialer, closeFn := newWorkDirPTYRig(t, sim.NewSimShellProbe(probeRes), nil, nil)
		_, err := svc.Exec(ctx, ucsess.ExecRequest{
			Plan: connPlan, Command: dirCmd, WorkDir: algebraic.Some(tc.wd),
			Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, RequestTTY: ucsess.RequestTTYNo,
		})
		closeFn()
		if err != nil {
			t.Fatalf("Windows case %s failed: %v", tc.name, err)
		}
		if rendered, _ := dialer.capturedCommand().RenderCommand(); rendered != tc.want {
			t.Fatalf("Windows case %s 渲染失配: got=%q want=%q", tc.name, rendered, tc.want)
		}
	}
}

func assertExecPrivilegedWorkDirProbeAndPTY(t *testing.T, ctx context.Context, connPlan plan.SealedConnectionPlan) {
	t.Helper()
	posixRes, _ := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectPOSIX, Interpreter: execution.InterpreterSH, OSFamily: "linux", ProbeStage: 1,
	})
	term := sim.NewSimTerminalPort(true, 110, 34)
	sz2, _ := ports.NewTerminalSize(140, 44)
	term.QueueResize(sz2)
	term.SetInput([]byte("q"))
	term.SetBlockInputAfterData(false)

	spyEsc := &interactiveSpyEscalator{
		inner:      sim.NewSimPrivilegeEscalator(),
		outPayload: []byte("root-less-ready\n"),
	}
	svc, _, closeFn := newWorkDirPTYRig(t, sim.NewSimShellProbe(posixRes), term, spyEsc)
	defer closeFn()

	sudoPol := mustSudoPolicy(t, true)
	wdLog, _ := pathalg.ParseAbsRemotePath("/var/log")
	lessCmd, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "less syslog", PTY: true,
	})
	out, err := svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan:       connPlan,
		Policy:     algebraic.Some(sudoPol),
		Command:    algebraic.Some(lessCmd),
		WorkDir:    algebraic.Some(wdLog),
		Stdin:      strings.NewReader(""),
		Stdout:     &bytes.Buffer{},
		Stderr:     &bytes.Buffer{},
		RequestTTY: ucsess.RequestTTYAuto,
	})
	if err != nil {
		t.Fatalf("ExecPrivileged(WorkDir+Probe+PTY) 失败: %v", err)
	}
	assertSucceededOutcome(t, out)
	spyEsc.mu.Lock()
	gotReq, gotPTY, calls := spyEsc.lastReq, spyEsc.lastPTY, spyEsc.streamCalls
	spyEsc.mu.Unlock()
	if calls != 1 || gotReq.Mode() != ports.PrivilegeStreamModeCommand {
		t.Fatalf("提权流调用失配: calls=%d mode=%v", calls, gotReq.Mode())
	}
	cmdOpt, hasCmd := gotReq.Command().Get()
	if !hasCmd {
		t.Fatalf("PrivilegeStreamRequest 缺少 Command")
	}
	if rendered, _ := cmdOpt.RenderCommand(); rendered != "cd -- '/var/log' || exit $?; less syslog" {
		t.Fatalf("提权 POSIX WorkDir 渲染失配: %q", rendered)
	}
	if ptyReq, ok := gotPTY.Get(); !ok || ptyReq.Size().Cols() != 110 {
		t.Fatalf("提权 PTY 尺寸失配: ok=%v pty=%+v", ok, ptyReq)
	}
	if !strings.Contains(string(term.Output()), "root-less-ready\n") {
		t.Fatalf("提权终端中继输出失配: %q", string(term.Output()))
	}
}

func assertExitCode(t *testing.T, st execution.ExitStatus, want int32) {
	t.Helper()
	ec, ok := st.(*execution.ExitCode)
	if !ok {
		t.Fatalf("期望 *execution.ExitCode，实际=%T (%v)", st, st)
	}
	if code, valid := ec.Code(); !valid || code != want {
		t.Fatalf("退出码失配: got=(%d, %v), want=%d", code, valid, want)
	}
}
