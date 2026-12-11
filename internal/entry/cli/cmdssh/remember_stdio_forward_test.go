package cmdssh

import (
	"bytes"
	"context"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

type m3WhiteboxStub struct {
	prepStub
	resolveCalls   int
	lastStdioReq   engine.StdioForwardRequest
	lastForwardReq engine.StartForwardRequest
	rememberCalled bool
	onStartForward func()
}

var (
	_ sshExecClient        = (*m3WhiteboxStub)(nil)
	_ stdioForwardClient   = (*m3WhiteboxStub)(nil)
	_ tunnelClient         = (*m3WhiteboxStub)(nil)
	_ targetResolverClient = (*m3WhiteboxStub)(nil)
)

func (s *m3WhiteboxStub) ResolveTarget(_ context.Context, _ engine.ResolveTargetRequest) (res engine.ResolvedTarget, err error) {
	s.resolveCalls++
	return res, nil
}

func (s *m3WhiteboxStub) RememberTarget(_ context.Context, _ engine.RememberTargetRequest) (res engine.RememberTargetResult, err error) {
	s.rememberCalled = true
	return res, nil
}

func (s *m3WhiteboxStub) StartForward(_ context.Context, req engine.StartForwardRequest) (info engine.ForwardInfo, err error) {
	s.lastForwardReq = req
	if s.onStartForward != nil {
		s.onStartForward()
	}
	return info, nil
}

func (s *m3WhiteboxStub) Exec(context.Context, engine.ExecRequest) (execution.ExecutionOutcome, error) {
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}

func (s *m3WhiteboxStub) ExecPrivileged(context.Context, engine.PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}

func (s *m3WhiteboxStub) RunStdioForward(_ context.Context, req engine.StdioForwardRequest) (execution.ExecutionOutcome, error) {
	s.lastStdioReq = req
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}

func newM3WhiteboxRT(interactiveRemember bool) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{
		Stdout:          &stdout,
		Stderr:          &stderr,
		ShutdownTimeout: time.Second,
	}
	if interactiveRemember {
		rt.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{InteractiveRememberActive: true}, nil
		}
	}
	return rt, &stdout, &stderr
}

func TestCmdSSH_StdioForwardNoCommandAndSessionTypeNoneCoreOrchestrator(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	stub1 := &m3WhiteboxStub{}
	rt1, _, _ := newM3WhiteboxRT(false)
	parsedStdio := SSHCommandArgs{
		TargetSpec:   "ops@10.0.0.1",
		StdioForward: "10.0.0.2:22",
		Remember:     clikit.RememberFlags{Enabled: true, AliasSet: true, AliasRaw: "stdio1"},
	}
	if code := dispatchSSHRunnerWith(ctx, rt1, stub1, parsedStdio, false, nil); code != clikit.ExitOK {
		t.Fatalf("非 TTY runSSHStdioForward 期望 ExitOK，实际=%d", code)
	}
	if m, ok := stub1.lastStdioReq.RememberMode.Get(); !ok || m != engine.RememberAlways || !stub1.lastStdioReq.RememberAllowNonInteractive || stub1.lastStdioReq.RememberAlias != "stdio1" {
		t.Fatalf("StdioForwardRequest 记忆透传失配: mode=%v allowNonInt=%v alias=%q", stub1.lastStdioReq.RememberMode, stub1.lastStdioReq.RememberAllowNonInteractive, stub1.lastStdioReq.RememberAlias)
	}
	if stub1.resolveCalls != 0 || stub1.rememberCalled {
		t.Fatalf("不应触发 post-exit ResolveTarget/RememberTarget: resolve=%d remember=%v", stub1.resolveCalls, stub1.rememberCalled)
	}

	ep, _ := netaddr.ParseEndpoint("10.0.0.1:22")
	unset := option.UnsetOptionLayer()
	nonePol, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep,
		unset.WithSessionType(option.SessionTypeNone), unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	resolveNone := func(context.Context, engine.ResolveTargetRequest) (res engine.ResolvedTarget, pol option.EffectivePolicy, err error) {
		return res, nonePol, nil
	}
	fwdSpec, err := engine.NewForwardSpec(engine.ForwardLocal, "127.0.0.1:8080", "127.0.0.1:80")
	if err != nil {
		t.Fatalf("NewForwardSpec: %v", err)
	}

	tCtx2, cancel2 := context.WithCancel(ctx)
	stub2 := &m3WhiteboxStub{onStartForward: cancel2}
	rt2, _, _ := newM3WhiteboxRT(false)
	parsedNone := SSHCommandArgs{
		TargetSpec: "ops@10.0.0.1",
		Forwards:   []engine.ForwardSpec{fwdSpec},
		Remember:   clikit.RememberFlags{Enabled: true, AliasSet: true, AliasRaw: "stnone1"},
	}
	_ = dispatchSSHRunnerWith(tCtx2, rt2, stub2, parsedNone, false, resolveNone)
	if m, ok := stub2.lastForwardReq.RememberMode.Get(); !ok || m != engine.RememberAlways || !stub2.lastForwardReq.RememberAllowNonInteractive || stub2.lastForwardReq.RememberAlias != "stnone1" {
		t.Fatalf(
			"SessionType=none StartForwardRequest 记忆透传失配: mode=%v allowNonInt=%v alias=%q",
			stub2.lastForwardReq.RememberMode, stub2.lastForwardReq.RememberAllowNonInteractive, stub2.lastForwardReq.RememberAlias,
		)
	}
	if stub2.resolveCalls != 0 || stub2.rememberCalled {
		t.Fatalf("SessionType=none 不应触发 post-exit ResolveTarget/RememberTarget: resolve=%d remember=%v", stub2.resolveCalls, stub2.rememberCalled)
	}

	tCtx3, cancel3 := context.WithCancel(ctx)
	stub3 := &m3WhiteboxStub{onStartForward: cancel3}
	rt3, _, _ := newM3WhiteboxRT(false)
	parsedNoCmd := SSHCommandArgs{
		TargetSpec: "ops@10.0.0.1",
		NoCommand:  true,
		Forwards:   []engine.ForwardSpec{fwdSpec},
		Remember:   clikit.RememberFlags{Enabled: true, AliasSet: true, AliasRaw: "nocmd1"},
	}
	_ = dispatchSSHRunnerWith(tCtx3, rt3, stub3, parsedNoCmd, false, resolveNone)
	if m, ok := stub3.lastForwardReq.RememberMode.Get(); !ok || m != engine.RememberAlways || !stub3.lastForwardReq.RememberAllowNonInteractive || stub3.lastForwardReq.RememberAlias != "nocmd1" {
		t.Fatalf(
			"NoCommand StartForwardRequest 记忆透传失配: mode=%v allowNonInt=%v alias=%q",
			stub3.lastForwardReq.RememberMode, stub3.lastForwardReq.RememberAllowNonInteractive, stub3.lastForwardReq.RememberAlias,
		)
	}
	if stub3.resolveCalls != 0 || stub3.rememberCalled {
		t.Fatalf("NoCommand 不应触发 post-exit ResolveTarget/RememberTarget: resolve=%d remember=%v", stub3.resolveCalls, stub3.rememberCalled)
	}
}
