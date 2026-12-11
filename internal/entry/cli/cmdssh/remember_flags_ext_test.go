package cmdssh_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh"
)

type rememberSSHStub struct {
	sshStub
	lastRunSSH     engine.RunSSHRequest
	lastPrivExec   engine.PrivilegeExecRequest
	rememberCalled bool
}

func (s *rememberSSHStub) RunSSH(_ context.Context, req engine.RunSSHRequest) (execution.ExecutionOutcome, error) {
	s.lastRunSSH = req
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}

func (s *rememberSSHStub) ExecPrivileged(_ context.Context, req engine.PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
	s.lastPrivExec = req
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}

func (s *rememberSSHStub) RememberTarget(_ context.Context, _ engine.RememberTargetRequest) (res engine.RememberTargetResult, err error) {
	s.rememberCalled = true
	return res, nil
}

func newRememberSSHRuntime(stub *rememberSSHStub, interactiveRemember bool) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	return &clikit.Runtime{
		Stdout:          &stdout,
		Stderr:          &stderr,
		ShutdownTimeout: time.Second,
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			h := sshHandle(stub)
			h.InteractiveRememberActive = interactiveRemember
			return h, nil
		},
	}, &stdout, &stderr
}

func TestCmdSSH_ExecAndTunnelRememberFlags(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertExecRememberFlags(t, ctx)
	assertTunnelRememberFlags(t, ctx)
	assertSSHInteractiveRememberSkipsFallback(t, ctx)
}

func assertExecRememberFlags(t *testing.T, ctx context.Context) {
	t.Helper()
	stub := &rememberSSHStub{}
	rt, _, _ := newRememberSSHRuntime(stub, true)
	code := cmdssh.RunExec(ctx, rt, []string{"--remember", "--alias", "web1", "ops@10.0.0.1", "id"})
	if code != clikit.ExitOK {
		t.Fatalf("exec --remember 期望 ExitOK，实际=%d", code)
	}
	if m, ok := stub.lastExecReq.RememberMode.Get(); !ok || m != engine.RememberAlways || !stub.lastExecReq.RememberAllowNonInteractive || stub.lastExecReq.RememberAlias != "web1" {
		t.Fatalf("ExecRequest 记忆透传失配: mode=%v allowNonInt=%v alias=%q", stub.lastExecReq.RememberMode, stub.lastExecReq.RememberAllowNonInteractive, stub.lastExecReq.RememberAlias)
	}
	if stub.rememberCalled {
		t.Fatal("显式 --remember 统一走核心 RememberOrchestrator，不应调用 post-exit RememberTarget")
	}

	stubNonInt := &rememberSSHStub{}
	rtNonInt, _, _ := newRememberSSHRuntime(stubNonInt, false)
	if code = cmdssh.RunExec(ctx, rtNonInt, []string{"--json", "--remember", "--alias", "web2", "ops@10.0.0.1", "id"}); code != clikit.ExitOK {
		t.Fatalf("非交互 exec --json --remember 期望 ExitOK，实际=%d", code)
	}
	if m, ok := stubNonInt.lastExecReq.RememberMode.Get(); !ok || m != engine.RememberAlways || !stubNonInt.lastExecReq.RememberAllowNonInteractive || stubNonInt.lastExecReq.RememberAlias != "web2" {
		t.Fatalf(
			"非交互 ExecRequest 记忆透传失配: mode=%v allowNonInt=%v alias=%q",
			stubNonInt.lastExecReq.RememberMode, stubNonInt.lastExecReq.RememberAllowNonInteractive, stubNonInt.lastExecReq.RememberAlias,
		)
	}
	if stubNonInt.rememberCalled {
		t.Fatal("非交互 exec --remember 应由核心编排器执行，不得再调用 post-exit RememberTarget")
	}

	stubPriv := &rememberSSHStub{}
	rtPriv, _, _ := newRememberSSHRuntime(stubPriv, true)
	code = cmdssh.RunExec(ctx, rtPriv, []string{"--sudo", "--no-remember", "ops@10.0.0.1", "id"})
	if code != clikit.ExitOK {
		t.Fatalf("exec --sudo --no-remember 期望 ExitOK，实际=%d", code)
	}
	if m, ok := stubPriv.lastPrivExec.RememberMode.Get(); !ok || m != engine.RememberNever {
		t.Fatalf("PrivilegeExecRequest.RememberMode 期望 RememberNever，实际=%v", stubPriv.lastPrivExec.RememberMode)
	}

	for _, args := range [][]string{
		{"--all", "--remember", "id"},
		{"--nodes", "web-1", "--remember", "id"},
		{"--tags", "prod", "--remember", "id"},
		{"--target", "web-1", "--remember", "--alias", "a1", "id"},
		{"--no-remember", "--remember", "ops@10.0.0.1", "id"},
	} {
		rtBad, _, _ := newRememberSSHRuntime(&rememberSSHStub{}, true)
		if got := cmdssh.RunExec(ctx, rtBad, args); got != clikit.ExitUsage {
			t.Fatalf("exec %v 期望 ExitUsage，实际=%d", args, got)
		}
	}
}

func assertTunnelRememberFlags(t *testing.T, ctx context.Context) {
	t.Helper()
	tCtx, cancel := context.WithCancel(ctx)
	stub := &rememberSSHStub{}
	stub.onStartForward = cancel
	rt, _, _ := newRememberSSHRuntime(stub, true)
	code := cmdssh.RunTunnel(tCtx, rt, []string{"--remember", "--alias", "tun1", "local", "ops@10.0.0.1", "127.0.0.1:8080:127.0.0.1:80"})
	if code != clikit.ExitOK {
		t.Fatalf("tunnel --remember 期望 ExitOK，实际=%d", code)
	}
	if len(stub.lastFwdReqs) != 1 {
		t.Fatalf("期望 1 次 StartForward，实际=%d", len(stub.lastFwdReqs))
	}
	req := stub.lastFwdReqs[0]
	if m, ok := req.RememberMode.Get(); !ok || m != engine.RememberAlways || !req.RememberAllowNonInteractive || req.RememberAlias != "tun1" {
		t.Fatalf("StartForwardRequest 记忆透传失配: mode=%v allowNonInt=%v alias=%q", req.RememberMode, req.RememberAllowNonInteractive, req.RememberAlias)
	}

	tCtx2, cancel2 := context.WithCancel(ctx)
	stub2 := &rememberSSHStub{}
	stub2.onStartForward = cancel2
	rt2, _, _ := newRememberSSHRuntime(stub2, true)
	code = cmdssh.RunTunnel(tCtx2, rt2, []string{"--no-remember", "local", "ops@10.0.0.1", "127.0.0.1:8081:127.0.0.1:80"})
	if code != clikit.ExitOK {
		t.Fatalf("tunnel --no-remember 期望 ExitOK，实际=%d", code)
	}
	if m, ok := stub2.lastFwdReqs[0].RememberMode.Get(); !ok || m != engine.RememberNever {
		t.Fatalf("tunnel --no-remember 期望 RememberNever，实际=%v", stub2.lastFwdReqs[0].RememberMode)
	}

	rtBad, _, _ := newRememberSSHRuntime(&rememberSSHStub{}, true)
	if got := cmdssh.RunTunnel(ctx, rtBad, []string{"--remember", "--no-remember", "local", "ops@10.0.0.1", "8080:127.0.0.1:80"}); got != clikit.ExitUsage {
		t.Fatalf("tunnel --remember --no-remember 期望 ExitUsage，实际=%d", got)
	}
}

func assertSSHInteractiveRememberSkipsFallback(t *testing.T, ctx context.Context) {
	t.Helper()
	for _, interactive := range []bool{true, false} {
		stub := &rememberSSHStub{}
		rt, _, _ := newRememberSSHRuntime(stub, interactive)
		code := cmdssh.RunSSH(ctx, rt, []string{"--remember", "--alias", "s1", "ops@10.0.0.1", "whoami"})
		if code != clikit.ExitOK {
			t.Fatalf("interactive=%v 下 ssh --remember 期望 ExitOK，实际=%d", interactive, code)
		}
		if m, ok := stub.lastRunSSH.RememberMode.Get(); !ok || m != engine.RememberAlways || !stub.lastRunSSH.RememberAllowNonInteractive || stub.lastRunSSH.RememberAlias != "s1" {
			t.Fatalf(
				"interactive=%v RunSSHRequest 记忆透传失配: mode=%v allowNonInt=%v alias=%q",
				interactive, stub.lastRunSSH.RememberMode, stub.lastRunSSH.RememberAllowNonInteractive, stub.lastRunSSH.RememberAlias,
			)
		}
		if stub.rememberCalled {
			t.Fatalf("interactive=%v 不应触发 post-exit RememberTarget", interactive)
		}
	}

	stubNo := &rememberSSHStub{}
	rtNo, _, _ := newRememberSSHRuntime(stubNo, true)
	code := cmdssh.RunSSH(ctx, rtNo, []string{"--no-remember", "ops@10.0.0.1", "whoami"})
	if code != clikit.ExitOK {
		t.Fatalf("ssh --no-remember 期望 ExitOK，实际=%d", code)
	}
	if m, ok := stubNo.lastRunSSH.RememberMode.Get(); !ok || m != engine.RememberNever {
		t.Fatalf("RunSSHRequest.RememberMode 期望 RememberNever，实际=%v", stubNo.lastRunSSH.RememberMode)
	}
}
