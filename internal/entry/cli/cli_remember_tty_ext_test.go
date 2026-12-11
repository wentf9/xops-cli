package cli_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

func TestAppForwardsTTYHooksAndZeroDiskHelpVersion(t *testing.T) {
	defer goleak.VerifyNone(t)

	engineCalls := 0
	stdinTTYCalls := 0
	stderrTTYCalls := 0
	var stdout, stderr bytes.Buffer

	app, err := cli.NewApp(cli.AppConfig{
		Stdout: &stdout,
		Stderr: &stderr,
		Stdin:  strings.NewReader("echo hello\n"),
		StdinIsTTY: func() bool {
			stdinTTYCalls++
			return false
		},
		StderrIsTTY: func() bool {
			stderrTTYCalls++
			return false
		},
		EngineFactory: func(_ context.Context, _ clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			engineCalls++
			return fullEngineHandle(&fakeFullEngine{}), nil
		},
	})
	if err != nil {
		t.Fatalf("NewApp 失败: %v", err)
	}

	if code := app.Run(context.Background(), []string{"--help"}); code != clikit.ExitOK {
		t.Fatalf("--help 失败: %d", code)
	}
	if code := app.Run(context.Background(), []string{"version", "--json"}); code != clikit.ExitOK {
		t.Fatalf("version --json 失败: %d", code)
	}
	if engineCalls != 0 {
		t.Fatalf("--help/version 不得触发 EngineFactory，实际调用=%d", engineCalls)
	}

	stdout.Reset()
	stderr.Reset()
	code := app.Run(context.Background(), []string{"exec", "web1"})
	if code != clikit.ExitOK {
		t.Fatalf("exec 非 TTY stdin 脚本模式失败: code=%d stderr=%s", code, stderr.String())
	}
	if stdinTTYCalls == 0 {
		t.Fatal("预期调用 AppConfig.StdinIsTTY 钩子")
	}
	_ = stderrTTYCalls
}

func TestRememberFlagsValidationAcrossSSHSCPAndSFTP(t *testing.T) {
	defer goleak.VerifyNone(t)

	var stdout, stderr bytes.Buffer
	app, err := cli.NewApp(cli.AppConfig{
		Stdout: &stdout,
		Stderr: &stderr,
		Stdin:  strings.NewReader(""),
		EngineFactory: func(_ context.Context, _ clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return fullEngineHandle(&fakeFullEngine{}), nil
		},
	})
	if err != nil {
		t.Fatalf("NewApp 失败: %v", err)
	}

	cases := []struct {
		name string
		args []string
	}{
		{"ssh_alias_without_remember", []string{"ssh", "--alias", "myhost", "ops@10.0.0.1", "id"}},
		{"ssh_remember_conflict_dump_config", []string{"ssh", "-G", "--remember", "ops@10.0.0.1"}},
		{"ssh_remember_conflict_mux_control", []string{"ssh", "-O", "check", "--remember", "ops@10.0.0.1"}},
		{"ssh_remember_conflict_background", []string{"ssh", "-f", "-N", "--remember", "ops@10.0.0.1"}},
		{"scp_alias_without_remember", []string{"scp", "--alias", "myhost", "a.txt", "ops@10.0.0.1:/tmp/a.txt"}},
		{"scp_remember_conflict_batch", []string{"scp", "--all", "--remember", "a.txt", "/tmp/a.txt"}},
		{"scp_remember_conflict_relay", []string{"scp", "--remember", "h1:/a", "h2:/b"}},
		{"sftp_alias_without_remember", []string{"sftp", "--alias", "myhost", "ls", "ops@10.0.0.1", "/tmp"}},
		{"sftp_remember_conflict_recover", []string{"sftp", "--remember", "recover"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdout.Reset()
			stderr.Reset()
			code := app.Run(context.Background(), tc.args)
			if code != clikit.ExitUsage {
				t.Fatalf("args=%v 期望 ExitUsage(2)，实际=%d stderr=%s", tc.args, code, stderr.String())
			}
		})
	}
}

type rememberRunnerStub struct {
	*fakeFullEngine
	lastRunSSH     engine.RunSSHRequest
	lastListReq    engine.RemotePathOpRequest
	rememberCalled bool
	resolveCalled  bool
}

func (r *rememberRunnerStub) ResolveTarget(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, error) {
	r.resolveCalled = true
	return r.fakeFullEngine.ResolveTarget(ctx, req)
}

func (r *rememberRunnerStub) RememberTarget(_ context.Context, _ engine.RememberTargetRequest) (res engine.RememberTargetResult, err error) {
	r.rememberCalled = true
	return res, nil
}

func (r *rememberRunnerStub) RunSSH(_ context.Context, req engine.RunSSHRequest) (execution.ExecutionOutcome, error) {
	r.lastRunSSH = req
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}

func (r *rememberRunnerStub) ListRemoteDir(_ context.Context, req engine.RemotePathOpRequest) (engine.ListDirResult, error) {
	r.lastListReq = req
	return engine.ListDirResult{Path: req.Path}, nil
}

func TestRememberHooksAttemptResolutionOnSuccess(t *testing.T) {
	defer goleak.VerifyNone(t)
	stub := &rememberRunnerStub{fakeFullEngine: &fakeFullEngine{}}
	var stdout, stderr bytes.Buffer
	app, err := cli.NewApp(cli.AppConfig{
		Stdout: &stdout,
		Stderr: &stderr,
		Stdin:  strings.NewReader(""),
		EngineFactory: func(_ context.Context, _ clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return fullEngineHandle(stub), nil
		},
	})
	if err != nil {
		t.Fatalf("NewApp 失败: %v", err)
	}
	code := app.Run(context.Background(), []string{"ssh", "--remember", "--alias", "demo1", "ops@10.0.0.1", "whoami"})
	if code != clikit.ExitOK || stub.rememberCalled {
		t.Fatalf("ssh --remember 应由核心编排器接管: code=%d remember=%v stderr=%s", code, stub.rememberCalled, stderr.String())
	}
	if m, ok := stub.lastRunSSH.RememberMode.Get(); !ok || m != engine.RememberAlways || !stub.lastRunSSH.RememberAllowNonInteractive || stub.lastRunSSH.RememberAlias != "demo1" {
		t.Fatalf("RunSSHRequest 记忆透传异常: mode=%v allowNonInt=%v alias=%q", stub.lastRunSSH.RememberMode, stub.lastRunSSH.RememberAllowNonInteractive, stub.lastRunSSH.RememberAlias)
	}

	for _, tc := range []struct {
		argv []string
		kind string
	}{
		{[]string{"ssh", "--json", "--remember", "--alias", "demo1", "ops@10.0.0.1", "whoami"}, "ssh"},
		{[]string{"sftp", "--json", "--remember", "--alias", "demo1", "ls", "ops@10.0.0.1", "/tmp"}, "sftp"},
	} {
		stdout.Reset()
		stderr.Reset()
		if got := app.Run(context.Background(), tc.argv); got != clikit.ExitOK {
			t.Fatalf("args=%v 期望 ExitOK，实际=%d stderr=%s", tc.argv, got, stderr.String())
		}
		var obj map[string]any
		if uErr := jsonv2.Unmarshal(stdout.Bytes(), &obj); uErr != nil {
			t.Fatalf("args=%v 必须输出单个合法 JSON 对象: err=%v raw=%s", tc.argv, uErr, stdout.String())
		}
	}
	if m, ok := stub.lastListReq.RememberMode.Get(); !ok || m != engine.RememberAlways || !stub.lastListReq.RememberAllowNonInteractive || stub.lastListReq.RememberAlias != "demo1" {
		t.Fatalf("RemotePathOpRequest 记忆透传异常: mode=%v allowNonInt=%v alias=%q", stub.lastListReq.RememberMode, stub.lastListReq.RememberAllowNonInteractive, stub.lastListReq.RememberAlias)
	}

	for _, bad := range [][]string{
		{"ssh", "--remember", "-N", "ops@10.0.0.1"},
		{"ssh", "--remember", "-W", "127.0.0.1:80", "ops@10.0.0.1"},
		{"exec", "--all", "--sudo", "--privilege-timeout", "10s", "--", "id"},
	} {
		stdout.Reset()
		stderr.Reset()
		if got := app.Run(context.Background(), bad); got != clikit.ExitUsage {
			t.Fatalf("args=%v 期望 ExitUsage，实际=%d stderr=%s", bad, got, stderr.String())
		}
	}
}
