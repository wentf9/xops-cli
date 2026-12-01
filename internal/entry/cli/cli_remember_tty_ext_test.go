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
			return clikit.EngineHandle{Runner: &fakeFullEngine{}}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewApp 失败: %v", err)
	}

	// 1. --help 与 version 严禁触发 EngineFactory
	if code := app.Run(context.Background(), []string{"--help"}); code != clikit.ExitOK {
		t.Fatalf("--help 失败: %d", code)
	}
	if code := app.Run(context.Background(), []string{"version", "--json"}); code != clikit.ExitOK {
		t.Fatalf("version --json 失败: %d", code)
	}
	if engineCalls != 0 {
		t.Fatalf("--help/version 不得触发 EngineFactory，实际调用=%d", engineCalls)
	}

	// 2. exec 无位置命令 + 非 TTY stdin（由 StdinIsTTY 钩子驱动）自动进入脚本模式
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
			return clikit.EngineHandle{Runner: &fakeFullEngine{}}, nil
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
	rememberCalled bool
	resolveCalled  bool
}

var _ clikit.RememberTargetClient = (*rememberRunnerStub)(nil)

func (r *rememberRunnerStub) ResolveTarget(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, error) {
	r.resolveCalled = true
	return r.fakeFullEngine.ResolveTarget(ctx, req)
}

func (r *rememberRunnerStub) RememberTarget(_ context.Context, _ engine.RememberTargetRequest) (res engine.RememberTargetResult, err error) {
	r.rememberCalled = true
	return res, nil
}

func (r *rememberRunnerStub) RunSSH(_ context.Context, _ engine.RunSSHRequest) (execution.ExecutionOutcome, error) {
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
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
			return clikit.EngineHandle{Runner: stub}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewApp 失败: %v", err)
	}
	// fakeFullEngine 返回零值 ResolvedTarget，验证 ssh --remember 严格 fail-closed 不静默成功
	code := app.Run(context.Background(), []string{"ssh", "--remember", "--alias", "demo1", "ops@10.0.0.1", "whoami"})
	if code == clikit.ExitOK || !stub.resolveCalled {
		t.Fatalf("零值 ResolvedTarget 下 --remember 应 fail-closed: code=%d resolveCalled=%v", code, stub.resolveCalled)
	}

	// 验证 --json --remember 在 remember 失败时仅输出单个合法 JSON 错误对象（严禁串联双 JSON），覆盖 ssh 与 sftp
	for _, argv := range [][]string{
		{"ssh", "--json", "--remember", "--alias", "demo1", "ops@10.0.0.1", "whoami"},
		{"sftp", "--json", "--remember", "--alias", "demo1", "ls", "ops@10.0.0.1", "/tmp"},
	} {
		stdout.Reset()
		stderr.Reset()
		if got := app.Run(context.Background(), argv); got == clikit.ExitOK {
			t.Fatalf("args=%v remember 失败路径应返回非零退出码", argv)
		}
		var errObj map[string]any
		if uErr := jsonv2.Unmarshal(stdout.Bytes(), &errObj); uErr != nil {
			t.Fatalf("args=%v remember 失败输出必须是单个合法 JSON 对象: err=%v raw=%s", argv, uErr, stdout.String())
		}
	}

	// 验证 ssh --remember 与 -N / -W 冲突拒载，以及批量 exec 拒绝 --privilege-timeout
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
