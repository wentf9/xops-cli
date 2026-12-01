package observability_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/internal/usecase/observability"
)

func TestListDockerContainers_ParseFilterInjectionAndGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var seenCmds []string
	var nextStdout string
	var nextExit int32
	h := newObsRig(t, obsRigOpts{})
	defer h.close()
	h.dialer.onCmd = func(_ context.Context, cmd execution.CommandPlan, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		seenCmds = append(seenCmds, cmd.Command())
		_, _ = io.WriteString(stdout, nextStdout)
		return execution.NewOutcomeCompleted(execution.NewExitCode(nextExit), false)
	}

	// 1. 正常输出混入恶意注入容器名、非法 ID、缺列、重复名与 ANSI 控制符：
	//    严格保留合规容器、过滤全部恶意/畸形行并精确统计 FilteredCount。
	nextExit = 0
	nextStdout = strings.Join([]string{
		"a1b2c3d4e5f6\tweb-app_1.0\tnginx:1.27\tUp 3 hours",
		"deadbeef1234\tapi;rm -rf /\tbusybox:latest\tUp 1 minute",
		"deadbeef5678\t$(whoami)\tbusybox:latest\tUp 1 minute",
		"deadbeef9012\t-leading-dash\tredis:7\tUp 1 minute",
		"not-hex-id!!\tgood-name\tredis:7\tUp 1 minute",
		"ff0011223344\tdb.primary\tpostgres:16\x1b[31m\tUp 5 days (healthy)",
		"ff0011223344\tdb.primary\tpostgres:16\tUp 5 days (healthy)",
		"malformed-single-column",
		"",
	}, "\n")

	res, err := h.svc.ListDockerContainers(ctx, observability.ListDockerContainersRequest{
		Plan: h.plan,
	})
	if err != nil || !res.IsValid() {
		t.Fatalf("ListDockerContainers 失败: res=%+v err=%v", res, err)
	}
	if len(seenCmds) != 1 || seenCmds[0] != "docker ps --no-trunc --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}'" {
		t.Fatalf("执行命令不符预期: %v", seenCmds)
	}
	// 零 /var/log 扫描红线断言。
	if strings.Contains(seenCmds[0], "/var/log") {
		t.Fatalf("严禁包含 /var/log 扫描")
	}
	got := res.Containers()
	if len(got) != 2 || got[0].Name != "web-app_1.0" || got[1].Name != "db.primary" {
		t.Fatalf("解析结果不符: %+v", got)
	}
	if strings.Contains(got[1].Image, "\x1b") {
		t.Fatalf("Image 中的 ANSI 控制符须被脱敏清理: %q", got[1].Image)
	}
	if res.FilteredCount() != 5 || res.Truncated() {
		t.Fatalf("FilteredCount 期望 5 且 Truncated=false，实际 filtered=%d truncated=%v", res.FilteredCount(), res.Truncated())
	}

	// 2. IncludeStopped=true + MaxContainers=1 截断验证。
	resTrunc, err := h.svc.ListDockerContainers(ctx, observability.ListDockerContainersRequest{
		Plan:           h.plan,
		IncludeStopped: true,
		MaxContainers:  1,
	})
	if err != nil || !resTrunc.IsValid() || len(resTrunc.Containers()) != 1 || !resTrunc.Truncated() {
		t.Fatalf("IncludeStopped+MaxContainers 截断异常: res=%+v err=%v", resTrunc, err)
	}
	if !strings.HasPrefix(seenCmds[1], "docker ps -a --no-trunc") {
		t.Fatalf("IncludeStopped 须附加 -a 标志，实际=%q", seenCmds[1])
	}

	// 3. 远端 docker 非零退出、越界 MaxContainers 与非 POSIX Shell 方言校验。
	nextExit, nextStdout = 127, ""
	assertDockerListGuards(t, ctx, h)
}

func assertDockerListGuards(t *testing.T, ctx context.Context, h *obsRig) {
	t.Helper()
	if failRes, err := h.svc.ListDockerContainers(ctx, observability.ListDockerContainersRequest{Plan: h.plan}); err == nil || !failRes.IsValid() {
		t.Fatalf("非零退出期望返回错误并保留有效 Outcome，实际 res=%+v err=%v", failRes, err)
	}
	if _, err := h.svc.ListDockerContainers(ctx, observability.ListDockerContainersRequest{
		Plan: h.plan, MaxContainers: 99999,
	}); !errors.Is(err, observability.ErrInvalidRequest) {
		t.Fatalf("越界 MaxContainers 期望 ErrInvalidRequest，实际=%v", err)
	}
	pwshProf, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(execution.DialectPowerShell),
		Interpreter: execution.InterpreterPwsh,
		Login:       execution.LoginModeInherit,
	})
	mustNoErr(t, err, "NewLaunchProfile pwsh")
	if _, err := h.svc.ListDockerContainers(ctx, observability.ListDockerContainersRequest{
		Plan: h.plan, Profile: algebraic.Some(pwshProf),
	}); !errors.Is(err, observability.ErrPOSIXShellRequired) {
		t.Fatalf("PowerShell 方言期望 ErrPOSIXShellRequired，实际=%v", err)
	}
}
