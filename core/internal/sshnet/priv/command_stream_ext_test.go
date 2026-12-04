package priv_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/priv"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

// TestEscalator_CommandStreamMode_MethodsDialectsAndRevocation 验证 PrivilegeStreamModeCommand：
//   - 缺少 PTY 失败关闭返回 ErrInvalidArgument / KeyPrivStreamPTYRequired；
//   - sudo / su / doas 均输出 readyToken + renderInnerPOSIXCommand(cmd)，支持双向流、ResizePTY、Signal 与退出吊销；
//   - 外层方言优先取 req.OuterDialect()，未指定时回退 cmd.Profile().Dialect()（Fish/Csh 重投影为 POSIX，PowerShell 拒载）。
func TestEscalator_CommandStreamMode_MethodsDialectsAndRevocation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	streams, sz := mustPTYStreams(t)

	t.Run("PTYRequired", func(t *testing.T) { assertCommandStreamPTYRequired(t, ctx) })
	t.Run("Sudo_Su_Doas_IOAndRevocation", func(t *testing.T) { assertCommandStreamAllMethods(t, ctx, streams, sz) })
	t.Run("OuterDialectResolutionAndReprojection", func(t *testing.T) {
		assertCommandStreamFishReprojection(t, ctx, streams)
		assertCommandStreamExplicitCshDialect(t, ctx, streams)
		assertCommandStreamPowerShellRejected(t, ctx, streams)
	})
}

func assertCommandStreamPTYRequired(t *testing.T, ctx context.Context) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	req, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:  ports.PrivilegeMethodSudo,
		Mode:    ports.PrivilegeStreamModeCommand,
		Command: algebraic.Some(tck.MustCommandPlan(t, "top")),
	})
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest: %v", err)
	}
	_, err = esc.WithPrivilegedStream(ctx, &streamStubOpener{}, req, nil, ports.ExecStreams{}, func(context.Context, ports.PrivilegedStreamHandle) error {
		return nil
	})
	if !errors.Is(err, ports.ErrInvalidArgument) || !domi18n.HasErrorID(err, domi18n.KeyPrivStreamPTYRequired) {
		t.Fatalf("Command 模式缺 PTY 期望 KeyPrivStreamPTYRequired，实际 %v", err)
	}
}

func assertCommandStreamAllMethods(t *testing.T, ctx context.Context, streams ports.ExecStreams, sz ports.TerminalSize) {
	t.Helper()
	for _, method := range []ports.PrivilegeMethod{
		ports.PrivilegeMethodSudo,
		ports.PrivilegeMethodSu,
		ports.PrivilegeMethodDoas,
	} {
		t.Run(method.String(), func(t *testing.T) {
			verifySingleCommandStreamMethod(t, ctx, streams, sz, method)
		})
	}
}

func newCommandStreamEchoOpener(method ports.PrivilegeMethod, wantPass string) *streamStubOpener {
	return &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, stdoutW, _ io.Writer, _ <-chan string) (int, error) {
			prompt := "Password: "
			if method == ports.PrivilegeMethodSudo {
				prompt = findSudoPromptTok(cmd)
			}
			br := bufio.NewReader(stdinR)
			if _, err := io.WriteString(stdoutW, prompt); err != nil {
				return 1, err
			}
			passLine, err := br.ReadString('\n')
			if err != nil || strings.TrimRight(passLine, "\r\n") != wantPass {
				_, _ = io.WriteString(stdoutW, "Sorry, try again.\n")
				return 1, nil
			}
			_, _ = io.WriteString(stdoutW, extractShellReadyToken(cmd)+"CMD-HEAD|")
			userIn, err := br.ReadString('\n')
			if err != nil {
				return 1, nil
			}
			_, _ = io.WriteString(stdoutW, "KEY:"+strings.TrimSpace(userIn)+"\n")
			return 0, nil
		},
	}
}

func verifySingleCommandStreamMethod(
	t *testing.T,
	ctx context.Context,
	streams ports.ExecStreams,
	sz ports.TerminalSize,
	method ports.PrivilegeMethod,
) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	opener := newCommandStreamEchoOpener(method, "cmd-pass!")
	u, _ := option.ParseUsername("root")
	req, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:     method,
		Mode:       ports.PrivilegeStreamModeCommand,
		TargetUser: algebraic.Some(u),
		Command:    algebraic.Some(tck.MustCommandPlan(t, "vim /etc/hosts")),
	})
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest(%s): %v", method, err)
	}
	var (
		captured ports.PrivilegedStreamHandle
		capIn    io.WriteCloser
		capOut   io.Reader
	)
	err = secret.WithBytes([]byte("cmd-pass!"), func(pwd *secret.SecretBox) error {
		out, rErr := esc.WithPrivilegedStream(ctx, opener, req, pwd, streams, func(cbCtx context.Context, stream ports.PrivilegedStreamHandle) error {
			captured, capIn, capOut = stream, stream.Stdin(), stream.Stdout()
			return exerciseCommandStreamHandle(t, cbCtx, stream, sz, method)
		})
		if rErr != nil {
			return rErr
		}
		assertCompletedExitZero(t, out)
		return nil
	})
	if err != nil {
		t.Fatalf("method=%s Command 流失败: %v", method, err)
	}
	assertCommandStreamWirePayload(t, method, opener.lastCmd(), "vim /etc/hosts")
	assertStreamHandleRevoked(t, ctx, captured, capIn, capOut, sz)
}

func exerciseCommandStreamHandle(
	t *testing.T,
	cbCtx context.Context,
	stream ports.PrivilegedStreamHandle,
	sz ports.TerminalSize,
	method ports.PrivilegeMethod,
) error {
	t.Helper()
	if err := stream.ResizePTY(cbCtx, sz); err != nil {
		return err
	}
	if err := stream.Signal(cbCtx, "WINCH"); err != nil {
		return err
	}
	if _, err := io.WriteString(stream.Stdin(), ":q\n"); err != nil {
		return err
	}
	got, readErr := io.ReadAll(stream.Stdout())
	if readErr != nil || string(got) != "CMD-HEAD|KEY::q\n" {
		t.Fatalf("%s Command 流输出 = (%q, %v), 期望 %q", method, string(got), readErr, "CMD-HEAD|KEY::q\n")
	}
	_, wErr := stream.Wait(cbCtx)
	return wErr
}

func assertCommandStreamWirePayload(t *testing.T, method ports.PrivilegeMethod, rawCmd, wantCmd string) {
	t.Helper()
	if method == ports.PrivilegeMethodSu {
		decoded := decodeSuBootstrapBody(rawCmd)
		if !strings.Contains(decoded, "printf '%s'") || !strings.Contains(decoded, wantCmd) {
			t.Fatalf("su Command 解码载荷缺失 ready 或目标命令: %q", decoded)
		}
		return
	}
	if !strings.Contains(rawCmd, "printf ") || !strings.Contains(rawCmd, wantCmd) {
		t.Fatalf("%s Command 包装缺失 ready 或目标命令: %q", method, rawCmd)
	}
}

func assertCommandStreamFishReprojection(t *testing.T, ctx context.Context, streams ports.ExecStreams) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	fishCmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: buildLaunchProfileForDialect(t, execution.DialectFish),
		Command: "echo hi",
		Env:     map[string]string{"FOO": "bar"},
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(fish): %v", err)
	}
	opener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, _ io.Reader, stdoutW, _ io.Writer, _ <-chan string) (int, error) {
			_, _ = io.WriteString(stdoutW, extractShellReadyToken(cmd)+"FISH-OK\n")
			return 0, nil
		},
	}
	fishReq, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           ports.PrivilegeStreamModeCommand,
		NonInteractive: true,
		Command:        algebraic.Some(fishCmd),
	})
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest(fish): %v", err)
	}
	if _, err := esc.WithPrivilegedStream(ctx, opener, fishReq, nil, streams, func(_ context.Context, s ports.PrivilegedStreamHandle) error {
		got, rErr := io.ReadAll(s.Stdout())
		if rErr != nil || string(got) != "FISH-OK\n" {
			t.Fatalf("fish Command 输出 = (%q, %v)", string(got), rErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("Fish Command 流失败: %v", err)
	}
	wire := opener.lastCmd()
	if strings.Contains(wire, "set -gx") {
		t.Fatalf("内层 /bin/sh -c 载荷不得残留 fish 语法: %s", wire)
	}
	if !strings.Contains(wire, `\'`) {
		t.Fatalf("外层回退 cmd.Profile().Dialect()==Fish 时须采用 Fish 转义: %s", wire)
	}
}

func assertCommandStreamExplicitCshDialect(t *testing.T, ctx context.Context, streams ports.ExecStreams) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	opener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, _ io.Reader, stdoutW, _ io.Writer, _ <-chan string) (int, error) {
			_, _ = io.WriteString(stdoutW, extractShellReadyToken(cmd)+"CSH-OK\n")
			return 0, nil
		},
	}
	cshReq, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           ports.PrivilegeStreamModeCommand,
		NonInteractive: true,
		OuterDialect:   execution.DialectCsh,
		Command:        algebraic.Some(tck.MustCommandPlan(t, "echo csh")),
	})
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest(csh): %v", err)
	}
	if _, err := esc.WithPrivilegedStream(ctx, opener, cshReq, nil, streams, func(_ context.Context, s ports.PrivilegedStreamHandle) error {
		got, rErr := io.ReadAll(s.Stdout())
		if rErr != nil || string(got) != "CSH-OK\n" {
			t.Fatalf("csh Command 输出 = (%q, %v)", string(got), rErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("Csh Command 流失败: %v", err)
	}
}

func assertCommandStreamPowerShellRejected(t *testing.T, ctx context.Context, streams ports.ExecStreams) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	psCmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: buildLaunchProfileForDialect(t, execution.DialectPowerShell),
		Command: "Get-Date",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(ps): %v", err)
	}
	psReq, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           ports.PrivilegeStreamModeCommand,
		NonInteractive: true,
		Command:        algebraic.Some(psCmd),
	})
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest(ps): %v", err)
	}
	if _, err := esc.WithPrivilegedStream(ctx, &streamStubOpener{}, psReq, nil, streams, func(context.Context, ports.PrivilegedStreamHandle) error {
		return nil
	}); !errors.Is(err, ports.ErrUnsupported) || !domi18n.HasErrorID(err, domi18n.KeyPrivDialectPOSIXOnly) {
		t.Fatalf("PowerShell Command 流期望 KeyPrivDialectPOSIXOnly，实际 %v", err)
	}
}
