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
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/priv"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

func TestEscalator_CommandNotFoundUnknownUserAndDoasDiagnostics(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	ptyStreams, _ := mustPTYStreams(t)

	t.Run("CommandNotFoundExit127AndText", func(t *testing.T) {
		testPrivCommandNotFoundDiag(t, ctx, ptyStreams)
	})
	t.Run("UnknownUserAndDoasConfigErrors", func(t *testing.T) {
		testPrivUnknownUserAndDoasConfigDiag(t, ctx)
	})
	t.Run("PostSendEchoNeverLeaksSecret", func(t *testing.T) {
		testPrivPostSendEchoNeverLeaksSecret(t, ctx)
	})
	t.Run("DelayedExitStatus127AfterPipeEOF", func(t *testing.T) {
		testPrivDelayedExit127AfterPipeEOF(t, ctx, ptyStreams)
	})
	t.Run("ConfigErrorsAndPostPromptWrongPasswordNotMisclassified", func(t *testing.T) {
		testPrivNotMisclassifiedAsMissingCommand(t, ctx, ptyStreams)
	})
}

func testPrivCommandNotFoundDiag(t *testing.T, ctx context.Context, ptyStreams ports.ExecStreams) {
	t.Helper()
	for _, tc := range []struct {
		name     string
		method   ports.PrivilegeMethod
		exitCode int
		diag     string
	}{
		{"doas_exit127_no_text", ports.PrivilegeMethodDoas, 127, ""},
		{"doas_bash_not_found", ports.PrivilegeMethodDoas, 127, "bash: line 1: doas: command not found\n"},
		{"doas_sh_not_found", ports.PrivilegeMethodDoas, 127, "/bin/sh: 1: doas: not found\n"},
		{"sudo_not_found_exit1", ports.PrivilegeMethodSudo, 1, "sh: sudo: not found\n"},
		{"env_gnu_doas_missing", ports.PrivilegeMethodDoas, 1, "/usr/bin/env: 'doas': No such file or directory\n"},
		{"env_busybox_sudo_missing", ports.PrivilegeMethodSudo, 1, "env: can't execute 'sudo': No such file or directory\n"},
		{"csh_doas_missing", ports.PrivilegeMethodDoas, 1, "doas: Command not found.\n"},
		{"zsh_sudo_missing", ports.PrivilegeMethodSudo, 1, "-zsh:1: command not found: sudo\n"},
	} {
		errExec := runPrivDiagWithExit(t, ctx, tc.method, false, tc.exitCode, tc.diag)
		assertErrSentinelAndID(t, errExec, ports.ErrNotFound, domi18n.KeyPrivCommandNotFound, tc.name)
		if errors.Is(errExec, ports.ErrAuthFailed) {
			t.Fatalf("%s 不得误报 ErrAuthFailed: %v", tc.name, errExec)
		}
		errNI := runPrivDiagWithExit(t, ctx, tc.method, true, tc.exitCode, tc.diag)
		assertErrSentinelAndID(t, errNI, ports.ErrNotFound, domi18n.KeyPrivCommandNotFound, tc.name+"(ni)")

		errStream := runStreamDiagWithExit(t, ctx, tc.method, ports.PrivilegeStreamModeInteractiveShell, ptyStreams, false, tc.exitCode, tc.diag)
		assertErrSentinelAndID(t, errStream, ports.ErrNotFound, domi18n.KeyPrivCommandNotFound, tc.name+"(stream)")
		if tc.diag != "" && !strings.Contains(errStream.Error(), "not found") {
			t.Fatalf("%s 应附带脱敏远端诊断摘要: %v", tc.name, errStream)
		}
	}
}

func testPrivUnknownUserAndDoasConfigDiag(t *testing.T, ctx context.Context) {
	t.Helper()
	errUser := runPrivDiagWithExit(t, ctx, ports.PrivilegeMethodSudo, false, 1, "sudo: unknown user: ghostuser\n")
	assertErrSentinelAndID(t, errUser, ports.ErrInvalidArgument, domi18n.KeyPrivUnknownUser, "unknown_user")

	for _, diag := range []string{
		"doas: /etc/doas.conf: No such file or directory\n",
		"doas: not enabled\n",
	} {
		errPerm := runPrivDiagWithExit(t, ctx, ports.PrivilegeMethodDoas, false, 1, diag)
		assertErrSentinelAndID(t, errPerm, ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied, diag)
	}

	errAuth := runPrivDiagAfterPrompt(t, ctx, ports.PrivilegeMethodDoas, false, true, "doas: Authorization failed\n")
	assertErrSentinelAndID(t, errAuth, ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected, "doas_auth_failed")

	errDevTTY := runPrivDiagWithExit(t, ctx, ports.PrivilegeMethodDoas, false, 1, "doas: failed to open /dev/tty\n")
	assertErrSentinelAndID(t, errDevTTY, ports.ErrUnsupported, domi18n.KeyPrivTTYRequired, "doas_dev_tty")
}

func testPrivPostSendEchoNeverLeaksSecret(t *testing.T, ctx context.Context) {
	t.Helper()
	const secretPlain = "SUPER_SECRET_DO_NOT_LEAK_98765"
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	opener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, _, stderrW io.Writer, _ <-chan string) (int, error) {
			_, _ = io.WriteString(stderrW, promptTextForMethod(ports.PrivilegeMethodSudo, cmd))
			line, _ := bufio.NewReader(stdinR).ReadString('\n')
			_, _ = io.WriteString(stderrW, "echoed:"+line+"Sorry, try again.\n")
			return 1, nil
		},
	}
	req, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:  ports.PrivilegeMethodSudo,
		Command: tck.MustCommandPlan(t, "id"),
	})
	if err != nil {
		t.Fatalf("NewPrivilegeRequest: %v", err)
	}
	var gotErr error
	_ = secret.WithBytes([]byte(secretPlain), func(box *secret.SecretBox) error {
		_, gotErr = esc.RunPrivileged(ctx, opener, req, box, ports.ExecStreams{})
		return nil
	})
	if gotErr == nil {
		t.Fatal("expected error when escalation rejects password")
	}
	if strings.Contains(gotErr.Error(), secretPlain) {
		t.Fatalf("口令明文绝不可泄露进提权错误信息: %v", gotErr)
	}
}

func runPrivDiagWithExit(
	t *testing.T,
	ctx context.Context,
	method ports.PrivilegeMethod,
	nonInteractive bool,
	exitCode int,
	diag string,
) error {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	opener := &streamStubOpener{
		script: func(_ context.Context, _ string, _ ports.ExecStreams, _ io.Reader, _, stderrW io.Writer, _ <-chan string) (int, error) {
			if diag != "" {
				_, _ = io.WriteString(stderrW, diag)
			}
			return exitCode, nil
		},
	}
	req, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:         method,
		Command:        tck.MustCommandPlan(t, "id"),
		NonInteractive: nonInteractive,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeRequest: %v", err)
	}
	_, rErr := esc.RunPrivileged(ctx, opener, req, nil, ports.ExecStreams{})
	return rErr
}

func runStreamDiagWithExit(
	t *testing.T,
	ctx context.Context,
	method ports.PrivilegeMethod,
	mode ports.PrivilegeStreamMode,
	streams ports.ExecStreams,
	nonInteractive bool,
	exitCode int,
	diag string,
) error {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	opener := &streamStubOpener{
		script: func(_ context.Context, _ string, _ ports.ExecStreams, _ io.Reader, stdoutW, stderrW io.Writer, _ <-chan string) (int, error) {
			if diag != "" {
				if mode == ports.PrivilegeStreamModeSFTPServer {
					_, _ = io.WriteString(stderrW, diag)
				} else {
					_, _ = io.WriteString(stdoutW, diag)
				}
			}
			return exitCode, nil
		},
	}
	spec := ports.PrivilegeStreamRequestSpec{
		Method:         method,
		Mode:           mode,
		NonInteractive: nonInteractive,
	}
	if mode == ports.PrivilegeStreamModeCommand {
		spec.Command = algebraic.Some(tck.MustCommandPlan(t, "id"))
	}
	req, err := ports.NewPrivilegeStreamRequest(spec)
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest: %v", err)
	}
	_, gotErr := esc.WithPrivilegedStream(ctx, opener, req, nil, streams, func(context.Context, ports.PrivilegedStreamHandle) error {
		return nil
	})
	return gotErr
}

func testPrivDelayedExit127AfterPipeEOF(t *testing.T, ctx context.Context, ptyStreams ports.ExecStreams) {
	t.Helper()
	newDelayedOpener := func(releaseDelay time.Duration) (*streamStubOpener, func()) {
		releaseCh := make(chan struct{})
		var timer *time.Timer
		opener := &streamStubOpener{
			waitRelease: releaseCh,
			onPipesClosed: func() {
				if releaseDelay >= 0 {
					timer = time.AfterFunc(releaseDelay, func() { close(releaseCh) })
				}
			},
			script: func(context.Context, string, ports.ExecStreams, io.Reader, io.Writer, io.Writer, <-chan string) (int, error) {
				return 127, nil
			},
		}
		return opener, func() {
			if timer != nil {
				timer.Stop()
			}
		}
	}

	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	execReq, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:  ports.PrivilegeMethodDoas,
		Command: tck.MustCommandPlan(t, "id"),
	})
	opExec, stopExec := newDelayedOpener(25 * time.Millisecond)
	defer stopExec()
	_, errExec := esc.RunPrivileged(ctx, opExec, execReq, nil, ports.ExecStreams{})
	assertErrSentinelAndID(t, errExec, ports.ErrNotFound, domi18n.KeyPrivCommandNotFound, "delayed_exec_127")

	streamReq, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodDoas,
		Mode:   ports.PrivilegeStreamModeInteractiveShell,
	})
	opOpen, stopOpen := newDelayedOpener(25 * time.Millisecond)
	defer stopOpen()
	_, errOpen := esc.OpenPrivilegedStream(ctx, opOpen, streamReq, nil, ptyStreams)
	assertErrSentinelAndID(t, errOpen, ports.ErrNotFound, domi18n.KeyPrivCommandNotFound, "delayed_open_stream_127")

	opWith, stopWith := newDelayedOpener(25 * time.Millisecond)
	defer stopWith()
	_, errWith := esc.WithPrivilegedStream(ctx, opWith, streamReq, nil, ptyStreams, func(context.Context, ports.PrivilegedStreamHandle) error {
		return nil
	})
	assertErrSentinelAndID(t, errWith, ports.ErrNotFound, domi18n.KeyPrivCommandNotFound, "delayed_with_stream_127")

	cancelCtx, cancel := context.WithCancel(ctx)
	opCancel, _ := newDelayedOpener(-1)
	opCancel.onPipesClosed = func() {
		time.AfterFunc(15*time.Millisecond, cancel)
	}
	if _, err := esc.OpenPrivilegedStream(cancelCtx, opCancel, streamReq, nil, ptyStreams); !errors.Is(err, context.Canceled) {
		t.Fatalf("宽限窗口内上下文取消期望 context.Canceled，实际=%v", err)
	}
}

func testPrivNotMisclassifiedAsMissingCommand(t *testing.T, ctx context.Context, ptyStreams ports.ExecStreams) {
	t.Helper()
	for _, tc := range []struct {
		name   string
		method ports.PrivilegeMethod
		diag   string
	}{
		{"sudoers_missing", ports.PrivilegeMethodSudo, "sudo: /etc/sudoers: No such file or directory\n"},
		{"sudoers_stat_missing", ports.PrivilegeMethodSudo, "sudo: unable to stat /etc/sudoers: No such file or directory\n"},
		{"su_pam_missing", ports.PrivilegeMethodSu, "su: cannot open /etc/pam.d/su: No such file or directory\n"},
		{"sudo_inner_cmd_not_found", ports.PrivilegeMethodSudo, "sudo: /usr/libexec/sftp-server: command not found\n"},
	} {
		errExec := runPrivDiagWithExit(t, ctx, tc.method, false, 1, tc.diag)
		if errors.Is(errExec, ports.ErrNotFound) || domi18n.HasErrorID(errExec, domi18n.KeyPrivCommandNotFound) {
			t.Fatalf("%s 不得误判为 KeyPrivCommandNotFound: %v", tc.name, errExec)
		}
		assertErrSentinelAndID(t, errExec, ports.ErrAuthFailed, domi18n.KeyPrivHandshakeEnded, tc.name)

		errStream := runStreamDiagWithExit(t, ctx, tc.method, ports.PrivilegeStreamModeInteractiveShell, ptyStreams, false, 1, tc.diag)
		if errors.Is(errStream, ports.ErrNotFound) || domi18n.HasErrorID(errStream, domi18n.KeyPrivCommandNotFound) {
			t.Fatalf("%s(stream) 不得误判为 KeyPrivCommandNotFound: %v", tc.name, errStream)
		}
		assertErrSentinelAndID(t, errStream, ports.ErrAuthFailed, domi18n.KeyPrivStreamReadyNotFound, tc.name+"(stream)")
	}

	assertPostPromptNotMisclassified(t, ctx, ptyStreams)

	errAuth127 := runPrivDiagWithExit(t, ctx, ports.PrivilegeMethodDoas, false, 127, "doas: Authentication failed\n")
	assertErrSentinelAndID(t, errAuth127, ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected, "auth_failed_exit127")
}

func assertPostPromptNotMisclassified(t *testing.T, ctx context.Context, ptyStreams ports.ExecStreams) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	for _, tc := range []struct {
		name     string
		exitCode int
		postDiag string
	}{
		{"post_prompt_not_found_and_127", 127, "Sorry, try again.\nsh: helper: not found\n"},
		{"post_prompt_no_such_file", 1, "sudo: /etc/sudoers: No such file or directory\n"},
		{"post_prompt_unknown_user_text", 1, "PAM warning: unknown user lookup fallback\nSorry, try again.\n"},
		{"post_prompt_requiretty_text", 1, "PAM warning: tcgetattr failed\nSorry, try again.\n"},
	} {
		assertErrSentinelAndID(t, runPostPromptDiagCase(t, ctx, esc, ptyStreams, tc.exitCode, tc.postDiag, false), ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected, tc.name+"(exec)")
		assertErrSentinelAndID(t, runPostPromptDiagCase(t, ctx, esc, ptyStreams, tc.exitCode, tc.postDiag, true), ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected, tc.name+"(stream)")
	}
}

func runPostPromptDiagCase(
	t *testing.T,
	ctx context.Context,
	esc *priv.Escalator,
	ptyStreams ports.ExecStreams,
	exitCode int,
	postDiag string,
	isStream bool,
) error {
	t.Helper()
	opener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, stdoutW, stderrW io.Writer, _ <-chan string) (int, error) {
			w := stderrW
			if isStream {
				w = stdoutW
			}
			_, _ = io.WriteString(w, promptTextForMethod(ports.PrivilegeMethodSudo, cmd))
			_, _ = bufio.NewReader(stdinR).ReadString('\n')
			_, _ = io.WriteString(w, postDiag)
			return exitCode, nil
		},
	}
	var gotErr error
	_ = secret.WithBytes([]byte("wrong-pass"), func(box *secret.SecretBox) error {
		if !isStream {
			req, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
				Method:  ports.PrivilegeMethodSudo,
				Command: tck.MustCommandPlan(t, "id"),
			})
			_, gotErr = esc.RunPrivileged(ctx, opener, req, box, ports.ExecStreams{})
			return nil
		}
		req, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
			Method: ports.PrivilegeMethodSudo,
			Mode:   ports.PrivilegeStreamModeInteractiveShell,
		})
		_, gotErr = esc.OpenPrivilegedStream(ctx, opener, req, box, ptyStreams)
		return nil
	})
	return gotErr
}
