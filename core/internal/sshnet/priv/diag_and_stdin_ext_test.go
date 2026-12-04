package priv_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/priv"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

// TestEscalator_PreReadyDiagnosticStrictSeparation 验证启动前四大诊断语义严格分离（零妥协哨兵）：
//   - 策略/权限拒绝 -> ErrPermissionDenied + KeyPrivPermissionDenied（即使 sentAttempts > 0 或 NonInteractive）；
//     且 "operation not permitted" 仅限 doas 生效，su/sudo 登录壳 ulimit/mesg 告警绝不掩盖口令拒绝；
//   - 缺 TTY 环境拒绝 -> RunPrivileged/Command/InteractiveShell 为 ErrUnsupported + KeyPrivTTYRequired，SFTP 保持 KeyPrivSFTPRequiresSudoOrNoPass；
//   - 未发口令且可交互时的缺密提示 -> ErrAuthFailed + KeyPrivPasswordRequired（NonInteractive 或已发口令时保持 KeyPrivAuthRejected）；
//   - 口令校验拒绝 -> ErrAuthFailed + KeyPrivAuthRejected；
//   - 未知非认证早退 -> KeyPrivHandshakeEnded / KeyPrivStreamReadyNotFound（不误判为 KeyPrivAuthRejected）。
func TestEscalator_PreReadyDiagnosticStrictSeparation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	ptyStreams, _ := mustPTYStreams(t)

	t.Run("PermissionPolicyDenied", func(t *testing.T) { assertPermissionDeniedDiagMatrix(t, ctx, ptyStreams) })
	t.Run("RequireTTYDenied", func(t *testing.T) { assertRequireTTYDiagMatrix(t, ctx, ptyStreams) })
	t.Run("PasswordRequiredRejectedAndUnknown", func(t *testing.T) { assertPasswordRejectedAndUnknownMatrix(t, ctx, ptyStreams) })
}

func assertPermissionDeniedDiagMatrix(t *testing.T, ctx context.Context, ptyStreams ports.ExecStreams) {
	t.Helper()
	sudoCases := []string{
		"ops is not in the sudoers file. This incident will be reported.\n",
		"Sorry, user ops is not allowed to execute '/bin/sh -c id' as root on host.\n",
		"Sorry, user ops may not run sudo on web-01.\n",
		"sudo: user ops is not allowed to run this command\n",
	}
	for _, diag := range sudoCases {
		err := runPrivDiagAfterPrompt(t, ctx, ports.PrivilegeMethodSudo, false, true, diag)
		assertErrSentinelAndID(t, err, ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied, diag)
		if errors.Is(err, ports.ErrAuthFailed) || domi18n.HasErrorID(err, domi18n.KeyPrivAuthRejected) {
			t.Fatalf("策略拒绝绝不可归类为 ErrAuthFailed/AuthRejected: diag=%q err=%v", diag, err)
		}
		errNI := runPrivDiagAfterPrompt(t, ctx, ports.PrivilegeMethodSudo, true, false, diag)
		assertErrSentinelAndID(t, errNI, ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied, diag)
		errCmd := runStreamDiag(t, ctx, ports.PrivilegeMethodSudo, ports.PrivilegeStreamModeCommand, ptyStreams, false, true, diag)
		assertErrSentinelAndID(t, errCmd, ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied, diag)
		errSFTP := runStreamDiag(t, ctx, ports.PrivilegeMethodSudo, ports.PrivilegeStreamModeSFTPServer, ports.ExecStreams{}, false, false, diag)
		assertErrSentinelAndID(t, errSFTP, ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied, diag)
	}

	// doas: Operation not permitted 在 doas 协议下归类为 ErrPermissionDenied（覆盖 exec / Command / 非交互 SFTP）。
	const doasDeny = "doas: Operation not permitted\n"
	assertErrSentinelAndID(t, runPrivDiagAfterPrompt(t, ctx, ports.PrivilegeMethodDoas, false, true, doasDeny), ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied, doasDeny)
	assertErrSentinelAndID(t, runPrivDiagAfterPrompt(t, ctx, ports.PrivilegeMethodDoas, true, false, doasDeny), ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied, doasDeny)
	assertErrSentinelAndID(t, runStreamDiag(t, ctx, ports.PrivilegeMethodDoas, ports.PrivilegeStreamModeCommand, ptyStreams, false, true, doasDeny), ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied, doasDeny)
	assertErrSentinelAndID(t, runStreamDiag(t, ctx, ports.PrivilegeMethodDoas, ports.PrivilegeStreamModeSFTPServer, ports.ExecStreams{}, true, false, doasDeny), ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied, doasDeny)

	// su/sudo 登录壳前置 mesg/ulimit "Operation not permitted" + 错密绝不可误判为 ErrPermissionDenied。
	for _, tc := range []struct {
		method ports.PrivilegeMethod
		diag   string
	}{
		{ports.PrivilegeMethodSu, "mesg: ttyname failed: Operation not permitted\nsu: Authentication failure\n"},
		{ports.PrivilegeMethodSudo, "ulimit: open files: cannot modify limit: Operation not permitted\nSorry, try again.\n"},
		{ports.PrivilegeMethodDoas, "mesg: ttyname failed: Operation not permitted\ndoas: Authentication failed\n"},
	} {
		errExec := runPrivDiagAfterPrompt(t, ctx, tc.method, false, true, tc.diag)
		assertErrSentinelAndID(t, errExec, ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected, tc.diag)
		if errors.Is(errExec, ports.ErrPermissionDenied) {
			t.Fatalf("登录壳 EPERM 告警加错密不得归类为 ErrPermissionDenied: method=%s err=%v", tc.method, errExec)
		}
		errCmd := runStreamDiag(t, ctx, tc.method, ports.PrivilegeStreamModeCommand, ptyStreams, false, true, tc.diag)
		assertErrSentinelAndID(t, errCmd, ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected, tc.diag)
	}
}

func assertRequireTTYDiagMatrix(t *testing.T, ctx context.Context, ptyStreams ports.ExecStreams) {
	t.Helper()
	cases := []string{
		"sudo: a tty is required to run sudo\n",
		"sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\nsudo: a password is required\n",
		"su: must be run from a terminal\n",
		"sudo: no tty present and no askpass program specified\n",
		"sudo: sorry, you must have a tty to run sudo\n",
		"sudo: you must have a tty to run sudo\n",
		"sudo: Defaults requiretty enabled\n",
	}
	for _, diag := range cases {
		errExec := runPrivDiagAfterPrompt(t, ctx, ports.PrivilegeMethodSudo, false, false, diag)
		assertErrSentinelAndID(t, errExec, ports.ErrUnsupported, domi18n.KeyPrivTTYRequired, diag)
		if errors.Is(errExec, ports.ErrAuthFailed) || domi18n.HasErrorID(errExec, domi18n.KeyPrivAuthRejected) || domi18n.HasErrorID(errExec, domi18n.KeyPrivPasswordRequired) {
			t.Fatalf("缺 TTY 拒绝绝不可归类为 ErrAuthFailed/AuthRejected/PasswordRequired: diag=%q err=%v", diag, errExec)
		}
		errCmd := runStreamDiag(t, ctx, ports.PrivilegeMethodSudo, ports.PrivilegeStreamModeCommand, ptyStreams, false, false, diag)
		assertErrSentinelAndID(t, errCmd, ports.ErrUnsupported, domi18n.KeyPrivTTYRequired, diag)
		errSFTP := runStreamDiag(t, ctx, ports.PrivilegeMethodSudo, ports.PrivilegeStreamModeSFTPServer, ports.ExecStreams{}, false, false, diag)
		assertErrSentinelAndID(t, errSFTP, ports.ErrUnsupported, domi18n.KeyPrivSFTPRequiresSudoOrNoPass, diag)
	}
}

func assertPasswordRejectedAndUnknownMatrix(t *testing.T, ctx context.Context, ptyStreams ports.ExecStreams) {
	t.Helper()
	rejectCases := []string{
		"Sorry, try again.\n",
		"sudo: 3 incorrect password attempts\n",
		"su: Authentication failure\n",
		"doas: Authentication failed\n",
		"incorrect passphrase\n",
	}
	for _, diag := range rejectCases {
		errExec := runPrivDiagAfterPrompt(t, ctx, ports.PrivilegeMethodSudo, false, false, diag)
		assertErrSentinelAndID(t, errExec, ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected, diag)
		errCmd := runStreamDiag(t, ctx, ports.PrivilegeMethodSudo, ports.PrivilegeStreamModeCommand, ptyStreams, false, false, diag)
		assertErrSentinelAndID(t, errCmd, ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected, diag)
	}

	// "a password is required" / "password is required"：
	// sentAttempts==0 && !NonInteractive -> KeyPrivPasswordRequired；NonInteractive 或 sentAttempts>0 -> KeyPrivAuthRejected。
	for _, diag := range []string{"sudo: a password is required\n", "password is required\n"} {
		errReqExec := runPrivDiagAfterPrompt(t, ctx, ports.PrivilegeMethodSudo, false, false, diag)
		assertErrSentinelAndID(t, errReqExec, ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired, diag)
		if domi18n.HasErrorID(errReqExec, domi18n.KeyPrivAuthRejected) {
			t.Fatalf("未发送口令且可交互时不得归类为 KeyPrivAuthRejected: diag=%q err=%v", diag, errReqExec)
		}
		errReqCmd := runStreamDiag(t, ctx, ports.PrivilegeMethodSudo, ports.PrivilegeStreamModeCommand, ptyStreams, false, false, diag)
		assertErrSentinelAndID(t, errReqCmd, ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired, diag)

		assertErrSentinelAndID(t, runPrivDiagAfterPrompt(t, ctx, ports.PrivilegeMethodSudo, true, false, diag), ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected, diag)
		assertErrSentinelAndID(t, runPrivDiagAfterPrompt(t, ctx, ports.PrivilegeMethodSudo, false, true, diag), ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected, diag)
		assertErrSentinelAndID(t, runStreamDiag(t, ctx, ports.PrivilegeMethodSudo, ports.PrivilegeStreamModeCommand, ptyStreams, true, false, diag), ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected, diag)
		assertErrSentinelAndID(t, runStreamDiag(t, ctx, ports.PrivilegeMethodSudo, ports.PrivilegeStreamModeCommand, ptyStreams, false, true, diag), ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected, diag)
	}

	// 未知诊断且 sentAttempts==0 && !NonInteractive 不应误归类为 KeyPrivAuthRejected。
	errUnknownExec := runPrivDiagAfterPrompt(t, ctx, ports.PrivilegeMethodSudo, false, false, "sudo: unexpected binary failure\n")
	assertErrSentinelAndID(t, errUnknownExec, ports.ErrAuthFailed, domi18n.KeyPrivHandshakeEnded, "unknown-exec")
	if domi18n.HasErrorID(errUnknownExec, domi18n.KeyPrivAuthRejected) {
		t.Fatalf("未知早退不应归类为 KeyPrivAuthRejected: %v", errUnknownExec)
	}
	errUnknownStream := runStreamDiag(t, ctx, ports.PrivilegeMethodSudo, ports.PrivilegeStreamModeCommand, ptyStreams, false, false, "sudo: unexpected binary failure\n")
	assertErrSentinelAndID(t, errUnknownStream, ports.ErrAuthFailed, domi18n.KeyPrivStreamReadyNotFound, "unknown-stream")
	if domi18n.HasErrorID(errUnknownStream, domi18n.KeyPrivAuthRejected) {
		t.Fatalf("未知流早退不应归类为 KeyPrivAuthRejected: %v", errUnknownStream)
	}
}

func promptTextForMethod(method ports.PrivilegeMethod, cmd string) string {
	if method == ports.PrivilegeMethodSudo {
		return findSudoPromptTok(cmd)
	}
	return "Password: "
}

func runPrivDiagAfterPrompt(
	t *testing.T,
	ctx context.Context,
	method ports.PrivilegeMethod,
	nonInteractive bool,
	promptFirst bool,
	diag string,
) error {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	opener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, _, stderrW io.Writer, _ <-chan string) (int, error) {
			if promptFirst {
				_, _ = io.WriteString(stderrW, promptTextForMethod(method, cmd))
				_, _ = bufio.NewReader(stdinR).ReadString('\n')
			}
			_, _ = io.WriteString(stderrW, diag)
			return 1, nil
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
	if !promptFirst {
		_, rErr := esc.RunPrivileged(ctx, opener, req, nil, ports.ExecStreams{})
		return rErr
	}
	var gotErr error
	_ = secret.WithBytes([]byte("valid-pw"), func(box *secret.SecretBox) error {
		_, gotErr = esc.RunPrivileged(ctx, opener, req, box, ports.ExecStreams{})
		return nil
	})
	return gotErr
}

func runStreamDiag(
	t *testing.T,
	ctx context.Context,
	method ports.PrivilegeMethod,
	mode ports.PrivilegeStreamMode,
	streams ports.ExecStreams,
	nonInteractive bool,
	promptFirst bool,
	diag string,
) error {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	opener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, stdoutW, stderrW io.Writer, _ <-chan string) (int, error) {
			diagW := stdoutW
			if mode == ports.PrivilegeStreamModeSFTPServer {
				diagW = stderrW
			}
			if promptFirst {
				_, _ = io.WriteString(diagW, promptTextForMethod(method, cmd))
				_, _ = bufio.NewReader(stdinR).ReadString('\n')
			}
			_, _ = io.WriteString(diagW, diag)
			return 1, nil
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
		t.Fatalf("NewPrivilegeStreamRequest(%s/%s): %v", method, mode, err)
	}
	noop := func(context.Context, ports.PrivilegedStreamHandle) error { return nil }
	if !promptFirst {
		_, rErr := esc.WithPrivilegedStream(ctx, opener, req, nil, streams, noop)
		return rErr
	}
	var gotErr error
	_ = secret.WithBytes([]byte("valid-pw"), func(box *secret.SecretBox) error {
		_, gotErr = esc.WithPrivilegedStream(ctx, opener, req, box, streams, noop)
		return nil
	})
	return gotErr
}

func assertErrSentinelAndID(t *testing.T, err, wantSentinel error, wantID domi18n.MessageID, label string) {
	t.Helper()
	if !errors.Is(err, wantSentinel) || !domi18n.HasErrorID(err, wantID) {
		t.Fatalf("diag=%q: err=%v, 期望 sentinel=%v 且 MessageID=%s", label, err, wantSentinel, wantID)
	}
}

// privBlockingContextReader 验证 copyPostReadyStdin 消费 ports.ContextReader 时在远端退出瞬间确定性唤醒退出。
type privBlockingContextReader struct {
	mu          sync.Mutex
	initial     []byte
	enteredOnce sync.Once
	enteredCh   chan struct{}
	canceled    atomic.Bool
}

var _ ports.ContextReader = (*privBlockingContextReader)(nil)

func (r *privBlockingContextReader) Read(p []byte) (int, error) {
	return r.ReadContext(context.Background(), p)
}

func (r *privBlockingContextReader) ReadContext(ctx context.Context, p []byte) (int, error) {
	if ctx == nil {
		return 0, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		r.canceled.Store(true)
		return 0, err
	}
	r.mu.Lock()
	if len(r.initial) > 0 {
		n := copy(p, r.initial)
		r.initial = r.initial[n:]
		r.mu.Unlock()
		return n, nil
	}
	r.mu.Unlock()

	r.enteredOnce.Do(func() { close(r.enteredCh) })
	<-ctx.Done()
	r.canceled.Store(true)
	return 0, ctx.Err()
}

// TestEscalator_PostReadyStdinContextReaderExitsOnRemoteExit 验证 Escalator.RunPrivileged 在
// streams.Stdin 实现 ports.ContextReader 时，远端命令退出立即唤醒阻塞读并零泄漏收敛。
func TestEscalator_PostReadyStdinContextReaderExitsOnRemoteExit(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cr := &privBlockingContextReader{
		initial:   []byte("ping"),
		enteredCh: make(chan struct{}),
	}
	opener := &streamStubOpener{
		script: func(sCtx context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, stdoutW, stderrW io.Writer, _ <-chan string) (int, error) {
			_, _ = io.WriteString(stderrW, extractShellReadyToken(cmd))
			buf := make([]byte, 4)
			if _, err := io.ReadFull(stdinR, buf); err != nil {
				return 1, err
			}
			// 确认客户端已进入阻塞 ReadContext 后远端立即输出并退出（不等待 stdin EOF）。
			select {
			case <-cr.enteredCh:
			case <-sCtx.Done():
				return 1, sCtx.Err()
			}
			_, _ = io.WriteString(stdoutW, "GOT:"+string(buf)+"\n")
			return 0, nil
		},
	}
	esc, err := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("NewEscalator: %v", err)
	}
	req, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Command:        tck.MustCommandPlan(t, "id"),
		NonInteractive: true,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeRequest: %v", err)
	}
	var stdout bytes.Buffer
	out, err := esc.RunPrivileged(ctx, opener, req, nil, ports.ExecStreams{
		Stdin:  cr,
		Stdout: &stdout,
	})
	if err != nil {
		t.Fatalf("RunPrivileged: %v", err)
	}
	assertCompletedExitZero(t, out)
	if stdout.String() != "GOT:ping\n" {
		t.Fatalf("stdout = %q, 期望 %q", stdout.String(), "GOT:ping\n")
	}
	if !cr.canceled.Load() {
		t.Fatal("远端退出后 copyPostReadyStdin 必须立即通过 ContextReader 取消并收敛")
	}
}

// TestEscalator_RunPrivilegedForwardsAgentSpec 验证 RunPrivileged 将 streams.ForwardAgent 原样透传至 sess.Start。
func TestEscalator_RunPrivilegedForwardsAgentSpec(t *testing.T) {
	defer goleak.VerifyNone(t)
	agSpec, err := inventory.ParseAgentSpec("default")
	if err != nil {
		t.Fatalf("ParseAgentSpec: %v", err)
	}
	var sawForwardAgent atomic.Bool
	opener := &streamStubOpener{
		script: func(_ context.Context, cmd string, st ports.ExecStreams, _ io.Reader, stdoutW, stderrW io.Writer, _ <-chan string) (int, error) {
			if got, ok := st.ForwardAgent.Get(); ok && got.Equal(agSpec) {
				sawForwardAgent.Store(true)
			}
			_, _ = io.WriteString(stderrW, extractShellReadyToken(cmd))
			_, _ = io.WriteString(stdoutW, "ok\n")
			return 0, nil
		},
	}
	esc, err := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("NewEscalator: %v", err)
	}
	req, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Command:        tck.MustCommandPlan(t, "id"),
		NonInteractive: true,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeRequest: %v", err)
	}
	out, err := esc.RunPrivileged(context.Background(), opener, req, nil, ports.ExecStreams{
		ForwardAgent: algebraic.Some(agSpec),
	})
	if err != nil {
		t.Fatalf("RunPrivileged: %v", err)
	}
	assertCompletedExitZero(t, out)
	if !sawForwardAgent.Load() {
		t.Fatal("RunPrivileged 必须将 streams.ForwardAgent 透传给远端 sess.Start")
	}
}
