package priv_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/priv"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

var _ ports.PrivilegedStreamPort = (*priv.Escalator)(nil)

func findSudoPromptTok(cmd string) string {
	return extractBracketToken(cmd, `[xops-priv-prompt-`)
}

func findSFTPReadyHex(cmd string) (string, bool) {
	m := regexp.MustCompile(`XOPS_PRIV_SFTP_READY:%s\\n[^0-9a-f]+([0-9a-f]{32})`).FindStringSubmatch(cmd)
	if len(m) != 2 {
		return "", false
	}
	return m[1], true
}

func findSFTPNotFoundMarker(cmd string) string {
	m := regexp.MustCompile(`XOPS_PRIV_SFTP_NOT_FOUND:%s\\n[^0-9a-f]+([0-9a-f]{32})`).FindStringSubmatch(cmd)
	if len(m) != 2 {
		return ""
	}
	return "XOPS_PRIV_SFTP_NOT_FOUND:" + m[1]
}

type streamScriptFunc func(ctx context.Context, cmd string, streams ports.ExecStreams, stdinR io.Reader, stdoutW, stderrW io.Writer, sigCh <-chan string) (int, error)

type streamStubOpener struct {
	mu            sync.Mutex
	seenCmds      []string
	seenResizes   []ports.TerminalSize
	seenSignals   []string
	script        streamScriptFunc
	onPipesClosed func()
	waitRelease   <-chan struct{}
}

func (o *streamStubOpener) OpenSession(context.Context) (ports.RemoteSession, error) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	return &streamStubSession{
		opener: o,
		inR:    inR,
		inW:    inW,
		outR:   outR,
		outW:   outW,
		errR:   errR,
		errW:   errW,
		sigCh:  make(chan string, 8),
		doneCh: make(chan struct{}),
	}, nil
}

func (o *streamStubOpener) lastCmd() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.seenCmds) == 0 {
		return ""
	}
	return o.seenCmds[len(o.seenCmds)-1]
}

type streamStubSession struct {
	opener    *streamStubOpener
	inR       *io.PipeReader
	inW       *io.PipeWriter
	outR      *io.PipeReader
	outW      *io.PipeWriter
	errR      *io.PipeReader
	errW      *io.PipeWriter
	sigCh     chan string
	nursery   *conc.Nursery
	cancel    context.CancelFunc
	doneCh    chan struct{}
	mu        sync.Mutex
	outcome   execution.ExecutionOutcome
	waitErr   error
	closeOnce sync.Once
	closed    atomic.Bool
}

func (s *streamStubSession) StdinPipe() (io.WriteCloser, error) { return s.inW, nil }
func (s *streamStubSession) StdoutPipe() (io.Reader, error)     { return s.outR, nil }
func (s *streamStubSession) StderrPipe() (io.Reader, error)     { return s.errR, nil }

func (s *streamStubSession) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	rawCmd, err := cmd.RenderCommand()
	if err != nil {
		return err
	}
	s.opener.mu.Lock()
	s.opener.seenCmds = append(s.opener.seenCmds, rawCmd)
	s.opener.mu.Unlock()

	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		cancel()
		return err
	}
	s.nursery = n
	return n.Go(func(context.Context) error {
		defer close(s.doneCh)
		code, sErr := s.opener.script(runCtx, rawCmd, streams, s.inR, s.outW, s.errW, s.sigCh)
		_ = s.outW.Close()
		_ = s.errW.Close()
		_ = s.inR.Close()
		if s.opener.onPipesClosed != nil {
			s.opener.onPipesClosed()
		}
		if s.opener.waitRelease != nil {
			select {
			case <-s.opener.waitRelease:
			case <-runCtx.Done():
				s.mu.Lock()
				s.waitErr = runCtx.Err()
				s.mu.Unlock()
				return nil
			}
		}
		s.mu.Lock()
		if sErr != nil {
			s.waitErr = sErr
		} else {
			out, oErr := execution.NewOutcomeCompleted(execution.NewExitCode(int32(code)), false)
			s.outcome = out
			s.waitErr = oErr
		}
		s.mu.Unlock()
		return nil
	})
}

func (*streamStubSession) StartShell(context.Context, ports.ExecStreams) error {
	return ports.ErrUnsupported
}

func (s *streamStubSession) ResizePTY(_ context.Context, size ports.TerminalSize) error {
	if s.closed.Load() {
		return ports.ErrClosed
	}
	s.opener.mu.Lock()
	s.opener.seenResizes = append(s.opener.seenResizes, size)
	s.opener.mu.Unlock()
	return nil
}

func (s *streamStubSession) Signal(_ context.Context, sig string) error {
	if s.closed.Load() {
		return ports.ErrClosed
	}
	s.opener.mu.Lock()
	s.opener.seenSignals = append(s.opener.seenSignals, sig)
	s.opener.mu.Unlock()
	select {
	case s.sigCh <- sig:
	default:
	}
	return nil
}

func (s *streamStubSession) Wait(ctx context.Context) (execution.ExecutionOutcome, error) {
	select {
	case <-s.doneCh:
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.outcome, s.waitErr
	case <-ctx.Done():
		out, _ := execution.NewOutcomeUnknown(execution.ExecPhaseCanceled, "canceled", ctx.Err().Error())
		return out, ctx.Err()
	}
}

func (s *streamStubSession) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.cancel != nil {
			s.cancel()
		}
		_ = s.inW.Close()
		_ = s.inR.Close()
		_ = s.outW.Close()
		_ = s.errW.Close()
		if s.nursery != nil {
			_ = s.nursery.Close()
		}
	})
	return nil
}

func extractShellReadyToken(cmd string) string {
	if tok := extractBracketToken(cmd, `[xops-priv-ready-`); tok != "" {
		return tok
	}
	if decoded := decodeSuBootstrapBody(cmd); decoded != "" {
		return extractBracketToken(decoded, `[xops-priv-ready-`)
	}
	return ""
}

func decodeSuBootstrapBody(cmd string) string {
	m := regexp.MustCompile(`' _ ((?:[0-9a-f]+ ?)+)`).FindStringSubmatch(cmd)
	if len(m) != 2 {
		return ""
	}
	hexOnly := strings.ReplaceAll(strings.TrimSpace(m[1]), " ", "")
	raw, err := hex.DecodeString(hexOnly)
	if err != nil {
		return ""
	}
	return string(raw)
}

func mustPTYStreams(t *testing.T) (ports.ExecStreams, ports.TerminalSize) {
	t.Helper()
	sz, err := ports.NewTerminalSize(80, 24)
	if err != nil {
		t.Fatalf("NewTerminalSize: %v", err)
	}
	ptyReq, err := ports.NewPTYRequest("xterm-256color", sz)
	if err != nil {
		t.Fatalf("NewPTYRequest: %v", err)
	}
	return ports.ExecStreams{PTY: algebraic.Some(ptyReq)}, sz
}

func newTCKShellOpener(requirePass bool) *streamStubOpener {
	return &streamStubOpener{
		script: func(ctx context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, stdoutW, _ io.Writer, sigCh <-chan string) (int, error) {
			if requirePass {
				if err := verifyStubPassword(findSudoPromptTok(cmd), "correct-stream-pass", stdinR, stdoutW); err != nil {
					return 1, nil
				}
			}
			_, _ = io.WriteString(stdoutW, extractShellReadyToken(cmd)+"root# ")
			select {
			case <-sigCh:
			case <-ctx.Done():
			}
			return 0, nil
		},
	}
}

func verifyStubPassword(prompt, want string, stdinR io.Reader, outW io.Writer) error {
	if _, err := io.WriteString(outW, prompt); err != nil {
		return err
	}
	line, err := bufio.NewReader(stdinR).ReadString('\n')
	if err != nil {
		_, _ = io.WriteString(outW, "Sorry, try again.\n")
		return err
	}
	if strings.TrimRight(line, "\r\n") != want {
		_, _ = io.WriteString(outW, "Sorry, try again.\n")
		return ports.ErrAuthFailed
	}
	return nil
}

func TestEscalator_WithPrivilegedStream_TCK(t *testing.T) {
	for _, tc := range []struct {
		name        string
		requirePass bool
	}{
		{"Passwordless", false},
		{"WithPassword", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tck.RunPrivilegedStreamSuite(t, tck.PrivilegedStreamFixture{
				RequirePassword: tc.requirePass,
				CorrectPassword: "correct-stream-pass",
				WrongPassword:   "wrong-stream-pass",
				NewStreamPort: func(t *testing.T) (ports.PrivilegedStreamPort, ports.SessionOpener) {
					esc, err := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
					if err != nil {
						t.Fatalf("NewEscalator: %v", err)
					}
					return esc, newTCKShellOpener(tc.requirePass)
				},
			})
		})
	}
}

func TestEscalator_InteractiveShell_MethodsMOTDSpoofAndTailSplice(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	streams, sz := mustPTYStreams(t)

	t.Run("PTYRequired", func(t *testing.T) { assertInteractivePTYRequired(t, ctx) })
	t.Run("SudoRS_Interactive_TailSpliceAndRevocation", func(t *testing.T) { assertInteractiveSudoRSTailAndRevoke(t, ctx, streams, sz) })
	t.Run("SuAndDoas_Interactive_WrappedWithReadyToken", func(t *testing.T) { assertInteractiveSuAndDoas(t, ctx, streams) })
	t.Run("MOTD_SpoofPassword_ReadyDominates", func(t *testing.T) { assertInteractiveMOTDSpoofDominance(t, ctx, streams) })
}

func assertInteractivePTYRequired(t *testing.T, ctx context.Context) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{})
	req, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo,
		Mode:   ports.PrivilegeStreamModeInteractiveShell,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest: %v", err)
	}
	_, err = esc.WithPrivilegedStream(ctx, &streamStubOpener{}, req, nil, ports.ExecStreams{}, func(context.Context, ports.PrivilegedStreamHandle) error {
		return nil
	})
	if !errors.Is(err, ports.ErrInvalidArgument) || !strings.Contains(err.Error(), "requires PTY") {
		t.Fatalf("缺少 PTY 期望 KeyPrivStreamPTYRequired，实际 %v", err)
	}
}

func assertInteractiveSudoRSTailAndRevoke(t *testing.T, ctx context.Context, streams ports.ExecStreams, sz ports.TerminalSize) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	opener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, stdoutW, _ io.Writer, _ <-chan string) (int, error) {
			br := bufio.NewReader(stdinR)
			_, _ = io.WriteString(stdoutW, "[sudo: "+findSudoPromptTok(cmd)+"] password for ops: ")
			passLine, err := br.ReadString('\n')
			if err != nil || strings.TrimRight(passLine, "\r\n") != "s3cr3t!" {
				_, _ = io.WriteString(stdoutW, "Sorry, try again.\n")
				return 1, nil
			}
			_, _ = io.WriteString(stdoutW, "*******\r\n"+extractShellReadyToken(cmd)+"TAIL-FIRST|")
			cmdLine, err := br.ReadString('\n')
			if err != nil {
				return 1, nil
			}
			_, _ = io.WriteString(stdoutW, "ECHO:"+strings.TrimSpace(cmdLine)+"\n")
			return 0, nil
		},
	}
	req, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo,
		Mode:   ports.PrivilegeStreamModeInteractiveShell,
	})
	var (
		captured ports.PrivilegedStreamHandle
		capIn    io.WriteCloser
		capOut   io.Reader
	)
	err := secret.WithBytes([]byte("s3cr3t!"), func(pwd *secret.SecretBox) error {
		out, rErr := esc.WithPrivilegedStream(ctx, opener, req, pwd, streams, func(cbCtx context.Context, stream ports.PrivilegedStreamHandle) error {
			captured, capIn, capOut = stream, stream.Stdin(), stream.Stdout()
			return verifySudoRSSessionIO(t, cbCtx, stream, sz)
		})
		if rErr != nil {
			return rErr
		}
		assertCompletedExitZero(t, out)
		return nil
	})
	if err != nil {
		t.Fatalf("WithPrivilegedStream: %v", err)
	}
	if !strings.Contains(opener.lastCmd(), `exec "${SHELL:-/bin/sh}" -l`) {
		t.Fatalf("交互式提权命令必须包装登录 Shell exec，实际: %s", opener.lastCmd())
	}
	assertStreamHandleRevoked(t, ctx, captured, capIn, capOut, sz)
}

func verifySudoRSSessionIO(t *testing.T, cbCtx context.Context, stream ports.PrivilegedStreamHandle, sz ports.TerminalSize) error {
	t.Helper()
	if err := stream.ResizePTY(cbCtx, sz); err != nil {
		return err
	}
	if _, err := io.WriteString(stream.Stdin(), "id\n"); err != nil {
		return err
	}
	got, err := io.ReadAll(stream.Stdout())
	if err != nil {
		return err
	}
	if string(got) != "TAIL-FIRST|ECHO:id\n" {
		t.Fatalf("拼接输出 = %q, 期望 %q", string(got), "TAIL-FIRST|ECHO:id\n")
	}
	wOut, wErr := stream.Wait(cbCtx)
	if wErr != nil || wOut == nil || !wOut.IsValid() {
		t.Fatalf("stream.Wait = (%v, %v)", wOut, wErr)
	}
	return nil
}

func assertCompletedExitZero(t *testing.T, out execution.ExecutionOutcome) {
	t.Helper()
	comp, ok := out.(*execution.OutcomeCompleted)
	if !ok {
		t.Fatalf("期望 *OutcomeCompleted，实际 %#v", out)
	}
	ec, ecOK := comp.Status().(*execution.ExitCode)
	code, codeOK := ec.Code()
	if !ecOK || !codeOK || code != 0 {
		t.Fatalf("期望退出码 0，实际 %#v", out)
	}
}

func assertStreamHandleRevoked(t *testing.T, ctx context.Context, h ports.PrivilegedStreamHandle, capIn io.WriteCloser, capOut io.Reader, sz ports.TerminalSize) {
	t.Helper()
	if _, err := capIn.Write([]byte("x")); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("退出后 Stdin.Write = %v, 期望 ErrHandleExpired", err)
	}
	if err := capIn.Close(); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("退出后 Stdin.Close = %v, 期望 ErrHandleExpired", err)
	}
	var one [1]byte
	if _, err := capOut.Read(one[:]); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("退出后 Stdout.Read = %v, 期望 ErrHandleExpired", err)
	}
	if err := h.ResizePTY(ctx, sz); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("退出后 ResizePTY = %v, 期望 ErrHandleExpired", err)
	}
}

func assertInteractiveSuAndDoas(t *testing.T, ctx context.Context, streams ports.ExecStreams) {
	t.Helper()
	for _, method := range []ports.PrivilegeMethod{ports.PrivilegeMethodSu, ports.PrivilegeMethodDoas} {
		verifySingleSuOrDoasInteractive(t, ctx, streams, method)
	}
}

func verifySingleSuOrDoasInteractive(t *testing.T, ctx context.Context, streams ports.ExecStreams, method ports.PrivilegeMethod) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	opener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, stdoutW, _ io.Writer, _ <-chan string) (int, error) {
			if err := verifyStubPassword("Password: ", "rootpw", stdinR, stdoutW); err != nil {
				return 1, nil
			}
			_, _ = io.WriteString(stdoutW, extractShellReadyToken(cmd)+"SHELL-OK\n")
			return 0, nil
		},
	}
	u, _ := option.ParseUsername("admin")
	req, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:     method,
		Mode:       ports.PrivilegeStreamModeInteractiveShell,
		TargetUser: algebraic.Some(u),
	})
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest(%s): %v", method, err)
	}
	err = secret.WithBytes([]byte("rootpw"), func(pwd *secret.SecretBox) error {
		_, rErr := esc.WithPrivilegedStream(ctx, opener, req, pwd, streams, func(_ context.Context, stream ports.PrivilegedStreamHandle) error {
			got, readErr := io.ReadAll(stream.Stdout())
			if readErr != nil || string(got) != "SHELL-OK\n" {
				t.Fatalf("%s 输出 = (%q, %v), 期望 SHELL-OK\\n", method, string(got), readErr)
			}
			return nil
		})
		return rErr
	})
	if err != nil {
		t.Fatalf("method=%s 失败: %v", method, err)
	}
	cmd := opener.lastCmd()
	if method == ports.PrivilegeMethodSu && !strings.Contains(decodeSuBootstrapBody(cmd), `exec "${SHELL:-/bin/sh}" -l`) {
		t.Fatalf("su 解码引导载荷缺失登录 Shell exec: %q", decodeSuBootstrapBody(cmd))
	}
	if method == ports.PrivilegeMethodDoas && !strings.Contains(cmd, "doas -u 'admin' -- /bin/sh -c") {
		t.Fatalf("doas 包装命令异常: %s", cmd)
	}
}

func assertInteractiveMOTDSpoofDominance(t *testing.T, ctx context.Context, streams ports.ExecStreams) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	var stdinBytes atomic.Int32
	opener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, stdoutW, _ io.Writer, _ <-chan string) (int, error) {
			_, _ = io.WriteString(stdoutW, "MOTD Fake Password: \n"+extractShellReadyToken(cmd)+"CLEAN-SHELL")
			buf := make([]byte, 32)
			n, _ := stdinR.Read(buf)
			stdinBytes.Store(int32(n))
			return 0, nil
		},
	}
	req, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodDoas,
		Mode:           ports.PrivilegeStreamModeInteractiveShell,
		NonInteractive: true,
	})
	_, err := esc.WithPrivilegedStream(ctx, opener, req, nil, streams, func(_ context.Context, stream ports.PrivilegedStreamHandle) error {
		_ = stream.Stdin().Close()
		got, rErr := io.ReadAll(stream.Stdout())
		if rErr != nil || string(got) != "CLEAN-SHELL" {
			t.Fatalf("MOTD 后输出 = (%q, %v), 期望 CLEAN-SHELL", string(got), rErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("NOPASSWD MOTD 欺骗场景不应失败: %v", err)
	}
	if stdinBytes.Load() != 0 {
		t.Fatalf("readyToken 支配伪造 MOTD 时严禁向 stdin 写入字节，实际写入 %dB", stdinBytes.Load())
	}
}

func TestEscalator_SFTPServerMode_GuardsProbesAndBinaryFraming(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	ptyStreams, _ := mustPTYStreams(t)

	t.Run("PTYForbiddenAndToolBoundaries", func(t *testing.T) { assertSFTPToolAndPTYGuards(t, ctx, ptyStreams) })
	t.Run("RequireTTY_MappedToUnsupported", func(t *testing.T) { assertSFTPRequireTTYMapping(t, ctx) })
	t.Run("SudoS_MOTDNoise_BinaryPayloadExact_And7PathProbeOrder", func(t *testing.T) { assertSFTPSudoSMOTDAndBinaryExact(t, ctx) })
	t.Run("DoasNoPass_AndMissingSFTPServer_AndExplicitPath", func(t *testing.T) { assertSFTPDoasMissingAndExplicitPath(t, ctx) })
}

func assertSFTPToolAndPTYGuards(t *testing.T, ctx context.Context, ptyStreams ports.ExecStreams) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{})
	noop := func(context.Context, ports.PrivilegedStreamHandle) error { return nil }
	sudoReq, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo,
		Mode:   ports.PrivilegeStreamModeSFTPServer,
	})
	if _, err := esc.WithPrivilegedStream(
		ctx,
		&streamStubOpener{},
		sudoReq,
		nil,
		ptyStreams,
		noop,
	); !errors.Is(err, ports.ErrInvalidArgument) || !strings.Contains(err.Error(), "must not allocate PTY") {
		t.Fatalf("SFTP 传 PTY 期望 KeyPrivStreamPTYForbidden，实际 %v", err)
	}
	for _, spec := range []ports.PrivilegeStreamRequestSpec{
		{Method: ports.PrivilegeMethodSu, Mode: ports.PrivilegeStreamModeSFTPServer},
		{Method: ports.PrivilegeMethodDoas, Mode: ports.PrivilegeStreamModeSFTPServer, NonInteractive: false},
	} {
		req, _ := ports.NewPrivilegeStreamRequest(spec)
		if _, err := esc.WithPrivilegedStream(
			ctx,
			&streamStubOpener{},
			req,
			nil,
			ports.ExecStreams{},
			noop,
		); !errors.Is(err, ports.ErrUnsupported) || !strings.Contains(err.Error(), "requires sudo or non-interactive doas") {
			t.Fatalf("method=%s nonInteractive=%v 期望 KeyPrivSFTPRequiresSudoOrNoPass，实际 %v", spec.Method, spec.NonInteractive, err)
		}
	}
}

func assertSFTPRequireTTYMapping(t *testing.T, ctx context.Context) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	opener := &streamStubOpener{
		script: func(_ context.Context, _ string, _ ports.ExecStreams, _ io.Reader, _, stderrW io.Writer, _ <-chan string) (int, error) {
			_, _ = io.WriteString(stderrW, "sudo: sorry, you must have a tty to run sudo\n")
			return 1, nil
		},
	}
	req, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           ports.PrivilegeStreamModeSFTPServer,
		NonInteractive: true,
	})
	_, err := esc.WithPrivilegedStream(ctx, opener, req, nil, ports.ExecStreams{}, func(context.Context, ports.PrivilegedStreamHandle) error {
		return nil
	})
	if !errors.Is(err, ports.ErrUnsupported) || !strings.Contains(err.Error(), "requires sudo or non-interactive doas") {
		t.Fatalf("Defaults requiretty 期望映射 KeyPrivSFTPRequiresSudoOrNoPass，实际 %v", err)
	}
}

func assertSFTPSudoSMOTDAndBinaryExact(t *testing.T, ctx context.Context) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	binaryFrame1 := []byte{0x00, 0x00, 0x00, 0x05, 0x02, 0x00, 0x00, 0x00, 0x03, 0xff, 0x00, 0xfe}
	binaryFrame2 := []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}
	opener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, stdoutW, stderrW io.Writer, _ <-chan string) (int, error) {
			readyHex, ok := findSFTPReadyHex(cmd)
			if !ok {
				return 1, nil
			}
			_, _ = io.WriteString(stdoutW, "Welcome to server\nPassword: fake-motd\n")
			if err := verifyStubPassword(findSudoPromptTok(cmd), "sftp-root-pw", stdinR, stderrW); err != nil {
				return 1, nil
			}
			var pkt bytes.Buffer
			pkt.WriteString("profile noise before frame\nXOPS_PRIV_SFTP_READY:" + readyHex + "\n")
			pkt.Write(binaryFrame1)
			_, _ = stdoutW.Write(pkt.Bytes())
			_, _ = stdoutW.Write(binaryFrame2)
			_, _ = io.WriteString(stderrW, "MOTD-STDERR-NOISE\nXOPS_PRIV_SFTP_READY:"+readyHex+"\nsftp-server diag line\n")
			return 0, nil
		},
	}
	req, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo,
		Mode:   ports.PrivilegeStreamModeSFTPServer,
	})
	want := append(append([]byte(nil), binaryFrame1...), binaryFrame2...)
	err := secret.WithBytes([]byte("sftp-root-pw"), func(pwd *secret.SecretBox) error {
		_, rErr := esc.WithPrivilegedStream(ctx, opener, req, pwd, ports.ExecStreams{}, func(_ context.Context, stream ports.PrivilegedStreamHandle) error {
			return assertBinaryStdoutAndStderr(t, stream, want, "sftp-server diag line")
		})
		return rErr
	})
	if err != nil {
		t.Fatalf("SFTP sudo -S 失败: %v", err)
	}
	assertSFTP7PathProbeOrder(t, opener.lastCmd())
}

func assertBinaryStdoutAndStderr(t *testing.T, stream ports.PrivilegedStreamHandle, wantOut []byte, wantErrSubstr string) error {
	t.Helper()
	gotStdout, err := io.ReadAll(stream.Stdout())
	if err != nil {
		return err
	}
	if !bytes.Equal(gotStdout, wantOut) {
		t.Fatalf("SFTP stdout 二进制载荷损坏:\n got=%x\nwant=%x", gotStdout, wantOut)
	}
	gotStderr, err := io.ReadAll(stream.Stderr())
	if err != nil {
		return err
	}
	if !strings.Contains(string(gotStderr), wantErrSubstr) {
		t.Fatalf("就绪后 stderr 透传缺失: %q", string(gotStderr))
	}
	return nil
}

func assertSFTP7PathProbeOrder(t *testing.T, cmd string) {
	t.Helper()
	ordered := []string{
		"/usr/lib/openssh/sftp-server",
		"/usr/libexec/openssh/sftp-server",
		"/usr/libexec/sftp-server",
		"/usr/local/libexec/sftp-server",
		"/opt/homebrew/libexec/sftp-server",
		"/usr/lib/ssh/sftp-server",
		"command -v sftp-server",
	}
	prevIdx := -1
	for _, p := range ordered {
		idx := strings.Index(cmd, p)
		if idx <= prevIdx {
			t.Fatalf("探测路径 %q 顺序错误或缺失 (idx=%d prev=%d) in %s", p, idx, prevIdx, cmd)
		}
		prevIdx = idx
	}
}

func assertSFTPDoasMissingAndExplicitPath(t *testing.T, ctx context.Context) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	missingOpener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, _ io.Reader, _, stderrW io.Writer, _ <-chan string) (int, error) {
			_, _ = io.WriteString(stderrW, findSFTPNotFoundMarker(cmd)+"\n")
			return 127, nil
		},
	}
	doasReq, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodDoas,
		Mode:           ports.PrivilegeStreamModeSFTPServer,
		NonInteractive: true,
	})
	_, err := esc.WithPrivilegedStream(ctx, missingOpener, doasReq, nil, ports.ExecStreams{}, func(context.Context, ports.PrivilegedStreamHandle) error {
		return nil
	})
	if !errors.Is(err, ports.ErrNotFound) || !strings.Contains(err.Error(), "sftp-server binary not found") {
		t.Fatalf("缺失 sftp-server 期望 KeyTransferSFTPServerNotFound，实际 %v", err)
	}
	if !strings.Contains(missingOpener.lastCmd(), "doas -n -- /bin/sh -c") {
		t.Fatalf("doas -n 命令格式错误: %s", missingOpener.lastCmd())
	}

	customPath, _ := pathalg.ParseRemotePath("/opt/custom/libexec/sftp-server")
	explicitOpener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, _ io.Reader, stdoutW, _ io.Writer, _ <-chan string) (int, error) {
			readyHex, _ := findSFTPReadyHex(cmd)
			_, _ = io.WriteString(stdoutW, "XOPS_PRIV_SFTP_READY:"+readyHex+"\nBIN")
			return 0, nil
		},
	}
	explicitReq, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           ports.PrivilegeStreamModeSFTPServer,
		NonInteractive: true,
		SFTPServerPath: algebraic.Some(customPath),
	})
	_, err = esc.WithPrivilegedStream(ctx, explicitOpener, explicitReq, nil, ports.ExecStreams{}, func(_ context.Context, stream ports.PrivilegedStreamHandle) error {
		got, rErr := io.ReadAll(stream.Stdout())
		if rErr != nil || string(got) != "BIN" {
			t.Fatalf("显式路径输出 = (%q, %v)", string(got), rErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("显式路径执行失败: %v", err)
	}
	cmd := explicitOpener.lastCmd()
	if !strings.Contains(cmd, "/opt/custom/libexec/sftp-server") || strings.Contains(cmd, "for p in") {
		t.Fatalf("显式 SFTPServerPath 应直接 exec 而不走探测循环: %s", cmd)
	}
}

func TestEscalator_WithPrivilegedStream_TimeoutCancelAndPostReadyUnknown(t *testing.T) {
	defer goleak.VerifyNone(t)
	streams, _ := mustPTYStreams(t)

	t.Run("PreReadyHandshakeTimeout", func(t *testing.T) {
		esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 60 * time.Millisecond})
		opener := &streamStubOpener{
			script: func(ctx context.Context, _ string, _ ports.ExecStreams, _ io.Reader, _, _ io.Writer, _ <-chan string) (int, error) {
				<-ctx.Done()
				return 1, ctx.Err()
			},
		}
		req, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
			Method:         ports.PrivilegeMethodSudo,
			Mode:           ports.PrivilegeStreamModeInteractiveShell,
			NonInteractive: true,
		})
		out, err := esc.WithPrivilegedStream(context.Background(), opener, req, nil, streams, func(context.Context, ports.PrivilegedStreamHandle) error {
			t.Fatal("握手超时前不得进入回调")
			return nil
		})
		if !errors.Is(err, context.DeadlineExceeded) || out != nil {
			t.Fatalf("就绪前超时期望 (nil, DeadlineExceeded)，实际 (%v, %v)", out, err)
		}
	})

	t.Run("PostReadyCancelReturnsOutcomeUnknown", func(t *testing.T) {
		esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
		opener := &streamStubOpener{
			script: func(ctx context.Context, cmd string, _ ports.ExecStreams, _ io.Reader, stdoutW, _ io.Writer, _ <-chan string) (int, error) {
				_, _ = io.WriteString(stdoutW, extractShellReadyToken(cmd))
				<-ctx.Done()
				return 0, ctx.Err()
			},
		}
		req, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
			Method:         ports.PrivilegeMethodSudo,
			Mode:           ports.PrivilegeStreamModeInteractiveShell,
			NonInteractive: true,
		})
		ctx, cancel := context.WithCancel(context.Background())
		out, err := esc.WithPrivilegedStream(ctx, opener, req, nil, streams, func(_ context.Context, stream ports.PrivilegedStreamHandle) error {
			cancel()
			buf := make([]byte, 16)
			_, rErr := stream.Stdout().Read(buf)
			return rErr
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("就绪后取消期望 context.Canceled，实际 %v", err)
		}
		unk, ok := out.(*execution.OutcomeUnknown)
		if !ok || unk.CanRetry() {
			t.Fatalf("就绪后取消必须返回不可重试 *execution.OutcomeUnknown，实际 %#v", out)
		}
	})
}

func TestEscalator_P1ReviewRegressions_StdoutDiagIsolationAndCursorBounds(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	ptyStreams, _ := mustPTYStreams(t)

	t.Run("LargeStdoutMOTD_DoesNotDropNotFoundOrRequireTTY_AndCannotSpoof", func(t *testing.T) {
		assertSFTPLargeMOTDAndDiagIsolation(t, ctx)
	})
	t.Run("PromptScanCursor_BoundedOnRepeatedPartialTailChunks", func(t *testing.T) {
		assertPromptScanCursorBounded(t, ctx, ptyStreams)
	})
	t.Run("SFTPModeStripsForwardAgent", func(t *testing.T) {
		assertSFTPStripsForwardAgent(t, ctx)
	})
}

func assertSFTPLargeMOTDAndDiagIsolation(t *testing.T, ctx context.Context) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	bigMOTD := strings.Repeat("MOTD-NOISE-LINE-0123456789\n", 400)
	spoofMOTD := bigMOTD + "sudo: sorry, you must have a tty to run sudo\n"
	req, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           ports.PrivilegeStreamModeSFTPServer,
		NonInteractive: true,
	})
	noop := func(context.Context, ports.PrivilegedStreamHandle) error { return nil }

	openerNotFound := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, _ io.Reader, stdoutW, stderrW io.Writer, _ <-chan string) (int, error) {
			_, _ = io.WriteString(stdoutW, spoofMOTD)
			_, _ = io.WriteString(stderrW, findSFTPNotFoundMarker(cmd)+"\n")
			return 127, nil
		},
	}
	if _, err := esc.WithPrivilegedStream(ctx, openerNotFound, req, nil, ports.ExecStreams{}, noop); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("大体积 stdout MOTD 后 stderr notFoundMarker = %v, 期望 ErrNotFound", err)
	}

	openerReqTTY := &streamStubOpener{
		script: func(_ context.Context, _ string, _ ports.ExecStreams, _ io.Reader, stdoutW, stderrW io.Writer, _ <-chan string) (int, error) {
			_, _ = io.WriteString(stdoutW, bigMOTD)
			_, _ = io.WriteString(stderrW, "sudo: sorry, you must have a tty to run sudo\n")
			return 1, nil
		},
	}
	if _, err := esc.WithPrivilegedStream(ctx, openerReqTTY, req, nil, ports.ExecStreams{}, noop); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("大体积 stdout MOTD 后 stderr requiretty = %v, 期望 ErrUnsupported", err)
	}

	openerSpoof := &streamStubOpener{
		script: func(_ context.Context, _ string, _ ports.ExecStreams, _ io.Reader, stdoutW, _ io.Writer, _ <-chan string) (int, error) {
			_, _ = io.WriteString(stdoutW, spoofMOTD)
			return 1, nil
		},
	}
	if _, err := esc.WithPrivilegedStream(ctx, openerSpoof, req, nil, ports.ExecStreams{}, noop); errors.Is(err, ports.ErrUnsupported) || !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("stdout 伪造 requiretty = %v, 期望 ErrAuthFailed 且绝非 ErrUnsupported", err)
	}
}

func assertPromptScanCursorBounded(t *testing.T, ctx context.Context, ptyStreams ports.ExecStreams) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	for _, tc := range []struct {
		name   string
		method ports.PrivilegeMethod
		tail   string
	}{
		{"sudo_bracket", ports.PrivilegeMethodSudo, "["},
		{"su_p", ports.PrivilegeMethodSu, "p"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertSingleCursorBoundCase(t, ctx, esc, ptyStreams, tc.method, tc.tail)
		})
	}
}

func assertSingleCursorBoundCase(
	t *testing.T,
	ctx context.Context,
	esc *priv.Escalator,
	ptyStreams ports.ExecStreams,
	method ports.PrivilegeMethod,
	tail string,
) {
	t.Helper()
	chunk := strings.Repeat("x", 1023) + tail
	req, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         method,
		Mode:           ports.PrivilegeStreamModeInteractiveShell,
		NonInteractive: true,
	})
	okOpener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, _ io.Reader, stdoutW, _ io.Writer, _ <-chan string) (int, error) {
			for range 64 {
				_, _ = io.WriteString(stdoutW, chunk)
			}
			_, _ = io.WriteString(stdoutW, extractShellReadyToken(cmd)+"OK")
			return 0, nil
		},
	}
	if _, err := esc.WithPrivilegedStream(ctx, okOpener, req, nil, ptyStreams, func(_ context.Context, s ports.PrivilegedStreamHandle) error {
		got, rErr := io.ReadAll(s.Stdout())
		if rErr != nil || string(got) != "OK" {
			t.Fatalf("got=(%q,%v), want OK", string(got), rErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("64KiB 分片应成功: %v", err)
	}

	floodOpener := &streamStubOpener{
		script: func(sCtx context.Context, _ string, _ ports.ExecStreams, _ io.Reader, stdoutW, _ io.Writer, _ <-chan string) (int, error) {
			for range 400 {
				if sCtx.Err() != nil {
					return 1, sCtx.Err()
				}
				if _, wErr := io.WriteString(stdoutW, chunk); wErr != nil {
					return 1, wErr
				}
			}
			return 1, nil
		},
	}
	if _, err := esc.WithPrivilegedStream(ctx, floodOpener, req, nil, ptyStreams, func(context.Context, ports.PrivilegedStreamHandle) error {
		t.Fatal("超限噪音不得进入回调")
		return nil
	}); !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("超限噪音期望 ErrAuthFailed，实际 %v", err)
	}
}

func assertSFTPStripsForwardAgent(t *testing.T, ctx context.Context) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	agSpec, err := inventory.ParseAgentSpec("default")
	if err != nil {
		t.Fatalf("ParseAgentSpec: %v", err)
	}
	var sawForwardAgent atomic.Bool
	opener := &streamStubOpener{
		script: func(_ context.Context, cmd string, st ports.ExecStreams, _ io.Reader, stdoutW, _ io.Writer, _ <-chan string) (int, error) {
			if st.ForwardAgent.IsSome() {
				sawForwardAgent.Store(true)
			}
			readyHex, _ := findSFTPReadyHex(cmd)
			_, _ = io.WriteString(stdoutW, "XOPS_PRIV_SFTP_READY:"+readyHex+"\n")
			return 0, nil
		},
	}
	req, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           ports.PrivilegeStreamModeSFTPServer,
		NonInteractive: true,
	})
	if _, err := esc.WithPrivilegedStream(ctx, opener, req, nil, ports.ExecStreams{
		ForwardAgent: algebraic.Some(agSpec),
	}, func(context.Context, ports.PrivilegedStreamHandle) error { return nil }); err != nil {
		t.Fatalf("SFTP 模式应剥离 ForwardAgent 后正常执行: %v", err)
	}
	if sawForwardAgent.Load() {
		t.Fatal("SFTPServer 模式严禁透传 ForwardAgent 至远端会话")
	}
}
