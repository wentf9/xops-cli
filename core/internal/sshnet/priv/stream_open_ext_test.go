package priv_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/priv"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestOpenPrivilegedStream_SurvivesHandshakeCtxCancel_AndIdempotentClose(t *testing.T) {
	defer goleak.VerifyNone(t)
	esc, err := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("NewEscalator: %v", err)
	}
	req, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo,
		Mode:   ports.PrivilegeStreamModeSFTPServer,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest: %v", err)
	}
	opener := newEchoOwnedSFTPOpener("open-secret")
	hsCtx, cancelHS := context.WithCancel(context.Background())

	var owned ports.OwnedPrivilegedStream
	err = secret.WithBytes([]byte("open-secret"), func(pwd *secret.SecretBox) error {
		var openErr error
		owned, openErr = esc.OpenPrivilegedStream(hsCtx, opener, req, pwd, ports.ExecStreams{})
		return openErr
	})
	if err != nil {
		cancelHS()
		t.Fatalf("OpenPrivilegedStream: %v", err)
	}
	cancelHS()

	assertOwnedStreamEcho(t, owned, "ping-1\n", "pong:ping-1\n")
	assertOwnedStreamEcho(t, owned, "ping-2\n", "pong:ping-2\n")

	if err := owned.Close(); err != nil {
		t.Fatalf("第一次 Close 失败: %v", err)
	}
	if err := owned.Close(); err != nil {
		t.Fatalf("幂等二次 Close 失败: %v", err)
	}
	assertOwnedStreamRevoked(t, owned)
}

func TestOpenPrivilegedStream_ValidationAndHandshakeCancelCleanup(t *testing.T) {
	defer goleak.VerifyNone(t)
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 2 * time.Second})
	req, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           ports.PrivilegeStreamModeSFTPServer,
		NonInteractive: true,
	})
	var zeroEsc priv.Escalator
	if _, err := zeroEsc.OpenPrivilegedStream(context.Background(), &streamStubOpener{}, req, nil, ports.ExecStreams{}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Escalator = %v, 期望 ErrInvalidArgument", err)
	}
	var nilCtx context.Context
	if _, err := esc.OpenPrivilegedStream(nilCtx, &streamStubOpener{}, req, nil, ports.ExecStreams{}); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx = %v, 期望 ErrNilContext", err)
	}

	hangOpener := &streamStubOpener{
		script: func(ctx context.Context, _ string, _ ports.ExecStreams, _ io.Reader, _, _ io.Writer, _ <-chan string) (int, error) {
			<-ctx.Done()
			return 1, ctx.Err()
		},
	}
	hsCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if _, err := esc.OpenPrivilegedStream(hsCtx, hangOpener, req, nil, ports.ExecStreams{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("握手期超时 = %v, 期望 DeadlineExceeded", err)
	}
}

func newEchoOwnedSFTPOpener(expectedPass string) *streamStubOpener {
	return &streamStubOpener{
		script: func(ctx context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, stdoutW, stderrW io.Writer, _ <-chan string) (int, error) {
			readyHex, ok := findSFTPReadyHex(cmd)
			if !ok {
				return 1, nil
			}
			_, _ = io.WriteString(stderrW, findSudoPromptTok(cmd))
			br := bufio.NewReader(stdinR)
			if err := verifyStubPassLine(br, stderrW, expectedPass); err != nil {
				return 1, nil
			}
			_, _ = io.WriteString(stdoutW, "XOPS_PRIV_SFTP_READY:"+readyHex+"\n")
			pumpEchoLines(ctx, br, stdoutW)
			return 0, nil
		},
	}
}

func verifyStubPassLine(br *bufio.Reader, stderrW io.Writer, expected string) error {
	passLine, err := br.ReadString('\n')
	if err != nil {
		_, _ = io.WriteString(stderrW, "Sorry, try again.\n")
		return err
	}
	if strings.TrimRight(passLine, "\r\n") != expected {
		_, _ = io.WriteString(stderrW, "Sorry, try again.\n")
		return ports.ErrAuthFailed
	}
	return nil
}

func pumpEchoLines(ctx context.Context, br *bufio.Reader, stdoutW io.Writer) {
	for {
		line, rErr := br.ReadString('\n')
		if rErr != nil || ctx.Err() != nil {
			return
		}
		if _, wErr := io.WriteString(stdoutW, "pong:"+line); wErr != nil {
			return
		}
	}
}

func assertOwnedStreamEcho(t *testing.T, owned ports.OwnedPrivilegedStream, send, want string) {
	t.Helper()
	if _, err := io.WriteString(owned.Stdin(), send); err != nil {
		t.Fatalf("写入 OwnedPrivilegedStream.Stdin 失败: %v", err)
	}
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(owned.Stdout(), buf); err != nil {
		t.Fatalf("读取 OwnedPrivilegedStream.Stdout 失败: %v", err)
	}
	if string(buf) != want {
		t.Fatalf("读取 = %q, 期望 %q", string(buf), want)
	}
}

func assertOwnedStreamRevoked(t *testing.T, owned ports.OwnedPrivilegedStream) {
	t.Helper()
	if _, err := owned.Stdin().Write([]byte("x")); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("Close 后 Stdin.Write = %v, 期望 ErrHandleExpired", err)
	}
	var b [4]byte
	if _, err := owned.Stdout().Read(b[:]); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("Close 后 Stdout.Read = %v, 期望 ErrHandleExpired", err)
	}
	if _, err := owned.Wait(context.Background()); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("Close 后 Wait = %v, 期望 ErrHandleExpired", err)
	}
}

type raceAbortSession struct {
	stdin          *recordStdinPipe
	startedCh      chan struct{}
	releaseReady   chan struct{}
	readyDelivered chan struct{}
	closedCh       chan struct{}
	closeOnce      sync.Once
	promptBytes    []byte
	readyBytes     []byte
}

type raceWaitReader struct {
	waitCh   <-chan struct{}
	closedCh <-chan struct{}
	dataFn   func() []byte
	onDone   func()
	sent     bool
}

func (r *raceWaitReader) Read(p []byte) (int, error) {
	if !r.sent {
		select {
		case <-r.waitCh:
			r.sent = true
			n := copy(p, r.dataFn())
			if r.onDone != nil {
				r.onDone()
			}
			return n, nil
		case <-r.closedCh:
			return 0, io.EOF
		}
	}
	<-r.closedCh
	return 0, io.EOF
}

func newRaceAbortSession() *raceAbortSession {
	return &raceAbortSession{
		stdin:          newRecordStdinPipe(),
		startedCh:      make(chan struct{}),
		releaseReady:   make(chan struct{}),
		readyDelivered: make(chan struct{}),
		closedCh:       make(chan struct{}),
	}
}

func (s *raceAbortSession) OpenSession(context.Context) (ports.RemoteSession, error) { return s, nil }
func (s *raceAbortSession) StdinPipe() (io.WriteCloser, error)                       { return s.stdin, nil }
func (s *raceAbortSession) StdoutPipe() (io.Reader, error) {
	return &raceWaitReader{
		waitCh:   s.releaseReady,
		closedCh: s.closedCh,
		dataFn:   func() []byte { return s.readyBytes },
		onDone:   func() { close(s.readyDelivered) },
	}, nil
}
func (s *raceAbortSession) StderrPipe() (io.Reader, error) {
	return &raceWaitReader{
		waitCh:   s.startedCh,
		closedCh: s.closedCh,
		dataFn:   func() []byte { return s.promptBytes },
	}, nil
}
func (s *raceAbortSession) Start(_ context.Context, cmd execution.CommandPlan, _ ports.ExecStreams) error {
	rendered, err := cmd.RenderCommand()
	if err != nil {
		return err
	}
	readyHex, ok := findSFTPReadyHex(rendered)
	if !ok {
		return ports.ErrInvalidArgument
	}
	s.promptBytes = []byte(findSudoPromptTok(rendered))
	s.readyBytes = []byte("XOPS_PRIV_SFTP_READY:" + readyHex + "\n")
	close(s.startedCh)
	return nil
}
func (*raceAbortSession) StartShell(context.Context, ports.ExecStreams) error {
	return ports.ErrUnsupported
}
func (*raceAbortSession) ResizePTY(context.Context, ports.TerminalSize) error { return nil }
func (*raceAbortSession) Signal(context.Context, string) error                { return nil }
func (s *raceAbortSession) Wait(ctx context.Context) (execution.ExecutionOutcome, error) {
	select {
	case <-ctx.Done():
		out, _ := execution.NewOutcomeUnknown(execution.ExecPhaseCanceled, "race_wait_canceled", ctx.Err().Error())
		return out, ctx.Err()
	case <-s.closedCh:
		out, _ := execution.NewOutcomeUnknown(execution.ExecPhaseCanceled, "race_wait_closed", "closed")
		return out, context.Canceled
	}
}
func (s *raceAbortSession) Close() error {
	s.closeOnce.Do(func() {
		close(s.closedCh)
		_ = s.stdin.Close()
	})
	return nil
}

func TestOpenPrivilegedStream_WatchdogAbortRaceNeverFiresOnReadyOrReturnsClosedStream(t *testing.T) {
	defer goleak.VerifyNone(t)
	esc, err := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("NewEscalator: %v", err)
	}
	req, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo,
		Mode:   ports.PrivilegeStreamModeSFTPServer,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest: %v", err)
	}

	for range 10 {
		hsCtx, cancelHS := context.WithCancel(context.Background())
		sess := newRaceAbortSession()
		sess.stdin.onWriteHook = func(string) {
			close(sess.releaseReady)
			<-sess.readyDelivered
			cancelHS()
			<-sess.closedCh
		}
		var readyCalls atomic.Int32
		var owned ports.OwnedPrivilegedStream
		var openErr error
		_ = secret.WithBytes([]byte("race-pass"), func(pwd *secret.SecretBox) error {
			owned, openErr = esc.OpenPrivilegedStream(hsCtx, sess, req, pwd, ports.ExecStreams{
				OnPrivilegeReady: func(bool) { readyCalls.Add(1) },
			})
			return nil
		})
		cancelHS()
		if owned != nil {
			_ = owned.Close()
			t.Fatal("看门狗已中止会话时绝不可返回非空 OwnedPrivilegedStream")
		}
		if !errors.Is(openErr, context.Canceled) {
			t.Fatalf("期望返回 context.Canceled，实际=%v", openErr)
		}
		if readyCalls.Load() != 0 {
			t.Fatalf("看门狗已中止会话时绝不可触发 OnPrivilegeReady，实际=%d", readyCalls.Load())
		}
	}

	hsCtx, cancelHS := context.WithCancel(context.Background())
	sess := newRaceAbortSession()
	sess.stdin.onWriteHook = func(string) {
		close(sess.releaseReady)
		<-sess.readyDelivered
		cancelHS()
		<-sess.closedCh
	}
	var readyCalls, cbCalls atomic.Int32
	var withErr error
	_ = secret.WithBytes([]byte("race-pass"), func(pwd *secret.SecretBox) error {
		_, withErr = esc.WithPrivilegedStream(hsCtx, sess, req, pwd, ports.ExecStreams{
			OnPrivilegeReady: func(bool) { readyCalls.Add(1) },
		}, func(context.Context, ports.PrivilegedStreamHandle) error {
			cbCalls.Add(1)
			return nil
		})
		return nil
	})
	cancelHS()
	if !errors.Is(withErr, context.Canceled) || readyCalls.Load() != 0 || cbCalls.Load() != 0 {
		t.Fatalf("WithPrivilegedStream 看门狗中止竞态异常: err=%v readyCalls=%d cbCalls=%d", withErr, readyCalls.Load(), cbCalls.Load())
	}
}
