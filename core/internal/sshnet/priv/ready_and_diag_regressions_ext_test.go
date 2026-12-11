package priv_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/priv"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

func TestEscalator_OnPrivilegeReadySingleTruthAndImmediateTiming(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	ptyStreams, _ := mustPTYStreams(t)

	t.Run("RunPrivileged_NoPasswd_And_Submitted_BeforeCommandExits", func(t *testing.T) {
		assertExecOnPrivilegeReady(t, ctx, false)
		assertExecOnPrivilegeReady(t, ctx, true)
	})
	t.Run("WithPrivilegedStream_NoPasswd_And_Submitted_BeforeCallback", func(t *testing.T) {
		assertStreamOnPrivilegeReady(t, ctx, ptyStreams, false)
		assertStreamOnPrivilegeReady(t, ctx, ptyStreams, true)
	})
	t.Run("OpenPrivilegedStream_SFTP_NoPasswd_And_Submitted", func(t *testing.T) {
		assertOpenSFTPOnPrivilegeReady(t, ctx, false)
		assertOpenSFTPOnPrivilegeReady(t, ctx, true)
	})
}

func assertExecOnPrivilegeReady(t *testing.T, ctx context.Context, requirePrompt bool) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	releaseCmd := make(chan struct{})
	var readyCalls atomic.Int32
	var gotSubmitted atomic.Bool
	var releasedDuringReady atomic.Bool

	opener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, stdoutW, stderrW io.Writer, _ <-chan string) (int, error) {
			if requirePrompt {
				_, _ = io.WriteString(stderrW, promptTextForMethod(ports.PrivilegeMethodSudo, cmd))
				_, _ = bufio.NewReader(stdinR).ReadString('\n')
			}
			_, _ = io.WriteString(stderrW, extractShellReadyToken(cmd))
			<-releaseCmd
			_, _ = io.WriteString(stdoutW, "ok\n")
			return 0, nil
		},
	}
	req, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:  ports.PrivilegeMethodSudo,
		Command: tck.MustCommandPlan(t, "id"),
	})
	var stdout bytes.Buffer
	streams := ports.ExecStreams{
		Stdout: &stdout,
		OnPrivilegeReady: func(secretSubmitted bool) {
			readyCalls.Add(1)
			gotSubmitted.Store(secretSubmitted)
			releasedDuringReady.Store(true)
			close(releaseCmd)
		},
	}
	err := secret.WithBytes([]byte("sudo-pass"), func(box *secret.SecretBox) error {
		out, rErr := esc.RunPrivileged(ctx, opener, req, box, streams)
		if rErr != nil || out == nil || !out.IsValid() {
			t.Fatalf("RunPrivileged(prompt=%v) 失败: out=%#v err=%v", requirePrompt, out, rErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithBytes: %v", err)
	}
	if readyCalls.Load() != 1 || gotSubmitted.Load() != requirePrompt || !releasedDuringReady.Load() {
		t.Fatalf("RunPrivileged OnPrivilegeReady 失配(prompt=%v): calls=%d submitted=%v immediate=%v",
			requirePrompt, readyCalls.Load(), gotSubmitted.Load(), releasedDuringReady.Load())
	}
}

func assertStreamOnPrivilegeReady(t *testing.T, ctx context.Context, basePTY ports.ExecStreams, requirePrompt bool) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	var readyCalls atomic.Int32
	var gotSubmitted atomic.Bool
	var readyBeforeCallback bool

	opener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, stdoutW, _ io.Writer, _ <-chan string) (int, error) {
			if requirePrompt {
				_, _ = io.WriteString(stdoutW, promptTextForMethod(ports.PrivilegeMethodSudo, cmd))
				_, _ = bufio.NewReader(stdinR).ReadString('\n')
			}
			_, _ = io.WriteString(stdoutW, extractShellReadyToken(cmd)+"shell-ready\n")
			return 0, nil
		},
	}
	req, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo,
		Mode:   ports.PrivilegeStreamModeInteractiveShell,
	})
	streams := basePTY
	streams.OnPrivilegeReady = func(secretSubmitted bool) {
		readyCalls.Add(1)
		gotSubmitted.Store(secretSubmitted)
	}
	err := secret.WithBytes([]byte("sudo-pass"), func(box *secret.SecretBox) error {
		_, rErr := esc.WithPrivilegedStream(ctx, opener, req, box, streams, func(cbCtx context.Context, sh ports.PrivilegedStreamHandle) error {
			readyBeforeCallback = readyCalls.Load() == 1
			_, _ = io.ReadAll(sh.Stdout())
			_, _ = sh.Wait(cbCtx)
			return nil
		})
		return rErr
	})
	if err != nil {
		t.Fatalf("WithPrivilegedStream(prompt=%v) 失败: %v", requirePrompt, err)
	}
	if readyCalls.Load() != 1 || !readyBeforeCallback || gotSubmitted.Load() != requirePrompt {
		t.Fatalf("WithPrivilegedStream OnPrivilegeReady 失配(prompt=%v): calls=%d beforeCB=%v submitted=%v",
			requirePrompt, readyCalls.Load(), readyBeforeCallback, gotSubmitted.Load())
	}
}

func assertOpenSFTPOnPrivilegeReady(t *testing.T, ctx context.Context, requirePrompt bool) {
	t.Helper()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	var readyCalls atomic.Int32
	var gotSubmitted atomic.Bool

	opener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, stdoutW, stderrW io.Writer, _ <-chan string) (int, error) {
			if requirePrompt {
				_, _ = io.WriteString(stderrW, promptTextForMethod(ports.PrivilegeMethodSudo, cmd))
				_, _ = bufio.NewReader(stdinR).ReadString('\n')
			}
			readyHex, ok := findSFTPReadyHex(cmd)
			if !ok {
				return 1, nil
			}
			_, _ = io.WriteString(stdoutW, "XOPS_PRIV_SFTP_READY:"+readyHex+"\n")
			_, _ = io.Copy(io.Discard, stdinR)
			return 0, nil
		},
	}
	req, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo,
		Mode:   ports.PrivilegeStreamModeSFTPServer,
	})
	streams := ports.ExecStreams{
		OnPrivilegeReady: func(secretSubmitted bool) {
			readyCalls.Add(1)
			gotSubmitted.Store(secretSubmitted)
		},
	}
	err := secret.WithBytes([]byte("sudo-pass"), func(box *secret.SecretBox) error {
		owned, oErr := esc.OpenPrivilegedStream(ctx, opener, req, box, streams)
		if oErr != nil {
			return oErr
		}
		return owned.Close()
	})
	if err != nil {
		t.Fatalf("OpenPrivilegedStream(prompt=%v) 失败: %v", requirePrompt, err)
	}
	if readyCalls.Load() != 1 || gotSubmitted.Load() != requirePrompt {
		t.Fatalf("OpenPrivilegedStream OnPrivilegeReady 失配(prompt=%v): calls=%d submitted=%v",
			requirePrompt, readyCalls.Load(), gotSubmitted.Load())
	}
}

func TestEscalator_WrongPasswordSkipsPreReadyExitGraceWait(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	ptyStreams, _ := mustPTYStreams(t)
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})

	assertFastReject := func(name string, isStream bool) {
		t.Helper()
		neverRelease := make(chan struct{})
		opener := &streamStubOpener{
			waitRelease: neverRelease,
			script: func(_ context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, stdoutW, stderrW io.Writer, _ <-chan string) (int, error) {
				w := stderrW
				if isStream {
					w = stdoutW
				}
				_, _ = io.WriteString(w, promptTextForMethod(ports.PrivilegeMethodSudo, cmd))
				_, _ = bufio.NewReader(stdinR).ReadString('\n')
				_, _ = io.WriteString(w, "Sorry, try again.\n")
				return 1, nil
			},
		}
		start := time.Now()
		var gotErr error
		_ = secret.WithBytes([]byte("wrong-pw"), func(box *secret.SecretBox) error {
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
		elapsed := time.Since(start)
		close(neverRelease)
		assertErrSentinelAndID(t, gotErr, ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected, name)
		if elapsed > 500*time.Millisecond {
			t.Fatalf("%s 错密后不应阻塞等待 2s exit grace，实际耗时=%v", name, elapsed)
		}
	}
	assertFastReject("exec_wrong_pass", false)
	assertFastReject("stream_wrong_pass", true)
}

func TestEscalator_RCStartupNoiseNeverMisclassifiedAsNotFound(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	errSudoNI := runPrivDiagWithExit(t, ctx, ports.PrivilegeMethodSudo, true, 1,
		"zsh:.: no such file or directory: /home/u/.aliases\nsudo: a password is required\n")
	assertErrSentinelAndID(t, errSudoNI, ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected, "zshenv_sudo_n")

	errSudoInteractive := runPrivDiagWithExit(t, ctx, ports.PrivilegeMethodSudo, false, 1,
		"zsh:.: no such file or directory: /home/u/.aliases\nsudo: a password is required\n")
	assertErrSentinelAndID(t, errSudoInteractive, ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired, "zshenv_sudo_interactive")

	errGhost := runPrivDiagWithExit(t, ctx, ports.PrivilegeMethodSudo, false, 1,
		"tcsh: mesg: Command not found.\nsudo: unknown user: ghost\n")
	assertErrSentinelAndID(t, errGhost, ports.ErrInvalidArgument, domi18n.KeyPrivUnknownUser, "tcsh_sudo_ghost")

	errDoasNI := runPrivDiagWithExit(t, ctx, ports.PrivilegeMethodDoas, true, 1,
		"mesg: Command not found.\ndoas: Authorization required\n")
	assertErrSentinelAndID(t, errDoasNI, ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected, "csh_doas_n")

	errOSC := runPrivDiagWithExit(t, ctx, ports.PrivilegeMethodSudo, false, 1,
		"\u009d0;SPOOFED_TITLE\u009csudo: unknown user: ghost\n")
	assertErrSentinelAndID(t, errOSC, ports.ErrInvalidArgument, domi18n.KeyPrivUnknownUser, "8bit_osc_stripped")
	if errors.Is(errOSC, ports.ErrNotFound) || bytes.Contains([]byte(errOSC.Error()), []byte("SPOOFED_TITLE")) {
		t.Fatalf("8-bit OSC 标题正文必须被净化剥离: %v", errOSC)
	}
}
