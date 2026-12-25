package priv_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/priv"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

// extractSudoTargetArgv simulates real sudo echoing the target command after "-- " (unquoted /bin/sh -c <body>).
func extractSudoTargetArgvForDenial(cmd string) string {
	idx := strings.Index(cmd, "-- ")
	if idx < 0 {
		return cmd
	}
	target := cmd[idx+3:]
	// Unwrap single-level POSIX '\'' escaping inside outer single quotes so sudo denial matches real sudo stderr.
	target = strings.ReplaceAll(target, `'\''`, `'`)
	return target
}

func TestEscalator_RealSudoDenialFullCommandEchoNeverSpoofsReadyOrNotFound(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	ptyStreams, _ := mustPTYStreams(t)
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	hexRe := regexp.MustCompile(`[0-9a-f]{32}`)

	t.Run("RunPrivileged_SudoEchoDenied", func(t *testing.T) {
		var readyCalled atomic.Bool
		sess := newScriptedSession(1, func(cmd string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
			target := extractSudoTargetArgvForDenial(cmd)
			return &gatedStepReader{closedCh: closedCh, steps: []readStep{{err: io.EOF}}},
				&gatedStepReader{closedCh: closedCh, steps: []readStep{
					{data: []byte("Sorry, user ops is not allowed to execute '" + target + "' as root on host.\n")},
					{err: io.EOF},
				}}
		})
		req, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
			Method:         ports.PrivilegeMethodSudo,
			Command:        tck.MustCommandPlan(t, "id"),
			NonInteractive: true,
		})
		_, err := esc.RunPrivileged(ctx, &scriptedOpener{session: sess}, req, nil, ports.ExecStreams{
			Stdin:            strings.NewReader("POST_READY_SECRET_STDIN"),
			OnPrivilegeReady: func(bool) { readyCalled.Store(true) },
		})
		assertErrSentinelAndID(t, err, ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied, "exec_sudo_echo_denied")
		if readyCalled.Load() {
			t.Fatal("sudo denial echo must NEVER trigger OnPrivilegeReady")
		}
		if gotStdin := sess.stdin.snapshot(); gotStdin != "" {
			t.Fatalf("sudo denial echo must NEVER write postStdin, wrote=%q", gotStdin)
		}
		if hexRe.MatchString(err.Error()) {
			t.Fatalf("sanitized denial error must not leak 32-char hex nonce: %v", err)
		}
	})

	for _, mode := range []ports.PrivilegeStreamMode{
		ports.PrivilegeStreamModeInteractiveShell,
		ports.PrivilegeStreamModeCommand,
		ports.PrivilegeStreamModeSFTPServer,
	} {
		t.Run("Stream_"+mode.String()+"_SudoEchoDenied", func(t *testing.T) {
			checkStreamSudoEchoDenial(t, ctx, esc, ptyStreams, mode, algebraic.None[pathalg.RemotePath]())
		})
	}
	t.Run("Stream_SFTPExplicitPath_SudoEchoDenied", func(t *testing.T) {
		p, _ := pathalg.ParseRemotePath("/opt/custom/sftp-server")
		checkStreamSudoEchoDenial(t, ctx, esc, ptyStreams, ports.PrivilegeStreamModeSFTPServer, algebraic.Some(p))
	})
}

func checkStreamSudoEchoDenial(
	t *testing.T,
	ctx context.Context,
	esc *priv.Escalator,
	ptyStreams ports.ExecStreams,
	mode ports.PrivilegeStreamMode,
	explicitSFTP algebraic.Option[pathalg.RemotePath],
) {
	t.Helper()
	var readyCalled, cbCalled atomic.Bool
	opener := &streamStubOpener{
		script: func(_ context.Context, cmd string, _ ports.ExecStreams, _ io.Reader, stdoutW, stderrW io.Writer, _ <-chan string) (int, error) {
			w := stdoutW
			if mode == ports.PrivilegeStreamModeSFTPServer {
				w = stderrW
			}
			target := extractSudoTargetArgvForDenial(cmd)
			_, _ = io.WriteString(w, "Sorry, user ops is not allowed to execute '"+target+"' as root on host.\n")
			return 1, nil
		},
	}
	spec := ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           mode,
		NonInteractive: true,
		SFTPServerPath: explicitSFTP,
	}
	streams := ptyStreams
	if mode == ports.PrivilegeStreamModeCommand {
		spec.Command = algebraic.Some(tck.MustCommandPlan(t, "id"))
	}
	if mode == ports.PrivilegeStreamModeSFTPServer {
		streams = ports.ExecStreams{}
	}
	streams.OnPrivilegeReady = func(bool) { readyCalled.Store(true) }
	req, err := ports.NewPrivilegeStreamRequest(spec)
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest: %v", err)
	}
	_, gotErr := esc.WithPrivilegedStream(ctx, opener, req, nil, streams, func(context.Context, ports.PrivilegedStreamHandle) error {
		cbCalled.Store(true)
		return nil
	})
	assertErrSentinelAndID(t, gotErr, ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied, mode.String())
	if errors.Is(gotErr, ports.ErrNotFound) || readyCalled.Load() || cbCalled.Load() {
		t.Fatalf("mode=%s denial echo spoofed ready/notFound: err=%v ready=%v cb=%v", mode, gotErr, readyCalled.Load(), cbCalled.Load())
	}
	if regexp.MustCompile(`[0-9a-f]{32}`).MatchString(gotErr.Error()) {
		t.Fatalf("mode=%s sanitized denial error leaked 32-char hex nonce: %v", mode, gotErr)
	}
}

func TestEscalator_SFTPPostAuthStderrRaceNeverLosesBytesOrLeaksPreReadyNoise(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	req, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           ports.PrivilegeStreamModeSFTPServer,
		NonInteractive: true,
	})
	t.Run("stderr_eof_before_stdout_ready", func(t *testing.T) {
		assertSFTPPostAuthStderrRace(t, ctx, esc, req, true)
	})
	t.Run("stderr_stays_open", func(t *testing.T) {
		assertSFTPPostAuthStderrRace(t, ctx, esc, req, false)
	})
}

func assertSFTPPostAuthStderrRace(
	t *testing.T,
	ctx context.Context,
	esc *priv.Escalator,
	req ports.PrivilegeStreamRequest,
	eofImmediately bool,
) {
	t.Helper()
	tCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	stderrSent := make(chan struct{})
	releaseStderr := make(chan struct{})
	defer closeOnce(releaseStderr)

	sess := newScriptedSession(0, func(cmd string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		readyHex, ok := findSFTPReadyHex(cmd)
		if !ok {
			t.Errorf("missing sftp ready hex in %q", cmd)
		}
		errSteps := []readStep{
			{
				data:       []byte("MOTD-STDERR-NOISE\nXOPS_PRIV_SFTP_READY:" + readyHex + "\nsftp-early-diag\n"),
				onReturned: func() { close(stderrSent) },
			},
		}
		if eofImmediately {
			errSteps = append(errSteps, readStep{err: io.EOF})
		} else {
			errSteps = append(errSteps, readStep{waitCh: releaseStderr, err: io.EOF})
		}
		outSteps := []readStep{
			{waitCh: stderrSent, data: []byte("XOPS_PRIV_SFTP_READY:" + readyHex + "\nBIN")},
			{err: io.EOF},
		}
		return &gatedStepReader{closedCh: closedCh, steps: outSteps},
			&gatedStepReader{closedCh: closedCh, steps: errSteps}
	})

	_, err := esc.WithPrivilegedStream(tCtx, &scriptedOpener{session: sess}, req, nil, ports.ExecStreams{}, func(_ context.Context, stream ports.PrivilegedStreamHandle) error {
		return verifySFTPRacedStreams(t, stream, eofImmediately, releaseStderr)
	})
	if err != nil {
		t.Fatalf("WithPrivilegedStream: %v", err)
	}
}

func verifySFTPRacedStreams(t *testing.T, stream ports.PrivilegedStreamHandle, eofImmediately bool, releaseStderr chan struct{}) error {
	t.Helper()
	gotOut, oErr := io.ReadAll(stream.Stdout())
	if oErr != nil || string(gotOut) != "BIN" {
		t.Fatalf("stdout = (%q, %v), want BIN", string(gotOut), oErr)
	}
	if eofImmediately {
		gotErr, eErr := io.ReadAll(stream.Stderr())
		if eErr != nil || string(gotErr) != "sftp-early-diag\n" {
			t.Fatalf("stderr = (%q, %v), want exact post-barrier %q without MOTD leak", string(gotErr), eErr, "sftp-early-diag\n")
		}
		return nil
	}
	buf := make([]byte, len("sftp-early-diag\n"))
	if _, eErr := io.ReadFull(stream.Stderr(), buf); eErr != nil {
		t.Fatalf("ReadFull(stderr) while open: %v", eErr)
	}
	closeOnce(releaseStderr)
	if string(buf) != "sftp-early-diag\n" {
		t.Fatalf("stderr = %q, want %q", string(buf), "sftp-early-diag\n")
	}
	return nil
}

func TestEscalator_SFTPStderrAbortAfterBarrierNeverDeadlocks(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	req, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           ports.PrivilegeStreamModeSFTPServer,
		NonInteractive: true,
	})
	stderrSent := make(chan struct{})
	sess := newScriptedSession(1, func(cmd string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		readyHex, _ := findSFTPReadyHex(cmd)
		outSteps := []readStep{{waitCh: stderrSent, err: io.EOF}}
		errSteps := []readStep{
			{
				data:       []byte("XOPS_PRIV_SFTP_READY:" + readyHex + "\ntrailing-before-abort\n"),
				onReturned: func() { close(stderrSent) },
			},
			{err: io.EOF},
		}
		return &gatedStepReader{closedCh: closedCh, steps: outSteps},
			&gatedStepReader{closedCh: closedCh, steps: errSteps}
	})
	start := time.Now()
	_, err := esc.OpenPrivilegedStream(ctx, &scriptedOpener{session: sess}, req, nil, ports.ExecStreams{})
	if !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed when stdout closes without ready after stderr barrier, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("abort after stderr barrier deadlocked/stalled for %v", time.Since(start))
	}
}

func TestEscalator_UTF8PromptEndToEnd(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})

	for _, tc := range []struct {
		name   string
		method ports.PrivilegeMethod
		prompt string
	}{
		{"expanding_a_su", ports.PrivilegeMethodSu, "\u023apassword:"},
		{"dotted_i_su", ports.PrivilegeMethodSu, "\u0130password:"},
		{"kelvin_5_doas", ports.PrivilegeMethodDoas, "\u212a\u212a\u212a\u212a\u212aPassword: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes atomic.Int32
			opener := &streamStubOpener{
				script: func(_ context.Context, cmd string, _ ports.ExecStreams, stdinR io.Reader, stdoutW, stderrW io.Writer, _ <-chan string) (int, error) {
					_, _ = io.WriteString(stderrW, tc.prompt)
					line, err := bufio.NewReader(stdinR).ReadString('\n')
					if err != nil || strings.TrimRight(line, "\r\n") != "utf8-pass" {
						return 1, nil
					}
					writes.Add(1)
					_, _ = io.WriteString(stderrW, extractShellReadyToken(cmd))
					_, _ = io.WriteString(stdoutW, "OK\n")
					return 0, nil
				},
			}
			req, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
				Method:  tc.method,
				Command: tck.MustCommandPlan(t, "id"),
			})
			var stdout bytes.Buffer
			err := secret.WithBytes([]byte("utf8-pass"), func(box *secret.SecretBox) error {
				_, rErr := esc.RunPrivileged(ctx, opener, req, box, ports.ExecStreams{Stdout: &stdout})
				return rErr
			})
			if err != nil || stdout.String() != "OK\n" || writes.Load() != 1 {
				t.Fatalf("%s failed: err=%v stdout=%q writes=%d", tc.name, err, stdout.String(), writes.Load())
			}
		})
	}
}
