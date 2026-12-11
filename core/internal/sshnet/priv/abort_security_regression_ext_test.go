package priv_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/priv"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

func TestEscalator_AbortSecurityAndProtocolRegressions(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("PostReadyCancelAndTimeout_NoDeadlockAndOutcomeUnknown", testPostReadyCancelAndTimeout)
	t.Run("BlackholeHandshakeTimeout_O1Return", testBlackholeHandshakeTimeout)
	t.Run("NonPTYStdoutPassword_NoConfusedDeputyLeakOrCorruption", testNonPTYStdoutNoConfusedDeputy)
	t.Run("PromptOverflowPreservesErrAuthFailed", testPromptOverflowPreservesAuthErr)
	t.Run("RejectNonPOSIXDialectAndNonInteractiveSudoFlags", testNonPOSIXAndNonInteractiveSudo)
	t.Run("LargePreReadyStdoutWithStderrAuthFail_NoPipeDeadlock", testLargePreReadyStdoutStderrAuthFailNoDeadlock)
}

func testPostReadyCancelAndTimeout(t *testing.T) {
	defer goleak.VerifyNone(t)

	runCtx, cancel := context.WithCancel(context.Background())
	neverEnd := make(chan struct{})
	sessCancel := newScriptedSession(0, func(cmd string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		readyTok := extractBracketToken(cmd, `[xops-priv-ready-`)
		out := &gatedStepReader{
			closedCh: closedCh,
			steps:    []readStep{{waitCh: neverEnd, err: io.EOF}},
		}
		errR := &gatedStepReader{
			closedCh: closedCh,
			steps: []readStep{
				{data: []byte(readyTok)},
				{waitCh: neverEnd, err: io.EOF},
			},
		}
		return out, errR
	})
	sessCancel.blackhole = true
	defer sessCancel.releaseBlackhole()

	sessCancel.stdin.onWriteHook = func(string) { cancel() }
	esc, _ := priv.NewEscalator(priv.Config{Entropy: tck.NewDeterministicEntropy(81)})
	reqCancel, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:  ports.PrivilegeMethodSudo,
		Command: tck.MustCommandPlan(t, "sleep 3600"),
	})
	out, err := esc.RunPrivileged(runCtx, &scriptedOpener{session: sessCancel}, reqCancel, nil, ports.ExecStreams{
		Stdin: strings.NewReader("trigger-cancel"),
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("就绪后取消须返回 context.Canceled，实际 %v", err)
	}
	assertOutcomeUnknownNoRetry(t, out)

	sessTimeout := newScriptedSession(0, func(cmd string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		readyTok := extractBracketToken(cmd, `[xops-priv-ready-`)
		outR := &gatedStepReader{closedCh: closedCh, steps: []readStep{{waitCh: neverEnd, err: io.EOF}}}
		errR := &gatedStepReader{
			closedCh: closedCh,
			steps: []readStep{
				{data: []byte(readyTok)},
				{waitCh: neverEnd, err: io.EOF},
			},
		}
		return outR, errR
	})
	sessTimeout.blackhole = true
	defer sessTimeout.releaseBlackhole()
	reqTO, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:  ports.PrivilegeMethodSudo,
		Command: tck.MustCommandPlan(t, "sleep 3600"),
		Timeout: algebraic.Some(algebraic.FromStdDuration(30 * time.Millisecond)),
	})
	outTO, errTO := esc.RunPrivileged(context.Background(), &scriptedOpener{session: sessTimeout}, reqTO, nil, ports.ExecStreams{})
	if !errors.Is(errTO, context.DeadlineExceeded) {
		t.Fatalf("就绪后 req.Timeout 到期须返回 DeadlineExceeded，实际 %v", errTO)
	}
	assertOutcomeUnknownNoRetry(t, outTO)
}

func assertOutcomeUnknownNoRetry(t *testing.T, out execution.ExecutionOutcome) {
	t.Helper()
	unk, ok := out.(*execution.OutcomeUnknown)
	if !ok || !unk.IsValid() || unk.CanRetry() {
		t.Fatalf("就绪后中止必须返回有效不可重试 *OutcomeUnknown，实际 %#v", out)
	}
}

func testBlackholeHandshakeTimeout(t *testing.T) {
	defer goleak.VerifyNone(t)
	neverEnd := make(chan struct{})
	sess := newScriptedSession(1, func(_ string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		out := &gatedStepReader{closedCh: closedCh, steps: []readStep{{waitCh: neverEnd, err: io.EOF}}}
		errR := &gatedStepReader{closedCh: closedCh, steps: []readStep{{waitCh: neverEnd, err: io.EOF}}}
		return out, errR
	})
	sess.blackhole = true
	defer sess.releaseBlackhole()

	esc, _ := priv.NewEscalator(priv.Config{
		Entropy:          tck.NewDeterministicEntropy(82),
		HandshakeTimeout: 30 * time.Millisecond,
	})
	req, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:  ports.PrivilegeMethodSudo,
		Command: tck.MustCommandPlan(t, "id"),
	})
	out, err := esc.RunPrivileged(context.Background(), &scriptedOpener{session: sess}, req, nil, ports.ExecStreams{})
	if !errors.Is(err, context.DeadlineExceeded) || out != nil {
		t.Fatalf("黑洞对端握手超时须 O(1) 返回 (nil, DeadlineExceeded)，实际 out=%#v err=%v", out, err)
	}
}

func testNonPTYStdoutNoConfusedDeputy(t *testing.T) {
	defer goleak.VerifyNone(t)
	esc, _ := priv.NewEscalator(priv.Config{Entropy: tck.NewDeterministicEntropy(83)})

	stdoutEOFA := make(chan struct{})
	sessA := newScriptedSession(0, func(cmd string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		readyTok := extractBracketToken(cmd, `[xops-priv-ready-`)
		out := &gatedStepReader{
			closedCh: closedCh,
			steps: []readStep{
				{data: []byte("Password: root\n")},
				{err: io.EOF, onReturned: func() { close(stdoutEOFA) }},
			},
		}
		errR := &gatedStepReader{
			closedCh: closedCh,
			steps:    []readStep{{waitCh: stdoutEOFA, data: []byte(readyTok)}, {err: io.EOF}},
		}
		return out, errR
	})
	reqDoas, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:  ports.PrivilegeMethodDoas,
		Command: tck.MustCommandPlan(t, "grep Password /etc/ssh/sshd_config"),
	})
	var stdoutA bytes.Buffer
	err := secret.WithBytes([]byte("TOP-SECRET-ROOT-PW"), func(box *secret.SecretBox) error {
		_, rErr := esc.RunPrivileged(context.Background(), &scriptedOpener{session: sessA}, reqDoas, box, ports.ExecStreams{Stdout: &stdoutA})
		return rErr
	})
	if err != nil {
		t.Fatalf("免密 doas stdout 含 Password: 不应失败: %v", err)
	}
	if gotIn := sessA.stdin.snapshot(); gotIn != "" {
		t.Fatalf("混淆代理漏洞：stdout 含 Password: 严禁触发口令写入 stdin，实际写入 %q", gotIn)
	}
	if stdoutA.String() != "Password: root\n" {
		t.Fatalf("stdout 含 Password: 须原样保留，实际 %q", stdoutA.String())
	}

	stdoutEOFB := make(chan struct{})
	var sessB *scriptedSession
	sessB = newScriptedSession(0, func(cmd string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		readyTok := extractBracketToken(cmd, `[xops-priv-ready-`)
		out := &gatedStepReader{
			closedCh: closedCh,
			steps: []readStep{
				{waitCh: sessB.stdin.firstWrote, data: []byte("Password: ok\n")},
				{err: io.EOF, onReturned: func() { close(stdoutEOFB) }},
			},
		}
		errR := &gatedStepReader{
			closedCh: closedCh,
			steps: []readStep{
				{data: []byte("Password: ")},
				{waitCh: stdoutEOFB, data: []byte(readyTok)},
				{err: io.EOF},
			},
		}
		return out, errR
	})
	reqSu, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:  ports.PrivilegeMethodSu,
		Command: tck.MustCommandPlan(t, "grep Password /etc/ssh/sshd_config"),
	})
	var stdoutB bytes.Buffer
	err = secret.WithBytes([]byte("su-secret"), func(box *secret.SecretBox) error {
		_, rErr := esc.RunPrivileged(context.Background(), &scriptedOpener{session: sessB}, reqSu, box, ports.ExecStreams{Stdout: &stdoutB})
		return rErr
	})
	if err != nil || stdoutB.String() != "Password: ok\n" || sessB.stdin.snapshot() != "su-secret\n" {
		t.Fatalf("需口令 su stdout 含 Password: 异常: stdout=%q stdin=%q err=%v", stdoutB.String(), sessB.stdin.snapshot(), err)
	}
}

func testPromptOverflowPreservesAuthErr(t *testing.T) {
	defer goleak.VerifyNone(t)
	neverEnd := make(chan struct{})
	sess := newScriptedSession(1, func(cmd string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		promptTok := extractBracketToken(cmd, `[xops-priv-prompt-`)
		flood := strings.Repeat(promptTok, 12)
		out := &gatedStepReader{closedCh: closedCh, steps: []readStep{{waitCh: neverEnd, err: io.EOF}}}
		errR := &gatedStepReader{closedCh: closedCh, steps: []readStep{{data: []byte(flood)}, {waitCh: neverEnd, err: io.EOF}}}
		return out, errR
	})
	esc, _ := priv.NewEscalator(priv.Config{Entropy: tck.NewDeterministicEntropy(84)})
	req, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:  ports.PrivilegeMethodSudo,
		Command: tck.MustCommandPlan(t, "id"),
	})
	_, err := esc.RunPrivileged(context.Background(), &scriptedOpener{session: sess}, req, nil, ports.ExecStreams{})
	if !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("promptCh 溢出须保留 ErrAuthFailed 而非 context.Canceled，实际 %v", err)
	}
}

func testNonPOSIXAndNonInteractiveSudo(t *testing.T) {
	defer goleak.VerifyNone(t)
	esc, _ := priv.NewEscalator(priv.Config{Entropy: tck.NewDeterministicEntropy(85)})

	for _, dialect := range []execution.LaunchDialect{execution.DialectCmd, execution.DialectPowerShell, execution.DialectRaw} {
		prof, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
			Dialect:     algebraic.Some(dialect),
			Interpreter: execution.InterpreterServer,
			Login:       execution.LoginModeInherit,
		})
		if err != nil {
			t.Fatalf("NewLaunchProfile(%s): %v", dialect, err)
		}
		plan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
			Kind:    execution.PlanKindCommand,
			Profile: prof,
			Command: "whoami",
		})
		if err != nil {
			t.Fatalf("NewCommandPlan(%s): %v", dialect, err)
		}
		req, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
			Method:  ports.PrivilegeMethodSudo,
			Command: plan,
		})
		dummy := newScriptedSession(0, func(_ string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
			return &gatedStepReader{closedCh: closedCh}, &gatedStepReader{closedCh: closedCh}
		})
		if _, err := esc.RunPrivileged(context.Background(), &scriptedOpener{session: dummy}, req, nil, ports.ExecStreams{}); !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("非 POSIX 方言 %s 须返回 ErrUnsupported，实际 %v", dialect, err)
		}
	}

	sessNI := newScriptedSession(0, func(cmd string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		readyTok := extractBracketToken(cmd, `[xops-priv-ready-`)
		return &gatedStepReader{closedCh: closedCh, steps: []readStep{{data: []byte("ok\n")}, {err: io.EOF}}},
			&gatedStepReader{closedCh: closedCh, steps: []readStep{{data: []byte(readyTok)}, {err: io.EOF}}}
	})
	reqNI, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Command:        tck.MustCommandPlan(t, "id"),
		NonInteractive: true,
	})
	if _, err := esc.RunPrivileged(context.Background(), &scriptedOpener{session: sessNI}, reqNI, nil, ports.ExecStreams{}); err != nil {
		t.Fatalf("NonInteractive sudo 失败: %v", err)
	}
	if !strings.HasPrefix(sessNI.seenRendered, "/usr/bin/env LC_ALL=C sudo -n -- ") || strings.Contains(sessNI.seenRendered, " -S ") || strings.Contains(sessNI.seenRendered, " -p ") {
		t.Fatalf("NonInteractive sudo 应省略 -S -p 并携带 /usr/bin/env LC_ALL=C 前缀，实际命令: %q", sessNI.seenRendered)
	}
}

func testLargePreReadyStdoutStderrAuthFailNoDeadlock(t *testing.T) {
	defer goleak.VerifyNone(t)
	chunk := bytes.Repeat([]byte("M"), 32*1024)
	hitHold := make(chan struct{})
	sess := newScriptedSession(1, func(_ string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		out := &gatedStepReader{
			closedCh: closedCh,
			steps: []readStep{
				{data: chunk},
				{data: chunk, onReturned: func() { close(hitHold) }},
				{data: chunk},
				{data: chunk},
				{err: io.EOF},
			},
		}
		errR := &gatedStepReader{
			closedCh: closedCh,
			steps: []readStep{
				{waitCh: hitHold, data: []byte("sudo: a password is required\n")},
				{err: io.EOF},
			},
		}
		return out, errR
	})
	esc, _ := priv.NewEscalator(priv.Config{
		Entropy:          tck.NewDeterministicEntropy(86),
		HandshakeTimeout: 10 * time.Second,
	})
	req, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Command:        tck.MustCommandPlan(t, "id"),
		NonInteractive: true,
	})
	var stdout bytes.Buffer
	out, err := esc.RunPrivileged(context.Background(), &scriptedOpener{session: sess}, req, nil, ports.ExecStreams{Stdout: &stdout})
	if !errors.Is(err, ports.ErrAuthFailed) || out != nil {
		t.Fatalf(">64KiB 预就绪 stdout + stderr 认证拒绝须立即返回 (nil, ErrAuthFailed)，实际 out=%#v err=%v", out, err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("认证拒绝时严禁泄露任何预就绪 stdout 字节，实际 %dB", stdout.Len())
	}

	stub, conn := newPrivSSHStub(t)
	defer func() { _ = conn.Close() }()
	stub.requirePass = true
	stub.preReadyStdout = strings.Repeat("B", 128*1024)
	var realStdout bytes.Buffer
	reqReal, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Command:        tck.MustCommandPlan(t, "id"),
		NonInteractive: true,
	})
	if _, err := esc.RunPrivileged(context.Background(), conn, reqReal, nil, ports.ExecStreams{Stdout: &realStdout}); !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("真实回环 SSH 下 >64KiB 预就绪 stdout + NonInteractive 拒绝须立即返回 ErrAuthFailed，实际 %v", err)
	}
	if realStdout.Len() != 0 {
		t.Fatalf("真实回环 SSH 认证拒绝时严禁泄露预就绪 stdout，实际 %dB", realStdout.Len())
	}
}
