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
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/priv"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

// TestEscalator_FishAndCshMultiDialectWrapping 验证 DialectFish 与 DialectCsh 提权命令包装：
//   - 外层统一使用 /usr/bin/env LC_ALL=C 前缀，杜绝 csh/tcsh 下 "LC_ALL=C: Command not found"；
//   - 外层参数按外层方言使用 QuoteFish / QuoteCsh 转义（涵盖单引号、反斜杠、感叹号与多行换行）；
//   - 内层 /bin/sh -c 载荷恒按 POSIX 渲染与 QuotePOSIX 转义（不含 set -gx / setenv）。
func TestEscalator_FishAndCshMultiDialectWrapping(t *testing.T) {
	defer goleak.VerifyNone(t)
	esc, err := priv.NewEscalator(priv.Config{
		Entropy:          tck.NewDeterministicEntropy(91),
		HandshakeTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewEscalator: %v", err)
	}
	wd, _ := pathalg.ParseRemotePath("/var/tmp")
	targetUser, _ := option.ParseUsername("ops")

	t.Run("FishDialectWrapping", func(t *testing.T) { verifyFishDialectWrapping(t, esc, wd, targetUser) })
	t.Run("CshDialectWrapping", func(t *testing.T) { verifyCshDialectWrapping(t, esc, wd, targetUser) })
}

func captureRenderedPrivCmd(t *testing.T, esc *priv.Escalator, method ports.PrivilegeMethod, targetUser option.Username, plan execution.CommandPlan) string {
	t.Helper()
	sess := newScriptedSession(0, func(cmd string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		readyTok := extractBracketToken(cmd, `[xops-priv-ready-`)
		return &gatedStepReader{closedCh: closedCh, steps: []readStep{{data: []byte("ok\n")}, {err: io.EOF}}},
			&gatedStepReader{closedCh: closedCh, steps: []readStep{{data: []byte(readyTok)}, {err: io.EOF}}}
	})
	req, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:         method,
		Command:        plan,
		TargetUser:     algebraic.Some(targetUser),
		NonInteractive: method != ports.PrivilegeMethodSu,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeRequest: %v", err)
	}
	if _, err := esc.RunPrivileged(context.Background(), &scriptedOpener{session: sess}, req, nil, ports.ExecStreams{}); err != nil {
		t.Fatalf("RunPrivileged(%s): %v", method, err)
	}
	return sess.seenRendered
}

func verifyFishDialectWrapping(t *testing.T, esc *priv.Escalator, wd pathalg.RemotePath, targetUser option.Username) {
	t.Helper()
	fishProf, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(execution.DialectFish),
		Interpreter: execution.InterpreterServer,
		Login:       execution.LoginModeInherit,
	})
	fishPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: fishProf,
		Command: `echo "a\b'c"`,
		WorkDir: algebraic.Some(wd),
		Env:     map[string]string{"APP": "v1"},
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(fish): %v", err)
	}
	fishSudo := captureRenderedPrivCmd(t, esc, ports.PrivilegeMethodSudo, targetUser, fishPlan)
	if !strings.HasPrefix(fishSudo, "/usr/bin/env LC_ALL=C sudo -n -u 'ops' -- /bin/sh -c '") {
		t.Fatalf("Fish sudo 前缀异常: %q", fishSudo)
	}
	if !strings.Contains(fishSudo, `\'`) || !strings.Contains(fishSudo, `\\`) {
		t.Fatalf("Fish sudo 外层必须使用 QuoteFish 转义单引号与反斜杠: %q", fishSudo)
	}
	if strings.Contains(fishSudo, "set -gx") || strings.Contains(fishSudo, "or exit $status") || !strings.Contains(fishSudo, "export APP=") {
		t.Fatalf("Fish sudo 内层 /bin/sh -c 须使用 POSIX 前言，实际: %q", fishSudo)
	}
	fishSu := captureRenderedPrivCmd(t, esc, ports.PrivilegeMethodSu, targetUser, fishPlan)
	if !strings.HasPrefix(fishSu, `/usr/bin/env LC_ALL=C su 'ops' -c 'exec /bin/sh -c \'x=$(LC_ALL=C awk `) {
		t.Fatalf("Fish su 外层须按 QuoteFish 包裹 hex+awk 不动点引导器: %q", fishSu)
	}
	if strings.Contains(fishSu, `a\\b`) {
		t.Fatalf("Fish su 不得向未知目标壳暴露用户原始命令文本: %q", fishSu)
	}
}

func verifyCshDialectWrapping(t *testing.T, esc *priv.Escalator, wd pathalg.RemotePath, targetUser option.Username) {
	t.Helper()
	cshProf, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(execution.DialectCsh),
		Interpreter: execution.InterpreterServer,
		Login:       execution.LoginModeInherit,
	})
	cshPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: cshProf,
		Command: "echo 'hi!'\necho done",
		WorkDir: algebraic.Some(wd),
		Env:     map[string]string{"APP": "v2"},
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(csh): %v", err)
	}
	cshDoas := captureRenderedPrivCmd(t, esc, ports.PrivilegeMethodDoas, targetUser, cshPlan)
	if !strings.HasPrefix(cshDoas, "/usr/bin/env LC_ALL=C doas -n -u 'ops' -- /bin/sh -c '") {
		t.Fatalf("Csh doas 前缀异常: %q", cshDoas)
	}
	if !strings.Contains(cshDoas, `\!`) || !strings.Contains(cshDoas, "\\\n") {
		t.Fatalf("Csh doas 外层必须使用 QuoteCsh 转义感叹号与换行: %q", cshDoas)
	}
	if strings.Contains(cshDoas, "setenv") || !strings.Contains(cshDoas, "export APP=") {
		t.Fatalf("Csh doas 内层 /bin/sh -c 须使用 POSIX 前言，实际: %q", cshDoas)
	}
	cshSu := captureRenderedPrivCmd(t, esc, ports.PrivilegeMethodSu, targetUser, cshPlan)
	if !strings.HasPrefix(cshSu, `/usr/bin/env LC_ALL=C su 'ops' -c 'exec /bin/sh -c '\''x=$(LC_ALL=C awk `) {
		t.Fatalf("Csh su 外层须按 QuoteCsh 包裹 hex+awk 不动点引导器: %q", cshSu)
	}
	if strings.Contains(cshSu, `\!`) || strings.Contains(cshSu, "\\\n") {
		t.Fatalf("Csh su 引导器与 hex 载荷中绝不可含感叹号或换行: %q", cshSu)
	}
}

// TestEscalator_CustomPromptPatternAnd4KiBWindow 验证 su/doas 自定义 RE2 提权正则与前 4 KiB 安全窗口。
func TestEscalator_CustomPromptPatternAnd4KiBWindow(t *testing.T) {
	defer goleak.VerifyNone(t)
	esc, err := priv.NewEscalator(priv.Config{
		Entropy:          tck.NewDeterministicEntropy(92),
		HandshakeTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewEscalator: %v", err)
	}
	cmd := tck.MustCommandPlan(t, "id")
	if _, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:        ports.PrivilegeMethodSudo,
		Command:       cmd,
		PromptPattern: algebraic.Some(`Passcode:\s*`),
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("sudo 携带 PromptPattern 须返回 ErrInvalidArgument，实际 %v", err)
	}
	t.Run("SuCustomRegexFragmentedMatch", func(t *testing.T) { testSuCustomRegexFragmented(t, esc, cmd) })
	t.Run("SuCustomRegexRetryRejected", func(t *testing.T) { testSuCustomRegexRetryRejected(t, esc, cmd) })
	t.Run("DoasIgnoresForgedPromptBeyond4KiB", func(t *testing.T) { testDoasIgnoresPromptBeyond4KiB(t, esc, cmd) })
	t.Run("DoasIgnoresPromptStraddling4KiB", func(t *testing.T) { testDoasIgnoresPromptStraddling4KiB(t, esc, cmd) })
	t.Run("ZeroWidthRegexNeverSpinsOrSends", func(t *testing.T) { testZeroWidthRegexSafe(t, esc, cmd) })
}

func testSuCustomRegexFragmented(t *testing.T, esc *priv.Escalator, cmd execution.CommandPlan) {
	var sawPass bytes.Buffer
	pwWritten := make(chan struct{})
	sess := newScriptedSession(0, func(rendered string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		readyTok := extractBracketToken(rendered, `[xops-priv-ready-`)
		out := &gatedStepReader{closedCh: closedCh, steps: []readStep{{waitCh: pwWritten, data: []byte("uid=0\n")}, {err: io.EOF}}}
		errR := &gatedStepReader{closedCh: closedCh, steps: []readStep{
			{data: []byte("Notice: never reveal your password:\nEnter ")},
			{data: []byte("Passcode> ")},
			{waitCh: pwWritten, data: []byte(readyTok)},
			{err: io.EOF},
		}}
		return out, errR
	})
	sess.stdin.onWriteHook = func(s string) {
		sawPass.WriteString(s)
		if bytes.Contains(sawPass.Bytes(), []byte("my-su-secret\n")) {
			closeOnce(pwWritten)
		}
	}
	req, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: ports.PrivilegeMethodSu, Command: cmd, PromptPattern: algebraic.Some(`Enter Passcode>\s*`),
	})
	var stdout bytes.Buffer
	err := secret.WithBytes([]byte("my-su-secret"), func(box *secret.SecretBox) error {
		out, rErr := esc.RunPrivileged(context.Background(), &scriptedOpener{session: sess}, req, box, ports.ExecStreams{Stdout: &stdout})
		if rErr != nil {
			return rErr
		}
		if comp, ok := out.(*execution.OutcomeCompleted); !ok || !comp.Succeeded() {
			t.Fatalf("期望提权成功，实际 %#v", out)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("su 自定义正则分片匹配失败: %v", err)
	}
	if stdout.String() != "uid=0\n" || sawPass.String() != "my-su-secret\n" {
		t.Fatalf("输出或口令不匹配: stdout=%q stdin=%q", stdout.String(), sawPass.String())
	}
}

func testSuCustomRegexRetryRejected(t *testing.T, esc *priv.Escalator, cmd execution.CommandPlan) {
	var sawPass bytes.Buffer
	pwWritten := make(chan struct{})
	sess := newScriptedSession(1, func(_ string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		return &gatedStepReader{closedCh: closedCh, steps: []readStep{{err: io.EOF}}},
			&gatedStepReader{closedCh: closedCh, steps: []readStep{
				{data: []byte("Enter Passcode> ")},
				{waitCh: pwWritten, data: []byte("Invalid passcode\nEnter Passcode> ")},
				{err: io.EOF},
			}}
	})
	sess.stdin.onWriteHook = func(s string) {
		sawPass.WriteString(s)
		closeOnce(pwWritten)
	}
	req, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: ports.PrivilegeMethodSu, Command: cmd, PromptPattern: algebraic.Some(`Enter Passcode>\s*`),
	})
	err := secret.WithBytes([]byte("wrong-su-secret"), func(box *secret.SecretBox) error {
		_, rErr := esc.RunPrivileged(context.Background(), &scriptedOpener{session: sess}, req, box, ports.ExecStreams{})
		return rErr
	})
	if !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("重试提示须返回 ErrAuthFailed，实际 %v", err)
	}
	if sawPass.String() != "wrong-su-secret\n" {
		t.Fatalf("严禁向重试提示重复发送口令，实际发送: %q", sawPass.String())
	}
}

func testDoasIgnoresPromptBeyond4KiB(t *testing.T, esc *priv.Escalator, cmd execution.CommandPlan) {
	var sawPass bytes.Buffer
	sess := newScriptedSession(0, func(rendered string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		readyTok := extractBracketToken(rendered, `[xops-priv-ready-`)
		out := &gatedStepReader{closedCh: closedCh, steps: []readStep{{data: []byte("ok\n")}, {err: io.EOF}}}
		errR := &gatedStepReader{closedCh: closedCh, steps: []readStep{
			{data: bytes.Repeat([]byte("X"), 4096)},
			{data: []byte("Passcode> ")},
			{data: bytes.Repeat([]byte("Y"), 16*1024)},
			{data: []byte(readyTok + "Passcode> ")},
			{err: io.EOF},
		}}
		return out, errR
	})
	sess.stdin.onWriteHook = func(s string) { sawPass.WriteString(s) }
	req, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: ports.PrivilegeMethodDoas, Command: cmd, PromptPattern: algebraic.Some(`Passcode>`),
	})
	var stderr bytes.Buffer
	err := secret.WithBytes([]byte("must-never-send"), func(box *secret.SecretBox) error {
		_, rErr := esc.RunPrivileged(context.Background(), &scriptedOpener{session: sess}, req, box, ports.ExecStreams{Stderr: &stderr})
		return rErr
	})
	if err != nil {
		t.Fatalf("4KiB 窗口外伪造提示测试失败: %v", err)
	}
	if sawPass.Len() != 0 {
		t.Fatalf("超过 4 KiB 窗口或就绪后的伪造提示严禁发送口令，实际发送: %q", sawPass.String())
	}
	if stderr.String() != "Passcode> " {
		t.Fatalf("就绪后的 stderr 输出应完整保留，实际: %q", stderr.String())
	}
}

func testDoasIgnoresPromptStraddling4KiB(t *testing.T, esc *priv.Escalator, cmd execution.CommandPlan) {
	var sawPass bytes.Buffer
	sess := newScriptedSession(0, func(rendered string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		readyTok := extractBracketToken(rendered, `[xops-priv-ready-`)
		out := &gatedStepReader{closedCh: closedCh, steps: []readStep{{data: []byte("ok\n")}, {err: io.EOF}}}
		errR := &gatedStepReader{closedCh: closedCh, steps: []readStep{
			{data: append(bytes.Repeat([]byte("Z"), 4092), []byte("Passcode>")...)},
			{data: []byte(readyTok)},
			{err: io.EOF},
		}}
		return out, errR
	})
	sess.stdin.onWriteHook = func(s string) { sawPass.WriteString(s) }
	req, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: ports.PrivilegeMethodDoas, Command: cmd, PromptPattern: algebraic.Some(`Passcode>`),
	})
	err := secret.WithBytes([]byte("must-never-send"), func(box *secret.SecretBox) error {
		_, rErr := esc.RunPrivileged(context.Background(), &scriptedOpener{session: sess}, req, box, ports.ExecStreams{})
		return rErr
	})
	if err != nil {
		t.Fatalf("跨 4 KiB 边界测试失败: %v", err)
	}
	if sawPass.Len() != 0 {
		t.Fatalf("跨越 4 KiB 边界的提示严禁发送口令，实际发送: %q", sawPass.String())
	}
}

func testZeroWidthRegexSafe(t *testing.T, esc *priv.Escalator, cmd execution.CommandPlan) {
	var sawPass bytes.Buffer
	sess := newScriptedSession(0, func(rendered string, closedCh <-chan struct{}) (io.Reader, io.Reader) {
		readyTok := extractBracketToken(rendered, `[xops-priv-ready-`)
		return &gatedStepReader{closedCh: closedCh, steps: []readStep{{err: io.EOF}}},
			&gatedStepReader{closedCh: closedCh, steps: []readStep{{data: []byte("banner\n" + readyTok)}, {err: io.EOF}}}
	})
	sess.stdin.onWriteHook = func(s string) { sawPass.WriteString(s) }
	req, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: ports.PrivilegeMethodSu, Command: cmd, PromptPattern: algebraic.Some(`^`),
	})
	err := secret.WithBytes([]byte("secret"), func(box *secret.SecretBox) error {
		_, rErr := esc.RunPrivileged(context.Background(), &scriptedOpener{session: sess}, req, box, ports.ExecStreams{})
		return rErr
	})
	if err != nil {
		t.Fatalf("零宽正则测试失败: %v", err)
	}
	if sawPass.Len() != 0 {
		t.Fatalf("零宽正则严禁触发口令发送，实际发送: %q", sawPass.String())
	}
}

func closeOnce(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
	}
}
