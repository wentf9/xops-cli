package execution

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

func TestCommandIntentZeroAndValidation(t *testing.T) {
	var zero CommandIntent
	if zero.IsValid() || !zero.IsZero() || zero.Kind() != PlanKindInvalid || zero.PTY() || zero.NeedsKnownDialect() {
		t.Fatalf("CommandIntent 零值必须严格失败关闭: valid=%v zero=%v kind=%v", zero.IsValid(), zero.IsZero(), zero.Kind())
	}
	if _, err := zero.Digest(); !errors.Is(err, ErrInvalidCommandPlan) {
		t.Fatalf("零值 Digest 期望 ErrInvalidCommandPlan，实际=%v", err)
	}
	if err := zero.WriteCanonical(nil); !errors.Is(err, ErrNilWriter) {
		t.Fatalf("WriteCanonical(nil) 期望 ErrNilWriter，实际=%v", err)
	}
	if err := zero.WriteCanonical(&bytes.Buffer{}); !errors.Is(err, ErrInvalidCommandPlan) {
		t.Fatalf("零值 WriteCanonical 期望 ErrInvalidCommandPlan，实际=%v", err)
	}
	if _, err := zero.Bind(DefaultServerLaunchProfile()); !errors.Is(err, ErrInvalidCommandPlan) {
		t.Fatalf("零值 Bind 期望 ErrInvalidCommandPlan，实际=%v", err)
	}
	if got := zero.RedactedSummary(); got != "<invalid command intent>" {
		t.Fatalf("零值摘要失配: got=%q", got)
	}

	var badWD pathalg.RemotePath
	badSpecs := []CommandIntentSpec{
		{Kind: PlanKindInvalid, Command: "echo ok"},
		{Kind: PlanKindCommand},
		{Kind: PlanKindCommand, Command: "echo", Argv: []string{"echo"}},
		{Kind: PlanKindScript, Command: "echo hi", PTY: true},
		{Kind: PlanKindCommand, Command: "echo\x00hi"},
		{Kind: PlanKindCommand, Command: "echo \u202ehi"},
		{Kind: PlanKindCommand, Command: "echo", WorkDir: algebraic.Some(badWD)},
		{Kind: PlanKindCommand, Command: "echo", Env: map[string]string{"BAD=KEY": "1"}},
		{Kind: PlanKindCommand, Command: "echo", Env: map[string]string{"OK": "bad\x00val"}},
		{Kind: PlanKindCommand, Command: "echo", Timeout: algebraic.Some(algebraic.ZeroDuration())},
		{Kind: PlanKindCommand, Command: "echo", MaxOutputBytes: algebraic.Some[uint64](0)},
		{Kind: PlanKindCommand, Command: "echo", MaxOutputBytes: algebraic.Some(MaxAllowedOutputBytes + 1)},
	}
	for i, spec := range badSpecs {
		if _, err := NewCommandIntent(spec); err == nil {
			t.Fatalf("badSpecs[%d] 期望构造失败，却成功返回", i)
		}
	}
}

func TestCommandIntentDigestAndRedaction(t *testing.T) {
	wd, err := pathalg.ParseAbsRemotePath("/srv/app")
	if err != nil {
		t.Fatalf("ParseAbsRemotePath: %v", err)
	}
	inA, err := NewCommandIntent(CommandIntentSpec{
		Kind: PlanKindCommand, Command: "curl -H 'Authorization: Bearer topsecret123' https://example.com",
		WorkDir: algebraic.Some(wd), Env: map[string]string{"B_KEY": "secret_val_b", "A_KEY": "secret_val_a"},
		Timeout: algebraic.Some(algebraic.FromStdDuration(15 * time.Second)), MaxOutputBytes: algebraic.Some[uint64](4096), PTY: true,
	})
	if err != nil {
		t.Fatalf("NewCommandIntent(A): %v", err)
	}
	inB, err := NewCommandIntent(CommandIntentSpec{
		Kind: PlanKindCommand, Command: "curl -H 'Authorization: Bearer topsecret123' https://example.com",
		WorkDir: algebraic.Some(wd), Env: map[string]string{"A_KEY": "secret_val_a", "B_KEY": "secret_val_b"},
		Timeout: algebraic.Some(algebraic.FromStdDuration(15 * time.Second)), MaxOutputBytes: algebraic.Some[uint64](4096), PTY: true,
	})
	if err != nil {
		t.Fatalf("NewCommandIntent(B): %v", err)
	}
	dA, err := inA.Digest()
	if err != nil {
		t.Fatalf("Digest(A): %v", err)
	}
	dB, err := inB.Digest()
	if err != nil || !dA.Equal(dB) {
		t.Fatalf("相同意图 Digest 必须完全确定性一致: err=%v dA=%s dB=%s", err, dA, dB)
	}
	posixProf, _ := NewLaunchProfile(LaunchProfileSpec{
		Dialect: algebraic.Some(DialectPOSIX), Interpreter: InterpreterServer, Login: LoginModeInherit,
	})
	boundPlan, err := inA.Bind(posixProf)
	if err != nil {
		t.Fatalf("Bind(posix): %v", err)
	}
	if planDig, err := boundPlan.Digest(); err != nil || dA.Equal(planDig) {
		t.Fatalf("CommandIntent 与 CommandPlan 摘要须域分离且不同: err=%v intent=%s plan=%s", err, dA, planDig)
	}
	sum := inA.RedactedSummary()
	if !strings.Contains(sum, "[command:deferred]") || !strings.Contains(sum, "cwd=/srv/app") || !strings.Contains(sum, "env=[A_KEY,B_KEY]") || !strings.Contains(sum, "[REDACTED]") {
		t.Fatalf("RedactedSummary 缺少脱敏元数据: %q", sum)
	}
	if strings.Contains(sum, "secret_val_") || strings.Contains(sum, "topsecret123") {
		t.Fatalf("RedactedSummary 严禁泄露环境变量值或内联凭据: %q", sum)
	}
	envCopy := inA.Env()
	envCopy["A_KEY"] = "mutated"
	if inA.Env()["A_KEY"] != "secret_val_a" {
		t.Fatal("Env() 必须返回防御性副本")
	}
}

func TestCommandIntentBindDialects(t *testing.T) {
	wdPOSIX, _ := pathalg.ParseAbsRemotePath("/tmp/work")
	wdWin, _ := pathalg.ParseRemotePath("C:/Users/ops")
	env := map[string]string{"APP_ENV": "prod"}

	posixIntent, err := NewCommandIntent(CommandIntentSpec{
		Kind: PlanKindCommand, Command: "pwd", WorkDir: algebraic.Some(wdPOSIX), Env: env,
	})
	if err != nil || !posixIntent.NeedsKnownDialect() {
		t.Fatalf("NewCommandIntent(posix): err=%v needs=%v", err, posixIntent.NeedsKnownDialect())
	}
	winIntent, err := NewCommandIntent(CommandIntentSpec{
		Kind: PlanKindCommand, Command: "echo ok", WorkDir: algebraic.Some(wdWin), Env: env,
	})
	if err != nil {
		t.Fatalf("NewCommandIntent(win): %v", err)
	}

	posixProf, _ := NewLaunchProfile(LaunchProfileSpec{Dialect: algebraic.Some(DialectPOSIX), Interpreter: InterpreterServer, Login: LoginModeInherit})
	cmdProf, _ := NewLaunchProfile(LaunchProfileSpec{Dialect: algebraic.Some(DialectCmd), Interpreter: InterpreterServer, Login: LoginModeInherit})
	psProf, _ := NewLaunchProfile(LaunchProfileSpec{Dialect: algebraic.Some(DialectPowerShell), Interpreter: InterpreterServer, Login: LoginModeInherit})
	rawProf, _ := NewLaunchProfile(LaunchProfileSpec{Dialect: algebraic.Some(DialectRaw), Interpreter: InterpreterServer, Login: LoginModeInherit})

	assertBoundRenderContains(t, posixIntent, posixProf, []string{"cd -- '/tmp/work'", "export APP_ENV='prod'", "pwd"})
	assertBoundRenderContains(t, winIntent, cmdProf, []string{`(cd /d C:/Users/ops || exit 1) && (set "APP_ENV=prod" || exit 1) && echo ok`})
	assertBoundRenderContains(t, winIntent, psProf, []string{"Set-Location -LiteralPath 'C:/Users/ops'", "$env:APP_ENV = 'prod'", "echo ok"})

	wdWinSpace, _ := pathalg.ParseRemotePath("C:/Program Files/App")
	winSpaceIntent, _ := NewCommandIntent(CommandIntentSpec{Kind: PlanKindCommand, Command: "dir", WorkDir: algebraic.Some(wdWinSpace)})
	assertBoundRenderContains(t, winSpaceIntent, cmdProf, []string{`(cd /d "C:/Program Files/App" || exit 1) && dir`})

	if _, err := posixIntent.Bind(rawProf); !errors.Is(err, ErrUnsupportedExecutionCombination) {
		t.Fatalf("Raw + WorkDir/Env 期望 ErrUnsupportedExecutionCombination，实际=%v", err)
	}
	if _, err := posixIntent.Bind(DefaultServerLaunchProfile()); !errors.Is(err, ErrUnsupportedExecutionCombination) {
		t.Fatalf("DialectUnknown + WorkDir/Env 期望 ErrUnsupportedExecutionCombination，实际=%v", err)
	}

	plainIntent, err := NewCommandIntent(CommandIntentSpec{Kind: PlanKindCommand, Command: "show version"})
	if err != nil || plainIntent.NeedsKnownDialect() {
		t.Fatalf("plainIntent 构造异常: err=%v needs=%v", err, plainIntent.NeedsKnownDialect())
	}
	assertBoundRenderContains(t, plainIntent, rawProf, []string{"show version"})
	assertBoundRenderContains(t, plainIntent, DefaultServerLaunchProfile(), []string{"show version"})
}

func assertBoundRenderContains(t *testing.T, intent CommandIntent, prof LaunchProfile, subs []string) {
	t.Helper()
	cp, err := intent.Bind(prof)
	if err != nil {
		t.Fatalf("Bind(%s) 失败: %v", prof.Dialect(), err)
	}
	rendered, err := cp.RenderCommand()
	if err != nil {
		t.Fatalf("RenderCommand(%s) 失败: %v", prof.Dialect(), err)
	}
	for _, sub := range subs {
		if !strings.Contains(rendered, sub) {
			t.Fatalf("方言 %s 渲染结果 %q 缺少预期片段 %q", prof.Dialect(), rendered, sub)
		}
	}
}

func TestWindowsDriveRootWorkDirRendering(t *testing.T) {
	wdRoot, err := pathalg.ParseRemotePath("C:/")
	if err != nil || wdRoot.String() != "C:" || !wdRoot.IsWindowsDriveRoot() || !wdRoot.IsWindowsDrive() {
		t.Fatalf("ParseRemotePath(C:/) 前置条件失配: wd=%q err=%v", wdRoot.String(), err)
	}
	rootIntent, err := NewCommandIntent(CommandIntentSpec{
		Kind: PlanKindCommand, Command: "dir", WorkDir: algebraic.Some(wdRoot),
	})
	if err != nil {
		t.Fatalf("NewCommandIntent(root): %v", err)
	}

	cmdSrvProf, _ := NewLaunchProfile(LaunchProfileSpec{Dialect: algebraic.Some(DialectCmd), Interpreter: InterpreterServer, Login: LoginModeInherit})
	cmdExeProf, _ := NewLaunchProfile(LaunchProfileSpec{Dialect: algebraic.Some(DialectCmd), Interpreter: InterpreterCmd, Login: LoginModeInherit})
	psSrvProf, _ := NewLaunchProfile(LaunchProfileSpec{Dialect: algebraic.Some(DialectPowerShell), Interpreter: InterpreterServer, Login: LoginModeInherit})
	pwshProf, _ := NewLaunchProfile(LaunchProfileSpec{Dialect: algebraic.Some(DialectPowerShell), Interpreter: InterpreterPwsh, Login: LoginModeInherit})

	assertBoundRenderContains(t, rootIntent, cmdSrvProf, []string{"(cd /d C:/ || exit 1) && dir"})
	assertBoundRenderContains(t, rootIntent, cmdExeProf, []string{`cmd.exe /d /s /c ^"^(cd /d C:/ ^|^| exit 1^) ^&^& dir^"`})
	assertBoundRenderContains(t, rootIntent, psSrvProf, []string{"Set-Location -LiteralPath 'C:/' -ErrorAction Stop", "dir"})

	psScript, err := NewCommandPlan(CommandPlanSpec{
		Kind: PlanKindScript, Profile: pwshProf, Command: "Get-Location", WorkDir: algebraic.Some(wdRoot),
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(pwsh script): %v", err)
	}
	stdinPayload, ok := psScript.StdinPayload()
	if !ok || !strings.HasPrefix(stdinPayload, "Set-Location -LiteralPath 'C:/' -ErrorAction Stop\n") {
		t.Fatalf("PowerShell 脚本 WorkDir=C:/ 渲染失配: ok=%v payload=%q", ok, stdinPayload)
	}
}

func TestCmdBodyOperatorPrecedenceGrouping(t *testing.T) {
	wdRoot, err := pathalg.ParseRemotePath("C:/")
	if err != nil {
		t.Fatalf("ParseRemotePath(C:/): %v", err)
	}
	wdSpace, err := pathalg.ParseRemotePath("C:/Program Files")
	if err != nil {
		t.Fatalf("ParseRemotePath(C:/Program Files): %v", err)
	}
	cmdSrvProf, _ := NewLaunchProfile(LaunchProfileSpec{Dialect: algebraic.Some(DialectCmd), Interpreter: InterpreterServer, Login: LoginModeInherit})
	cmdExeProf, _ := NewLaunchProfile(LaunchProfileSpec{Dialect: algebraic.Some(DialectCmd), Interpreter: InterpreterCmd, Login: LoginModeInherit})

	cases := []struct {
		name string
		prof LaunchProfile
		spec CommandIntentSpec
		want string
	}{
		{
			name: "work_dir_only",
			prof: cmdSrvProf,
			spec: CommandIntentSpec{Kind: PlanKindCommand, Command: "dir", WorkDir: algebraic.Some(wdRoot)},
			want: `(cd /d C:/ || exit 1) && dir`,
		},
		{
			name: "work_dir_and_env",
			prof: cmdSrvProf,
			spec: CommandIntentSpec{Kind: PlanKindCommand, Command: "dir", WorkDir: algebraic.Some(wdRoot), Env: map[string]string{"K": "V"}},
			want: `(cd /d C:/ || exit 1) && (set "K=V" || exit 1) && dir`,
		},
		{
			name: "env_only",
			prof: cmdSrvProf,
			spec: CommandIntentSpec{Kind: PlanKindCommand, Command: "set K", Env: map[string]string{"K": "V"}},
			want: `(set "K=V" || exit 1) && set K`,
		},
		{
			name: "work_dir_with_spaces",
			prof: cmdSrvProf,
			spec: CommandIntentSpec{Kind: PlanKindCommand, Command: "dir", WorkDir: algebraic.Some(wdSpace)},
			want: `(cd /d "C:/Program Files" || exit 1) && dir`,
		},
		{
			name: "work_dir_with_body_or_fallback",
			prof: cmdSrvProf,
			spec: CommandIntentSpec{Kind: PlanKindCommand, Command: "echo ok || echo fallback", WorkDir: algebraic.Some(wdRoot)},
			want: `(cd /d C:/ || exit 1) && echo ok || echo fallback`,
		},
		{
			name: "interpreter_cmd_wrapper_work_dir_only",
			prof: cmdExeProf,
			spec: CommandIntentSpec{Kind: PlanKindCommand, Command: "dir", WorkDir: algebraic.Some(wdRoot)},
			want: `cmd.exe /d /s /c ^"^(cd /d C:/ ^|^| exit 1^) ^&^& dir^"`,
		},
		{
			name: "interpreter_cmd_wrapper_work_dir_and_env",
			prof: cmdExeProf,
			spec: CommandIntentSpec{Kind: PlanKindCommand, Command: "dir", WorkDir: algebraic.Some(wdRoot), Env: map[string]string{"K": "V"}},
			want: `cmd.exe /d /s /c ^"^(cd /d C:/ ^|^| exit 1^) ^&^& ^(set ^"K=V^" ^|^| exit 1^) ^&^& dir^"`,
		},
	}
	for _, tc := range cases {
		intent, err := NewCommandIntent(tc.spec)
		if err != nil {
			t.Fatalf("%s: NewCommandIntent: %v", tc.name, err)
		}
		cp, err := intent.Bind(tc.prof)
		if err != nil {
			t.Fatalf("%s: Bind: %v", tc.name, err)
		}
		got, err := cp.RenderCommand()
		if err != nil || got != tc.want {
			t.Fatalf("%s: RenderCommand 失配:\ngot:  %q (err=%v)\nwant: %q", tc.name, got, err, tc.want)
		}
	}
}
