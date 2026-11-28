package execution

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

func TestCommandPlanWithOuterDialectPreservesFields(t *testing.T) {
	wd, err := pathalg.ParseAbsRemotePath("/srv/work")
	if err != nil {
		t.Fatalf("ParseAbsRemotePath: %v", err)
	}
	bashProf, err := POSIXLaunchProfile(InterpreterBash, LoginModeLogin)
	if err != nil {
		t.Fatalf("POSIXLaunchProfile: %v", err)
	}
	orig := mustCommandPlan(t, CommandPlanSpec{
		Kind:           PlanKindCommand,
		Profile:        bashProf,
		Argv:           []string{"printf", "%s", `a'b\c!d`},
		WorkDir:        algebraic.Some(wd),
		Env:            map[string]string{"APP": "prod", "TAG": "v2"},
		Timeout:        algebraic.Some(algebraic.FromStdDuration(15 * time.Second)),
		MaxOutputBytes: algebraic.Some[uint64](8192),
		PTY:            true,
	})

	for _, targetDialect := range []LaunchDialect{DialectFish, DialectCsh, DialectPOSIX} {
		reproj, err := orig.WithOuterDialect(targetDialect)
		if err != nil {
			t.Fatalf("WithOuterDialect(%s) 失败: %v", targetDialect, err)
		}
		assertCommandPlanPreservedExceptDialect(t, orig, reproj, targetDialect)
	}

	// DialectUnknown（server 直通）重投影至具体 Unix 方言。
	srvPlan := mustCommandPlan(t, CommandPlanSpec{
		Kind:           PlanKindCommand,
		Profile:        DefaultServerLaunchProfile(),
		Command:        "id -u",
		Timeout:        algebraic.Some(algebraic.FromStdDuration(5 * time.Second)),
		MaxOutputBytes: algebraic.Some[uint64](4096),
	})
	srvFish, err := srvPlan.WithOuterDialect(DialectFish)
	if err != nil {
		t.Fatalf("server -> DialectFish 失败: %v", err)
	}
	assertCommandPlanPreservedExceptDialect(t, srvPlan, srvFish, DialectFish)

	// PlanKindScript 带参脚本跨外层方言重投影（POSIX -> Csh），验证外层参数转义随之切换。
	shProf, _ := POSIXLaunchProfile(InterpreterSH, LoginModeDisabled)
	scriptPlan := mustCommandPlan(t, CommandPlanSpec{
		Kind: PlanKindScript, Profile: shProf, Command: `echo "$1"`, Argv: []string{"hi!"}, WorkDir: algebraic.Some(wd),
	})
	cshScript, err := scriptPlan.WithOuterDialect(DialectCsh)
	if err != nil {
		t.Fatalf("sh script -> DialectCsh 失败: %v", err)
	}
	if out, err := cshScript.RenderCommand(); err != nil || out != `sh -s -- 'hi\!'` {
		t.Fatalf("sh script 重投影至 csh 外层渲染异常: out=%q err=%v", out, err)
	}

	// csh/tcsh 零参数脚本可合法重投影至 POSIX/Fish 外层方言。
	cshProf, _ := NewLaunchProfile(LaunchProfileSpec{algebraic.Some(DialectCsh), InterpreterTcsh, LoginModeDisabled})
	tcshZeroScript := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindScript, Profile: cshProf, Command: "echo ok"})
	if reproj, err := tcshZeroScript.WithOuterDialect(DialectPOSIX); err != nil || reproj.Profile().Dialect() != DialectPOSIX {
		t.Fatalf("tcsh 零参脚本重投影至 POSIX 失败: err=%v dialect=%v", err, reproj.Profile().Dialect())
	}
}

func assertCommandPlanPreservedExceptDialect(t *testing.T, orig, got CommandPlan, wantDialect LaunchDialect) {
	t.Helper()
	if !got.IsValid() || got.Profile().Dialect() != wantDialect {
		t.Fatalf("重投影方言不匹配: valid=%v got=%v want=%v", got.IsValid(), got.Profile().Dialect(), wantDialect)
	}
	if got.Profile().Interpreter() != orig.Profile().Interpreter() ||
		got.Profile().LoginMode() != orig.Profile().LoginMode() ||
		got.Kind() != orig.Kind() ||
		got.Command() != orig.Command() ||
		!slices.Equal(got.Argv(), orig.Argv()) ||
		!maps.Equal(got.Env(), orig.Env()) ||
		got.MaxOutputBytes() != orig.MaxOutputBytes() ||
		got.PTY() != orig.PTY() {
		t.Fatalf("WithOuterDialect(%s) 未完整保留计划字段", wantDialect)
	}
	wdA, okA := orig.WorkDir().Get()
	wdB, okB := got.WorkDir().Get()
	if okA != okB || (okA && !wdA.Equal(wdB)) {
		t.Fatalf("WithOuterDialect(%s) 改变了 WorkDir", wantDialect)
	}
	toA, tokA := orig.Timeout().Get()
	toB, tokB := got.Timeout().Get()
	if tokA != tokB || (tokA && !toA.Equal(toB)) {
		t.Fatalf("WithOuterDialect(%s) 改变了 Timeout", wantDialect)
	}
}

func TestCommandPlanWithOuterDialectFailClosed(t *testing.T) {
	if _, err := (CommandPlan{}).WithOuterDialect(DialectPOSIX); !errors.Is(err, ErrInvalidCommandPlan) {
		t.Fatalf("零值 CommandPlan 期望 ErrInvalidCommandPlan，实际=%v", err)
	}
	bashProf, _ := POSIXLaunchProfile(InterpreterBash, LoginModeDisabled)
	pBash := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindCommand, Profile: bashProf, Command: "echo hi"})
	for _, badD := range []LaunchDialect{DialectUnknown, LaunchDialect(99)} {
		_, err := pBash.WithOuterDialect(badD)
		if !errors.Is(err, ErrInvalidCommandPlan) || !errors.Is(err, ErrInvalidLaunchDialect) {
			t.Fatalf("非法方言 %v 期望 ErrInvalidCommandPlan+ErrInvalidLaunchDialect，实际=%v", badD, err)
		}
	}
	for _, incompat := range []LaunchDialect{DialectCmd, DialectPowerShell, DialectRaw} {
		if _, err := pBash.WithOuterDialect(incompat); !errors.Is(err, ErrUnsupportedExecutionCombination) {
			t.Fatalf("bash -> %s 期望 ErrUnsupportedExecutionCombination，实际=%v", incompat, err)
		}
	}
	// server + WorkDir 在 DialectPOSIX 下合法，但重投影至 DialectRaw 必须失败关闭。
	wd, _ := pathalg.ParseAbsRemotePath("/tmp")
	srvPOSIX, _ := NewLaunchProfile(LaunchProfileSpec{algebraic.Some(DialectPOSIX), InterpreterServer, LoginModeInherit})
	pSrvWD := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindCommand, Profile: srvPOSIX, Command: "pwd", WorkDir: algebraic.Some(wd)})
	if _, err := pSrvWD.WithOuterDialect(DialectRaw); !errors.Is(err, ErrUnsupportedExecutionCombination) {
		t.Fatalf("server+WorkDir -> raw 期望 ErrUnsupportedExecutionCombination，实际=%v", err)
	}
	// server(unknown) 含 CR 命令重投影至 DialectCsh 必须由 QuoteCsh 失败关闭。
	pSrvCR := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindCommand, Profile: DefaultServerLaunchProfile(), Command: "echo a\rb"})
	if _, err := pSrvCR.WithOuterDialect(DialectCsh); !errors.Is(err, ErrInvalidShellQuote) {
		t.Fatalf("server(CR) -> csh 期望 ErrInvalidShellQuote，实际=%v", err)
	}
}

func TestCshWorkDirNoDoubleDashAndLeadingDashRelative(t *testing.T) {
	dashWD, err := pathalg.ParseRemotePath("-foo/bar'bang!")
	if err != nil {
		t.Fatalf("ParseRemotePath(-foo): %v", err)
	}
	absWD, err := pathalg.ParseAbsRemotePath("/abs/dir")
	if err != nil {
		t.Fatalf("ParseAbsRemotePath(/abs/dir): %v", err)
	}
	relWD, err := pathalg.ParseRemotePath("sub/dir")
	if err != nil {
		t.Fatalf("ParseRemotePath(sub/dir): %v", err)
	}

	cases := []struct {
		name   string
		wd     pathalg.RemotePath
		wantCD string
	}{
		{"leading_dash_relative", dashWD, "cd './-foo/bar'\\''bang\\!' || exit $status\n"},
		{"abs_path", absWD, "cd '/abs/dir' || exit $status\n"},
		{"normal_relative", relWD, "cd 'sub/dir' || exit $status\n"},
	}

	srvCsh, _ := NewLaunchProfile(LaunchProfileSpec{algebraic.Some(DialectCsh), InterpreterServer, LoginModeInherit})
	cshProf, _ := NewLaunchProfile(LaunchProfileSpec{algebraic.Some(DialectCsh), InterpreterCsh, LoginModeDisabled})
	for _, tc := range cases {
		// 1. server + DialectCsh
		pSrv := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindCommand, Profile: srvCsh, Command: "pwd", WorkDir: algebraic.Some(tc.wd)})
		outSrv, err := pSrv.RenderCommand()
		if err != nil || outSrv != tc.wantCD+"pwd" || strings.Contains(outSrv, "cd -- ") {
			t.Fatalf("%s server+csh 渲染异常: got=%q want=%q err=%v", tc.name, outSrv, tc.wantCD+"pwd", err)
		}
		// 2. csh 零参脚本 StdinPayload
		pScr := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindScript, Profile: cshProf, Command: "pwd", WorkDir: algebraic.Some(tc.wd)})
		stdin, ok := pScr.StdinPayload()
		if !ok || stdin != tc.wantCD+"pwd" || strings.Contains(stdin, "cd -- ") {
			t.Fatalf("%s csh script stdin 异常: got=%q want=%q ok=%v", tc.name, stdin, tc.wantCD+"pwd", ok)
		}
	}

	// 确认 fish 仍保留 cd -- 不受影响。
	srvFish, _ := NewLaunchProfile(LaunchProfileSpec{algebraic.Some(DialectFish), InterpreterServer, LoginModeInherit})
	pFish := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindCommand, Profile: srvFish, Command: "pwd", WorkDir: algebraic.Some(dashWD)})
	if outFish, err := pFish.RenderCommand(); err != nil || !strings.HasPrefix(outFish, "cd -- '-foo/bar\\'bang!'; or exit $status; ") {
		t.Fatalf("fish 应保留 cd -- 语义，实际=%q err=%v", outFish, err)
	}
}
