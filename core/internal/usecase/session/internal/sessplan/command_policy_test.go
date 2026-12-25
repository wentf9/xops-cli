package sessplan_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustLaunchProfile(t *testing.T, d execution.LaunchDialect, interp execution.Interpreter, login execution.LoginMode) execution.LaunchProfile {
	t.Helper()
	p, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(d),
		Interpreter: interp,
		Login:       login,
	})
	if err != nil {
		t.Fatalf("NewLaunchProfile(%s/%s/%s): %v", d, interp, login, err)
	}
	return p
}

func mustBashScriptWithArgv(t *testing.T, argv ...string) execution.CommandPlan {
	t.Helper()
	wd, err := pathalg.ParseRemotePath("/opt/deploy")
	if err != nil {
		t.Fatalf("ParseRemotePath: %v", err)
	}
	prof := mustLaunchProfile(t, execution.DialectPOSIX, execution.InterpreterBash, execution.LoginModeLogin)
	cmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindScript,
		Profile: prof,
		Command: "printf '%s\\n' \"$1\" \"$2\" \"$3\"\n",
		Argv:    argv,
		WorkDir: algebraic.Some(wd),
		Env:     map[string]string{"APP_ENV": "staging"},
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(script): %v", err)
	}
	return cmd
}

func TestResolveEffectiveCommand_ScriptAutoOuterDialectReprojection(t *testing.T) {
	none := algebraic.None[execution.LaunchProfile]()
	cshProf := mustLaunchProfile(t, execution.DialectCsh, execution.InterpreterCsh, execution.LoginModeInherit)
	fishProf := mustLaunchProfile(t, execution.DialectFish, execution.InterpreterFish, execution.LoginModeInherit)
	serverProf := execution.DefaultServerLaunchProfile()

	args := []string{"hi!", `a\b`, "x'y"}
	base := mustBashScriptWithArgv(t, args...)
	baseStdin, _ := base.StdinPayload()

	cases := []struct {
		name           string
		override       algebraic.Option[execution.LaunchProfile]
		node           algebraic.Option[execution.LaunchProfile]
		global         algebraic.Option[execution.LaunchProfile]
		wantDialect    execution.LaunchDialect
		wantRendered   string
		wantSameAsBase bool
	}{
		{
			name:         "node_csh_reprojects_and_escapes_bang",
			override:     none,
			node:         algebraic.Some(cshProf),
			global:       algebraic.Some(fishProf),
			wantDialect:  execution.DialectCsh,
			wantRendered: `bash -l -s -- 'hi\!' 'a\b' 'x'\''y'`,
		},
		{
			name:         "node_fish_reprojects_and_escapes_backslash_and_quote",
			override:     none,
			node:         algebraic.Some(fishProf),
			global:       none,
			wantDialect:  execution.DialectFish,
			wantRendered: `bash -l -s -- 'hi!' 'a\\b' 'x\'y'`,
		},
		{
			name:         "global_fish_used_when_node_none",
			override:     none,
			node:         none,
			global:       algebraic.Some(fishProf),
			wantDialect:  execution.DialectFish,
			wantRendered: `bash -l -s -- 'hi!' 'a\\b' 'x\'y'`,
		},
		{
			name:           "node_server_unknown_dialect_keeps_base_without_falling_to_global",
			override:       none,
			node:           algebraic.Some(serverProf),
			global:         algebraic.Some(fishProf),
			wantDialect:    execution.DialectPOSIX,
			wantRendered:   `bash -l -s -- 'hi!' 'a\b' 'x'\''y'`,
			wantSameAsBase: true,
		},
		{
			name:           "explicit_override_locks_outer_dialect_over_node_csh",
			override:       algebraic.Some(base.Profile()),
			node:           algebraic.Some(cshProf),
			global:         algebraic.Some(fishProf),
			wantDialect:    execution.DialectPOSIX,
			wantRendered:   `bash -l -s -- 'hi!' 'a\b' 'x'\''y'`,
			wantSameAsBase: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := sessplan.ResolveEffectiveCommand(base, tc.override, tc.node, tc.global)
			if err != nil {
				t.Fatalf("ResolveEffectiveCommand failed: %v", err)
			}
			assertReprojectedScriptPreservesFields(t, base, got, baseStdin, tc.wantDialect, tc.wantRendered, tc.wantSameAsBase)
		})
	}
}

func assertReprojectedScriptPreservesFields(
	t *testing.T,
	base, got execution.CommandPlan,
	baseStdin string,
	wantDialect execution.LaunchDialect,
	wantRendered string,
	wantSameAsBase bool,
) {
	t.Helper()
	if got.Profile().Dialect() != wantDialect {
		t.Fatalf("Dialect = %s, want %s", got.Profile().Dialect(), wantDialect)
	}
	if got.Profile().Interpreter() != execution.InterpreterBash || got.Profile().LoginMode() != execution.LoginModeLogin {
		t.Fatalf("脚本解释器或登录模式被意外篡改: %+v", got.Profile())
	}
	if !slices.Equal(got.Argv(), base.Argv()) || got.Command() != base.Command() {
		t.Fatalf("脚本正文或 Argv 被意外篡改: argv=%v cmd=%q", got.Argv(), got.Command())
	}
	gotWD, okWD := got.WorkDir().Get()
	baseWD, _ := base.WorkDir().Get()
	if !okWD || !gotWD.Equal(baseWD) {
		t.Fatalf("WorkDir 被意外篡改: got=%v ok=%v", gotWD, okWD)
	}
	if gotVal, okEnv := got.EnvValue("APP_ENV"); !okEnv || gotVal != "staging" {
		t.Fatalf("Env 被意外篡改: val=%q ok=%v", gotVal, okEnv)
	}
	gotStdin, okStdin := got.StdinPayload()
	if !okStdin || gotStdin != baseStdin {
		t.Fatalf("StdinPayload 失配: ok=%v got=%q want=%q", okStdin, gotStdin, baseStdin)
	}
	rendered, err := got.RenderCommand()
	if err != nil {
		t.Fatalf("RenderCommand: %v", err)
	}
	if rendered != wantRendered {
		t.Fatalf("RenderCommand 失配:\ngot:  %s\nwant: %s", rendered, wantRendered)
	}
	if wantSameAsBase && !got.Equal(base) {
		t.Fatalf("期望保持原 CommandPlan 不变")
	}
}

func TestResolveEffectiveCommand_ScriptIncompatibleOuterDialectFailClosed(t *testing.T) {
	none := algebraic.None[execution.LaunchProfile]()
	cmdProf := mustLaunchProfile(t, execution.DialectCmd, execution.InterpreterCmd, execution.LoginModeInherit)
	rawProf := mustLaunchProfile(t, execution.DialectRaw, execution.InterpreterServer, execution.LoginModeInherit)
	tcshProf := mustLaunchProfile(t, execution.DialectCsh, execution.InterpreterTcsh, execution.LoginModeInherit)
	base := mustBashScriptWithArgv(t, "arg1")

	if _, err := sessplan.ResolveEffectiveCommand(base, none, algebraic.Some(cmdProf), none); !errors.Is(err, execution.ErrUnsupportedExecutionCombination) {
		t.Fatalf("Node=cmd 与 bash 脚本期望 ErrUnsupportedExecutionCombination，实际=%v", err)
	}
	if _, err := sessplan.ResolveEffectiveCommand(base, none, none, algebraic.Some(cmdProf)); !errors.Is(err, execution.ErrUnsupportedExecutionCombination) {
		t.Fatalf("Global=cmd 与 bash 脚本期望 ErrUnsupportedExecutionCombination，实际=%v", err)
	}
	if _, err := sessplan.ResolveEffectiveCommand(base, none, algebraic.Some(rawProf), none); !errors.Is(err, execution.ErrUnsupportedExecutionCombination) {
		t.Fatalf("Node=raw 与 bash 脚本期望 ErrUnsupportedExecutionCombination，实际=%v", err)
	}
	if _, err := sessplan.ResolveEffectiveCommand(base, algebraic.Some(tcshProf), none, none); !errors.Is(err, execution.ErrUnsupportedExecutionCombination) {
		t.Fatalf("Override=tcsh 与带参脚本期望 ErrUnsupportedExecutionCombination，实际=%v", err)
	}

	var invalidProf execution.LaunchProfile
	if _, err := sessplan.ResolveEffectiveCommand(base, none, algebraic.Some(invalidProf), none); !errors.Is(err, sessplan.ErrInvalidRequest) {
		t.Fatalf("无效零值 Node LaunchProfile 期望 ErrInvalidRequest，实际=%v", err)
	}
}

func TestDefaultForwardRisk_UnicodeLocalhostLookalikeIsDangerous(t *testing.T) {
	defOpts := ports.DefaultForwardBindOptions()
	asciiSpec, err := ports.NewForwardSpec(ports.ForwardLocal, "LOCALHOST:8080", "10.0.0.1:80")
	if err != nil {
		t.Fatalf("NewForwardSpec(LOCALHOST): %v", err)
	}
	if got := sessplan.DefaultForwardRisk(asciiSpec, defOpts); got != security.RiskModerate {
		t.Fatalf("DefaultForwardRisk(LOCALHOST:8080) = %v, want RiskModerate", got)
	}
	uniSpec, err := ports.NewForwardSpec(ports.ForwardLocal, "localho\u017ft:8080", "10.0.0.1:80")
	if err != nil {
		t.Fatalf("NewForwardSpec(localho\\u017ft): %v", err)
	}
	if got := sessplan.DefaultForwardRisk(uniSpec, defOpts); got != security.RiskDangerous {
		t.Fatalf("DefaultForwardRisk(localho\\u017ft:8080) = %v, want RiskDangerous", got)
	}
}
