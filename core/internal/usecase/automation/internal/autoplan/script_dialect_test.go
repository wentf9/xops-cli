package autoplan_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
)

func mustAutoplanProfile(t *testing.T, d execution.LaunchDialect, interp execution.Interpreter, login execution.LoginMode) execution.LaunchProfile {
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

func mustAutoplanBashScript(t *testing.T, argv ...string) execution.CommandPlan {
	t.Helper()
	wd, err := pathalg.ParseRemotePath("/srv/work")
	if err != nil {
		t.Fatalf("ParseRemotePath: %v", err)
	}
	prof := mustAutoplanProfile(t, execution.DialectPOSIX, execution.InterpreterBash, execution.LoginModeLogin)
	cmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindScript,
		Profile: prof,
		Command: "echo \"$1\" \"$2\" \"$3\"\n",
		Argv:    argv,
		WorkDir: algebraic.Some(wd),
		Env:     map[string]string{"ROLE": "batch"},
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(script): %v", err)
	}
	return cmd
}

// TestEffectiveBatchCommand_ScriptAutoOuterDialectReprojection 验证 R-M6 批量规划路径：
// 无 ExecutionOverride 时，EffectiveBatchCommand 按 Node > Global 对 PlanKindScript 自动重投影外层方言，
// 保留脚本解释器、LoginMode、Argv、WorkDir、Env 与 StdinPayload，并按目标外层方言重新转义。
func TestEffectiveBatchCommand_ScriptAutoOuterDialectReprojection(t *testing.T) {
	none := algebraic.None[execution.LaunchProfile]()
	cshProf := mustAutoplanProfile(t, execution.DialectCsh, execution.InterpreterCsh, execution.LoginModeInherit)
	fishProf := mustAutoplanProfile(t, execution.DialectFish, execution.InterpreterFish, execution.LoginModeInherit)
	serverProf := execution.DefaultServerLaunchProfile()

	base := mustAutoplanBashScript(t, "hi!", `a\b`, "x'y")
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
			name:         "node_csh_wins_over_global_fish",
			override:     none,
			node:         algebraic.Some(cshProf),
			global:       algebraic.Some(fishProf),
			wantDialect:  execution.DialectCsh,
			wantRendered: `bash -l -s -- 'hi\!' 'a\b' 'x'\''y'`,
		},
		{
			name:         "node_fish_reprojects",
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
			name:           "node_server_unknown_dialect_keeps_base",
			override:       none,
			node:           algebraic.Some(serverProf),
			global:         algebraic.Some(fishProf),
			wantDialect:    execution.DialectPOSIX,
			wantRendered:   `bash -l -s -- 'hi!' 'a\b' 'x'\''y'`,
			wantSameAsBase: true,
		},
		{
			name:           "explicit_override_locks_outer_dialect",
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
			got, err := autoplan.EffectiveBatchCommand(base, tc.override, tc.node, tc.global)
			if err != nil {
				t.Fatalf("EffectiveBatchCommand failed: %v", err)
			}
			assertBatchReprojectedScript(t, base, got, baseStdin, tc.wantDialect, tc.wantRendered, tc.wantSameAsBase)
		})
	}
}

func assertBatchReprojectedScript(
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
		t.Fatalf("脚本解释器或登录模式失配: %+v", got.Profile())
	}
	if !slices.Equal(got.Argv(), base.Argv()) || got.Command() != base.Command() {
		t.Fatalf("脚本正文或 Argv 被意外篡改: argv=%v cmd=%q", got.Argv(), got.Command())
	}
	gotStdin, ok := got.StdinPayload()
	if !ok || gotStdin != baseStdin {
		t.Fatalf("StdinPayload 失配: ok=%v got=%q want=%q", ok, gotStdin, baseStdin)
	}
	rendered, err := got.RenderCommand()
	if err != nil {
		t.Fatalf("RenderCommand: %v", err)
	}
	if rendered != wantRendered {
		t.Fatalf("RenderCommand 失配:\ngot:  %s\nwant: %s", rendered, wantRendered)
	}
	if wantSameAsBase && !got.Equal(base) {
		t.Fatal("期望原样返回 base CommandPlan")
	}
}

// TestEffectiveBatchCommand_ScriptIncompatibleOuterDialectFailClosed 验证批量脚本落入不兼容节点方言（cmd/raw）失败关闭。
func TestEffectiveBatchCommand_ScriptIncompatibleOuterDialectFailClosed(t *testing.T) {
	none := algebraic.None[execution.LaunchProfile]()
	cmdProf := mustAutoplanProfile(t, execution.DialectCmd, execution.InterpreterCmd, execution.LoginModeInherit)
	rawProf := mustAutoplanProfile(t, execution.DialectRaw, execution.InterpreterServer, execution.LoginModeInherit)
	base := mustAutoplanBashScript(t, "arg1")

	if _, err := autoplan.EffectiveBatchCommand(base, none, algebraic.Some(cmdProf), none); !errors.Is(err, execution.ErrUnsupportedExecutionCombination) {
		t.Fatalf("Node=cmd 期望 ErrUnsupportedExecutionCombination，实际=%v", err)
	}
	if _, err := autoplan.EffectiveBatchCommand(base, none, none, algebraic.Some(cmdProf)); !errors.Is(err, execution.ErrUnsupportedExecutionCombination) {
		t.Fatalf("Global=cmd 期望 ErrUnsupportedExecutionCombination，实际=%v", err)
	}
	if _, err := autoplan.EffectiveBatchCommand(base, none, algebraic.Some(rawProf), none); !errors.Is(err, execution.ErrUnsupportedExecutionCombination) {
		t.Fatalf("Node=raw 期望 ErrUnsupportedExecutionCombination，实际=%v", err)
	}
}

// TestEffectiveBatchCommand_InvalidZeroLaunchProfileFailClosed 验证 ADR-022 R-M12：
// 任一非空可选层（override/node/global）携带非法零值 LaunchProfile 时，无论命令类型或高优先级层是否有效，
// 均须立即失败关闭返回 ErrInvalidRequest，严禁静默穿透至低优先级层。
func TestEffectiveBatchCommand_InvalidZeroLaunchProfileFailClosed(t *testing.T) {
	none := algebraic.None[execution.LaunchProfile]()
	fishProf := mustAutoplanProfile(t, execution.DialectFish, execution.InterpreterFish, execution.LoginModeInherit)
	cshProf := mustAutoplanProfile(t, execution.DialectCsh, execution.InterpreterCsh, execution.LoginModeInherit)
	var zeroProf execution.LaunchProfile

	scriptBase := mustAutoplanBashScript(t, "arg1")
	cmdBase, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(command): %v", err)
	}

	cases := []struct {
		name                   string
		base                   execution.CommandPlan
		override, node, global algebraic.Option[execution.LaunchProfile]
	}{
		{"script_invalid_override", scriptBase, algebraic.Some(zeroProf), algebraic.Some(cshProf), algebraic.Some(fishProf)},
		{"script_invalid_node_must_not_fallthrough_global", scriptBase, none, algebraic.Some(zeroProf), algebraic.Some(fishProf)},
		{"script_invalid_global_under_valid_node", scriptBase, none, algebraic.Some(cshProf), algebraic.Some(zeroProf)},
		{"command_invalid_node_must_not_fallthrough_global", cmdBase, none, algebraic.Some(zeroProf), algebraic.Some(fishProf)},
		{"command_invalid_global_under_valid_override", cmdBase, algebraic.Some(fishProf), none, algebraic.Some(zeroProf)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := autoplan.EffectiveBatchCommand(tc.base, tc.override, tc.node, tc.global); !errors.Is(err, autoplan.ErrInvalidRequest) {
				t.Fatalf("%s 期望 ErrInvalidRequest，实际=%v", tc.name, err)
			}
		})
	}
}
