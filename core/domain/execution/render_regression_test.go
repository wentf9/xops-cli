package execution

import (
	"errors"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

// Independent Go model of outer cmd.exe Phase-2 lexical parser (quote parity + ^ escape + split operators).
func parseOuterCmdCommandsForTest(wire string) []string {
	var cmds []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(wire); i++ {
		c := wire[i]
		if inQuote {
			if c == '"' {
				inQuote = false
			}
			cur.WriteByte(c)
			continue
		}
		if c == '^' && i+1 < len(wire) {
			i++
			cur.WriteByte(wire[i])
			continue
		}
		if c == '"' {
			inQuote = true
			cur.WriteByte(c)
			continue
		}
		if strings.ContainsRune("&|<>()", rune(c)) {
			cmds = append(cmds, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	cmds = append(cmds, cur.String())
	return cmds
}

func TestRenderCmdInterpreter_OuterQuoteParityEscaping(t *testing.T) {
	cmdProf, err := NewLaunchProfile(LaunchProfileSpec{
		Dialect: algebraic.Some(DialectCmd), Interpreter: InterpreterCmd, Login: LoginModeDisabled,
	})
	if err != nil {
		t.Fatalf("NewLaunchProfile: %v", err)
	}
	for _, tc := range []struct {
		name string
		cmd  string
	}{
		{"ampersand_in_quotes", `echo "a&b"`},
		{"pipe_and_redir_in_quotes", `echo "a|b>c"`},
		{"unbalanced_quote_with_amp", `echo "a & whoami`},
		{"nested_caret_and_parens", `echo a^&b && (echo "x)y")`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := mustCommandPlan(t, CommandPlanSpec{
				Kind: PlanKindCommand, Profile: cmdProf, Command: tc.cmd,
			})
			wire, err := p.RenderCommand()
			if err != nil {
				t.Fatalf("RenderCommand: %v", err)
			}
			parsed := parseOuterCmdCommandsForTest(wire)
			wantInner := `cmd.exe /d /s /c "` + tc.cmd + `"`
			if len(parsed) != 1 || parsed[0] != wantInner {
				t.Fatalf("outer cmd.exe split/corrupted command:\nwire:   %s\nparsed: %#v\nwant:   [%q]", wire, parsed, wantInner)
			}
		})
	}
}

func TestRenderCmdBody_EmptyEnvVarUnsetSafe(t *testing.T) {
	srvCmdProf, err := NewLaunchProfile(LaunchProfileSpec{
		Dialect: algebraic.Some(DialectCmd), Interpreter: InterpreterServer, Login: LoginModeInherit,
	})
	if err != nil {
		t.Fatalf("NewLaunchProfile: %v", err)
	}
	p := mustCommandPlan(t, CommandPlanSpec{
		Kind: PlanKindCommand, Profile: srvCmdProf, Command: "echo ok",
		Env: map[string]string{"EMPTY_VAR": "", "NON_EMPTY": "v"},
	})
	rendered, err := p.RenderCommand()
	if err != nil {
		t.Fatalf("RenderCommand: %v", err)
	}
	want := `(set "EMPTY_VAR=1" && set "EMPTY_VAR=" || exit 1) && (set "NON_EMPTY=v" || exit 1) && echo ok`
	if rendered != want {
		t.Fatalf("empty cmd env var rendering mismatch:\ngot:  %s\nwant: %s", rendered, want)
	}
}

func TestRenderPOSIXAndFishWorkDirDashLiteral(t *testing.T) {
	dashWD, err := pathalg.ParseRemotePath("-")
	if err != nil || dashWD.String() != "-" {
		t.Fatalf("ParseRemotePath(-): wd=%q err=%v", dashWD.String(), err)
	}
	shProf, _ := POSIXLaunchProfile(InterpreterSH, LoginModeDisabled)
	srvPOSIX, _ := NewLaunchProfile(LaunchProfileSpec{
		Dialect: algebraic.Some(DialectPOSIX), Interpreter: InterpreterServer, Login: LoginModeInherit,
	})
	srvFish, _ := NewLaunchProfile(LaunchProfileSpec{
		Dialect: algebraic.Some(DialectFish), Interpreter: InterpreterServer, Login: LoginModeInherit,
	})
	fishProf, _ := NewLaunchProfile(LaunchProfileSpec{
		Dialect: algebraic.Some(DialectFish), Interpreter: InterpreterFish, Login: LoginModeDisabled,
	})

	pPOSIX := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindCommand, Profile: srvPOSIX, Command: "pwd", WorkDir: algebraic.Some(dashWD)})
	if out, err := pPOSIX.RenderCommand(); err != nil || out != "cd -- './-' || exit $?; pwd" {
		t.Fatalf("POSIX cmd WorkDir=- mismatch: got=%q err=%v", out, err)
	}
	pPOSIXScript := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindScript, Profile: shProf, Command: "pwd", WorkDir: algebraic.Some(dashWD)})
	if stdin, ok := pPOSIXScript.StdinPayload(); !ok || stdin != "cd -- './-' || exit $?;\npwd" {
		t.Fatalf("POSIX script WorkDir=- mismatch: ok=%v stdin=%q", ok, stdin)
	}
	pFish := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindCommand, Profile: srvFish, Command: "pwd", WorkDir: algebraic.Some(dashWD)})
	if out, err := pFish.RenderCommand(); err != nil || out != "cd -- './-'; or exit $status; pwd" {
		t.Fatalf("Fish cmd WorkDir=- mismatch: got=%q err=%v", out, err)
	}
	pFishScript := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindScript, Profile: fishProf, Command: "pwd", WorkDir: algebraic.Some(dashWD)})
	if stdin, ok := pFishScript.StdinPayload(); !ok || stdin != "cd -- './-'; or exit $status\npwd" {
		t.Fatalf("Fish script WorkDir=- mismatch: ok=%v stdin=%q", ok, stdin)
	}
}

func TestValidateCshScriptStdin_RejectsCR(t *testing.T) {
	for _, interp := range []Interpreter{InterpreterCsh, InterpreterTcsh} {
		prof, err := NewLaunchProfile(LaunchProfileSpec{
			Dialect: algebraic.Some(DialectCsh), Interpreter: interp, Login: LoginModeDisabled,
		})
		if err != nil {
			t.Fatalf("NewLaunchProfile(%s): %v", interp, err)
		}
		if _, err := NewCommandPlan(CommandPlanSpec{
			Kind: PlanKindScript, Profile: prof, Command: "echo a\recho b",
		}); !errors.Is(err, ErrInvalidShellQuote) {
			t.Fatalf("%s script with CR expected ErrInvalidShellQuote, got=%v", interp, err)
		}
	}
}

func TestRenderWindowsWorkDir_SFTPCanonicalDrivePaths(t *testing.T) {
	wdSFTPRoot, err := pathalg.ParseRemotePath("/C:/")
	if err != nil || wdSFTPRoot.String() != "/C:" {
		t.Fatalf("ParseRemotePath(/C:/): got=%q err=%v", wdSFTPRoot.String(), err)
	}
	wdSFTPDir, err := pathalg.ParseRemotePath("/c:/Windows")
	if err != nil {
		t.Fatalf("ParseRemotePath(/c:/Windows): %v", err)
	}
	cmdSrvProf, _ := NewLaunchProfile(LaunchProfileSpec{
		Dialect: algebraic.Some(DialectCmd), Interpreter: InterpreterServer, Login: LoginModeInherit,
	})
	psSrvProf, _ := NewLaunchProfile(LaunchProfileSpec{
		Dialect: algebraic.Some(DialectPowerShell), Interpreter: InterpreterServer, Login: LoginModeInherit,
	})

	pCmdRoot := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindCommand, Profile: cmdSrvProf, Command: "dir", WorkDir: algebraic.Some(wdSFTPRoot)})
	if out, err := pCmdRoot.RenderCommand(); err != nil || out != "(cd /d C:/ || exit 1) && dir" {
		t.Fatalf("cmd WorkDir=/C: mismatch: got=%q err=%v", out, err)
	}
	pCmdDir := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindCommand, Profile: cmdSrvProf, Command: "dir", WorkDir: algebraic.Some(wdSFTPDir)})
	if out, err := pCmdDir.RenderCommand(); err != nil || out != "(cd /d C:/Windows || exit 1) && dir" {
		t.Fatalf("cmd WorkDir=/c:/Windows mismatch: got=%q err=%v", out, err)
	}
	pPSRoot := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindCommand, Profile: psSrvProf, Command: "dir", WorkDir: algebraic.Some(wdSFTPRoot)})
	if out, err := pPSRoot.RenderCommand(); err != nil || !strings.Contains(out, "Set-Location -LiteralPath 'C:/' -ErrorAction Stop") {
		t.Fatalf("ps WorkDir=/C: mismatch: got=%q err=%v", out, err)
	}
	pPSDir := mustCommandPlan(t, CommandPlanSpec{Kind: PlanKindCommand, Profile: psSrvProf, Command: "dir", WorkDir: algebraic.Some(wdSFTPDir)})
	if out, err := pPSDir.RenderCommand(); err != nil || !strings.Contains(out, "Set-Location -LiteralPath 'C:/Windows' -ErrorAction Stop") {
		t.Fatalf("ps WorkDir=/c:/Windows mismatch: got=%q err=%v", out, err)
	}
}

func TestWindowsCommandLineLimits(t *testing.T) {
	cmdSrvProf, _ := NewLaunchProfile(LaunchProfileSpec{
		Dialect: algebraic.Some(DialectCmd), Interpreter: InterpreterServer, Login: LoginModeInherit,
	})
	cmdExeProf, _ := NewLaunchProfile(LaunchProfileSpec{
		Dialect: algebraic.Some(DialectCmd), Interpreter: InterpreterCmd, Login: LoginModeDisabled,
	})
	pwshCmdProf, _ := NewLaunchProfile(LaunchProfileSpec{
		Dialect: algebraic.Some(DialectCmd), Interpreter: InterpreterPwsh, Login: LoginModeDisabled,
	})
	psSrvProf, _ := NewLaunchProfile(LaunchProfileSpec{
		Dialect: algebraic.Some(DialectPowerShell), Interpreter: InterpreterServer, Login: LoginModeInherit,
	})

	if _, err := NewCommandPlan(CommandPlanSpec{
		Kind: PlanKindCommand, Profile: cmdSrvProf, Command: "echo " + strings.Repeat("a", 8200),
	}); !errors.Is(err, ErrInvalidCommandPlan) {
		t.Fatalf("cmd body > 8191 expected ErrInvalidCommandPlan, got=%v", err)
	}
	if _, err := NewCommandPlan(CommandPlanSpec{
		Kind: PlanKindCommand, Profile: cmdExeProf, Command: "echo " + strings.Repeat("a", 8185),
	}); !errors.Is(err, ErrInvalidCommandPlan) {
		t.Fatalf("cmd interpreter > 8191 expected ErrInvalidCommandPlan, got=%v", err)
	}
	if _, err := NewCommandPlan(CommandPlanSpec{
		Kind: PlanKindCommand, Profile: pwshCmdProf, Command: "Write-Output " + strings.Repeat("a", 4000),
	}); !errors.Is(err, ErrInvalidCommandPlan) {
		t.Fatalf("DialectCmd+pwsh encoded > 8191 expected ErrInvalidCommandPlan, got=%v", err)
	}
	if _, err := NewCommandPlan(CommandPlanSpec{
		Kind: PlanKindCommand, Profile: psSrvProf, Command: "Write-Output " + strings.Repeat("a", 33000),
	}); !errors.Is(err, ErrInvalidCommandPlan) {
		t.Fatalf("DialectPowerShell+InterpreterServer > 32767 expected ErrInvalidCommandPlan, got=%v", err)
	}
}
