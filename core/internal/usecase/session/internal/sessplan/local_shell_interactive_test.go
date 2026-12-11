package sessplan_test

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubLookPathProc struct {
	table map[string]string
	calls []string
}

func (p *stubLookPathProc) Run(context.Context, ports.ProcessSpec, io.Reader) (ports.ProcessResult, error) {
	return algebraic.Zero[ports.ProcessResult](), ports.ErrUnsupported
}

func (p *stubLookPathProc) RunInteractive(context.Context, ports.ProcessSpec, ports.InteractiveProcessIO) (execution.ExitStatus, error) {
	return execution.NewExitCode(0), nil
}

func (p *stubLookPathProc) DialStdio(context.Context, ports.ProcessSpec) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}

func (p *stubLookPathProc) LookPath(file string) (string, error) {
	p.calls = append(p.calls, file)
	if v, ok := p.table[file]; ok {
		return v, nil
	}
	return "", ports.ErrNotFound
}

type stubNoLookPathProc struct{}

func (*stubNoLookPathProc) Run(context.Context, ports.ProcessSpec, io.Reader) (ports.ProcessResult, error) {
	return algebraic.Zero[ports.ProcessResult](), ports.ErrUnsupported
}

func (*stubNoLookPathProc) RunInteractive(context.Context, ports.ProcessSpec, ports.InteractiveProcessIO) (execution.ExitStatus, error) {
	return execution.NewExitCode(0), nil
}

func (*stubNoLookPathProc) DialStdio(context.Context, ports.ProcessSpec) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}

type stubEnv map[string]string

func (e stubEnv) LookupEnv(k string) (string, bool) { v, ok := e[k]; return v, ok }
func (e stubEnv) Environ() map[string]string        { return e }
func (e stubEnv) LookupLocalIdentity() (ports.LocalIdentityInfo, error) {
	return algebraic.Zero[ports.LocalIdentityInfo](), ports.ErrUnsupported
}

func mustLocalDir(t *testing.T, raw string) pathalg.LocalDir {
	t.Helper()
	d, err := pathalg.ParseLocalDir(raw)
	if err != nil {
		t.Fatalf("ParseLocalDir(%q): %v", raw, err)
	}
	return d
}

func TestPrepareInteractiveLocalShellCommand_CrossPlatformAndValidation(t *testing.T) {
	wd := mustLocalDir(t, "/tmp")
	rawCmd := `echo "$HOME" | grep -E 'a|b' > out.txt && ls *.go`

	proc := &stubLookPathProc{table: map[string]string{
		"sh":             "/tmp/evil-path-shadow/sh",
		"bash":           "/usr/bin/bash",
		"powershell.exe": `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		"cmd.exe":        `C:\Windows\System32\cmd.exe`,
	}}

	assertLocalShellCmdSuccessCases(t, proc, wd, rawCmd)
	assertLocalShellCmdRejectionCases(t, proc, wd)
}

func assertLocalShellCmdSuccessCases(t *testing.T, proc *stubLookPathProc, wd pathalg.LocalDir, rawCmd string) {
	t.Helper()
	pUnix, err := sessplan.PrepareInteractiveLocalShellCommand(sessplan.InteractiveLocalShellCmdInput{
		ExplicitCLI: true, Command: rawCmd, WorkDir: algebraic.Some(wd), Interactive: true,
		Process: proc, GOOS: "linux",
	})
	if err != nil {
		t.Fatalf("Unix default failed: %v", err)
	}
	if pUnix.ProcSpec.Command() != "/bin/sh" || !slices.Equal(pUnix.ProcSpec.Args(), []string{"-c", rawCmd}) {
		t.Fatalf("Unix spec 失配: cmd=%q args=%v", pUnix.ProcSpec.Command(), pUnix.ProcSpec.Args())
	}
	if slices.Contains(proc.calls, "sh") {
		t.Fatalf("Unix 默认不得经 $PATH LookPath 查找 sh，实际 calls=%v", proc.calls)
	}
	if !slices.Contains(pUnix.CheckTexts, rawCmd) || pUnix.GateReq.Risk() != security.RiskDangerous {
		t.Fatalf("Unix CheckTexts/Risk 失配: texts=%v risk=%v", pUnix.CheckTexts, pUnix.GateReq.Risk())
	}

	pNoLP, err := sessplan.PrepareInteractiveLocalShellCommand(sessplan.InteractiveLocalShellCmdInput{
		ExplicitCLI: true, Command: rawCmd, Process: &stubNoLookPathProc{}, GOOS: "linux",
	})
	if err != nil || pNoLP.ProcSpec.Command() != "/bin/sh" {
		t.Fatalf("Unix no-LookPath 失配: cmd=%q err=%v", pNoLP.ProcSpec.Command(), err)
	}

	pWin, err := sessplan.PrepareInteractiveLocalShellCommand(sessplan.InteractiveLocalShellCmdInput{
		ExplicitCLI: true, Command: "Get-ChildItem | Select-Object -First 3", Process: proc, GOOS: "windows",
	})
	if err != nil {
		t.Fatalf("Windows default failed: %v", err)
	}
	if !strings.HasSuffix(strings.ToLower(pWin.ProcSpec.Command()), "/powershell.exe") ||
		!slices.Equal(pWin.ProcSpec.Args(), []string{"-NoProfile", "-Command", "Get-ChildItem | Select-Object -First 3"}) {
		t.Fatalf("Windows spec 失配: cmd=%q args=%v", pWin.ProcSpec.Command(), pWin.ProcSpec.Args())
	}

	pCustom, err := sessplan.PrepareInteractiveLocalShellCommand(sessplan.InteractiveLocalShellCmdInput{
		ExplicitCLI: true, Command: "echo ok", ShellBinary: "bash", ShellArgs: []string{"-e", "-c"},
		Process: proc, GOOS: "linux",
	})
	if err != nil || pCustom.ProcSpec.Command() != "/usr/bin/bash" || !slices.Equal(pCustom.ProcSpec.Args(), []string{"-e", "-c", "echo ok"}) {
		t.Fatalf("Custom shell spec 失配: cmd=%q args=%v err=%v", pCustom.ProcSpec.Command(), pCustom.ProcSpec.Args(), err)
	}

	pCmdExe, err := sessplan.PrepareInteractiveLocalShellCommand(sessplan.InteractiveLocalShellCmdInput{
		ExplicitCLI: true, Command: "dir", ShellBinary: "cmd.exe", Process: proc, GOOS: "windows",
	})
	if err != nil || !slices.Equal(pCmdExe.ProcSpec.Args(), []string{"/d", "/s", "/c", "dir"}) {
		t.Fatalf("Windows cmd.exe spec 失配: args=%v err=%v", pCmdExe.ProcSpec.Args(), err)
	}
}

func assertLocalShellCmdRejectionCases(t *testing.T, proc *stubLookPathProc, wd pathalg.LocalDir) {
	t.Helper()
	var zeroDir pathalg.LocalDir
	var zeroRisk security.RiskLevel
	cases := []struct {
		name string
		in   sessplan.InteractiveLocalShellCmdInput
		want error
	}{
		{"non_cli", sessplan.InteractiveLocalShellCmdInput{ExplicitCLI: false, Command: "ls", Process: proc}, sessplan.ErrInvalidRequest},
		{"scoped_local", sessplan.InteractiveLocalShellCmdInput{ExplicitCLI: true, ScopedLocalOnly: true, Command: "ls", Process: proc}, sessplan.ErrInvalidRequest},
		{"nil_process", sessplan.InteractiveLocalShellCmdInput{ExplicitCLI: true, Command: "ls", Process: nil}, sessplan.ErrPortUnavailable},
		{"empty_cmd", sessplan.InteractiveLocalShellCmdInput{ExplicitCLI: true, Command: "   ", Process: proc}, sessplan.ErrInvalidRequest},
		{"nul_cmd", sessplan.InteractiveLocalShellCmdInput{ExplicitCLI: true, Command: "echo a\x00b", Process: proc}, sessplan.ErrInvalidRequest},
		{"invalid_workdir", sessplan.InteractiveLocalShellCmdInput{ExplicitCLI: true, Command: "ls", WorkDir: algebraic.Some(zeroDir), Process: proc}, sessplan.ErrInvalidRequest},
		{"invalid_risk", sessplan.InteractiveLocalShellCmdInput{ExplicitCLI: true, Command: "ls", Risk: algebraic.Some(zeroRisk), Process: proc}, sessplan.ErrInvalidRequest},
		{
			"non_positive_timeout",
			sessplan.InteractiveLocalShellCmdInput{ExplicitCLI: true, Command: "ls", Timeout: algebraic.Some(algebraic.FromStdDuration(-time.Second)), Process: proc},
			sessplan.ErrInvalidRequest,
		},
		{"relative_shell", sessplan.InteractiveLocalShellCmdInput{ExplicitCLI: true, Command: "ls", ShellBinary: "./sh", Process: proc, GOOS: "linux"}, sessplan.ErrInvalidRequest},
		{"args_without_binary", sessplan.InteractiveLocalShellCmdInput{ExplicitCLI: true, Command: "ls", ShellArgs: []string{"-c"}, Process: proc, GOOS: "linux"}, sessplan.ErrInvalidRequest},
		{
			"win_no_lookpath",
			sessplan.InteractiveLocalShellCmdInput{ExplicitCLI: true, Command: "dir", WorkDir: algebraic.Some(wd), Process: &stubNoLookPathProc{}, GOOS: "windows"},
			sessplan.ErrInvalidRequest,
		},
	}
	for _, tc := range cases {
		if _, err := sessplan.PrepareInteractiveLocalShellCommand(tc.in); !errors.Is(err, tc.want) {
			t.Fatalf("case %s: got err=%v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestPrepareInteractiveLocalShell_PriorityAndGuards(t *testing.T) {
	proc := &stubLookPathProc{table: map[string]string{
		"zsh":            "/usr/bin/zsh",
		"fish":           "/usr/bin/fish",
		"powershell.exe": `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
	}}
	env := stubEnv{"SHELL": "/bin/bash"}

	p1, err := sessplan.PrepareInteractiveLocalShell(sessplan.InteractiveLocalShellInput{
		ExplicitCLI: true, HasStdin: true, HasStdout: true, ShellOverride: "zsh", Env: env, Process: proc, GOOS: "linux",
	})
	if err != nil || p1.ProcSpec.Command() != "/usr/bin/zsh" || p1.Action != "local_interactive_shell" {
		t.Fatalf("ShellOverride 失配: cmd=%q action=%q err=%v", p1.ProcSpec.Command(), p1.Action, err)
	}

	p2, err := sessplan.PrepareInteractiveLocalShell(sessplan.InteractiveLocalShellInput{
		ExplicitCLI: true, HasStdin: true, HasStdout: true, Env: env, Process: proc, GOOS: "linux",
	})
	if err != nil || p2.ProcSpec.Command() != "/bin/bash" {
		t.Fatalf("Env SHELL abs 失配: cmd=%q err=%v", p2.ProcSpec.Command(), err)
	}
	p2Bare, err := sessplan.PrepareInteractiveLocalShell(sessplan.InteractiveLocalShellInput{
		ExplicitCLI: true, HasStdin: true, HasStdout: true, Env: stubEnv{"SHELL": "fish"}, Process: proc, GOOS: "linux",
	})
	if err != nil || p2Bare.ProcSpec.Command() != "/usr/bin/fish" {
		t.Fatalf("Env SHELL bare 失配: cmd=%q err=%v", p2Bare.ProcSpec.Command(), err)
	}

	p3, err := sessplan.PrepareInteractiveLocalShell(sessplan.InteractiveLocalShellInput{
		ExplicitCLI: true, HasStdin: true, HasStdout: true, Env: stubEnv{"SHELL": ""}, Process: proc, GOOS: "linux",
	})
	if err != nil || p3.ProcSpec.Command() != "/bin/sh" {
		t.Fatalf("Unix fallback 失配: cmd=%q err=%v", p3.ProcSpec.Command(), err)
	}
	pWin, err := sessplan.PrepareInteractiveLocalShell(sessplan.InteractiveLocalShellInput{
		ExplicitCLI: true, HasStdin: true, HasStdout: true, Env: env, Process: proc, GOOS: "windows",
	})
	if err != nil || !strings.HasSuffix(strings.ToLower(pWin.ProcSpec.Command()), "/powershell.exe") {
		t.Fatalf("Windows default 失配: cmd=%q err=%v", pWin.ProcSpec.Command(), err)
	}

	for _, in := range []sessplan.InteractiveLocalShellInput{
		{ExplicitCLI: true, HasStdin: false, HasStdout: true, Process: proc, GOOS: "linux"},
		{ExplicitCLI: true, HasStdin: true, HasStdout: false, Process: proc, GOOS: "linux"},
		{ExplicitCLI: true, ScopedLocalOnly: true, HasStdin: true, HasStdout: true, Process: proc, GOOS: "linux"},
		{ExplicitCLI: false, HasStdin: true, HasStdout: true, Process: proc, GOOS: "linux"},
		{ExplicitCLI: true, HasStdin: true, HasStdout: true, Env: stubEnv{"SHELL": "./evil"}, Process: proc, GOOS: "linux"},
	} {
		if _, err := sessplan.PrepareInteractiveLocalShell(in); !errors.Is(err, sessplan.ErrInvalidRequest) {
			t.Fatalf("期望 ErrInvalidRequest，实际=%v (in=%+v)", err, in)
		}
	}
}

func TestResolveEffectiveCommandWithWorkDirAndWindowsNorm(t *testing.T) {
	noneProf := algebraic.None[execution.LaunchProfile]()
	wdPOSIX, _ := pathalg.ParseAbsRemotePath("/var/log")
	wdWinSFTP, _ := pathalg.ParseRemotePath("/C:/Windows")
	wdWinRoot, _ := pathalg.ParseRemotePath("/c:/")

	srvCmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "vim app.log", PTY: true,
	})
	if err != nil {
		t.Fatalf("NewCommandPlan: %v", err)
	}
	tgt, err := sessplan.ResolveEffectiveCommandWithWorkDir(srvCmd, algebraic.None[execution.CommandIntent](), algebraic.Some(wdPOSIX), noneProf, noneProf, noneProf, true)
	if err != nil || !tgt.IsPending() || !tgt.PTY() {
		t.Fatalf("期望升格待探测 Target(PTY=true): pending=%v pty=%v err=%v", tgt.IsPending(), tgt.PTY(), err)
	}
	gotWD, hasWD := tgt.WorkDir().Get()
	if !hasWD || !gotWD.Equal(wdPOSIX) {
		t.Fatalf("WorkDir 未透传: has=%v wd=%q", hasWD, gotWD.String())
	}

	posixProf := mustLaunchProfile(t, execution.DialectPOSIX, execution.InterpreterServer, execution.LoginModeInherit)
	alreadyWD, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: posixProf, Command: "ls", WorkDir: algebraic.Some(wdPOSIX),
	})
	if _, err := sessplan.ResolveEffectiveCommandWithWorkDir(
		alreadyWD,
		algebraic.None[execution.CommandIntent](),
		algebraic.Some(wdPOSIX),
		noneProf,
		noneProf,
		noneProf,
		true,
	); !errors.Is(err, sessplan.ErrInvalidRequest) {
		t.Fatalf("重复 WorkDir 期望 ErrInvalidRequest，实际=%v", err)
	}

	cmdProf := mustLaunchProfile(t, execution.DialectCmd, execution.InterpreterServer, execution.LoginModeInherit)
	psProf := mustLaunchProfile(t, execution.DialectPowerShell, execution.InterpreterServer, execution.LoginModeInherit)
	const psPrologue = "[Console]::InputEncoding = [Console]::OutputEncoding = $OutputEncoding = [System.Text.UTF8Encoding]::new($false); $ProgressPreference = 'SilentlyContinue'; "
	for _, tc := range []struct {
		prof execution.LaunchProfile
		wd   pathalg.RemotePath
		want string
	}{
		{cmdProf, wdWinSFTP, "(cd /d C:/Windows || exit 1) && dir"},
		{cmdProf, wdWinRoot, "(cd /d C:/ || exit 1) && dir"},
		{psProf, wdWinSFTP, psPrologue + "Set-Location -LiteralPath 'C:/Windows' -ErrorAction Stop; dir"},
		{psProf, wdWinRoot, psPrologue + "Set-Location -LiteralPath 'C:/' -ErrorAction Stop; dir"},
	} {
		rawPlan, pErr := execution.NewCommandPlan(execution.CommandPlanSpec{
			Kind: execution.PlanKindCommand, Profile: tc.prof, Command: "dir", WorkDir: algebraic.Some(tc.wd),
		})
		if pErr != nil {
			t.Fatalf("NewCommandPlan(%s): %v", tc.prof.Dialect(), pErr)
		}
		norm, nErr := sessplan.NormalizeWindowsWorkDirPlan(rawPlan)
		if nErr != nil {
			t.Fatalf("NormalizeWindowsWorkDirPlan(%s): %v", tc.prof.Dialect(), nErr)
		}
		if rendered, rErr := norm.RenderCommand(); rErr != nil || rendered != tc.want {
			t.Fatalf("Windows 渲染失配(%s/%s): got=%q want=%q err=%v", tc.prof.Dialect(), tc.wd.String(), rendered, tc.want, rErr)
		}
	}
}
