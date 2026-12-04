package cmdssh_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"io"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type p3SSHStub struct {
	m2SSHStub
	lastSSHReq         engine.RunSSHRequest
	lastInteractiveReq engine.InteractiveSSHRequest
	lastExplicitReq    engine.ExplicitSSHSessionRequest
	interactiveCalls   int
}

var _ clikit.InteractiveSSHClient = (*p3SSHStub)(nil)

func (s *p3SSHStub) RunSSH(_ context.Context, req engine.RunSSHRequest) (execution.ExecutionOutcome, error) {
	s.mu.Lock()
	s.lastSSHReq = req
	s.mu.Unlock()
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}

func (s *p3SSHStub) InteractiveSSH(_ context.Context, req engine.InteractiveSSHRequest) (execution.ExecutionOutcome, error) {
	s.mu.Lock()
	s.interactiveCalls++
	s.lastInteractiveReq = req
	s.mu.Unlock()
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}

func (s *p3SSHStub) RunExplicitSSHSession(_ context.Context, req engine.ExplicitSSHSessionRequest) (execution.ExecutionOutcome, error) {
	s.mu.Lock()
	s.explicitCalls++
	s.lastExplicitReq = req
	s.mu.Unlock()
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}

func newP3Runtime(stub *p3SSHStub, stdin string, stdinTTY bool, files map[string][]byte) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(stdin),
		Stdout:          &stdout,
		Stderr:          &stderr,
		ShutdownTimeout: time.Second,
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{Runner: stub}, nil
		},
		Hooks: clikit.SubEntryHooks{
			StdinIsTTY: func() bool { return stdinTTY },
		},
	}
	if files != nil {
		rt.Hooks.ReadOperatorFile = func(_ context.Context, p pathalg.LocalSourcePath, _ pathalg.SymlinkPolicy, maxBytes int64) ([]byte, error) {
			data, ok := files[p.String()]
			if !ok {
				return nil, clikit.ErrUsage
			}
			if int64(len(data)) > maxBytes {
				return nil, engine.ErrLimitExceeded
			}
			return data, nil
		}
	}
	return rt, &stdout, &stderr
}

func TestRunSSH_P3UnifiedPrivilegeInteractiveAndCommand(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertSSHInteractivePrivilege(t)
	assertSSHCommandPrivilegeAndConflicts(t)
}

func assertSSHInteractivePrivilege(t *testing.T) {
	t.Helper()
	stub := &p3SSHStub{}
	rt, _, stderr := newP3Runtime(stub, "", true, nil)
	code := cmdssh.RunSSH(context.Background(), rt, []string{
		"--sudo", "--privilege-user", "ops", "--password-ref", "offline/pw", "--privilege-timeout", "20s", "web",
	})
	if code != clikit.ExitOK || stub.interactiveCalls != 1 {
		t.Fatalf("ssh --sudo 交互路由失败: code=%d calls=%d stderr=%q", code, stub.interactiveCalls, stderr.String())
	}
	if pol, ok := stub.lastInteractiveReq.PrivilegePolicy.Get(); !ok || pol.Method() != inventory.PrivilegePolicySudo {
		t.Fatalf("InteractiveSSH PrivilegePolicy 失配: ok=%v pol=%v", ok, pol)
	}
	if u, ok := stub.lastInteractiveReq.PrivilegeTargetUser.Get(); !ok || u.String() != "ops" {
		t.Fatalf("InteractiveSSH PrivilegeTargetUser 失配: ok=%v u=%s", ok, u)
	}
	if ref, ok := stub.lastInteractiveReq.PasswordRef.Get(); !ok || ref.String() != "offline/pw" {
		t.Fatalf("InteractiveSSH PasswordRef 失配: ok=%v ref=%s", ok, ref)
	}
	if d, ok := stub.lastInteractiveReq.PrivilegeTimeout.Get(); !ok || d.Std() != 20*time.Second {
		t.Fatalf("InteractiveSSH PrivilegeTimeout 失配: ok=%v d=%v", ok, d)
	}
}

func assertSSHCommandPrivilegeAndConflicts(t *testing.T) {
	t.Helper()
	stubCmd := &p3SSHStub{}
	rtCmd, _, errCmd := newP3Runtime(stubCmd, "", true, nil)
	if c := cmdssh.RunSSH(context.Background(), rtCmd, []string{"--doas", "--non-interactive", "web", "id"}); c != clikit.ExitOK {
		t.Fatalf("ssh --doas 单命令失败: code=%d stderr=%q", c, errCmd.String())
	}
	if pol, ok := stubCmd.lastPrivReq.Policy.Get(); !ok || pol.Method() != inventory.PrivilegePolicyDoas || !pol.NonInteractive() {
		t.Fatalf("ssh --doas ExecPrivileged Policy 失配: ok=%v pol=%v", ok, pol)
	}
	for _, bad := range [][]string{
		{"--sudo", "-N", "-L", "8080:127.0.0.1:80", "web"},
		{"--sudo", "-f", "-N", "-L", "8080:127.0.0.1:80", "web"},
		{"--sudo", "-W", "127.0.0.1:22", "web"},
		{"--sudo", "-s", "web", "sftp"},
		{"--sudo", "-G", "web"},
		{"--sudo", "-O", "check", "web"},
	} {
		rtBad, _, _ := newP3Runtime(&p3SSHStub{}, "", true, nil)
		if c := cmdssh.RunSSH(context.Background(), rtBad, bad); c != clikit.ExitUsage {
			t.Fatalf("冲突参数 %v 应返回 ExitUsage，实际=%d", bad, c)
		}
	}
}

func TestRunExec_P3BatchPrivilegeAndPromptSequentialNote(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 1) 批量 --all --privilege sudo --password-ref offline/pw --privilege-user root
	stub := &p3SSHStub{}
	rt, _, _ := newP3Runtime(stub, "", true, nil)
	_ = cmdssh.RunExec(context.Background(), rt, []string{
		"--all", "--privilege", "sudo", "--privilege-user", "root",
		"--password-ref", "offline/pw", "--concurrency", "4", "--", "id",
	})
	if pol, ok := stub.lastBatchReq.Privilege.Get(); !ok || pol.Method() != inventory.PrivilegePolicySudo {
		t.Fatalf("BatchExecRequest.Privilege 失配: ok=%v pol=%v", ok, pol)
	}
	if ref, ok := stub.lastBatchReq.PrivilegePasswordRef.Get(); !ok || ref.String() != "offline/pw" {
		t.Fatalf("BatchExecRequest.PrivilegePasswordRef 失配: ok=%v ref=%s", ok, ref)
	}
	if u, ok := stub.lastBatchReq.PrivilegeTargetUser.Get(); !ok || u.String() != "root" {
		t.Fatalf("BatchExecRequest.PrivilegeTargetUser 失配: ok=%v u=%s", ok, u)
	}

	// 2) 批量 --sudo --prompt-password --concurrency 4 须透传 PrivilegePromptForce 并在 stderr 提示顺序执行
	stubPrompt := &p3SSHStub{}
	rtPrompt, _, errPrompt := newP3Runtime(stubPrompt, "", true, nil)
	_ = cmdssh.RunExec(context.Background(), rtPrompt, []string{
		"--nodes", "web-1,web-2", "--sudo", "--prompt-password", "--concurrency", "4", "--", "whoami",
	})
	if stubPrompt.lastBatchReq.PrivilegePromptMode != engine.PrivilegePromptForce {
		t.Fatalf("PrivilegePromptMode 必须为 PrivilegePromptForce，实际=%v", stubPrompt.lastBatchReq.PrivilegePromptMode)
	}
	if errPrompt.Len() == 0 {
		t.Fatal("--prompt-password + --concurrency > 1 应向 stderr 输出顺序执行提示")
	}
}

func TestRunExec_P3FiveStateStdinAndShellMatrix(t *testing.T) {
	defer goleak.VerifyNone(t)

	files := map[string][]byte{
		"/scripts/deploy.sh": []byte("#!/usr/bin/env bash\nset -e\necho deployed\n"),
	}
	assertExecShellModes(t, files)
	assertExecStdinPassthroughAndAutoScript(t)
	assertExecScriptConflicts(t, files)
}

func assertExecShellModes(t *testing.T, files map[string][]byte) {
	t.Helper()
	// State 1: --shell <path> 经 OperatorReadFS 读取脚本并识别 #! shebang -> PlanKindScript
	stub1 := &p3SSHStub{}
	rt1, _, err1 := newP3Runtime(stub1, "", true, files)
	if c := cmdssh.RunExec(context.Background(), rt1, []string{"--shell", "/scripts/deploy.sh", "web"}); c != clikit.ExitOK {
		t.Fatalf("State 1 (--shell <path>) 失败: code=%d stderr=%q", c, err1.String())
	}
	cp1, ok := stub1.lastExecReq.CommandPlan.Get()
	if !ok || cp1.Kind() != execution.PlanKindScript || cp1.Profile().Interpreter() != execution.InterpreterBash {
		t.Fatalf("State 1 CommandPlan 失配: ok=%v kind=%v interp=%v", ok, cp1.Kind(), cp1.Profile().Interpreter())
	}
	if stub1.lastExecReq.Stdin != nil {
		t.Fatal("PlanKindScript 单机调用不应透传原始 Stdin")
	}
	// State 2: --shell - 从 stdin 读取脚本（批量同样支持）
	stub2 := &p3SSHStub{}
	rt2, _, _ := newP3Runtime(stub2, "echo from-stdin\n", true, nil)
	_ = cmdssh.RunExec(context.Background(), rt2, []string{"--nodes", "n1,n2", "--shell", "-"})
	if stub2.lastBatchReq.Command.Kind() != execution.PlanKindScript || stub2.lastBatchReq.Command.Profile().Interpreter() != execution.InterpreterSH {
		t.Fatalf("State 2 Batch CommandPlan 失配: kind=%v interp=%v", stub2.lastBatchReq.Command.Kind(), stub2.lastBatchReq.Command.Profile().Interpreter())
	}
}

func assertExecStdinPassthroughAndAutoScript(t *testing.T) {
	t.Helper()
	// State 3: 无 --shell + 位置命令非空 + 非 TTY 管道 stdin -> 100% 保持 PlanKindCommand 与 stdin 透传
	stub3 := &p3SSHStub{}
	rt3, _, err3 := newP3Runtime(stub3, "line1\nfoo-line\n", false, nil)
	if c := cmdssh.RunExec(context.Background(), rt3, []string{"web", "grep", "foo"}); c != clikit.ExitOK {
		t.Fatalf("State 3 (positional + piped stdin) 失败: code=%d stderr=%q", c, err3.String())
	}
	cp3, ok := stub3.lastExecReq.CommandPlan.Get()
	if !ok || cp3.Kind() != execution.PlanKindCommand || cp3.Command() != "grep foo" {
		t.Fatalf("State 3 CommandPlan 失配: ok=%v kind=%v cmd=%q", ok, cp3.Kind(), cp3.Command())
	}
	pipedBytes, _ := io.ReadAll(stub3.lastExecReq.Stdin)
	if string(pipedBytes) != "line1\nfoo-line\n" {
		t.Fatalf("State 3 必须 100%% 保留 stdin 透传，实际=%q", string(pipedBytes))
	}
	// State 4: 无 --shell + 无位置命令 + 非 TTY 管道 stdin -> 自动进入 PlanKindScript 模式（含 shebang）
	stub4 := &p3SSHStub{}
	rt4, _, err4 := newP3Runtime(stub4, "#!/bin/zsh\necho auto-script\n", false, nil)
	if c := cmdssh.RunExec(context.Background(), rt4, []string{"web"}); c != clikit.ExitOK {
		t.Fatalf("State 4 (auto piped stdin script) 失败: code=%d stderr=%q", c, err4.String())
	}
	cp4, ok := stub4.lastExecReq.CommandPlan.Get()
	if !ok || cp4.Kind() != execution.PlanKindScript || cp4.Profile().Interpreter() != execution.InterpreterZsh {
		t.Fatalf("State 4 CommandPlan 失配: ok=%v kind=%v interp=%v", ok, cp4.Kind(), cp4.Profile().Interpreter())
	}
	// State 5: 无 --shell + 无位置命令 + TTY stdin -> ExitUsage
	rt5, _, _ := newP3Runtime(&p3SSHStub{}, "", true, nil)
	if c := cmdssh.RunExec(context.Background(), rt5, []string{"web"}); c != clikit.ExitUsage {
		t.Fatalf("State 5 (no cmd + TTY) 应返回 ExitUsage，实际=%d", c)
	}
}

func assertExecScriptConflicts(t *testing.T, files map[string][]byte) {
	t.Helper()
	for _, tc := range []struct {
		name     string
		args     []string
		stdin    string
		stdinTTY bool
	}{
		{"shell_conflict_cmd", []string{"--shell", "-", "web", "id"}, "echo hi\n", true},
		{"shell_no_pty", []string{"-t", "--shell", "-", "web"}, "echo hi\n", true},
		{"auto_script_no_pty", []string{"-t", "web"}, "echo hi\n", false},
		{"shell_empty_stdin", []string{"--shell", "-", "web"}, "   \n", true},
		{"auto_script_empty_stdin", []string{"web"}, "", false},
	} {
		rtBad, _, _ := newP3Runtime(&p3SSHStub{}, tc.stdin, tc.stdinTTY, files)
		if c := cmdssh.RunExec(context.Background(), rtBad, tc.args); c != clikit.ExitUsage {
			t.Fatalf("case %s 应返回 ExitUsage，实际=%d", tc.name, c)
		}
	}
}

func TestRunExecAndSSH_PreserveStdinOnTTYAndProjectPromptMode(t *testing.T) {
	defer goleak.VerifyNone(t)

	files := map[string][]byte{
		"/scripts/deploy.sh": []byte("#!/bin/sh\necho hi\n"),
	}
	assertExecPreservesStdinAndPromptMode(t, files)
	assertSSHFallbackPreservesStdinAndPromptMode(t)
}

func assertExecPreservesStdinAndPromptMode(t *testing.T, files map[string][]byte) {
	t.Helper()
	// 1) 交互 TTY 下常规单次 exec 完整透传 rt.Stdin（不再被入口层截断）。
	stubPlain := &p3SSHStub{}
	rtPlain, _, errPlain := newP3Runtime(stubPlain, "tty-input", true, nil)
	if c := cmdssh.RunExec(context.Background(), rtPlain, []string{"web", "--", "id"}); c != clikit.ExitOK {
		t.Fatalf("exec TTY 常规命令失败: code=%d stderr=%q", c, errPlain.String())
	}
	if stubPlain.lastExecReq.Stdin != rtPlain.Stdin {
		t.Fatal("交互 TTY 下常规 exec 必须原样保留 rt.Stdin")
	}

	// 2) 交互 TTY 下 -t --sudo 单次命令保留 rt.Stdin，且默认 PromptMode 为 Unset。
	stubRawPriv := &p3SSHStub{}
	rtRawPriv, _, errRawPriv := newP3Runtime(stubRawPriv, "tty-input", true, nil)
	if c := cmdssh.RunExec(context.Background(), rtRawPriv, []string{"-t", "--sudo", "web", "--", "cat"}); c != clikit.ExitOK {
		t.Fatalf("exec -t --sudo 失败: code=%d stderr=%q", c, errRawPriv.String())
	}
	if stubRawPriv.lastPrivReq.Stdin != rtRawPriv.Stdin {
		t.Fatal("exec -t --sudo 必须原样保留 rt.Stdin")
	}
	if stubRawPriv.lastPrivReq.PromptMode != engine.PrivilegePromptUnset {
		t.Fatalf("未传 --prompt-password 时 PromptMode = %v, want Unset", stubRawPriv.lastPrivReq.PromptMode)
	}

	// 3) --sudo --prompt-password 透传 PrivilegePromptForce 并保留 rt.Stdin。
	stubForce := &p3SSHStub{}
	rtForce, _, errForce := newP3Runtime(stubForce, "tty-input", true, nil)
	if c := cmdssh.RunExec(context.Background(), rtForce, []string{"--sudo", "--prompt-password", "web", "--", "id"}); c != clikit.ExitOK {
		t.Fatalf("exec --sudo --prompt-password 失败: code=%d stderr=%q", c, errForce.String())
	}
	if stubForce.lastPrivReq.Stdin != rtForce.Stdin || stubForce.lastPrivReq.PromptMode != engine.PrivilegePromptForce {
		t.Fatalf("exec --sudo --prompt-password 失配: stdinMatch=%v mode=%v", stubForce.lastPrivReq.Stdin == rtForce.Stdin, stubForce.lastPrivReq.PromptMode)
	}

	// 4) ADR-022 R-B8：PlanKindScript（含提权脚本）依然强制 Stdin=nil。
	stubScript := &p3SSHStub{}
	rtScript, _, errScript := newP3Runtime(stubScript, "unused", true, files)
	if c := cmdssh.RunExec(context.Background(), rtScript, []string{"--sudo", "--shell", "/scripts/deploy.sh", "web"}); c != clikit.ExitOK {
		t.Fatalf("exec --sudo --shell 失败: code=%d stderr=%q", c, errScript.String())
	}
	if stubScript.lastPrivReq.Stdin != nil {
		t.Fatal("PlanKindScript 提权执行仍必须将 Stdin 置为 nil")
	}
}

func assertSSHFallbackPreservesStdinAndPromptMode(t *testing.T) {
	t.Helper()
	// 1) ssh -o RequestTTY=yes <host> <cmd>（TTY 下回退 RunSSH 路径）原样保留 rt.Stdin。
	stubReqTTY := &p3SSHStub{}
	rtReqTTY, _, errReqTTY := newP3Runtime(stubReqTTY, "tty-input", true, nil)
	if c := cmdssh.RunSSH(context.Background(), rtReqTTY, []string{"-o", "RequestTTY=yes", "web", "cat"}); c != clikit.ExitOK {
		t.Fatalf("ssh -o RequestTTY=yes 失败: code=%d stderr=%q", c, errReqTTY.String())
	}
	if stubReqTTY.lastSSHReq.Stdin != rtReqTTY.Stdin {
		t.Fatal("ssh -o RequestTTY=yes 必须原样保留 rt.Stdin")
	}

	// 2) ssh -t --sudo --prompt-password <host> <cmd>（回退 ExecPrivileged 路径）保留 rt.Stdin 并投影 Force。
	stubPrivCmd := &p3SSHStub{}
	rtPrivCmd, _, errPrivCmd := newP3Runtime(stubPrivCmd, "tty-input", true, nil)
	if c := cmdssh.RunSSH(context.Background(), rtPrivCmd, []string{"-t", "--sudo", "--prompt-password", "web", "cat"}); c != clikit.ExitOK {
		t.Fatalf("ssh -t --sudo --prompt-password 命令失败: code=%d stderr=%q", c, errPrivCmd.String())
	}
	if stubPrivCmd.lastPrivReq.Stdin != rtPrivCmd.Stdin || stubPrivCmd.lastPrivReq.PromptMode != engine.PrivilegePromptForce {
		t.Fatalf("ssh 提权命令透传失配: stdinMatch=%v mode=%v", stubPrivCmd.lastPrivReq.Stdin == rtPrivCmd.Stdin, stubPrivCmd.lastPrivReq.PromptMode)
	}

	// 3) ssh --sudo --prompt-password <host>（回退 InteractiveSSH 路径）保留 rt.Stdin 并投影 Force。
	stubPrivShell := &p3SSHStub{}
	rtPrivShell, _, errPrivShell := newP3Runtime(stubPrivShell, "tty-input", true, nil)
	if c := cmdssh.RunSSH(context.Background(), rtPrivShell, []string{"--sudo", "--prompt-password", "web"}); c != clikit.ExitOK {
		t.Fatalf("ssh --sudo --prompt-password 交互失败: code=%d stderr=%q", c, errPrivShell.String())
	}
	if stubPrivShell.lastInteractiveReq.Stdin != rtPrivShell.Stdin || stubPrivShell.lastInteractiveReq.PromptMode != engine.PrivilegePromptForce {
		t.Fatalf("ssh 提权交互透传失配: stdinMatch=%v mode=%v", stubPrivShell.lastInteractiveReq.Stdin == rtPrivShell.Stdin, stubPrivShell.lastInteractiveReq.PromptMode)
	}
}

func TestRunExecAndSSH_JSONRejectsTTYAndForwardsPrivilegeEscapeChar(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertJSONRejectsTTYCommands(t)
	assertPrivCommandForwardsEscapeChar(t)
}

func assertJSONRejectsTTYCommands(t *testing.T) {
	t.Helper()
	cases := []struct {
		name       string
		globalJSON bool
		run        func(context.Context, *clikit.Runtime, []string) int
		args       []string
	}{
		{"exec_json_t_sudo", false, cmdssh.RunExec, []string{"--json", "-t", "--sudo", "web", "--", "id"}},
		{"exec_json_tt", false, cmdssh.RunExec, []string{"--json", "-tt", "web", "--", "id"}},
		{"exec_global_json_t_sudo", true, cmdssh.RunExec, []string{"-t", "--sudo", "web", "--", "id"}},
		{"ssh_json_t", false, cmdssh.RunSSH, []string{"--json", "-t", "web", "id"}},
		{"ssh_json_t_sudo", false, cmdssh.RunSSH, []string{"--json", "-t", "--sudo", "web", "id"}},
		{"ssh_global_json_t", true, cmdssh.RunSSH, []string{"-t", "web", "id"}},
	}
	for _, tc := range cases {
		rt, stdout, stderr := newP3Runtime(&p3SSHStub{}, "", true, nil)
		rt.Global.JSON = tc.globalJSON
		rt.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			t.Fatalf("%s 应在入口期直接拒绝，不得触发 EngineFactory", tc.name)
			return clikit.EngineHandle{}, nil
		}
		if code := tc.run(context.Background(), rt, tc.args); code != clikit.ExitUsage {
			t.Fatalf("%s 期望 ExitUsage，实际=%d stdout=%q stderr=%q", tc.name, code, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("%s JSON 模式下 stderr 应为空，实际=%q", tc.name, stderr.String())
		}
		var env clikit.ErrorEnvelope
		if err := jsonv2.Unmarshal(stdout.Bytes(), &env); err != nil || env.OK || env.ErrorCode != "usage_error" {
			t.Fatalf("%s 期望合法 JSON usage_error: err=%v env=%+v raw=%q", tc.name, err, env, stdout.String())
		}
	}
}

func assertPrivCommandForwardsEscapeChar(t *testing.T) {
	t.Helper()
	stubExec := &p3SSHStub{}
	rtExec, _, errExec := newP3Runtime(stubExec, "in", true, nil)
	if code := cmdssh.RunExec(context.Background(), rtExec, []string{"-t", "-o", "EscapeChar=none", "--sudo", "web", "--", "id"}); code != clikit.ExitOK {
		t.Fatalf("exec -t -o EscapeChar=none --sudo 失败: code=%d stderr=%q", code, errExec.String())
	}
	if esc, ok := stubExec.lastPrivReq.EscapeChar.Get(); !ok || !esc.IsDisabled() {
		t.Fatalf("exec -o EscapeChar=none 必须透传 EscapeChar: ok=%v esc=%v", ok, esc)
	}

	stubSSH := &p3SSHStub{}
	rtSSH, _, errSSH := newP3Runtime(stubSSH, "in", true, nil)
	if code := cmdssh.RunSSH(context.Background(), rtSSH, []string{"-e", "^a", "-t", "--sudo", "web", "id"}); code != clikit.ExitOK {
		t.Fatalf("ssh -e ^a -t --sudo 失败: code=%d stderr=%q", code, errSSH.String())
	}
	if esc, ok := stubSSH.lastPrivReq.EscapeChar.Get(); !ok || esc.String() != "^A" || !strings.Contains(stubSSH.lastPrivReq.EscapeHelpText, "^A.") {
		t.Fatalf("ssh -e ^a 提权命令必须透传 EscapeChar 与 EscapeHelpText: ok=%v esc=%v help=%q", ok, esc, stubSSH.lastPrivReq.EscapeHelpText)
	}

	assertPrivExecDefaultLocalizedEscapeHelp(t)
}

func assertPrivExecDefaultLocalizedEscapeHelp(t *testing.T) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	wantZhDefault := cat.For(domi18n.LocaleZh).T(i18n.KeyCLISSHEscapeHelp, i18n.BoundStr("esc", "~"))
	wantEnDefault := cat.For(domi18n.LocaleEn).T(i18n.KeyCLISSHEscapeHelp, i18n.BoundStr("esc", "~"))

	// 未显式传 -o EscapeChar 时，--lang zh -t --sudo 保持 EscapeChar=None 以允许策略继承，同时预渲染中文默认 `~` 帮助文本。
	stubZh := &p3SSHStub{}
	rtZh, _, errZh := newP3Runtime(stubZh, "in", true, nil)
	rtZh.Catalog = cat
	if code := cmdssh.RunExec(context.Background(), rtZh, []string{"--lang", "zh", "-t", "--sudo", "web", "--", "id"}); code != clikit.ExitOK {
		t.Fatalf("exec --lang zh -t --sudo 失败: code=%d stderr=%q", code, errZh.String())
	}
	if stubZh.lastPrivReq.EscapeChar.IsSome() {
		t.Fatalf("未传 -o EscapeChar 时应保持 EscapeChar=None 以继承策略，实际=%v", stubZh.lastPrivReq.EscapeChar)
	}
	if stubZh.lastPrivReq.EscapeHelpText != wantZhDefault || stubZh.lastPrivReq.EscapeHelpText == wantEnDefault {
		t.Fatalf("exec --lang zh -t --sudo 必须填充中文默认转义帮助: got=%q want=%q", stubZh.lastPrivReq.EscapeHelpText, wantZhDefault)
	}

	// 显式 -o EscapeChar=none 时不生成转义帮助文本。
	stubNone := &p3SSHStub{}
	rtNone, _, errNone := newP3Runtime(stubNone, "in", true, nil)
	rtNone.Catalog = cat
	if code := cmdssh.RunExec(context.Background(), rtNone, []string{"--lang", "zh", "-t", "-o", "EscapeChar=none", "--sudo", "web", "--", "id"}); code != clikit.ExitOK {
		t.Fatalf("exec --lang zh -t -o EscapeChar=none --sudo 失败: code=%d stderr=%q", code, errNone.String())
	}
	if stubNone.lastPrivReq.EscapeHelpText != "" {
		t.Fatalf("EscapeChar=none 时 EscapeHelpText 应为空，实际=%q", stubNone.lastPrivReq.EscapeHelpText)
	}

	// 显式 -o EscapeChar=^a 时透传 EscapeChar 与中文 `^A` 帮助文本。
	wantZhCtrlA := cat.For(domi18n.LocaleZh).T(i18n.KeyCLISSHEscapeHelp, i18n.BoundStr("esc", "^A"))
	stubCtrlA := &p3SSHStub{}
	rtCtrlA, _, errCtrlA := newP3Runtime(stubCtrlA, "in", true, nil)
	rtCtrlA.Catalog = cat
	if code := cmdssh.RunExec(context.Background(), rtCtrlA, []string{"--lang", "zh", "-t", "-o", "EscapeChar=^a", "--sudo", "web", "--", "id"}); code != clikit.ExitOK {
		t.Fatalf("exec --lang zh -t -o EscapeChar=^a --sudo 失败: code=%d stderr=%q", code, errCtrlA.String())
	}
	if esc, ok := stubCtrlA.lastPrivReq.EscapeChar.Get(); !ok || esc.String() != "^A" || stubCtrlA.lastPrivReq.EscapeHelpText != wantZhCtrlA {
		t.Fatalf("exec --lang zh -o EscapeChar=^a 失配: ok=%v esc=%v help=%q", ok, esc, stubCtrlA.lastPrivReq.EscapeHelpText)
	}
}
