package cmdssh_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh"
)

type p3SSHStub struct {
	m2SSHStub
	lastInteractiveReq engine.InteractiveSSHRequest
	lastExplicitReq    engine.ExplicitSSHSessionRequest
	interactiveCalls   int
}

var _ clikit.InteractiveSSHClient = (*p3SSHStub)(nil)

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

	// 2) 批量 --sudo --prompt-password --concurrency 4 须透传 PromptPrivilegePassword 并在 stderr 提示顺序执行
	stubPrompt := &p3SSHStub{}
	rtPrompt, _, errPrompt := newP3Runtime(stubPrompt, "", true, nil)
	_ = cmdssh.RunExec(context.Background(), rtPrompt, []string{
		"--nodes", "web-1,web-2", "--sudo", "--prompt-password", "--concurrency", "4", "--", "whoami",
	})
	if !stubPrompt.lastBatchReq.PromptPrivilegePassword {
		t.Fatal("PromptPrivilegePassword 必须为 true")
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
