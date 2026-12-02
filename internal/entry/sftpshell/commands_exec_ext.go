package sftpshell

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// cmdLocalExec 经受门控 ExtendedShellClient.ExecLocalCommandInShell（ExplicitCLI: true + lpwd WorkDir）执行本机零 Shell 命令。
func (s *Shell) cmdLocalExec(ctx context.Context, args []string) error {
	ext, err := s.requireExtended("lexec")
	if err != nil {
		return err
	}
	rawCmd := ""
	if len(args) > 0 {
		rawCmd = strings.TrimSpace(strings.Join(args, " "))
	}
	if rawCmd == "" {
		return i18n.EF(ErrSyntax, i18n.KeySFTPLocalExecEmpty)
	}
	res, err := ext.ExecLocalCommandInShell(ctx, engine.LocalShellCommandRequest{
		ExplicitCLI: true,
		Command:     rawCmd,
		WorkDir:     algebraic.Some(s.localDir),
		NodeID:      s.resolvedTarget.NodeID(),
	})
	if err != nil {
		return err
	}
	if out := res.Stdout(); len(out) > 0 {
		_, _ = s.stdout.Write(out)
	}
	if errOut := res.Stderr(); len(errOut) > 0 {
		_, _ = s.stderr.Write(errOut)
	}
	return sftpparse.CheckExitStatus(res.ExitStatus(), true)
}

// cmdRemoteShell 在已退出单行 WithRaw 的安全 cooked 终端状态下，经 ExtendedShellClient.InteractiveSSH 进入远端交互 Shell。
func (s *Shell) cmdRemoteShell(ctx context.Context, args []string) error {
	if len(args) > 0 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPNoArgsAllowed, i18n.Str("cmd", "shell"))
	}
	ext, err := s.requireExtended("shell")
	if err != nil {
		return err
	}
	req := engine.InteractiveSSHRequest{
		Stdin:      s.stdin,
		Stdout:     s.stdout,
		Stderr:     s.stderr,
		RequestTTY: engine.RequestTTYAuto,
	}
	if s.resolvedTarget.IsValid() {
		req.Target = s.resolvedTarget
	} else {
		req.TargetSpec = s.targetSpec
		req.CLIOptions = s.cliOptions
		req.AllowDNSResolve = true
		req.AllowFullAdHocTier4 = true
	}
	if s.privilege.IsActive() {
		req.PrivilegePolicy = s.privilege.Policy
		req.PrivilegeTargetUser = s.privilege.TargetUser
		req.PasswordRef = s.privilege.PasswordRef
		req.PromptPassword = s.privilege.PromptPassword
		req.PrivilegeTimeout = s.privilege.Timeout
	}
	outcome, err := ext.InteractiveSSH(ctx, req)
	if err != nil {
		return err
	}
	return sftpparse.CheckRemoteOutcome(outcome)
}

// cmdRemoteExec 经 ExtendedShellClient.Exec / ExecPrivileged 在远端执行一次性命令并透传会话提权策略。
func (s *Shell) cmdRemoteExec(ctx context.Context, args []string) error {
	ext, err := s.requireExtended("exec")
	if err != nil {
		return err
	}
	rawCmd := ""
	if len(args) > 0 {
		rawCmd = strings.TrimSpace(strings.Join(args, " "))
	}
	if rawCmd == "" {
		return i18n.EF(ErrSyntax, i18n.KeySFTPRemoteExecEmpty)
	}
	// 非交互一次性远程 exec（RequestTTYNo）严禁借出 SFTP Shell 自身的命令输入流 s.stdin：
	// 否则底层 SSH 会话的 stdin 拷贝协程在命令结束后仍滞留于 os.Stdin，窃取后续交互按键或批处理命令。
	if s.privilege.IsActive() {
		cp, cErr := execution.NewCommandPlan(execution.CommandPlanSpec{
			Kind:    execution.PlanKindCommand,
			Profile: execution.DefaultServerLaunchProfile(),
			Command: rawCmd,
		})
		if cErr != nil {
			return cErr
		}
		outcome, eErr := ext.ExecPrivileged(ctx, engine.PrivilegeExecRequest{
			RemoteCall:     s.remoteCall(nil),
			Policy:         s.privilege.Policy,
			Command:        algebraic.Some(cp),
			TargetUser:     s.privilege.TargetUser,
			Timeout:        s.privilege.Timeout,
			PasswordRef:    s.privilege.PasswordRef,
			PromptPassword: s.privilege.PromptPassword,
			Stdin:          nil,
			Stdout:         s.stdout,
			Stderr:         s.stderr,
			RequestTTY:     engine.RequestTTYNo,
		})
		if eErr != nil {
			return eErr
		}
		return sftpparse.CheckRemoteOutcome(outcome)
	}
	req := engine.ExecRequest{
		Command:    rawCmd,
		Stdin:      nil,
		Stdout:     s.stdout,
		Stderr:     s.stderr,
		RequestTTY: engine.RequestTTYNo,
	}
	if s.resolvedTarget.IsValid() {
		req.Target = s.resolvedTarget
	} else {
		req.TargetSpec = s.targetSpec
		req.CLIOptions = s.cliOptions
		req.AllowDNSResolve = true
		req.AllowFullAdHocTier4 = true
	}
	outcome, err := ext.Exec(ctx, req)
	if err != nil {
		return err
	}
	return sftpparse.CheckRemoteOutcome(outcome)
}
