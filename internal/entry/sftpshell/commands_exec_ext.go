package sftpshell

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const showCursorSeq = "\x1b[?25h"

// restoreCursorAfterExternalCmd 在外部命令返回后向真实 TTY 补发 \x1b[?25h，修复全屏子进程异常退出遗留隐藏光标，且不污染重定向 stdout。
func (s *Shell) restoreCursorAfterExternalCmd() {
	if !s.isInteractiveTTY() {
		return
	}
	if s.stdoutIsTTY && s.stdout != nil {
		_, _ = io.WriteString(s.stdout, showCursorSeq)
		return
	}
	if s.stderrIsTTY && s.stderr != nil {
		_, _ = io.WriteString(s.stderr, showCursorSeq)
	}
}

func (s *Shell) cmdLocalExec(ctx context.Context, args []string) error {
	rawCmd := ""
	if len(args) > 0 {
		rawCmd = strings.TrimSpace(strings.Join(args, " "))
	}
	if rawCmd == "" {
		return i18n.EF(ErrSyntax, i18n.KeySFTPLocalExecEmpty)
	}
	defer s.restoreCursorAfterExternalCmd()
	interactive := s.isInteractiveTTY()
	var stdin io.Reader
	if interactive {
		stdin = s.stdin
	}
	status, err := s.sess.RunLocalShellCommand(ctx, engine.InteractiveLocalShellCommandRequest{
		ExplicitCLI:     true,
		ScopedLocalOnly: s.scopedLocalOnly,
		Command:         rawCmd,
		WorkDir:         algebraic.Some(s.currentLocalDir()),
		Interactive:     interactive,
		NodeID:          s.sess.NodeID(),
		Stdin:           stdin,
		Stdout:          s.stdout,
		Stderr:          s.stderr,
	})
	if err != nil {
		return err
	}
	return sftpparse.CheckExitStatus(status, true)
}

func (s *Shell) cmdLocalShell(ctx context.Context, args []string) error {
	if len(args) > 0 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPNoArgsAllowed, i18n.Str("cmd", "lshell"))
	}
	if !s.isInteractiveTTY() {
		return i18n.EF(engine.ErrUnsupported, i18n.KeySFTPLocalShellRequiresTTY)
	}
	if s.scopedLocalOnly {
		return i18n.EF(engine.ErrUnsupported, i18n.KeySFTPLocalShellForbiddenScoped)
	}
	defer s.restoreCursorAfterExternalCmd()
	status, err := s.sess.RunInteractiveLocalShell(ctx, engine.InteractiveLocalShellRequest{
		ExplicitCLI:     true,
		ScopedLocalOnly: s.scopedLocalOnly,
		ShellOverride:   s.localShell,
		WorkDir:         algebraic.Some(s.currentLocalDir()),
		NodeID:          s.sess.NodeID(),
		Stdin:           s.stdin,
		Stdout:          s.stdout,
		Stderr:          s.stderr,
	})
	if err != nil {
		return err
	}
	return sftpparse.CheckExitStatus(status, true)
}

func (s *Shell) cmdRemoteShell(ctx context.Context, args []string) error {
	if len(args) > 0 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPNoArgsAllowed, i18n.Str("cmd", "shell"))
	}
	defer s.restoreCursorAfterExternalCmd()
	outcome, err := s.sess.OpenShell(ctx, engine.SFTPOpenShellRequest{
		Stdin:      s.stdin,
		Stdout:     s.stdout,
		Stderr:     s.stderr,
		RequestTTY: engine.RequestTTYAuto,
	})
	if err != nil {
		return err
	}
	return sftpparse.CheckRemoteOutcome(outcome)
}

func (s *Shell) cmdRemoteExec(ctx context.Context, args []string) error {
	rawCmd := ""
	if len(args) > 0 {
		rawCmd = strings.TrimSpace(strings.Join(args, " "))
	}
	if rawCmd == "" {
		return i18n.EF(ErrSyntax, i18n.KeySFTPRemoteExecEmpty)
	}
	defer s.restoreCursorAfterExternalCmd()
	req := engine.SFTPExecRequest{
		Command:    rawCmd,
		WorkDir:    algebraic.Some(s.currentRemoteDir()),
		Stdout:     s.stdout,
		Stderr:     s.stderr,
		RequestTTY: engine.RequestTTYNo,
	}
	if s.isInteractiveTTY() {
		req.RequestTTY = engine.RequestTTYYes
		req.Stdin = s.stdin
	}
	outcome, err := s.sess.Exec(ctx, req)
	if err != nil {
		return err
	}
	return sftpparse.CheckRemoteOutcome(outcome)
}
