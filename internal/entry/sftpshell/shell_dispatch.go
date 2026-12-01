package sftpshell

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// handleInputLine 解析并执行单行交互命令，区分正常退出、可恢复命令错误与致命/批处理中止错误。
func (s *Shell) handleInputLine(ctx context.Context, line string) (quit bool, fatalErr error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return false, nil
	}
	// 处理 ! <cmd> 快捷本机命令（保留原始引号与参数供 ExecLocalCommandInShell 词法防注入校验）。
	if strings.HasPrefix(trimmed, "!") {
		return s.runSupervisedAndReport(ctx, "!", []string{strings.TrimSpace(trimmed[1:])})
	}
	if cmd, tail, ok := sftpparse.ExtractRawShellTail(trimmed); ok {
		return s.runSupervisedAndReport(ctx, cmd, []string{tail})
	}
	tokens, err := ParseLine(line)
	if err != nil {
		s.writeCommandErr(err)
		if s.stopOnError {
			return true, err
		}
		return false, nil
	}
	if len(tokens) == 0 {
		return false, nil
	}
	cmd := strings.ToLower(tokens[0])
	if cmd == "exit" || cmd == "quit" || cmd == "bye" {
		return true, nil
	}
	return s.runSupervisedAndReport(ctx, cmd, tokens[1:])
}

func (s *Shell) runSupervisedAndReport(ctx context.Context, cmd string, args []string) (quit bool, fatalErr error) {
	cmdErr := s.executeCommandSupervised(ctx, cmd, args)
	if cmdErr == nil {
		if isRemoteMutatingCmd(cmd) {
			s.completer.InvalidateCache()
		}
		return false, nil
	}
	return false, s.handleCommandError(ctx, cmdErr)
}

func isRemoteMutatingCmd(cmd string) bool {
	switch cmd {
	case "cd", "put", "write", "mv", "rename", "cp", "mkdir", "rm", "rmdir":
		return true
	default:
		return false
	}
}

// executeCommandSupervised 为单条交互命令建立独立可取消子上下文并经 core/conc.RunScoped 监督中断监听：
//   - 执行前先非阻塞排空空闲期残留的缓冲中断信号，防止误杀下一条命令；
//   - 并发中断绝不掩盖已成功结果（err==nil）或致命/不可重试错误（ErrEngineHalted/ErrEngineClosed/ErrOutcomeUnknown）。
func (s *Shell) executeCommandSupervised(sessionCtx context.Context, cmd string, args []string) error {
	s.drainPendingInterrupts()
	cmdCtx, cancelCause := context.WithCancelCause(sessionCtx)
	defer cancelCause(nil)

	if timeout, ok := s.commandTimeout.Get(); ok {
		var cancelTimeout context.CancelFunc
		cmdCtx, cancelTimeout = context.WithTimeout(cmdCtx, timeout.Std())
		defer cancelTimeout()
	}

	err := conc.RunScoped(cmdCtx, func(runCtx context.Context, nursery *conc.Nursery) error {
		if gErr := s.startInterruptWatcher(nursery, cancelCause); gErr != nil {
			return gErr
		}
		return s.dispatchCommand(runCtx, cmd, args)
	})
	return classifyCommandError(sessionCtx, cmdCtx, err)
}

func (s *Shell) startInterruptWatcher(nursery *conc.Nursery, cancelCause context.CancelCauseFunc) error {
	if s.interruptCh == nil {
		return nil
	}
	return nursery.Go(func(wCtx context.Context) error {
		select {
		case _, ok := <-s.interruptCh:
			if ok {
				cancelCause(ErrCommandCanceled)
			}
		case <-wCtx.Done():
		}
		return nil
	})
}

func classifyCommandError(sessionCtx, cmdCtx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, engine.ErrEngineHalted) || errors.Is(err, engine.ErrEngineClosed) || errors.Is(err, engine.ErrOutcomeUnknown) {
		return err
	}
	if errors.Is(err, context.Canceled) && errors.Is(context.Cause(cmdCtx), ErrCommandCanceled) && sessionCtx.Err() == nil {
		return ErrCommandCanceled
	}
	return err
}

func (s *Shell) drainPendingInterrupts() {
	if s.interruptCh == nil {
		return
	}
	for {
		select {
		case _, ok := <-s.interruptCh:
			if !ok {
				return
			}
		default:
			return
		}
	}
}

// dispatchCommand 将标准化命令名路由至对应的 SFTP 导航、查询、传输、修改与受门控扩展处理器。
func (s *Shell) dispatchCommand(ctx context.Context, cmd string, args []string) error {
	switch cmd {
	case "pwd", "cd", "ls", "ll", "lpwd", "lcd", "lls", "glob":
		return s.dispatchNavCommand(ctx, cmd, args)
	case "put", "get", "cp", "cat", "write", "mv", "rename", "mkdir", "rm", "rmdir", "chmod", "chtimes":
		return s.dispatchTransferOrMutateCommand(ctx, cmd, args)
	case "stat", "lstat", "realpath", "readlink", "help", "?":
		return s.dispatchInspectCommand(ctx, cmd, args)
	case "lmkdir", "lrm", "lcp", "lmv", "!", "lexec", "shell", "exec":
		return s.dispatchExtendedCommand(ctx, cmd, args)
	default:
		return i18n.EF(ErrSyntax, i18n.KeySFTPUnknownCommand, i18n.BoundStr("cmd", cmd))
	}
}

func (s *Shell) dispatchNavCommand(ctx context.Context, cmd string, args []string) error {
	switch cmd {
	case "pwd":
		return s.cmdPWD(args)
	case "cd":
		return s.cmdCD(ctx, args)
	case "ls":
		return s.cmdLS(ctx, args)
	case "ll":
		return s.cmdLL(ctx, args)
	case "lpwd":
		return s.cmdLPWD(args)
	case "lcd":
		return s.cmdLCD(ctx, args)
	case "lls":
		return s.cmdLLS(ctx, args)
	default:
		return s.cmdGlob(ctx, args)
	}
}

func (s *Shell) dispatchTransferOrMutateCommand(ctx context.Context, cmd string, args []string) error {
	switch cmd {
	case "put":
		return s.cmdPut(ctx, args)
	case "get":
		return s.cmdGet(ctx, args)
	case "cp":
		return s.cmdCopyRemote(ctx, args)
	case "cat":
		return s.cmdCat(ctx, args)
	case "write":
		return s.cmdWrite(ctx, args)
	case "mv", "rename":
		return s.cmdRename(ctx, args)
	case "mkdir":
		return s.cmdMkdir(ctx, args)
	case "rm":
		return s.cmdRemove(ctx, args)
	case "rmdir":
		return s.cmdRemoveDir(ctx, args)
	case "chmod":
		return s.cmdChmod(ctx, args)
	default:
		return s.cmdChtimes(ctx, args)
	}
}

func (s *Shell) dispatchInspectCommand(ctx context.Context, cmd string, args []string) error {
	switch cmd {
	case "stat":
		return s.cmdStat(ctx, args, true)
	case "lstat":
		return s.cmdStat(ctx, args, false)
	case "realpath":
		return s.cmdRealPath(ctx, args)
	case "readlink":
		return s.cmdReadLink(ctx, args)
	default:
		return s.cmdHelp(args)
	}
}

func (s *Shell) dispatchExtendedCommand(ctx context.Context, cmd string, args []string) error {
	switch cmd {
	case "lmkdir":
		return s.cmdLocalMkdir(ctx, args)
	case "lrm":
		return s.cmdLocalRemove(ctx, args)
	case "lcp":
		return s.cmdLocalCopy(ctx, args)
	case "lmv":
		return s.cmdLocalMove(ctx, args)
	case "!", "lexec":
		return s.cmdLocalExec(ctx, args)
	case "shell":
		return s.cmdRemoteShell(ctx, args)
	default:
		return s.cmdRemoteExec(ctx, args)
	}
}

func (s *Shell) handleCommandError(sessionCtx context.Context, err error) error {
	if sessionCtx.Err() != nil {
		return sessionCtx.Err()
	}
	if errors.Is(err, engine.ErrEngineHalted) || errors.Is(err, engine.ErrEngineClosed) {
		s.writeCommandErr(err)
		return err
	}
	s.writeCommandErr(err)
	if s.stopOnError {
		return err
	}
	return nil
}

func (s *Shell) writeCommandErr(err error) {
	_, _ = fmt.Fprintf(s.stderr, "sftp: %s\n", s.formatCommandError(err))
}

func (s *Shell) formatCommandError(err error) string {
	switch {
	case errors.Is(err, ErrCommandCanceled):
		return s.loc.T(i18n.KeySFTPMsgCanceled)
	case errors.Is(err, context.DeadlineExceeded):
		return s.loc.T(i18n.KeySFTPMsgTimeout)
	case errors.Is(err, engine.ErrRemoteIsDir):
		return s.loc.T(i18n.KeySFTPMsgRemoteIsDirHint, i18n.BoundStr("err", s.loc.RenderError(err)))
	case errors.Is(err, engine.ErrOutcomeUnknown):
		return s.loc.T(i18n.KeySFTPMsgOutcomeUnknown, i18n.BoundStr("err", s.loc.RenderError(err)))
	case errors.Is(err, engine.ErrApprovalRequired):
		if ch, ok := engine.ExtractApprovalChallenge(err); ok && ch.IsValid() {
			return s.formatApprovalRequired(ch.ReasonParam("reason"), ch.EnvelopeDigest().String())
		}
		return s.loc.RenderError(err)
	default:
		return s.loc.RenderError(err)
	}
}

func (s *Shell) formatApprovalRequired(reasonParam domi18n.Param, digest string) string {
	return s.loc.T(i18n.KeySFTPMsgApprovalRequired,
		reasonParam,
		i18n.BoundStr("digest", digest),
	)
}
