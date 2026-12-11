package sftpshell

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpxfer"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (s *Shell) handleInputLine(ctx context.Context, line string) (quit bool, fatalErr error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return false, nil
	}
	if strings.HasPrefix(trimmed, "!") {
		return s.runSupervisedAndReport(ctx, "!", []sftpparse.ParsedToken{sftpparse.NewLiteralToken(strings.TrimSpace(trimmed[1:]))})
	}
	if cmd, tail, ok := sftpparse.ExtractRawShellTail(trimmed); ok {
		return s.runSupervisedAndReport(ctx, cmd, []sftpparse.ParsedToken{sftpparse.NewLiteralToken(tail)})
	}
	tokens, err := sftpparse.ParseLineTokens(line, ErrSyntax)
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
	cmd := strings.ToLower(tokens[0].Literal())
	if cmd == "exit" || cmd == "quit" || cmd == "bye" {
		return true, nil
	}
	return s.runSupervisedAndReport(ctx, cmd, tokens[1:])
}

func (s *Shell) runSupervisedAndReport(ctx context.Context, cmd string, args []sftpparse.ParsedToken) (quit bool, fatalErr error) {
	cmdErr := s.executeCommandSupervised(ctx, cmd, args)
	if cmdErr == nil {
		if sftpparse.IsRemoteMutatingCmd(cmd) {
			s.completer.InvalidateCache()
		}
		return false, nil
	}
	return s.handleCommandError(ctx, cmdErr)
}

func (s *Shell) runCancelableByInterrupt(sessionCtx context.Context, fn func(context.Context) error) error {
	return sftpxfer.RunCancelableByInterrupt(sessionCtx, s.interruptCh, ErrCommandCanceled, fn)
}

func (s *Shell) executeCommandSupervised(sessionCtx context.Context, cmd string, args []sftpparse.ParsedToken) error {
	handoff := sftpxfer.IsInteractiveHandoffCmd(s.isInteractiveTTY(), cmd)
	return sftpxfer.RunCommandSupervised(sessionCtx, s.interruptCh, s.commandTimeout, handoff, ErrCommandCanceled, func(runCtx context.Context) error {
		return s.dispatchCommand(runCtx, cmd, args)
	})
}

func (s *Shell) dispatchCommand(ctx context.Context, cmd string, args []sftpparse.ParsedToken) error {
	switch cmd {
	case "pwd", "cd", "ls", "ll", "lpwd", "lcd", "lls", "lll", "glob":
		return s.dispatchNavCommand(ctx, cmd, args)
	case "put", "get", "cp", "cat", "write", "mv", "rename", "mkdir", "rm", "rmdir", "chmod", "chtimes":
		return s.dispatchTransferOrMutateCommand(ctx, cmd, args)
	case "stat", "lstat", "realpath", "readlink", "set", "help", "?":
		return s.dispatchInspectCommand(ctx, cmd, sftpparse.TokenLiterals(args))
	case "lmkdir", "lrm", "lcp", "lmv", "lshell", "!", "lexec", "shell", "exec":
		return s.dispatchExtendedCommand(ctx, cmd, args)
	default:
		return i18n.EF(ErrSyntax, i18n.KeySFTPUnknownCommand, i18n.BoundStr("cmd", cmd))
	}
}

func (s *Shell) dispatchNavCommand(ctx context.Context, cmd string, args []sftpparse.ParsedToken) error {
	switch cmd {
	case "pwd":
		return s.cmdPWD(sftpparse.TokenLiterals(args))
	case "cd":
		return s.cmdCD(ctx, args)
	case "ls":
		return s.cmdLS(ctx, args)
	case "ll":
		return s.cmdLL(ctx, args)
	case "lpwd":
		return s.cmdLPWD(sftpparse.TokenLiterals(args))
	case "lcd":
		return s.cmdLCD(ctx, args)
	case "lls":
		return s.cmdLLS(ctx, args)
	case "lll":
		return s.cmdLLL(ctx, args)
	default:
		return s.cmdGlob(ctx, args)
	}
}

func (s *Shell) dispatchTransferOrMutateCommand(ctx context.Context, cmd string, args []sftpparse.ParsedToken) error {
	switch cmd {
	case "put":
		return s.cmdPut(ctx, args)
	case "get":
		return s.cmdGet(ctx, args)
	case "cp":
		return s.cmdCopyRemote(ctx, args)
	case "cat":
		return s.cmdCat(ctx, sftpparse.TokenLiterals(args))
	case "write":
		return s.cmdWrite(ctx, sftpparse.TokenLiterals(args))
	case "mv", "rename":
		return s.cmdRename(ctx, args)
	case "mkdir":
		return s.cmdMkdir(ctx, sftpparse.TokenLiterals(args))
	case "rm":
		return s.cmdRemove(ctx, args)
	case "rmdir":
		return s.cmdRemoveDir(ctx, sftpparse.TokenLiterals(args))
	case "chmod":
		return s.cmdChmod(ctx, sftpparse.TokenLiterals(args))
	default:
		return s.cmdChtimes(ctx, sftpparse.TokenLiterals(args))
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
	case "set":
		return s.cmdSet(args)
	default:
		return s.cmdHelp(args)
	}
}

func (s *Shell) dispatchExtendedCommand(ctx context.Context, cmd string, args []sftpparse.ParsedToken) error {
	switch cmd {
	case "lmkdir":
		return s.cmdLocalMkdir(ctx, sftpparse.TokenLiterals(args))
	case "lrm":
		return s.cmdLocalRemove(ctx, args)
	case "lcp":
		return s.cmdLocalCopy(ctx, args)
	case "lmv":
		return s.cmdLocalMove(ctx, args)
	case "lshell":
		return s.cmdLocalShell(ctx, sftpparse.TokenLiterals(args))
	case "!", "lexec":
		return s.cmdLocalExec(ctx, sftpparse.TokenLiterals(args))
	case "shell":
		return s.cmdRemoteShell(ctx, sftpparse.TokenLiterals(args))
	default:
		return s.cmdRemoteExec(ctx, sftpparse.TokenLiterals(args))
	}
}

func (s *Shell) handleCommandError(sessionCtx context.Context, err error) (bool, error) {
	if sessionCtx.Err() != nil {
		return true, sessionCtx.Err()
	}
	if errors.Is(err, engine.ErrEngineHalted) || errors.Is(err, engine.ErrEngineClosed) {
		s.writeCommandErr(err)
		return true, err
	}
	if s.isDisconnected() {
		return true, s.disconnectError(err)
	}
	s.writeCommandErr(err)
	if s.stopOnError {
		return true, err
	}
	return false, nil
}

func (s *Shell) writeCommandErr(err error) {
	msg := sftpparse.FormatCommandError(s.loc, err, ErrCommandCanceled)
	clean := security.StripTerminalEscapes(msg, security.TerminalStripOptions{PreserveNewlines: true})
	_, _ = fmt.Fprintf(s.stderr, "%s %s\n", s.stderrStyle.ErrorStrong("sftp:"), s.stderrStyle.Error(clean))
}
