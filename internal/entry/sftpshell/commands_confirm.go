package sftpshell

import (
	"context"

	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpxfer"
)

func (s *Shell) confirmEnv() sftpxfer.ConfirmEnv {
	return sftpxfer.ConfirmEnv{
		IsInteractive:    s.isInteractiveTTY(),
		CustomOverwrite:  s.confirmOverwrite,
		ReadConfirm:      s.readConfirmInteractive,
		ReadConfirmMulti: s.readConfirmMultiInteractive,
		Stdout:           s.stdout,
		StdoutStyle:      s.stdoutStyle,
		Loc:              s.loc,
		ErrCanceled:      ErrCommandCanceled,
	}
}

func (s *Shell) confirmDeleteAction(ctx context.Context, target string, isLocal, force bool) (sftpxfer.ConfirmAction, error) {
	return sftpxfer.PromptDelete(ctx, s.confirmEnv(), target, isLocal, force)
}

func (s *Shell) readConfirmInteractive(ctx context.Context, prompt string) (lineedit.ConfirmResult, error) {
	return s.readConfirmInteractiveWithMulti(ctx, prompt, false)
}

func (s *Shell) readConfirmMultiInteractive(ctx context.Context, prompt string) (lineedit.ConfirmResult, error) {
	return s.readConfirmInteractiveWithMulti(ctx, prompt, true)
}

func (s *Shell) readConfirmInteractiveWithMulti(ctx context.Context, prompt string, multi bool) (lineedit.ConfirmResult, error) {
	mode := lineedit.ConfirmModeBinary
	if multi {
		mode = lineedit.ConfirmModeMulti
	}
	var res lineedit.ConfirmResult
	err := s.rawTerm.WithRaw(ctx, func(term RawTermHandle) error {
		var rErr error
		res, rErr = lineedit.ReadConfirm(ctx, lineedit.ConfirmConfig{
			Prompt:         prompt,
			DisconnectCh:   s.activeDisconnectCh(),
			Session:        s.editSession,
			Mode:           mode,
			Style:          s.editStyle(),
			SuppressOutput: s.suppressEditOut,
		}, term)
		return rErr
	})
	return res, err
}

func (s *Shell) writeSkipped(target string, alreadyExists bool) {
	sftpxfer.WriteSkipped(s.stdout, s.loc, s.stdoutStyle, target, alreadyExists)
}
