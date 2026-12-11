package sftpshell

import (
	"context"
	"errors"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpxfer"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (s *Shell) cmdCat(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "cat <remote-path>"))
	}
	target, err := sftpparse.ResolveRemotePath(s.currentRemoteDir(), args[0], ErrSyntax)
	if err != nil {
		return err
	}
	res, err := s.sess.ReadFile(ctx, target, defaultMaxReadBytes)
	if err != nil {
		return sftpparse.WrapRemotePathErr(args[0], err)
	}
	_, _ = s.stdout.Write(res.Content)
	if len(res.Content) > 0 && res.Content[len(res.Content)-1] != '\n' {
		_, _ = s.stdout.Write([]byte("\n"))
	}
	return nil
}

func (s *Shell) cmdWrite(ctx context.Context, args []string) error {
	force, noClobber, createParents, positional, err := sftpparse.ParseWriteArgs(args, ErrSyntax)
	if err != nil {
		return err
	}
	if len(positional) < 2 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "write [-f] [-n] [-p] [--] <remote-path> <content>"))
	}
	eff, err := sftpparse.ResolveOpFlags("write", s.opDefaults, false, false, force, noClobber, false, false, ErrSyntax)
	if err != nil {
		return err
	}
	target, err := sftpparse.ResolveRemotePath(s.currentRemoteDir(), positional[0], ErrSyntax)
	if err != nil {
		return err
	}
	ovPol, effNoClobber, ovPrompt := sftpxfer.ResolveTransferOverwriteOptions(eff, false, false, s.confirmEnv(), nil)
	content := strings.Join(positional[1:], " ")
	res, err := s.sess.WriteFile(ctx, engine.SFTPWriteFileRequest{
		Path:            target,
		Content:         []byte(content),
		NoClobber:       effNoClobber,
		OverwritePolicy: ovPol,
		OverwritePrompt: ovPrompt,
		CreateParents:   createParents,
	})
	if err != nil {
		return err
	}
	if res.Skipped {
		return nil
	}
	sftpxfer.WriteWroteSummary(s.stdout, s.loc, s.stdoutStyle, target.String(), res.BytesWritten)
	return nil
}

func (s *Shell) cmdRename(ctx context.Context, args []sftpparse.ParsedToken) error {
	_, force, noClobber, _, positional, err := sftpparse.ParseOpFlags("mv/rename", false, true, true, false, args, ErrSyntax)
	if err != nil {
		return err
	}
	if len(positional) < 2 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "mv [-f] [-n] <old-path|glob>... <new-path>"))
	}
	eff, err := sftpparse.ResolveOpFlags("mv", s.opDefaults, false, false, force, noClobber, false, false, ErrSyntax)
	if err != nil {
		return err
	}
	sources, dstPath, intoDir, multiItem, err := s.resolveRemoteMultiSrcDst(ctx, positional)
	if err != nil {
		return err
	}
	var batchState sftpxfer.OverwriteBatchState
	for _, src := range sources {
		if err := s.renameSingle(ctx, src.Path, dstPath, intoDir, eff, multiItem, &batchState); err != nil {
			return err
		}
	}
	return nil
}

func (s *Shell) renameSingle(
	ctx context.Context,
	oldPath, dstPath pathalg.RemotePath,
	intoDir bool,
	eff sftpparse.EffectiveOpFlags,
	multiItem bool,
	batchState *sftpxfer.OverwriteBatchState,
) error {
	newPath, err := sftpparse.ResolveRemoteTargetIntoDir(dstPath, oldPath, intoDir, ErrSyntax)
	if err != nil {
		return err
	}
	ovPol, effNoClobber, ovPrompt := sftpxfer.ResolveTransferOverwriteOptions(eff, false, multiItem, s.confirmEnv(), batchState)
	if _, err := s.sess.RenameWithOptions(ctx, oldPath, newPath, effNoClobber, ovPol, ovPrompt); err != nil {
		if multiItem && eff.NoClobber && errors.Is(err, engine.ErrAlreadyExists) {
			s.writeSkipped(newPath.String(), true)
			return nil
		}
		return err
	}
	return nil
}

func (s *Shell) cmdMkdir(ctx context.Context, args []string) error {
	perm, positional, err := sftpparse.ParseMkdirFlags("mkdir", args, ErrSyntax)
	if err != nil {
		return err
	}
	if len(positional) != 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "mkdir [-m <octal>] <remote-path>"))
	}
	target, err := sftpparse.ResolveRemotePath(s.currentRemoteDir(), positional[0], ErrSyntax)
	if err != nil {
		return err
	}
	return s.sess.MkdirAll(ctx, target, perm)
}

func (s *Shell) cmdRemove(ctx context.Context, args []sftpparse.ParsedToken) error {
	rec, force, _, _, positional, err := sftpparse.ParseOpFlags("rm", true, true, false, false, args, ErrSyntax)
	if err != nil {
		return err
	}
	if len(positional) < 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "rm [-r] [-f] <remote-path|glob>..."))
	}
	effForce := force || s.opDefaults.Force
	targets, _, err := s.expandRemoteSources(ctx, positional)
	if err != nil {
		return err
	}
	for _, item := range targets {
		if err := s.removeRemoteSingle(ctx, item.Path, rec, effForce); err != nil {
			return err
		}
	}
	return nil
}

func (s *Shell) removeRemoteSingle(ctx context.Context, target pathalg.RemotePath, rec, force bool) error {
	st, err := s.sess.Stat(ctx, target, false)
	if err != nil {
		return err
	}
	if st.IsDir() && !rec {
		return i18n.EF(engine.ErrRemoteIsDir, i18n.KeySFTPRemoveDirRequiresR, i18n.BoundStr("path", target.String()))
	}
	act, err := s.confirmDeleteAction(ctx, target.String(), false, force)
	if err != nil {
		return err
	}
	switch act {
	case sftpxfer.ConfirmProceed:
	case sftpxfer.ConfirmSkip:
		return nil
	case sftpxfer.ConfirmAbort, sftpxfer.ConfirmActionInvalid:
		return ErrCommandCanceled
	default:
		return ErrCommandCanceled
	}
	if st.IsDir() {
		res, rErr := s.sess.RemoveTree(ctx, engine.SFTPRemoveTreeRequest{Path: target})
		if rErr != nil {
			return rErr
		}
		sftpxfer.WriteRemovedTreeSummary(s.stdout, s.loc, s.stdoutStyle, target.String(), res.TotalRemoved)
		return nil
	}
	return s.sess.Remove(ctx, target)
}

func (s *Shell) cmdRemoveDir(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "rmdir <remote-path>"))
	}
	target, err := sftpparse.ResolveRemotePath(s.currentRemoteDir(), args[0], ErrSyntax)
	if err != nil {
		return err
	}
	return s.sess.RemoveDir(ctx, target)
}

func (s *Shell) cmdChmod(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "chmod <octal-mode> <remote-path>"))
	}
	perm, err := sftpparse.ParseOctalPerm(args[0], ErrSyntax)
	if err != nil {
		return err
	}
	target, err := sftpparse.ResolveRemotePath(s.currentRemoteDir(), args[1], ErrSyntax)
	if err != nil {
		return err
	}
	return s.sess.Chmod(ctx, target, perm)
}

func (s *Shell) cmdChtimes(ctx context.Context, args []string) error {
	atime, mtime, pathRaw, err := sftpparse.ParseChtimesArgs(args, ErrSyntax)
	if err != nil {
		return err
	}
	target, err := sftpparse.ResolveRemotePath(s.currentRemoteDir(), pathRaw, ErrSyntax)
	if err != nil {
		return err
	}
	return s.sess.Chtimes(ctx, target, atime, mtime)
}
