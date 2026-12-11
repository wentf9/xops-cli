package sftpshell

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpglob"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpxfer"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (s *Shell) cmdCopyRemote(ctx context.Context, args []sftpparse.ParsedToken) error {
	rec, force, noClobber, preserve, positional, err := sftpparse.ParseOpFlags("cp", true, true, true, true, args, ErrSyntax)
	if err != nil {
		return err
	}
	if len(positional) < 2 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "cp [-r] [-f] [-n] [-p] <src-path|glob>... <dst-path>"))
	}
	eff, err := sftpparse.ResolveOpFlags("cp", s.opDefaults, true, rec, force, noClobber, preserve, false, ErrSyntax)
	if err != nil {
		return err
	}
	sources, dstPath, intoDir, multiItem, err := s.resolveRemoteMultiSrcDst(ctx, positional)
	if err != nil {
		return err
	}
	var batchState sftpxfer.OverwriteBatchState
	for _, src := range sources {
		if err := s.copyRemoteSingle(ctx, src.Path, dstPath, intoDir, eff, multiItem, &batchState); err != nil {
			return err
		}
	}
	return nil
}

func (s *Shell) resolveRemoteMultiSrcDst(ctx context.Context, positional []sftpparse.ParsedToken) ([]sftpglob.ResolvedRemoteArg, pathalg.RemotePath, bool, bool, error) {
	dstArg := positional[len(positional)-1].Literal()
	dstPath, err := sftpparse.ResolveRemotePath(s.currentRemoteDir(), dstArg, ErrSyntax)
	if err != nil {
		return nil, algebraic.Zero[pathalg.RemotePath](), false, false, err
	}
	sources, expandedGlob, err := s.expandRemoteSources(ctx, positional[:len(positional)-1])
	if err != nil {
		return nil, algebraic.Zero[pathalg.RemotePath](), false, false, err
	}
	dstIsDir, _ := s.remoteIsDir(ctx, dstPath)
	if len(sources) > 1 && !dstIsDir {
		return nil, algebraic.Zero[pathalg.RemotePath](), false, false, i18n.EF(ErrSyntax, i18n.KeySFTPMultiSourceDestNotDir, i18n.BoundStr("path", dstPath.String()))
	}
	intoDir := len(sources) > 1 || dstIsDir || sftpparse.IsDirInputHint(dstArg)
	return sources, dstPath, intoDir, len(sources) > 1 || expandedGlob, nil
}

func (s *Shell) copyRemoteSingle(
	ctx context.Context,
	src, dstPath pathalg.RemotePath,
	intoDir bool,
	eff sftpparse.EffectiveOpFlags,
	multiItem bool,
	batchState *sftpxfer.OverwriteBatchState,
) error {
	target, err := sftpparse.ResolveRemoteTargetIntoDir(dstPath, src, intoDir, ErrSyntax)
	if err != nil {
		return err
	}
	isDir := false
	if st, sErr := s.sess.Stat(ctx, src, false); sErr == nil && st.IsDir() {
		isDir = true
	}
	if eff.Recursive || isDir {
		return s.execCopyRemoteTree(ctx, src, target, eff, multiItem, batchState)
	}
	return s.execCopyRemoteFile(ctx, src, target, eff, multiItem, batchState)
}

func (s *Shell) execCopyRemoteTree(
	ctx context.Context,
	src, target pathalg.RemotePath,
	eff sftpparse.EffectiveOpFlags,
	multiItem bool,
	batchState *sftpxfer.OverwriteBatchState,
) error {
	ovPol, effNoClobber, ovPrompt := sftpxfer.ResolveTransferOverwriteOptions(eff, true, multiItem, s.confirmEnv(), batchState)
	res, err := s.sess.CopyTree(ctx, engine.SFTPCopyTreeRequest{
		SrcPath: src, DstPath: target, NoClobber: effNoClobber,
		OverwritePolicy: ovPol, OverwritePrompt: ovPrompt,
		PreserveMode: eff.Preserve, PreserveTimes: eff.Preserve,
		SymlinkPolicy: pathalg.SymlinkReject, ChunkSize: s.opDefaults.ChunkSize,
	})
	if err != nil {
		return err
	}
	if res.FilesCopied == 0 && res.DirsCreated == 0 && res.FilesSkipped > 0 {
		if eff.NoClobber {
			s.writeSkipped(res.DstPath.String(), true)
		}
		return nil
	}
	sftpxfer.WriteCopiedTreeSummary(s.stdout, s.loc, s.stdoutStyle, src.String(), res)
	return nil
}

func (s *Shell) execCopyRemoteFile(
	ctx context.Context,
	src, target pathalg.RemotePath,
	eff sftpparse.EffectiveOpFlags,
	multiItem bool,
	batchState *sftpxfer.OverwriteBatchState,
) error {
	ovPol, effNoClobber, ovPrompt := sftpxfer.ResolveTransferOverwriteOptions(eff, false, multiItem, s.confirmEnv(), batchState)
	res, err := s.sess.CopyFile(ctx, engine.SFTPCopyFileRequest{
		SrcPath: src, DstPath: target, NoClobber: effNoClobber,
		OverwritePolicy: ovPol, OverwritePrompt: ovPrompt,
		PreserveMode: eff.Preserve, PreserveTimes: eff.Preserve, ChunkSize: s.opDefaults.ChunkSize,
	})
	if err != nil {
		if multiItem && eff.NoClobber && errors.Is(err, engine.ErrAlreadyExists) {
			s.writeSkipped(target.String(), true)
			return nil
		}
		return err
	}
	if res.Skipped {
		return nil
	}
	sftpxfer.WriteCopiedFileSummary(s.stdout, s.loc, s.stdoutStyle, src.String(), res)
	return nil
}

func (s *Shell) remoteIsDir(ctx context.Context, p pathalg.RemotePath) (bool, error) {
	st, err := s.sess.Stat(ctx, p, true)
	if err != nil {
		return false, err
	}
	return st.IsDir(), nil
}
