package sftpshell

import (
	"context"
	"errors"
	"io/fs"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpxfer"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (s *Shell) cmdPut(ctx context.Context, args []sftpparse.ParsedToken) error {
	f, err := sftpparse.ParseTransferFlags("put", args, s.opDefaults.Recursive, s.scopedLocalOnly, ErrSyntax)
	if err != nil {
		return err
	}
	if len(f.Args) < 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "put [-r] [-f] [-n] [--resume] [-p] [-L|--symlink-policy <mode>] <local-path|glob>... [remote-path]"))
	}
	eff, err := sftpparse.ResolveOpFlags("put", s.opDefaults, true, f.Recursive, f.Force, f.NoClobber, f.Preserve, f.Resume, ErrSyntax)
	if err != nil {
		return err
	}
	srcArgs, remoteArg := sftpxfer.SplitTransferArgs(f.Args)
	sources, expandedGlob, err := s.expandLocalSources(ctx, srcArgs)
	if err != nil {
		return err
	}
	multiSrc := len(sources) > 1
	if multiSrc && remoteArg != "" {
		dest, dErr := sftpparse.ResolveRemotePath(s.currentRemoteDir(), remoteArg, ErrSyntax)
		if dErr != nil {
			return dErr
		}
		if isDir, _ := s.remoteIsDir(ctx, dest); !isDir {
			return i18n.EF(ErrSyntax, i18n.KeySFTPMultiSourceDestNotDir, i18n.BoundStr("path", dest.String()))
		}
	}
	s.precheckRemoteSpace(ctx, sources, remoteArg)
	multiItem := multiSrc || expandedGlob
	var batchState sftpxfer.OverwriteBatchState
	for _, localRaw := range sources {
		if err := s.putSingle(ctx, eff, f.SymlinkPolicy, localRaw, remoteArg, multiItem, &batchState); err != nil {
			return err
		}
	}
	return nil
}

func (s *Shell) precheckRemoteSpace(ctx context.Context, sources []string, remoteArg string) {
	if s.localFS == nil {
		return
	}
	snap := s.dirSnapshot()
	prober := sftpxfer.LocalProber{
		Stat: func(c context.Context, raw string) (sftpxfer.LocalEntry, bool, error) {
			ref, rErr := s.resolveLocalRefFromSnapshot(snap, raw)
			if rErr != nil {
				return sftpxfer.LocalEntry{}, false, rErr
			}
			e, ok, err := s.localStat(c, ref)
			return sftpxfer.LocalEntry{Name: e.Name, IsDir: e.IsDir, Size: e.Size}, ok, err
		},
		ReadDir: func(c context.Context, raw string) ([]sftpxfer.LocalEntry, error) {
			ref, rErr := s.resolveLocalRefFromSnapshot(snap, raw)
			if rErr != nil {
				return nil, rErr
			}
			entries, err := s.localReadDir(c, ref)
			if err != nil {
				return nil, err
			}
			out := make([]sftpxfer.LocalEntry, 0, len(entries))
			for _, e := range entries {
				out = append(out, sftpxfer.LocalEntry{Name: e.Name, IsDir: e.IsDir, Size: e.Size})
			}
			return out, nil
		},
	}
	sftpxfer.PrecheckRemoteSpace(ctx, sources, snap.remoteDir, remoteArg, prober, s.sess.StatVFS, s.stderr, s.loc, s.stderrStyle, ErrSyntax)
}

func (s *Shell) putSingle(
	ctx context.Context,
	eff sftpparse.EffectiveOpFlags,
	explicitPolicy algebraic.Option[pathalg.SymlinkPolicy],
	localRaw, remoteArg string,
	multiItem bool,
	batchState *sftpxfer.OverwriteBatchState,
) error {
	entry, exists, probeErr := s.probeLocalEntryLstat(ctx, localRaw)
	if s.scopedLocalOnly && probeErr != nil {
		return probeErr
	}
	itemRec := eff.Recursive || (exists && entry.IsDir && entry.Mode&fs.ModeSymlink == 0)
	symPolicy, err := sftpxfer.ResolvePutSymlinkPolicy(explicitPolicy, s.currentSymlinkPolicy(), itemRec, s.scopedLocalOnly, ErrSyntax)
	if err != nil {
		return err
	}
	snap := s.dirSnapshot()
	src, baseName, err := sftpxfer.BuildUploadSource(snap.localDir, s.sandboxRoot, snap.sandboxSub, s.scopedLocalOnly, symPolicy, localRaw, itemRec, ErrSyntax)
	if err != nil {
		return err
	}
	remoteDest, expandDir, err := sftpxfer.ResolvePutDest(snap.remoteDir, remoteArg, baseName, multiItem, ErrSyntax)
	if err != nil {
		return err
	}
	ovPol, effNoClobber, ovPrompt := sftpxfer.ResolveTransferOverwriteOptions(eff, itemRec, multiItem, s.confirmEnv(), batchState)
	var res engine.SCPUploadResult
	err = s.runWithProgressStream(ctx, lineedit.SanitizeDisplay(baseName), func(runCtx context.Context, stream *events.OperationStream) error {
		req := engine.SFTPUploadRequest{
			CallOptions:     engine.CallOptions{OperationStream: stream},
			Source:          src,
			RemoteDest:      remoteDest,
			Recursive:       itemRec,
			ExpandIntoDir:   expandDir,
			NoClobber:       effNoClobber,
			OverwritePolicy: ovPol,
			OverwritePrompt: ovPrompt,
			Resume:          eff.Resume,
			PreserveMode:    eff.Preserve,
			PreserveTimes:   eff.Preserve,
			SymlinkPolicy:   symPolicy,
			Concurrency:     s.opDefaults.Concurrency,
			ChunkSize:       s.opDefaults.ChunkSize,
		}
		sftpxfer.ApplySingleFilePreserveAttrs(&req, eff.Preserve, itemRec, s.scopedLocalOnly, exists, entry.IsDir, entry.Mode, entry.ModTime)
		var uErr error
		res, uErr = s.sess.Upload(runCtx, req)
		return uErr
	})
	if err != nil {
		if !itemRec && multiItem && eff.NoClobber && errors.Is(err, engine.ErrAlreadyExists) {
			s.writeSkipped(resolvePutSkipDisplayPath(remoteDest, expandDir, baseName), true)
			return nil
		}
		return err
	}
	if res.FilesUploaded == 0 && res.DirsCreated == 0 && res.SymlinksSkipped == 0 && res.FilesSkipped > 0 {
		if eff.NoClobber {
			s.writeSkipped(res.RemotePath.String(), true)
		}
		return nil
	}
	sftpxfer.WriteUploadSummary(s.stdout, s.loc, s.stdoutStyle, localRaw, res)
	return nil
}

func resolvePutSkipDisplayPath(dest pathalg.RemotePath, expandDir bool, baseName string) string {
	if expandDir && baseName != "" {
		if name, err := pathalg.ParseRemoteName(baseName); err == nil {
			if joined, jErr := dest.Join(name); jErr == nil {
				return joined.String()
			}
		}
	}
	return dest.String()
}

func (s *Shell) cmdGet(ctx context.Context, args []sftpparse.ParsedToken) error {
	f, err := sftpparse.ParseTransferFlags("get", args, false, false, ErrSyntax)
	if err != nil {
		return err
	}
	if len(f.Args) < 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "get [-r] [-f] [-n] [--resume] [-p] [-L|--symlink-policy <mode>] <remote-path|glob>... [local-path]"))
	}
	eff, err := sftpparse.ResolveOpFlags("get", s.opDefaults, true, f.Recursive, f.Force, f.NoClobber, f.Preserve, f.Resume, ErrSyntax)
	if err != nil {
		return err
	}
	symPolicy, err := sftpxfer.ResolveGetSymlinkPolicy(f.SymlinkPolicy, s.currentSymlinkPolicy(), ErrSyntax)
	if err != nil {
		return err
	}
	srcArgs, localArg := sftpxfer.SplitTransferArgs(f.Args)
	sources, expandedGlob, err := s.expandRemoteSources(ctx, srcArgs)
	if err != nil {
		return err
	}
	multiSrc := len(sources) > 1
	targetArg, err := s.resolveGetLocalDestArg(ctx, localArg, multiSrc)
	if err != nil {
		return err
	}
	multiItem := multiSrc || expandedGlob
	var batchState sftpxfer.OverwriteBatchState
	for _, src := range sources {
		if err := s.getSingle(ctx, eff, symPolicy, src.Path, targetArg, multiItem, &batchState); err != nil {
			return err
		}
	}
	return nil
}

func (s *Shell) resolveGetLocalDestArg(ctx context.Context, localArg string, multiSrc bool) (string, error) {
	if localArg == "" {
		return "", nil
	}
	dstIsDir, err := s.probeLocalPathDir(ctx, localArg)
	if err != nil && (s.scopedLocalOnly || !domi18n.HasErrorID(err, i18n.KeySFTPLocalRelEscape)) {
		return "", err
	}
	if multiSrc && s.localFS != nil && !dstIsDir {
		return "", i18n.EF(ErrSyntax, i18n.KeySFTPMultiSourceDestNotDir, i18n.BoundStr("path", localArg))
	}
	if (dstIsDir || multiSrc) && !sftpparse.IsDirInputHint(localArg) {
		return localArg + "/", nil
	}
	return localArg, nil
}

func (s *Shell) getSingle(
	ctx context.Context,
	eff sftpparse.EffectiveOpFlags,
	symPolicy pathalg.SymlinkPolicy,
	remoteSrc pathalg.RemotePath,
	localArg string,
	multiItem bool,
	batchState *sftpxfer.OverwriteBatchState,
) error {
	itemRec := eff.Recursive
	if !itemRec {
		if st, sErr := s.sess.Stat(ctx, remoteSrc, symPolicy == pathalg.SymlinkFollow); sErr == nil && st.IsDir() {
			itemRec = true
		}
	}
	snap := s.dirSnapshot()
	localRoot, localDest, err := sftpparse.ResolveLocalDownloadTarget(snap.localDir, s.sandboxRoot, snap.sandboxSub, s.scopedLocalOnly, remoteSrc, localArg, ErrSyntax)
	if err != nil {
		return err
	}
	ovPol, effNoClobber, ovPrompt := sftpxfer.ResolveTransferOverwriteOptions(eff, itemRec, multiItem, s.confirmEnv(), batchState)
	var res engine.SCPDownloadResult
	err = s.runWithProgressStream(ctx, lineedit.SanitizeDisplay(remoteSrc.String()), func(runCtx context.Context, stream *events.OperationStream) error {
		var dErr error
		res, dErr = s.sess.Download(runCtx, engine.SFTPDownloadRequest{
			CallOptions:     engine.CallOptions{OperationStream: stream},
			RemoteSource:    remoteSrc,
			LocalRoot:       localRoot,
			LocalDest:       localDest,
			Recursive:       itemRec,
			NoClobber:       effNoClobber,
			OverwritePolicy: ovPol,
			OverwritePrompt: ovPrompt,
			Resume:          eff.Resume,
			PreserveTimes:   eff.Preserve,
			SymlinkPolicy:   symPolicy,
			Concurrency:     s.opDefaults.Concurrency,
			ChunkSize:       s.opDefaults.ChunkSize,
		})
		return dErr
	})
	if err != nil {
		if !itemRec && multiItem && eff.NoClobber && errors.Is(err, engine.ErrAlreadyExists) {
			s.writeSkipped(localDest.String(), true)
			return nil
		}
		return err
	}
	if res.FilesDownloaded == 0 && res.DirsCreated == 0 && res.SymlinksSkipped == 0 && res.SymlinksCreated == 0 && res.FilesSkipped > 0 {
		if eff.NoClobber {
			s.writeSkipped(res.LocalDest.String(), true)
		}
		return nil
	}
	sftpxfer.WriteDownloadSummary(s.stdout, s.loc, s.stdoutStyle, remoteSrc.String(), res)
	return nil
}

//xops:syncclosure
func (s *Shell) runWithProgressStream(ctx context.Context, label string, fn func(context.Context, *events.OperationStream) error) error {
	return sftpxfer.RunWithProgressStream(ctx, sftpxfer.ProgressConfig{
		NewStream:       s.sess.NewOperationStream,
		Buffer:          s.streamBuffer,
		ShowProgress:    s.showProgress,
		UseBar:          s.stderrIsTTY,
		TermDumb:        s.termDumb,
		Style:           s.stderrStyle,
		TermCols:        s.queryProgressCols(),
		WidthFunc:       s.queryProgressCols,
		BindPromptPause: s.bindPromptPause,
		Label:           label,
		Stderr:          s.stderr,
		Loc:             s.loc,
	}, fn)
}
