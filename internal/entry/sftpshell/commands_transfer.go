package sftpshell

import (
	"context"
	"fmt"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/progressui"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// cmdPut 执行交互式 SFTP 上传命令，支持本地 glob 展开、覆写确认、提权透传与 stderr 进度条。
func (s *Shell) cmdPut(ctx context.Context, args []string) error {
	f, err := sftpparse.ParseTransferFlags("put", args, ErrSyntax)
	if err != nil {
		return err
	}
	if len(f.Args) < 1 || len(f.Args) > 2 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "put [-r] [-f] [-n] [--resume] [-p] <local-path> [remote-path]"))
	}
	if sftpparse.HasGlobMeta(f.Args[0]) && s.localFS != nil {
		return s.cmdPutGlob(ctx, f)
	}
	remoteArg := ""
	if len(f.Args) == 2 {
		remoteArg = f.Args[1]
	}
	return s.putSingle(ctx, f, f.Args[0], remoteArg, false)
}

func (s *Shell) cmdPutGlob(ctx context.Context, f sftpparse.TransferFlags) error {
	matches, err := s.expandLocalGlob(ctx, f.Args[0])
	if err != nil {
		return err
	}
	remoteArg := ""
	if len(f.Args) == 2 {
		remoteArg = f.Args[1]
	}
	for _, m := range matches {
		if err := s.putSingle(ctx, f, m, remoteArg, true); err != nil {
			return err
		}
	}
	return nil
}

func (s *Shell) putSingle(ctx context.Context, f sftpparse.TransferFlags, localRaw, remoteArg string, forceIntoDir bool) error {
	src, baseName, err := s.buildUploadSource(localRaw, f.Recursive)
	if err != nil {
		return err
	}
	remoteDest, expandDir, err := s.resolvePutDest(remoteArg, baseName, forceIntoDir)
	if err != nil {
		return err
	}
	if err := s.confirmRemoteOverwrite(ctx, remoteDest, expandDir, baseName, f.Force, f.NoClobber); err != nil {
		return err
	}
	var res engine.SCPUploadResult
	err = s.runWithProgressStream(ctx, lineedit.SanitizeDisplay(baseName), func(runCtx context.Context, stream *events.OperationStream) error {
		var uErr error
		res, uErr = s.eng.SCPUpload(runCtx, engine.SCPUploadRequest{
			RemoteCall:    s.remoteCall(stream),
			Privilege:     s.privilege,
			Source:        src,
			RemoteDest:    remoteDest,
			Recursive:     f.Recursive,
			ExpandIntoDir: expandDir,
			NoClobber:     f.NoClobber,
			Resume:        f.Resume,
			PreserveMode:  f.Preserve,
			PreserveTimes: f.Preserve,
			SymlinkPolicy: s.uploadSymlinkPolicy(f.Recursive),
		})
		return uErr
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", s.loc.T(i18n.KeySFTPOutputUploaded,
		i18n.BoundStr("src", lineedit.SanitizeDisplay(localRaw)),
		i18n.BoundStr("dest", lineedit.SanitizeDisplay(res.RemotePath.String())),
		i18n.Int("files", res.FilesUploaded),
		i18n.Int64("bytes", res.BytesTransferred),
	))
	return nil
}

func (s *Shell) resolvePutDest(remoteArg, localBase string, forceIntoDir bool) (pathalg.RemotePath, bool, error) {
	if remoteArg != "" {
		dest, err := resolveRemotePath(s.remoteDir, remoteArg)
		return dest, true, err
	}
	if forceIntoDir {
		return s.remoteDir, true, nil
	}
	name, err := pathalg.ParseRemoteName(localBase)
	if err != nil {
		return zeroVal[pathalg.RemotePath](), false, err
	}
	dest, err := s.remoteDir.Join(name)
	return dest, false, err
}

// buildUploadSource 按模式与递归标志构造满足 core/engine.SCPUpload 不变量的上传源。
func (s *Shell) buildUploadSource(rawLocal string, recursive bool) (engine.LocalUploadSource, string, error) {
	if s.scopedLocalOnly {
		rel, err := resolveScopedUploadTarget(s.sandboxSub, rawLocal)
		if err != nil {
			return zeroVal[engine.LocalUploadSource](), "", err
		}
		src, err := engine.NewScopedUploadSource(s.sandboxRoot, rel)
		return src, rel.Base(), err
	}
	srcPath, err := resolveLocalUploadPath(s.localDir, rawLocal)
	if err != nil {
		return zeroVal[engine.LocalUploadSource](), "", err
	}
	if recursive {
		relBase, err := pathalg.ParseLocalRootedDest(srcPath.Base())
		if err != nil {
			return zeroVal[engine.LocalUploadSource](), "", err
		}
		src, err := engine.NewScopedUploadSource(srcPath.Dir(), relBase)
		return src, relBase.Base(), err
	}
	src, err := engine.NewOperatorUploadSource(srcPath, s.symlinkPolicy)
	return src, srcPath.Base(), err
}

func (s *Shell) uploadSymlinkPolicy(recursive bool) pathalg.SymlinkPolicy {
	if recursive && s.symlinkPolicy == pathalg.SymlinkFollowOperatorSource {
		return pathalg.SymlinkReject
	}
	return s.symlinkPolicy
}

func (s *Shell) downloadSymlinkPolicy() pathalg.SymlinkPolicy {
	if s.symlinkPolicy == pathalg.SymlinkFollowOperatorSource {
		return pathalg.SymlinkReject
	}
	return s.symlinkPolicy
}

// cmdGet 执行交互式 SFTP 下载命令，支持远端 glob 展开、覆写确认、提权透传与 stderr 进度条。
func (s *Shell) cmdGet(ctx context.Context, args []string) error {
	f, err := sftpparse.ParseTransferFlags("get", args, ErrSyntax)
	if err != nil {
		return err
	}
	if len(f.Args) < 1 || len(f.Args) > 2 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "get [-r] [-f] [-n] [--resume] [-p] <remote-path> [local-path]"))
	}
	localArg := ""
	if len(f.Args) == 2 {
		localArg = f.Args[1]
	}
	if sftpparse.HasGlobMeta(f.Args[0]) {
		return s.cmdGetGlob(ctx, f, localArg)
	}
	remoteSrc, err := resolveRemotePath(s.remoteDir, f.Args[0])
	if err != nil {
		return err
	}
	return s.getSingle(ctx, f, remoteSrc, localArg)
}

func (s *Shell) cmdGetGlob(ctx context.Context, f sftpparse.TransferFlags, localArg string) error {
	matches, _, err := s.expandRemoteGlob(ctx, f.Args[0])
	if err != nil {
		return err
	}
	dirArg := localArg
	if dirArg != "" && !sftpparse.IsDirInputHint(dirArg) {
		dirArg += "/"
	}
	for _, remoteSrc := range matches {
		if err := s.getSingle(ctx, f, remoteSrc, dirArg); err != nil {
			return err
		}
	}
	return nil
}

func (s *Shell) getSingle(ctx context.Context, f sftpparse.TransferFlags, remoteSrc pathalg.RemotePath, localArg string) error {
	localRoot, localDest, err := resolveLocalDownloadTarget(s.localDir, s.sandboxRoot, s.sandboxSub, s.scopedLocalOnly, remoteSrc, localArg)
	if err != nil {
		return err
	}
	if err := s.confirmLocalOverwrite(ctx, localRoot, localDest, f.Force, f.NoClobber); err != nil {
		return err
	}
	var res engine.SCPDownloadResult
	err = s.runWithProgressStream(ctx, lineedit.SanitizeDisplay(remoteSrc.String()), func(runCtx context.Context, stream *events.OperationStream) error {
		var dErr error
		res, dErr = s.eng.SCPDownload(runCtx, engine.SCPDownloadRequest{
			RemoteCall:    s.remoteCall(stream),
			Privilege:     s.privilege,
			RemoteSource:  remoteSrc,
			LocalRoot:     localRoot,
			LocalDest:     localDest,
			Recursive:     f.Recursive,
			NoClobber:     f.NoClobber,
			Resume:        f.Resume,
			PreserveTimes: f.Preserve,
			SymlinkPolicy: s.downloadSymlinkPolicy(),
		})
		return dErr
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", s.loc.T(i18n.KeySFTPOutputDownloaded,
		i18n.BoundStr("src", lineedit.SanitizeDisplay(remoteSrc.String())),
		i18n.BoundStr("dest", lineedit.SanitizeDisplay(res.LocalDest.String())),
		i18n.Int("files", res.FilesDownloaded),
		i18n.Int64("bytes", res.BytesTransferred),
	))
	return nil
}

// runWithProgressStream 在 core/conc.Nursery（RunWait）监督下为传输操作挂载隔离 OperationStream：
// TTY 模式下经 progressui 在 stderr 渲染单行 ANSI 进度条并干净清行；非 TTY 回退结构化进度文本行。
//
//xops:syncclosure
func (s *Shell) runWithProgressStream(ctx context.Context, label string, fn func(context.Context, *events.OperationStream) error) error {
	stream, err := s.eng.NewOperationStream(ctx, s.streamBuffer)
	if err != nil {
		return err
	}
	if stream == nil {
		return fn(ctx, nil)
	}
	if s.showProgress && s.useProgressBar() {
		renderer := progressui.New(progressui.Config{
			Out:     s.stderr,
			IsTTY:   true,
			Enabled: true,
			Loc:     s.loc,
			Label:   label,
		})
		return renderer.RunWithStream(ctx, stream, func(runCtx context.Context) error {
			return fn(runCtx, stream)
		})
	}
	return conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(pCtx context.Context) error {
			return s.consumeTransferProgress(pCtx, stream)
		}); gErr != nil {
			stream.Close()
			return gErr
		}
		defer stream.Close()
		return fn(wCtx, stream)
	})
}

func (s *Shell) consumeTransferProgress(ctx context.Context, stream *events.OperationStream) error {
	for {
		ev, ok, err := stream.Next(ctx)
		if err != nil || !ok {
			return nil
		}
		if !s.showProgress {
			continue
		}
		if tp, ok := ev.(*events.TransferProgressEvent); ok && tp.IsValid() {
			_, _ = fmt.Fprintf(s.stderr, "%s\n", s.loc.T(i18n.KeySFTPOutputProgress,
				i18n.BoundStr("stage", tp.Stage()),
				i18n.Uint64("transferred", tp.BytesTransferred()),
				i18n.Uint64("total", tp.TotalBytes()),
			))
		}
	}
}
